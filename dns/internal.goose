// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers, constants, and LRU/wire mechanics for package `dns`.
// ============================================================================
// DNS Internal Wire, SVCB & LRU Mechanics (dns/internal.goose)
// ----------------------------------------------------------------------------
//   Wire:   strip_trailing_dot / is_valid_wire_domain / encode_clean_name
//           decode_name_with_budget (<=127 hops) / serialize_{header,question}
//           parse_{questions,answers,trailing_sections} / skip_*
//   SVCB:   parse_https_svc_params_status (ascending SvcParamKey + mandatory)
//   Cache:  find_cache_slot / detach_lru / place_entry_at_tail / init_slot
//
// Usage:
//   let clean = dns_internal::strip_trailing_dot("example.com.");
//   let ok = dns_internal::is_valid_wire_domain(clean);
// ============================================================================
namespace wing_dns_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs_base;
import rfc.dns;
import .svcb;
import .wire;
import .cache;

namespace dns = wing_dns;
namespace rfc = wing_rfc;

// ---- Internal Protocol Ceilings & Types ---------------------------------

// RFC 1035 Section 2.3.4: Size limits - maximum backward compression pointer hops over a 255-octet wire name
const MAX_POINTER_JUMPS:        i64 = 127;
const MAX_PACKET_POINTER_JUMPS: i64 = 512;
const MAX_CNAME_CHAIN_HOPS:     i64 = 8;
const MAX_TOTAL_PACKET_RRS:     u32 = 1024;

// Parse outcome for RFC 9460 SVCB/HTTPS ServiceMode SvcParams in parse_https_svc_params_status.
// Distinguishes usable records from records that are valid wire syntax but unusable by this client.
enum SvcParamStatus {
    // All SvcParams were valid and compatible with local capabilities and buffer limits.
    Ok,
    // Wire syntax was valid, but a mandatory key is unsupported, valid ALPN tokens left
    // rec.alpns empty (for example, every token exceeded 32 bytes), or ECH exceeded
    // ech_config_list capacity. Callers should skip the record without failing the whole response.
    Incompatible,
    // Wire framing, key ordering, zero-length ALPN wire value, or RFC 9460 semantic constraints
    // failed. Callers must reject the RR.
    Malformed,
}

struct SvcParamParseFlags {
    saw_alpn:     bool = false,
    ech_dropped:  bool = false,
    incompatible: bool = false,
}

// ---- Intrusive DNS Cache LRU Mechanics (RFC 5861) -----------------------

// Detaches `idx` from the intrusive doubly-linked DNS LRU list in O(1).
fn detach_lru(cache: dns::Cache&, idx: i32) {
    let slot: i64 = idx;
    guard slot >= 0 && slot < cache.entries.len else { return; }
    let node .= cache.entries[slot];
    let prev = node.lru_prev;
    let next = node.lru_next;
    if prev >= 0 {
        let prev_idx: i64 = prev;
        if prev_idx >= 0 && prev_idx < cache.entries.len {
            cache.entries[prev_idx].lru_next = next;
        }
    } else if cache.lru_head == idx {
        cache.lru_head = next;
    }
    if next >= 0 {
        let next_idx: i64 = next;
        if next_idx >= 0 && next_idx < cache.entries.len {
            cache.entries[next_idx].lru_prev = prev;
        }
    } else if cache.lru_tail == idx {
        cache.lru_tail = prev;
    }
    node.lru_prev = -1;
    node.lru_next = -1;
}

// Appends `idx` to the MRU tail (`lru_tail`) of the intrusive DNS LRU list in O(1).
fn attach_lru_tail(cache: dns::Cache&, idx: i32) {
    let slot: i64 = idx;
    guard slot >= 0 && slot < cache.entries.len else { return; }
    let node .= cache.entries[slot];
    let tail: i64 = cache.lru_tail;
    node.lru_prev = cache.lru_tail;
    node.lru_next = -1;
    if tail >= 0 && tail < cache.entries.len {
        cache.entries[tail].lru_next = idx;
    } else {
        cache.lru_head = idx;
    }
    cache.lru_tail = idx;
}

// Promotes `idx` to the MRU tail in O(1) (`OrderedDict.move_to_end` equivalent).
fn touch_lru(cache: dns::Cache&, idx: i32) {
    guard idx >= 0 && idx < cache.entries.len else { return; }
    if cache.lru_tail == idx {
        return;
    }
    detach_lru(cache, idx);
    attach_lru_tail(cache, idx);
}

inline fn init_slot_at_tail(cache: dns::Cache&, idx: i32) {
    let slot: i64 = idx;
    guard slot >= 0 && slot < cache.entries.len else { return; }
    let cur .= cache.entries[slot];
    cur.valid = true;
    cur.lru_prev = -1;
    cur.lru_next = -1;
    attach_lru_tail(cache, idx);
}

inline fn place_entry_at_tail(cache: dns::Cache&, idx: i32, entry: const dns::CacheEntry&) {
    let slot: i64 = idx;
    guard slot >= 0 && slot < cache.entries.len else { return; }
    cache.entries[slot] = entry;
    init_slot_at_tail(cache, idx);
}

inline fn effective_entry_ttl(e: const dns::CacheEntry&) -> u32 {
    if !e.is_negative {
        return e.ttl_sec;
    }
    if e.negative_ttl_sec > 0 && e.ttl_sec > 0 {
        return min(e.ttl_sec, e.negative_ttl_sec);
    }
    return max(e.ttl_sec, e.negative_ttl_sec);
}

// Defense(dns-cache-clock-skew): Rejects backward clock skew and saturates ttl + stale_ttl_sec in
// u64; removing either returns Fresh for future timestamps or wraps large TTLs past expiry.
inline fn eval_cache_entry_status(e: const dns::CacheEntry&, now_sec: i64) -> dns::CacheStatus {
    let eff_ttl = effective_entry_ttl(e);
    guard eff_ttl > 0 && now_sec >= e.inserted_at_sec else { return dns::CacheStatus.Expired; }
    let elapsed = (now_sec as u64) - (e.inserted_at_sec as u64);
    let ttl_u64 = eff_ttl as u64;
    if elapsed < ttl_u64 {
        return dns::CacheStatus.Fresh;
    }
    if e.is_negative {
        return dns::CacheStatus.Expired;
    }
    let total_ttl_u64 = goose_core::add_sat_u64(ttl_u64, e.stale_ttl_sec);
    if elapsed < total_ttl_u64 {
        return dns::CacheStatus.Stale;
    }
    return dns::CacheStatus.Expired;
}

fn find_cache_slot(
    cache:   const dns::Cache&,
    domain:  const u8[:],
    qtype:   u16,
    now_sec: i64,
) -> i32, dns::CacheStatus {
    guard domain.len > 0 && domain.len <= 255 else { return -1, dns::CacheStatus.Expired; }
    var nx_slot: i32 = -1;
    for &e, i in cache.entries {
        guard e.valid && e.domain.len == domain.len else { continue; }
        guard e.domain[..].eq_ascii_fold(domain) else { continue; }
        if e.qtype == qtype {
            return i as i32, eval_cache_entry_status(e, now_sec);
        }
        if e.is_negative && e.rcode == rfc::DNS_RCODE_NXDOMAIN {
            nx_slot = i as i32;
        }
    }
    let nx_idx: i64 = nx_slot;
    if nx_idx >= 0 && nx_idx < cache.entries.len {
        return nx_slot, eval_cache_entry_status(cache.entries[nx_idx], now_sec);
    }
    return -1, dns::CacheStatus.Expired;
}

fn invalidate_conflicting_cache_entries(cache: dns::Cache&, entry: const dns::CacheEntry&) {
    let is_nx = entry.is_negative && entry.rcode == rfc::DNS_RCODE_NXDOMAIN;
    for &cur, i in cache.entries {
        guard cur.valid && cur.domain.len == entry.domain.len else { continue; }
        guard cur.domain[..].eq_ascii_fold(entry.domain[..]) else { continue; }
        let cur_is_nx = cur.is_negative && cur.rcode == rfc::DNS_RCODE_NXDOMAIN;
        let same_qtype = cur.qtype == entry.qtype;
        if same_qtype || is_nx || cur_is_nx {
            detach_lru(cache, i as i32);
            cur.valid = false;
        }
    }
}

inline fn bump_cache_lru_tick(cache: dns::Cache&, idx: i32) {
    let slot: i64 = idx;
    guard slot >= 0 && slot < cache.entries.len else { return; }
    cache.lru_clock = goose_core::add_sat_u64(cache.lru_clock, 1);
    cache.entries[slot].lru_tick = cache.lru_clock;
    touch_lru(cache, idx);
}

// Decodes a big-endian u16 from `s` at `off` after proving 2-byte wire bounds.
checkfree inline fn read_dns_u16(s: const u8[:], off: i64) -> u16 {
    if off < 0 || off > s.len { return 0; }
    let tail = s[off..];
    if tail.len < 2 { return 0; }
    return ((tail[0] as u16) << 8) | tail[1];
}

// Decodes a big-endian u32 from `s` at `off` after proving 4-byte wire bounds.
checkfree inline fn read_dns_u32(s: const u8[:], off: i64) -> u32 {
    if off < 0 || off > s.len { return 0; }
    let tail = s[off..];
    if tail.len < 4 { return 0; }
    let hi = read_dns_u16(tail, 0) as u32;
    let lo = read_dns_u16(tail[2..], 0) as u32;
    return (hi << 16) | lo;
}

// ---- RFC 9460 HTTPS/SVCB RDATA Helpers ----------------------------------

// Extracts ALPN parameter tokens into HttpsRecord (RFC 9460 Section 7.1.1).
//
// Example:
//   val = "\x02h2\x05h3-29"
//   returns: ok = true, rec.alpns contains ["h2", "h3-29"]
checkfree fn parse_alpn_param(rec: dns::HttpsRecord&, val: const u8[:]) -> bool {
    let saved_len = rec.alpns.len;
    var committed = false;
    defer if !committed { rec.alpns.resize(saved_len); };
    guard val.len > 0 else { return false; }
    var rem = val;
    var entry: u8[..32] = [];
    while rem.len > 0 {
        let slen = rem[0] as i64;
        let end = 1 + slen;
        guard slen > 0 && end <= rem.len else { return false; }
        let s = rem[1..end];
        if s.len <= 32 && rec.alpns.len < rec.alpns.cap {
            entry.clear();
            entry.append(s);
            rec.alpns.push(entry);
        } else {
            // RFC 9460 Section 7.1.1: skip ALPN tokens exceeding local storage slots or 32-byte limit.
        }
        rem = rem[end..];
    }
    committed = true;
    return true;
}

// Parses IPv4 hints parameter from SVCB/HTTPS RDATA (RFC 9460 Section 7.1.1).
//
// Example:
//   val = [192, 0, 2, 1]
//   returns: true
checkfree fn parse_ipv4_hints(rec: dns::HttpsRecord&, val: const u8[:]) -> bool {
    let saved_len = rec.ipv4_hints.len;
    var committed = false;
    defer if !committed { rec.ipv4_hints.resize(saved_len); };
    guard val.len > 0 && (val.len & 3) == 0 else { return false; }
    var ip_off: i64 = 0;
    while ip_off + 4 <= val.len {
        if rec.ipv4_hints.len < rec.ipv4_hints.cap {
            rec.ipv4_hints.push(read_dns_u32(val, ip_off));
        } else {
            // RFC 9460 Section 7.1.1: skip IPv4 hints exceeding local storage slots.
        }
        ip_off += 4;
    }
    committed = true;
    return true;
}

// Parses IPv6 hints parameter from SVCB/HTTPS RDATA (RFC 9460 Section 7.1.1).
//
// Example:
//   val = [0x20, 0x01, ..., 0x01] (16 bytes)
//   returns: true
checkfree fn parse_ipv6_hints(rec: dns::HttpsRecord&, val: const u8[:]) -> bool {
    let saved_len = rec.ipv6_hints.len;
    var committed = false;
    defer if !committed { rec.ipv6_hints.resize(saved_len); };
    guard val.len > 0 && (val.len & 15) == 0 else { return false; }
    var rem = val;
    var ip6: u8[16] = [0; 16];
    while rem.len >= 16 {
        if rec.ipv6_hints.len < rec.ipv6_hints.cap {
            for i in 16 { ip6[i] = rem[i]; }
            rec.ipv6_hints.push(ip6);
        } else {
            // RFC 9460 Section 7.1.1: skip IPv6 hints exceeding local storage slots.
        }
        rem = rem[16..];
    }
    committed = true;
    return true;
}

// Validates wire framing and ascending SvcParamKey order without mutating record state (RFC 9460 Section 2.2).
//
// Example:
//   rdata = "\x00\x03\x00\x02\x01\xbb"
//   returns: true
checkfree fn validate_svc_params_framing(rdata: const u8[:]) -> bool {
    var off:      i64 = 0;
    var last_key: i32 = -1;
    while off + 4 <= rdata.len {
        let key = read_dns_u16(rdata, off) as i32;
        let val_len = read_dns_u16(rdata, off + 2) as i64;
        off += 4;
        // RFC 9460 Section 2.1 / 2.2: SvcParamKeys MUST be strictly increasing; key 65535 is reserved/invalid.
        guard key > last_key && key < 65535 && off + val_len <= rdata.len else { return false; }
        last_key = key;
        off += val_len;
    }
    return off == rdata.len;
}

checkfree inline fn reset_svc_params(rec: dns::HttpsRecord&) {
    rec.alpns.clear();
    rec.port = 443;
    rec.no_default_alpn = false;
    rec.ipv4_hints.clear();
    rec.ipv6_hints.clear();
    rec.ech_config_list.clear();
    rec.has_ech = false;
}

checkfree inline fn apply_known_svc_param(
    rec:   dns::HttpsRecord&,
    key:   u16,
    val:   const u8[:],
    flags: SvcParamParseFlags&,
) -> bool {
    if key == rfc::SVC_PARAM_ALPN {
        guard rec.parse_alpn_param(val) else { return false; }
        flags.saw_alpn = true;
        if rec.alpns.len == 0 {
            // RFC 9460 Section 7.1.2: Use - RR is incompatible when no advertised ALPN protocol is supported
            flags.incompatible = true;
        }
    } else if key == rfc::SVC_PARAM_NO_DEFAULT_ALPN {
        guard val.len == 0 else { return false; }
        rec.no_default_alpn = true;
    } else if key == rfc::SVC_PARAM_PORT {
        guard val.len == 2 else { return false; }
        rec.port = read_dns_u16(val, 0);
    } else if key == rfc::SVC_PARAM_IPV4HINT {
        guard rec.parse_ipv4_hints(val) else { return false; }
    } else if key == rfc::SVC_PARAM_IPV6HINT {
        guard rec.parse_ipv6_hints(val) else { return false; }
    } else if key == rfc::SVC_PARAM_ECH {
        guard val.len > 0 else { return false; }
        if val.len <= rec.ech_config_list.cap {
            rec.ech_config_list.clear();
            rec.ech_config_list.append(val);
            rec.has_ech = true;
        } else {
            flags.ech_dropped = true;
        }
    }
    return true;
}

// Parses SvcParams list into HttpsRecord, distinguishing incompatible mandatory keys from wire corruption.
//
// Example:
//   rdata = "\x00\x01\x00\x03\x02h2"
//   returns: SvcParamStatus.Ok, ok = true, rec.alpns = ["h2"]
// Defense(svcb-param-validation): Rejects empty ECH values and no-default-alpn without alpn;
// accepting them violates RFC 9460 Section 7.1.1 and poisons ALPN/ECH negotiation.
checkfree fn parse_https_svc_params_status(rec: dns::HttpsRecord&, rdata: const u8[:]) -> SvcParamStatus, bool {
    let saved_rec = rec;
    var committed = false;
    defer if !committed { rec = saved_rec; };
    rec.reset_svc_params();

    var off:      i64 = 0;
    var last_key: i32 = -1;
    var mand_off: i64 = 0;
    var mand_end: i64 = 0;
    var flags = SvcParamParseFlags { .. };

    while off + 4 <= rdata.len {
        let key = read_dns_u16(rdata, off);
        let val_len = read_dns_u16(rdata, off + 2) as i64;
        off += 4;
        let val_start = off;
        let val_end = val_start + val_len;
        guard key > last_key && key < 65535 && val_start >= 0 && val_start <= val_end && val_end <= rdata.len else {
            return SvcParamStatus.Malformed, false;
        }
        last_key = key;
        let val = rdata[val_start..val_end];
        off = val_end;

        if key == rfc::SVC_PARAM_MANDATORY {
            let mand, ok_m = dns::parse_mandatory_svc_param(val);
            guard ok_m else { return SvcParamStatus.Malformed, false; }
            mand_off = val_start;
            mand_end = off;
            if mand.has_unsupported { flags.incompatible = true; }
            continue;
        }
        if mand_off + 2 <= mand_end {
            let req_key = read_dns_u16(rdata, mand_off);
            guard key <= req_key else { return SvcParamStatus.Malformed, false; }
            if key == req_key { mand_off += 2; }
        }
        guard rec.apply_known_svc_param(key, val, flags) else {
            return SvcParamStatus.Malformed, false;
        }
    }
    guard off == rdata.len && mand_off == mand_end else { return SvcParamStatus.Malformed, false; }
    // RFC 9460 Section 7.1.1: Representation - "no-default-alpn" MUST NOT appear without "alpn"
    guard !rec.no_default_alpn || flags.saw_alpn else { return SvcParamStatus.Malformed, false; }
    if flags.incompatible || flags.ech_dropped {
        return SvcParamStatus.Incompatible, false;
    }
    committed = true;
    return SvcParamStatus.Ok, true;
}

// ---- DNS Wire Helpers (RFC 1035 & RFC 2181) -----------------------------

checkfree inline fn strip_trailing_dot(domain: const u8[:]) -> const u8[:] {
    if domain.len > 0 && domain[domain.len - 1] == '.' {
        return domain[..^1];
    }
    return domain;
}

checkfree inline fn is_valid_wire_label(label: const u8[:]) -> bool {
    for b in label {
        if b <= 0x20 || b >= 0x7F || b == '.' {
            return false;
        }
    }
    return true;
}

// RFC 1035 §3.1: DNS wire names accept the empty root name and service labels with '_' or '--'.
fn is_valid_wire_domain(domain: const u8[:]) -> bool {
    guard domain.len >= 0 && domain.len <= 253 else { return false; }
    if domain.len == 0 { return true; }
    var rem = domain;
    while rem.len > 0 {
        let head, tail, has_dot = rem.split_once_byte('.');
        let label = if has_dot { head } else { rem };
        guard label.len > 0 && label.len <= 63 && is_valid_wire_label(label) else { return false; }
        if !has_dot { break; }
        rem = tail;
    }
    return true;
}

checkfree inline fn copy_dns_name_out<B>(out: B&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= out.cap else { return false; }
    out.clear();
    out.append(src);
    return true;
}

checkfree inline fn copy_dns_name_out(out: u8[>..]&, src: const u8[:]) -> bool {
    guard src.len >= 0 && src.len <= 255 else { return false; }
    out.clear();
    out.append(src);
    return true;
}

checkfree inline fn dns_names_eq_fold(a: const u8[:], b: const u8[:]) -> bool {
    guard a.len == b.len else { return false; }
    for i in a.len {
        let ca = if a[i] >= 'A' && a[i] <= 'Z' { a[i] | 0x20 } else { a[i] };
        let cb = if b[i] >= 'A' && b[i] <= 'Z' { b[i] | 0x20 } else { b[i] };
        if ca != cb { return false; }
    }
    return true;
}

checkfree inline fn append_wire_label(
    raw:         const u8[:],
    current_off: i64&,
    max_off:     i64,
    scratch:     u8[..255]&,
) -> bool {
    let cur = current_off;
    guard cur >= 0 && max_off <= raw.len && cur < max_off else { return false; }
    let b = raw[cur];
    // RFC 1035 Section 2.3.4: Size limits - high 2 bits MUST be 00 and label length <= 63 octets
    guard (b & 0xC0) == 0 && b > 0 && b <= 63 else { return false; }

    let label_len = b as i64;
    let start_off = cur + 1;
    let end_off = start_off + label_len;
    guard start_off >= 0 && start_off <= end_off && end_off <= max_off else { return false; }
    let label_bytes = raw[start_off..end_off];
    guard is_valid_wire_label(label_bytes) else { return false; }

    if scratch.len > 0 {
        guard scratch.len + 1 + label_len <= 253 else { return false; }
        scratch.push('.');
    } else {
        guard label_len <= 253 else { return false; }
    }
    scratch.append(label_bytes);
    current_off = end_off;
    return true;
}

fn encode_clean_name<B>(clean: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var rem = clean;
    while rem.len > 0 {
        let head, tail, has_dot = rem.split_once_byte('.');
        let label = if has_dot { head } else { rem };
        guard label.len > 0 && label.len <= 63 else { return false; }
        guard out.try_push(label.len as u8) else { return false; }
        guard out.try_append(label) else { return false; }
        if !has_dot { break; }
        rem = tail;
    }

    guard out.try_push(0 as u8) else { return false; }
    committed = true;
    return true;
}

// RFC 9460 Section 2.5.1: AliasMode - TargetName in HTTPS/SVCB records MUST NOT use compression pointers.
// Leaves `idx` and `out` unchanged if decoding fails.
//
// Example:
//   raw = "\x07example\x03com\x00", idx = 0, max_off = 13
//   returns: true, idx = 13, out = "example.com"
checkfree fn decode_uncompressed_name<B>(raw: const u8[:], idx: i64&, max_off: i64, out: B&) -> bool {
    guard idx >= 0 && max_off <= raw.len && idx < max_off else { return false; }
    var current_off = idx;
    var scratch: u8[..255] = [];
    while current_off >= 0 && current_off < max_off {
        if raw[current_off] == 0 {
            guard copy_dns_name_out(out, scratch[..]) else { return false; }
            idx = current_off + 1;
            return true;
        }
        guard append_wire_label(raw, current_off, max_off, scratch) else { return false; }
    }
    return false;
}

fn serialize_header<B>(tx_id: u16, qd_count: u16, ar_count: u16, flags: u16, out: B&) -> bool {
    let hdr: const u8[12] = [
        (tx_id >> 8) as u8, (tx_id & 0xFF) as u8,
        (flags >> 8) as u8, (flags & 0xFF) as u8,
        (qd_count >> 8) as u8, (qd_count & 0xFF) as u8,
        0, 0, 0, 0,
        (ar_count >> 8) as u8, (ar_count & 0xFF) as u8,
    ];
    return out.try_append(hdr[..]);
}

checkfree inline fn apply_https_svc_params_tail(
    rec:        dns::HttpsRecord&,
    svc_params: const u8[:],
    keep_rec:   bool&,
) -> bool {
    keep_rec = true;
    guard svc_params.len > 0 else { return true; }
    if rec.priority == 0 {
        // RFC 9460 Section 2.4.2: AliasMode - SvcParams ignored if well-formed, rejected if malformed
        return validate_svc_params_framing(svc_params);
    }
    let status, _ = rec.parse_https_svc_params_status(svc_params);
    guard status != SvcParamStatus.Malformed else { return false; }
    if status == SvcParamStatus.Incompatible {
        keep_rec = false;
    }
    return true;
}

checkfree inline fn is_u16_in_slice(val: u16, xs: const u16[:]) -> bool {
    for x in xs {
        if x == val { return true; }
    }
    return false;
}

checkfree inline fn has_ptr_in_range(ptrs: const u16[:], lo: i64, hi: i64) -> bool {
    for p in ptrs {
        let pi = p as i64;
        if pi >= lo && pi < hi { return true; }
    }
    return false;
}

// Decodes a DNS wire name (allowing backward & forward compression pointers with cycle guard).
// Rejects pointers landing inside the current entry's fixed tail `[name_start .. final_off + tail_guard)`.
//
// Example:
//   raw = "\x07example\x03com\x00", idx = 0, rem_jumps = 512, tail_guard = 0
//   returns: true, idx = 13, out = "example.com"
checkfree fn decode_name_core<B>(
    raw:        const u8[:],
    idx:        i64&,
    rem_jumps:  i64&,
    tail_guard: i64,
    out:        B&,
) -> bool {
    let raw_len = raw.len;
    guard raw_len <= rfc::DOH_MAX_MESSAGE_OCTETS && idx >= 0 && idx < raw_len else {
        return false;
    }
    let name_start = idx;
    var jumps: i64 = 0;
    var current_off = idx;
    var final_off = idx;
    var advanced_original = false;
    var scratch:      u8[..255]  = [];
    var visited_ptrs: u16[..128] = [];
    var ptr_targets:  u16[..128] = [];

    while current_off >= 0 && current_off < raw_len {
        let b = raw[current_off];
        if b == 0 {
            if !advanced_original { final_off = current_off + 1; }
            if tail_guard > 0 && has_ptr_in_range(ptr_targets[..], name_start, final_off + tail_guard) {
                return false;
            }
            guard copy_dns_name_out(out, scratch[..]) else { return false; }
            idx = final_off;
            return true;
        }
        if (b & rfc::DNS_POINTER_TAG) == rfc::DNS_POINTER_TAG {
            guard current_off < raw_len - 1 else { return false; }
            let ptr_off = (((b & 0x3F) as i64) << 8) | (raw[current_off + 1] as i64);
            // RFC 1035 Section 4.1.4: Pointer must point past 12-byte header and never form a cycle.
            guard ptr_off >= rfc::DNS_HEADER_LEN && ptr_off < raw_len && ptr_off != current_off else {
                return false;
            }
            let cur_u16 = current_off as u16;
            let ptr_u16 = ptr_off as u16;
            guard !is_u16_in_slice(cur_u16, visited_ptrs[..]) &&
                !is_u16_in_slice(ptr_u16, visited_ptrs[..]) &&
                !is_u16_in_slice(ptr_u16, ptr_targets[..]) else {
                return false;
            }
            guard visited_ptrs.try_push(cur_u16) && ptr_targets.try_push(ptr_u16) else {
                return false;
            }
            if !advanced_original {
                final_off = current_off + 2;
                advanced_original = true;
            }
            current_off = ptr_off;
            jumps += 1;
            guard jumps <= MAX_POINTER_JUMPS && rem_jumps > 0 else { return false; }
            rem_jumps -= 1;
            continue;
        }
        guard append_wire_label(raw, current_off, raw_len, scratch) else { return false; }
        if !advanced_original { final_off = current_off; }
    }
    return false;
}

// Decodes a DNS wire name while charging compression pointer hops against `rem_jumps`.
// Leaves `idx` and `out` unchanged on failure.
//
// Example:
//   raw = "\x07example\x03com\x00", idx = 0, rem_jumps = 512
//   returns: true, idx = 13, out = "example.com"
checkfree inline fn decode_name_with_budget<B>(
    raw:       const u8[:],
    idx:       i64&,
    rem_jumps: i64&,
    out:       B&,
) -> bool {
    return decode_name_core(raw, idx, rem_jumps, 0, out);
}

checkfree inline fn decode_name_in_rdata<B>(
    raw:        const u8[:],
    name_start: i64,
    rdata_end:  i64,
    rem_jumps:  i64&,
    out:        B&,
) -> bool {
    var off = name_start;
    guard decode_name_with_budget(raw, off, rem_jumps, out) else { return false; }
    return off == rdata_end;
}

// Parses TXT RDATA (<character-string>+ per RFC 1035 Section 3.3.14) into `resp.txt_records`.
//
// Example:
//   rdata = "\x05hello\x05world"
//   returns: true, resp.txt_records[0].data = "helloworld"
checkfree fn parse_txt_rdata(resp: dns::Response&, rdata: const u8[:]) -> bool {
    guard rdata.len >= 1 else { return false; }
    var rec = dns::TxtRecord { .. };
    var txt_off: i64 = 0;
    var overflow = false;
    let rlen = rdata.len;
    while txt_off < rlen {
        guard txt_off >= 0 && txt_off < rdata.len else { return false; }
        let slen = rdata[txt_off] as i64;
        let start = txt_off + 1;
        let end = start + slen;
        guard start >= 0 && end <= rdata.len else { return false; }
        if !overflow && rec.data.len + slen <= rec.data.cap {
            rec.data.append(rdata[start..end]);
        } else {
            overflow = true;
        }
        txt_off = end;
    }
    guard txt_off == rdata.len else { return false; }
    if !overflow && resp.txt_records.len < resp.txt_records.cap {
        resp.txt_records.push(rec);
    } else {
        // Bounded to 4 TXT records (<= 1024 B each); validated and skipped if over cap.
    }
    return true;
}

// Parses SOA RDATA (RFC 1035 Section 3.3.13) between `rdata_start` and `rdata_end`.
//
// Example:
//   raw = "...", rdata_start = 40, rdata_end = 70, rem_jumps = 512
//   returns: SoaRecord { serial: ..., minimum: ... }, true
checkfree fn parse_soa_rdata(
    raw:         const u8[:],
    rdata_start: i64,
    rdata_end:   i64,
    rem_jumps:   i64&,
) -> dns::SoaRecord, bool {
    var rec = dns::SoaRecord { .. };
    var off = rdata_start;
    guard decode_name_with_budget(raw, off, rem_jumps, rec.mname) else { return rec, false; }
    guard decode_name_with_budget(raw, off, rem_jumps, rec.rname) else { return rec, false; }
    guard off + 20 == rdata_end else { return rec, false; }
    rec.serial = read_dns_u32(raw, off);
    rec.refresh = read_dns_u32(raw, off + 4);
    rec.retry = read_dns_u32(raw, off + 8);
    rec.expire = read_dns_u32(raw, off + 12);
    rec.minimum = read_dns_u32(raw, off + 16);
    return rec, true;
}

// Parses SVCB (Type 64) or HTTPS (Type 65) RDATA (RFC 9460) into `records`.
//
// Example:
//   raw = "...", owner_name = "example.com", rdata_start = 40, rdata_end = 49
//   returns: true
checkfree fn parse_svcb_record_into(
    records:     dns::HttpsRecord[..4]&,
    raw:         const u8[:],
    owner_name:  const u8[:],
    rdata_start: i64,
    rdata_end:   i64,
    saw_alias:   bool&,
) -> bool {
    let rdlen = rdata_end - rdata_start;
    guard rdlen >= 3 else { return false; }
    var rec = dns::HttpsRecord { priority: read_dns_u16(raw, rdata_start), .. };
    var target_off = rdata_start + 2;
    guard decode_uncompressed_name(raw, target_off, rdata_end, rec.target_name) else {
        return false;
    }
    guard target_off >= 0 && target_off <= rdata_end else { return false; }
    if rec.priority == 0 && rec.target_name.len > 0 &&
        dns_names_eq_fold(rec.target_name[..], owner_name) {
        return false;
    }
    var keep_rec = true;
    guard rec.apply_https_svc_params_tail(raw[target_off..rdata_end], keep_rec) else {
        return false;
    }
    if keep_rec {
        if rec.priority == 0 && !saw_alias {
            // RFC 9460 Section 2.4.1: ServiceMode RRs MUST be ignored if AliasMode RR is present
            records.clear();
            saw_alias = true;
        }
        let accept = rec.priority == 0 || !saw_alias;
        if accept && records.len < records.cap {
            records.push(rec);
        } else {
            // Bounded to 4 SVCB/HTTPS records per response; ignored or excess validated.
        }
    }
    return true;
}

checkfree inline fn parse_name_rdata_into(
    list:        u8[..255][..4]&,
    raw:         const u8[:],
    rdata_start: i64,
    rdata_end:   i64,
    rem_jumps:   i64&,
) -> bool {
    var name_buf: u8[..255] = [];
    guard decode_name_in_rdata(raw, rdata_start, rdata_end, rem_jumps, name_buf) else {
        return false;
    }
    if list.len < list.cap {
        list.push(name_buf);
    } else {
        // Bounded to 4 NS/PTR names per response; excess validated and skipped.
    }
    return true;
}

checkfree inline fn parse_addr_record(
    resp:  dns::Response&,
    rdata: const u8[:],
    rtype: u16,
) -> bool {
    if rtype == rfc::DNS_QTYPE_A {
        guard rdata.len == 4 else { return false; }
        let ip4 = read_dns_u32(rdata, 0);
        if resp.a_records.len < resp.a_records.cap {
            resp.a_records.push(ip4);
        } else {
            // Bounded to 8 A records per response; extra records are validated and ignored.
        }
        return true;
    }
    guard rdata.len == 16 else { return false; }
    var ip6: u8[16] = [0; 16];
    for i in 16 { ip6[i] = rdata[i]; }
    if resp.aaaa_records.len < resp.aaaa_records.cap {
        resp.aaaa_records.push(ip6);
    } else {
        // Bounded to 8 AAAA records per response; extra records are validated and ignored.
    }
    return true;
}

// Parses a single DNS Resource Record RDATA into `resp`.
//
// Example:
//   raw = "...", rtype = 1, rdlength = 4, rdata_start = 12
//   returns: true, resp.a_records contains IPv4 address
checkfree fn parse_answer_record(
    resp:        dns::Response&,
    raw:         const u8[:],
    owner_name:  const u8[:],
    rtype:       u16,
    rdlength:    i64,
    rdata_start: i64,
    rem_jumps:   i64&,
    saw_alias:   bool&,
) -> bool {
    let rdata_end = rdata_start + rdlength;
    guard rdata_start >= 0 && rdlength >= 0 && rdata_start <= rdata_end && rdata_end <= raw.len else {
        return false;
    }
    let rdata = raw[rdata_start..rdata_end];
    if rtype == rfc::DNS_QTYPE_A || rtype == rfc::DNS_QTYPE_AAAA {
        return parse_addr_record(resp, rdata, rtype);
    }
    if rtype == dns::DNS_QTYPE_TXT {
        return parse_txt_rdata(resp, rdata);
    }
    if rtype == dns::DNS_QTYPE_SRV {
        guard rdata.len >= 7 else { return false; }
        var srv = dns::SrvRecord {
            priority: read_dns_u16(rdata, 0),
            weight:   read_dns_u16(rdata, 2),
            port:     read_dns_u16(rdata, 4),
            ..
        };
        guard decode_name_in_rdata(raw, rdata_start + 6, rdata_end, rem_jumps, srv.target) else {
            return false;
        }
        if resp.srv_records.len < resp.srv_records.cap {
            resp.srv_records.push(srv);
        } else {
            // Bounded to 4 SRV records; validated and skipped if over cap.
        }
        return true;
    }
    if rtype == dns::DNS_QTYPE_MX {
        guard rdata.len >= 3 else { return false; }
        var mx = dns::MxRecord { preference: read_dns_u16(rdata, 0), .. };
        guard decode_name_in_rdata(raw, rdata_start + 2, rdata_end, rem_jumps, mx.exchange) else {
            return false;
        }
        if resp.mx_records.len < resp.mx_records.cap {
            resp.mx_records.push(mx);
        } else {
            // Bounded to 4 MX records; validated and skipped if over cap.
        }
        return true;
    }
    if rtype == dns::DNS_QTYPE_NS {
        return parse_name_rdata_into(resp.ns_records, raw, rdata_start, rdata_end, rem_jumps);
    }
    if rtype == dns::DNS_QTYPE_PTR {
        return parse_name_rdata_into(resp.ptr_records, raw, rdata_start, rdata_end, rem_jumps);
    }
    if rtype == dns::DNS_QTYPE_SOA {
        let soa, ok_s = parse_soa_rdata(raw, rdata_start, rdata_end, rem_jumps);
        guard ok_s else { return false; }
        if resp.soa_records.len < resp.soa_records.cap {
            resp.soa_records.push(soa);
        } else {
            // Bounded to 2 SOA records; validated and skipped if over cap.
        }
        return true;
    }
    if rtype == rfc::DNS_QTYPE_SVCB {
        return parse_svcb_record_into(
            resp.svcb_records, raw, owner_name, rdata_start, rdata_end, saw_alias,
        );
    }
    if rtype == rfc::DNS_QTYPE_HTTPS {
        return parse_svcb_record_into(
            resp.https_records, raw, owner_name, rdata_start, rdata_end, saw_alias,
        );
    }
    return true;
}

// Skips `count` DNS Question entries while validating wire bounds (RFC 1035 Section 4.1.2).
// Rolls back `idx` on failure.
//
// Example:
//   raw = "\x07example\x03com\x00\x00\x01\x00\x01", idx = 0, count = 1, rem_jumps = 512
//   returns: true, idx = 17
checkfree fn skip_questions(
    raw:       const u8[:],
    idx:       i64&,
    count:     u16,
    rem_jumps: i64&,
) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    var qname: u8[..255] = [];
    for _ in count {
        guard decode_name_core(raw, idx, rem_jumps, 4, qname) else { return false; }
        guard idx + 4 <= raw.len else { return false; }
        idx += 4;
    }
    committed = true;
    return true;
}

// Parses `count` DNS Question entries and returns primary QNAME, QTYPE, QCLASS (RFC 1035 §4.1.2).
// Rolls back `idx` on failure.
//
// Example:
//   raw = "\x07example\x03com\x00\x00\x01\x00\x01", idx = 0, count = 1, rem_jumps = 512
//   returns: "example.com", 1, 1, true (idx = 17)
checkfree fn parse_questions(
    raw:       const u8[:],
    idx:       i64&,
    count:     u16,
    rem_jumps: i64&,
) -> u8[..255], u16, u16, bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed { idx = saved_idx; };
    var first_qname: u8[..255] = [];
    var first_qtype: u16       = 0;
    var first_qcls:  u16       = 0;
    var qname:       u8[..255] = [];
    for q in count {
        guard decode_name_core(raw, idx, rem_jumps, 4, qname) else {
            return [], 0, 0, false;
        }
        let pos = idx;
        guard pos >= 0 && pos <= raw.len && pos + 4 <= raw.len else { return [], 0, 0, false; }
        let qtype = read_dns_u16(raw[pos..], 0);
        let qclass = read_dns_u16(raw[pos..], 2);
        guard qclass == rfc::DNS_QCLASS_IN else { return [], 0, 0, false; }
        if q == 0 {
            guard copy_dns_name_out(first_qname, qname[..]) else { return [], 0, 0, false; }
            first_qtype = qtype;
            first_qcls = qclass;
        }
        idx += 4;
    }
    committed = true;
    return first_qname, first_qtype, first_qcls, true;
}

// Skips `count` DNS Resource Records, setting `saw_cname = true` if any RR is a CNAME.
// Leaves `idx` unchanged on failure.
//
// Example:
//   raw = cname_rr_bytes, idx = 0, count = 1, rem_jumps = 512
//   returns: true, saw_cname = true
checkfree fn skip_records_detect_cname(
    raw:       const u8[:],
    idx:       i64&,
    count:     u32,
    rem_jumps: i64&,
    saw_cname: bool&,
) -> bool {
    let saved_idx = idx;
    let saved_cname = saw_cname;
    var committed = false;
    defer if !committed { idx = saved_idx; saw_cname = saved_cname; };
    var rname: u8[..255] = [];
    for _ in count {
        guard decode_name_core(raw, idx, rem_jumps, 10, rname) else { return false; }
        guard idx + 10 <= raw.len else { return false; }
        let rtype = read_dns_u16(raw, idx);
        let rdlength = read_dns_u16(raw, idx + 8) as i64;
        if rtype == rfc::DNS_QTYPE_CNAME {
            saw_cname = true;
        }
        idx += 10;
        guard idx + rdlength <= raw.len else { return false; }
        idx += rdlength;
    }
    committed = true;
    return true;
}

checkfree inline fn is_dns_name_in_list(name: const u8[:], list: const u8[..255][:]) -> bool {
    for &item in list {
        if dns_names_eq_fold(name, item[..]) {
            return true;
        }
    }
    return false;
}

// Decodes a CNAME RDATA target domain name and verifies exact RDLENGTH consumption.
//
// Example:
//   raw = "\x03www\x07example\x03com\x00", rdata_off = 0, rdlength = 17, rem_jumps = 512
//   returns: true, target = "www.example.com"
checkfree inline fn decode_cname_rdata_target(
    raw:       const u8[:],
    rdata_off: i64,
    rdlength:  i64,
    rem_jumps: i64&,
    target:    u8[..255]&,
) -> bool {
    var cname_off = rdata_off;
    guard decode_name_with_budget(raw, cname_off, rem_jumps, target) else { return false; }
    return cname_off == rdata_off + rdlength;
}

checkfree inline fn advance_cname_chain(
    raw:          const u8[:],
    rdata_off:    i64,
    rdlength:     i64,
    rem_jumps:    i64&,
    owner:        u8[..255]&,
    seen_owners:  u8[..255][..9]&,
    cname_owners: u8[..255][..8]&,
) -> bool {
    guard cname_owners.len < MAX_CNAME_CHAIN_HOPS else { return false; }
    var next_target: u8[..255] = [];
    guard decode_cname_rdata_target(raw, rdata_off, rdlength, rem_jumps, next_target) else {
        return false;
    }
    guard !is_dns_name_in_list(next_target[..], seen_owners[..]) else {
        return false;
    }
    guard cname_owners.try_push(copy(owner)) && seen_owners.try_push(copy(next_target)) else {
        return false;
    }
    owner = copy(next_target);
    return true;
}

checkfree inline fn is_supported_data_rr_type(rtype: u16) -> bool {
    return rtype == rfc::DNS_QTYPE_A ||
        rtype == rfc::DNS_QTYPE_AAAA ||
        rtype == dns::DNS_QTYPE_TXT ||
        rtype == dns::DNS_QTYPE_SRV ||
        rtype == dns::DNS_QTYPE_MX ||
        rtype == dns::DNS_QTYPE_PTR ||
        rtype == dns::DNS_QTYPE_NS ||
        rtype == dns::DNS_QTYPE_SOA ||
        rtype == rfc::DNS_QTYPE_SVCB ||
        rtype == rfc::DNS_QTYPE_HTTPS;
}

// Defense(dns-ttl-msb-clamp): Clamps TTLs with bit 31 set to 0 before caching; keeping the raw
// u32 turns invalid negative TTLs into ~68-year cache lifetimes.
checkfree inline fn process_answer_rr(
    resp:           dns::Response&,
    raw:            const u8[:],
    idx:            i64&,
    aname:          const u8[:],
    rem_jumps:      i64&,
    expected_owner: u8[..255]&,
    seen_owners:    u8[..255][..9]&,
    cname_owners:   u8[..255][..8]&,
    saw_non_cname:  bool&,
    saw_alias:      bool&,
    saw_terminal:   bool&,
    has_ttl:        bool&,
) -> bool {
    let rtype = read_dns_u16(raw, idx);
    let rclass = read_dns_u16(raw, idx + 2);
    let raw_ttl = read_dns_u32(raw, idx + 4);
    let rdlength = read_dns_u16(raw, idx + 8) as i64;
    idx += 10;
    guard idx + rdlength <= raw.len else { return false; }

    if rclass != rfc::DNS_QCLASS_IN {
        idx += rdlength;
        return true;
    }
    if !dns_names_eq_fold(aname, expected_owner[..]) {
        let is_rr = is_supported_data_rr_type(rtype) || rtype == rfc::DNS_QTYPE_CNAME;
        guard !(is_rr && is_dns_name_in_list(aname, cname_owners[..])) else {
            return false;
        }
        idx += rdlength;
        return true;
    }
    if rtype == rfc::DNS_QTYPE_CNAME {
        guard !saw_non_cname && advance_cname_chain(
            raw, idx, rdlength, rem_jumps, expected_owner, seen_owners, cname_owners,
        ) else { return false; }
        if resp.qtype == rfc::DNS_QTYPE_CNAME { saw_terminal = true; }
    } else if rtype == resp.qtype {
        if is_supported_data_rr_type(rtype) { saw_non_cname = true; }
        saw_terminal = true;
        guard resp.parse_answer_record(
            raw, expected_owner[..], rtype, rdlength, idx, rem_jumps, saw_alias,
        ) else { return false; }
    } else {
        idx += rdlength;
        return true;
    }
    let ttl: u32 = if (raw_ttl & 0x80000000) != 0 { 0 } else { raw_ttl };
    if !has_ttl || ttl < resp.min_ttl_sec {
        resp.min_ttl_sec = ttl;
        has_ttl = true;
    }
    idx += rdlength;
    return true;
}

// Parses DNS resource records from the Answer section (RFC 1035 Section 4.1.3).
// Rolls back `idx` and `resp` on failure.
//
// Example:
//   raw = dns_response_wire, idx = 12, resp = dns::Response { answer_count: 1 }
//   returns: true, idx advanced past answer section
checkfree fn parse_answers(
    resp:           dns::Response&,
    raw:            const u8[:],
    idx:            i64&,
    expected_qname: const u8[:],
    rem_jumps:      i64&,
) -> bool {
    var expected_owner: u8[..255] = [];
    if resp.answer_count > 0 {
        guard resp.question_count == 1 else { return false; }
        guard copy_dns_name_out(expected_owner, expected_qname) else { return false; }
    } else {
        return true;
    }

    let saved_idx = idx;
    let saved_resp = resp;
    var committed = false;
    defer if !committed { idx = saved_idx; resp = saved_resp; };

    var seen_owners:  u8[..255][..9] = [];
    var cname_owners: u8[..255][..8] = [];
    guard seen_owners.try_push(copy(expected_owner)) else { return false; }
    var saw_non_cname = false;
    var saw_alias = false;
    var saw_terminal = false;
    var has_ttl = false;
    var aname: u8[..255] = [];
    for _ in resp.answer_count {
        guard decode_name_core(raw, idx, rem_jumps, 10, aname) else { return false; }
        guard idx + 10 <= raw.len else { return false; }
        guard process_answer_rr(
            resp, raw, idx, aname[..], rem_jumps, expected_owner,
            seen_owners, cname_owners, saw_non_cname, saw_alias, saw_terminal, has_ttl,
        ) else { return false; }
    }
    resp.has_terminal_answer = saw_terminal;
    committed = true;
    return true;
}

// Validates RFC 6891 EDNS0 OPT RDATA option TLV framing and extracts OPT metadata.
//
// Example:
//   rdata = "", rclass = 1232, raw_ttl = 0x00008000
//   returns: true, resp.has_edns = true, resp.edns.dnssec_ok = true
checkfree fn parse_opt_rdata(
    resp:    dns::Response&,
    rname:   const u8[:],
    rclass:  u16,
    raw_ttl: u32,
    rdata:   const u8[:],
) -> bool {
    // RFC 6891 Section 6.1.2: OPT owner name MUST be root (empty) and at most one OPT per message.
    guard rname.len == 0 && !resp.has_edns else { return false; }
    var opt_off: i64 = 0;
    let rlen = rdata.len;
    while opt_off < rlen {
        guard opt_off + 4 <= rdata.len else { return false; }
        let opt_len = read_dns_u16(rdata, opt_off + 2) as i64;
        opt_off += 4;
        guard opt_off + opt_len <= rdata.len else { return false; }
        opt_off += opt_len;
    }
    guard opt_off == rdata.len else { return false; }

    let ext_rcode = (raw_ttl >> 24) as u8;
    let version = ((raw_ttl >> 16) & 0xFF) as u8;
    let do_flag = (raw_ttl & dns::DNS_EDNS_DO_BIT) != 0;
    resp.has_edns = true;
    resp.edns = dns::Edns0Options {
        udp_payload_size: rclass,
        extended_rcode:   ext_rcode,
        version:          version,
        dnssec_ok:        do_flag,
    };
    resp.extended_rcode = ((ext_rcode as u16) << 4) | resp.rcode;
    return true;
}

// Parses Authority (NS/SOA for RFC 2308 negative TTL) and Additional (EDNS0 OPT) sections.
// Rolls back `idx` and `resp` on failure.
//
// Example:
//   raw = "...", idx = 40, ns_count = 0, ar_count = 1, rem_jumps = 512
//   returns: true, idx advanced past Authority and Additional sections
checkfree fn parse_trailing_sections(
    resp:      dns::Response&,
    raw:       const u8[:],
    idx:       i64&,
    ns_count:  u16,
    ar_count:  u16,
    rem_jumps: i64&,
) -> bool {
    let saved_idx = idx;
    let saved_resp = resp;
    var committed = false;
    defer if !committed { idx = saved_idx; resp = saved_resp; };

    var rname: u8[..255] = [];
    let capture_neg = resp.answer_count == 0 || !resp.has_terminal_answer || resp.rcode != rfc::DNS_RCODE_NOERROR;
    for _ in ns_count {
        guard decode_name_core(raw, idx, rem_jumps, 10, rname) else { return false; }
        guard idx + 10 <= raw.len else { return false; }
        let rtype = read_dns_u16(raw, idx);
        let rclass = read_dns_u16(raw, idx + 2);
        let raw_ttl = read_dns_u32(raw, idx + 4);
        let rdlength = read_dns_u16(raw, idx + 8) as i64;
        idx += 10;
        let rdata_start = idx;
        let rdata_end = rdata_start + rdlength;
        guard rdata_start >= 0 && rdlength >= 0 && rdata_start <= rdata_end && rdata_end <= raw.len else {
            return false;
        }
        if capture_neg && rclass == rfc::DNS_QCLASS_IN && rtype == dns::DNS_QTYPE_SOA {
            let soa, ok_s = parse_soa_rdata(raw, rdata_start, rdata_end, rem_jumps);
            guard ok_s else { return false; }
            if resp.soa_records.len < resp.soa_records.cap {
                resp.soa_records.push(soa);
            } else {
                // Bounded to 2 SOA records; validated and skipped if over cap.
            }
            let rr_ttl: u32 = if (raw_ttl & 0x80000000) != 0 { 0 } else { raw_ttl };
            // RFC 2181 Section 8: Time to Live (TTL) - Treat SOA MINIMUM with MSB bit 31 set as 0.
            let soa_min: u32 = if (soa.minimum & 0x80000000) != 0 { 0 } else { soa.minimum };
            let neg_ttl = min(rr_ttl, soa_min);
            if !resp.has_negative_ttl || neg_ttl < resp.negative_ttl_sec {
                resp.negative_ttl_sec = neg_ttl;
                resp.has_negative_ttl = true;
            }
        }
        idx = rdata_end;
    }

    for _ in ar_count {
        guard decode_name_core(raw, idx, rem_jumps, 10, rname) else { return false; }
        guard idx + 10 <= raw.len else { return false; }
        let rtype = read_dns_u16(raw, idx);
        let rclass = read_dns_u16(raw, idx + 2);
        let raw_ttl = read_dns_u32(raw, idx + 4);
        let rdlength = read_dns_u16(raw, idx + 8) as i64;
        idx += 10;
        let rdata_start = idx;
        let rdata_end = rdata_start + rdlength;
        guard rdata_start >= 0 && rdlength >= 0 && rdata_start <= rdata_end && rdata_end <= raw.len else {
            return false;
        }
        if rtype == dns::DNS_QTYPE_OPT {
            guard parse_opt_rdata(resp, rname[..], rclass, raw_ttl, raw[rdata_start..rdata_end]) else {
                return false;
            }
        }
        idx = rdata_end;
    }

    committed = true;
    return true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal reverse-proxy header filtering, Via loop detection, Forwarded metadata, and rewriting helpers.
// ============================================================================
// Proxy Header Internals (proxy/headers_internal.goose, RFC 9110, RFC 7239)
// ----------------------------------------------------------------------------
//   Request headers -> scan_proxy_request_headers -> copy_filtered_entries_stack_fast /
//     copy_filtered_headers_spill_scanned -> inject_via_header_* -> inject_forwarded_metadata_*
//     -> ensure_forwarded_head_framing_spill -> apply_max_forwards_policy
//   Response headers -> filter_single_upstream_response_header_with_conn / accel checks
//
// Usage:
//   let ok = proxy_internal::has_consistent_framing_headers(in_headers);
// ============================================================================
namespace wing_proxy_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.headers;
import http.forwarded;
import wire.h1;
import .reverse_proxy;

namespace core = wing_core;
namespace http = wing_http;
namespace proxy = wing_proxy;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// Well-known HeaderMap slot IDs matching `http::WellKnownHeader`.
const WK_HOST:              u8 = 0;
const WK_CONTENT_LENGTH:    u8 = 2;
const WK_CONTENT_LOCATION:  u8 = 6;
const WK_LOCATION:          u8 = 32;
const WK_VIA:               u8 = 35;
const WK_CONNECTION:        u8 = 36;
const WK_TRANSFER_ENCODING: u8 = 38;
const WK_TE:                u8 = 39;
const WK_UPGRADE:           u8 = 41;

// RFC 9110 Section 7.6.1: Bitmasks over the 63 well-known headers for hop-by-hop & protected E2E dispatch.
const WK_MASK_HOP_BY_HOP:    u64 = 0x000003F000014000;
const WK_MASK_PROTECTED_E2E: u64 = 0x07FFF007FFEEA097;

// Precomputed FNV-1a 32-bit hashes matching `http::hash_header_name`.
const HASH_HDR_HOST:              u32 = 0xAFFEA56F;
const HASH_HDR_CONTENT_LENGTH:    u32 = 0x4DF9451D;
const HASH_HDR_VIA:               u32 = 0x69122C13;
const HASH_HDR_CONNECTION:        u32 = 0x38B99ED9;
const HASH_HDR_TRANSFER_ENCODING: u32 = 0xDDB4744C;
const HASH_HDR_UPGRADE:           u32 = 0xDC97CC77;
const HASH_HDR_X_FORWARDED_FOR:   u32 = 0xADB2F988;
const HASH_HDR_X_FORWARDED_PROTO: u32 = 0x2EB2AF39;
const HASH_HDR_X_FORWARDED_HOST:  u32 = 0x28867067;

// ---- Fast SWAR Value/Target/Host Checks & O(1) Connection Token Table ------

// 256-byte LUT matching `wire::is_valid_h1_host_value` (RFC 9110 §7.2, RFC 9112 §3.2).
const H1_HOST_CHAR_LUT: const u8[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 1, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1,
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

abortfree inline fn is_valid_h1_host_value_fast(host: const u8[:]) -> bool {
    for b in host {
        guard H1_HOST_CHAR_LUT[b] != 0 else { return false; }
    }
    return true;
}

// 64-bit SWAR HTTP/1.1 request-target validator (exact match to `wire::is_valid_h1_request_target`).
abortfree inline fn is_valid_h1_request_target_fast(target: const u8[:]) -> bool {
    let n = target.len;
    guard n > 0 else { return false; }
    var i: i64 = 0;
    while i >= 0 && i + 8 <= n {
        let w = goose_core::read_le_u64(target, i);
        let has_le20 = (~((w | 0x8080808080808080) - 0x2121212121212121) & ~w & 0x8080808080808080) != 0;
        let x = w ^ 0x7F7F7F7F7F7F7F7F;
        let has_del = ((x - 0x0101010101010101) & ~x & 0x8080808080808080) != 0;
        guard !has_le20 && !has_del else { return false; }
        i += 8;
    }
    guard i >= 0 && i <= n else { return false; }
    for b in target[i..] {
        guard b > 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

// 64-bit SWAR HTTP header field value validator (exact match to `http::is_valid_header_value`).
abortfree fn is_valid_header_value_swar(val: const u8[:]) -> bool {
    let n = val.len;
    var i: i64 = 0;
    while i >= 0 && i + 16 <= n {
        let w0 = goose_core::read_le_u64(val, i);
        let w1 = goose_core::read_le_u64(val, i + 8);
        if goose_core::swar_has_ctl_or_del(w0) || goose_core::swar_has_ctl_or_del(w1) {
            for k in 16 {
                let idx = i + k;
                guard idx >= 0 && idx < n && http::is_valid_header_value_byte(val[idx]) else {
                    return false;
                }
            }
        }
        i += 16;
    }
    while i >= 0 && i + 8 <= n {
        if goose_core::swar_has_ctl_or_del(goose_core::read_le_u64(val, i)) {
            for k in 8 {
                let idx = i + k;
                guard idx >= 0 && idx < n && http::is_valid_header_value_byte(val[idx]) else {
                    return false;
                }
            }
        }
        i += 8;
    }
    guard i >= 0 && i <= n else { return false; }
    for b in val[i..] {
        guard http::is_valid_header_value_byte(b) else { return false; }
    }
    return true;
}

// Fast O(1) first-byte dispatch matching `http::is_protected_end_to_end_header` for custom (non-well-known) names.
fn is_protected_custom_x_header(name: const u8[:]) -> bool {
    let n = name.len;
    guard n >= 9 && name[1] == '-' else { return false; }
    let b2 = name[2] | 32;
    if b2 == 'f' {
        return (n == 15 && name.eq_ascii_fold("x-forwarded-for")) ||
            (n == 16 && name.eq_ascii_fold("x-forwarded-host")) ||
            (n == 17 && name.eq_ascii_fold("x-forwarded-proto")) ||
            (n == 16 && name.eq_ascii_fold("x-forwarded-port")) ||
            (n == 15 && name.eq_ascii_fold("x-forwarded-ssl")) ||
            (n == 18 && name.eq_ascii_fold("x-forwarded-scheme"));
    }
    if b2 == 'c' {
        return (n == 11 && name.eq_ascii_fold("x-client-ip")) ||
            (n == 19 && name.eq_ascii_fold("x-cluster-client-ip")) ||
            (n == 13 && name.eq_ascii_fold("x-client-cert")) ||
            (n == 12 && name.eq_ascii_fold("x-csrf-token"));
    }
    if b2 == 'r' {
        return (n == 9 && name.eq_ascii_fold("x-real-ip")) ||
            (n == 12 && name.eq_ascii_fold("x-request-id"));
    }
    if b2 == 'a' {
        return (n == 9 && name.eq_ascii_fold("x-api-key")) ||
            (n == 20 && name.eq_ascii_fold("x-authenticated-user"));
    }
    if b2 == 's' { return n == 17 && name.eq_ascii_fold("x-ssl-client-cert"); }
    if b2 == 'x' { return n == 12 && name.eq_ascii_fold("x-xsrf-token"); }
    return false;
}

fn is_protected_custom_e2e_header(name: const u8[:]) -> bool {
    let n = name.len;
    guard n >= 4 else { return false; }
    let b0 = name[0] | 32;
    if b0 == 'x' { return is_protected_custom_x_header(name); }
    if b0 == 'c' {
        if name.starts_with_fold("content-security-policy") || name.starts_with_fold("cross-origin-") {
            return true;
        }
        return (n == 14 && name.eq_ascii_fold("content-digest")) ||
            (n == 16 && name.eq_ascii_fold("cf-connecting-ip")) ||
            (n == 11 && name.eq_ascii_fold("client-cert")) ||
            (n == 17 && name.eq_ascii_fold("client-cert-chain")) ||
            (n == 12 && name.eq_ascii_fold("cache-groups")) ||
            (n == 24 && name.eq_ascii_fold("cache-group-invalidation")) ||
            (n == 17 && name.eq_ascii_fold("cdn-cache-control"));
    }
    if b0 == 's' {
        if name.starts_with_fold("sec-") && !name.starts_with_fold("sec-websocket-") { return true; }
        return (n == 9 && name.eq_ascii_fold("signature")) ||
            (n == 15 && name.eq_ascii_fold("signature-input"));
    }
    if b0 == 'a' { return name.starts_with_fold("access-control-"); }
    if b0 == 'd' {
        return (n == 4 && name.eq_ascii_fold("dpop")) ||
            (n == 6 && name.eq_ascii_fold("digest")) ||
            (n == 10 && name.eq_ascii_fold("dpop-nonce"));
    }
    if b0 == 'f' {
        return (n == 9 && name.eq_ascii_fold("forwarded")) ||
            (n == 16 && name.eq_ascii_fold("fastly-client-ip"));
    }
    if b0 == 'w' {
        return (n == 19 && name.eq_ascii_fold("want-content-digest")) ||
            (n == 16 && name.eq_ascii_fold("want-repr-digest"));
    }
    if b0 == 't' { return n == 14 && name.eq_ascii_fold("true-client-ip"); }
    if b0 == 'r' { return n == 11 && name.eq_ascii_fold("repr-digest"); }
    if b0 == 'n' { return n == 14 && name.eq_ascii_fold("no-vary-search"); }
    return false;
}

struct ConnTokSpan {
    off:  u16 = 0,
    len:  u16 = 0,
    hash: u32 = 0,
}

struct ProxyConnTokens {
    wk_mask:       u64               = 0,
    custom:        ConnTokSpan[..16] = [],
    spill_mask:    u32               = 0,
    has_upgrade:   bool              = false,
    has_forbidden: bool              = false,
    overflow:      bool              = false,
}

inline fn record_connection_token(
    tok:      const u8[:],
    tok_off:  u16,
    is_spill: u8,
    out:      ProxyConnTokens&,
) {
    let wk_id = http::classify_well_known_header(tok);
    if wk_id != http::WellKnownHeader.Unknown {
        let slot = http::well_known_to_slot(wk_id) as u8;
        if slot == WK_HOST || slot == WK_CONTENT_LENGTH || slot == WK_TRANSFER_ENCODING {
            out.has_forbidden = true;
            return;
        }
        if slot == WK_UPGRADE {
            out.has_upgrade = true;
        }
        if ((WK_MASK_HOP_BY_HOP >> slot) & 1) == 0 {
            out.wk_mask |= (1 as u64) << slot;
        }
        return;
    }
    let n = tok.len;
    let b0 = tok[0] | 32;
    if b0 == 'm' && n == 12 && tok.eq_ascii_fold("max-forwards") {
        out.has_forbidden = true;
        return;
    }
    if (b0 == 'c' && n == 5 && tok.eq_ascii_fold("close")) ||
        (b0 == 'p' && n == 16 && tok.eq_ascii_fold("proxy-connection")) ||
        is_protected_custom_e2e_header(tok) {
        return;
    }
    let idx = out.custom.len;
    if idx < 16 {
        if is_spill == http::HEADER_SRC_ARENA {
            out.spill_mask |= (1 as u32) << (idx as u32);
        }
        out.custom.push(ConnTokSpan {
            off:  tok_off,
            len:  n as u16,
            hash: http::hash_header_name(tok),
        });
    } else {
        out.overflow = true;
    }
}

// Parses a `Connection` header value once into `out` (`wk_mask`, custom spans, and forbidden checks).
//
// Example:
//   val = "keep-alive, X-Hop-Debug", val_off = 10, is_spill = 0
//   populates out.custom with span for "X-Hop-Debug"
fn parse_connection_value_into(
    val_off:  u16,
    is_spill: u8,
    val:      const u8[:],
    out:      ProxyConnTokens&,
) {
    let n = val.len;
    var pos: i64 = 0;
    while pos < n {
        guard pos >= 0 && pos < n else { break; }
        let comma_rel = val[pos..].index_of_byte(',');
        let seg_end = if comma_rel >= 0 { pos + comma_rel } else { n };
        guard seg_end >= pos && seg_end <= n else { break; }
        var s = pos;
        var e = seg_end;
        while s >= 0 && s < e && e <= n && (val[s] == ' ' || val[s] == '\t') { s += 1; }
        while e > s && e <= n && (val[e - 1] == ' ' || val[e - 1] == '\t') { e -= 1; }
        if s < e && s >= 0 && e <= n {
            record_connection_token(val[s..e], ((val_off + s) as u16), is_spill, out);
            if out.has_forbidden { return; }
        }
        pos = seg_end + 1;
    }
}

fn collect_proxy_conn_tokens(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out:           ProxyConnTokens&,
) {
    var cur = in_headers.inline_slots[WK_CONNECTION as i64];
    for _ in 128 {
        guard cur != 0xFF && cur < in_headers.entries.len else { break; }
        let entry .= in_headers.entries[cur as i64];
        let val = http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, entry);
        parse_connection_value_into(entry.values_begin, entry.reserved, val, out);
        if out.has_forbidden { return; }
        cur = entry.next_idx;
    }
    guard spill_entries.len > 0 else { return; }
    for &entry in spill_entries {
        let is_conn = entry.well_known_id == WK_CONNECTION ||
            http::resolve_entry_name_buf(in_headers.raw_buf[..], spill_raw, entry).eq_ascii_fold("connection");
        guard is_conn else { continue; }
        let val = http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, entry);
        parse_connection_value_into(entry.values_begin, entry.reserved, val, out);
        if out.has_forbidden { return; }
    }
}

fn conn_tokens_match_custom(
    toks:          const ProxyConnTokens&,
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
    name_hash:     u32,
) -> bool {
    guard toks.custom.len > 0 || toks.overflow else { return false; }
    let n = name.len;
    for &sp, i in toks.custom {
        guard sp.hash == name_hash && sp.len == n else { continue; }
        let b = sp.off as i64;
        let e = b + n;
        let is_arena = ((toks.spill_mask >> (i as u32)) & 1) != 0;
        let src = if is_arena { spill_raw } else { in_headers.raw_buf[..] };
        if b >= 0 && b <= e && e <= src.len && src[b..e].eq_ascii_fold(name) {
            return true;
        }
    }
    if toks.overflow {
        return header_map_has_token_slices(in_headers, spill_entries, spill_raw, "connection", name) &&
            !is_protected_custom_e2e_header(name);
    }
    return false;
}

// ---- Single-Pass Request Framing, WebSocket & Metadata Scanner -------------

struct ProxyReqScan {
    conn:           ProxyConnTokens = ProxyConnTokens { .. },
    first_cl_found: bool            = false,
    first_cl_val:   i64             = 0,
    has_te:         bool            = false,
    te_idx:         i32             = -1,
    seen_host:      bool            = false,
    host_idx:       i32             = -1,
    via_count:      i32             = 0,
    via_first_idx:  i32             = -1,
    xff_count:      i32             = 0,
    xff_first_idx:  i32             = -1,
    xfh_first_idx:  i32             = -1,
    has_ws_upgrade: bool            = false,
    ws_key_count:   i32             = 0,
    ws_ver_count:   i32             = 0,
    ws_key_valid:   bool            = false,
    ws_ver_valid:   bool            = false,
    allow_ws:       bool            = false,
    mf_found:       bool            = false,
    mf_hops:        u64             = 0,
    mf_bad:         bool            = false,
}

inline fn record_ws_custom_entry(name: const u8[:], val: const u8[:], scan: ProxyReqScan&) {
    if name.len == 17 && name.eq_ascii_fold("sec-websocket-key") {
        scan.ws_key_count += 1;
        let ws_key = val.trim_lws();
        var decoded_key: u8[..24] = [];
        scan.ws_key_valid = ws_key.len == 24 &&
            core::base64_decode(ws_key, decoded_key) &&
            decoded_key.len == 16;
    } else if name.len == 21 && name.eq_ascii_fold("sec-websocket-version") {
        scan.ws_ver_count += 1;
        scan.ws_ver_valid = val.trim_lws() == "13";
    }
}

inline fn record_max_forwards_entry(val: const u8[:], scan: ProxyReqScan&) {
    let parsed, ok = val.trim_lws().parse_u64_dec();
    if !ok {
        scan.mf_bad = true;
        return;
    }
    if !scan.mf_found {
        scan.mf_hops = parsed;
        scan.mf_found = true;
    } else if parsed != scan.mf_hops {
        scan.mf_bad = true;
    }
}

// Validates a single well-known framing/Via/Upgrade header entry during single-pass scan.
//
// Example:
//   wk = WK_HOST, val = "example.com", abs_idx = 0, want_ws = false
//   returns: true, sets scan.seen_host = true
inline fn scan_one_wk_entry(
    wk:      u8,
    val:     const u8[:],
    abs_idx: i32,
    want_ws: bool,
    scan:    ProxyReqScan&,
) -> bool {
    if wk == WK_HOST {
        let trimmed = val.trim_lws();
        guard !scan.seen_host && trimmed.len > 0 && is_valid_h1_host_value_fast(trimmed) else {
            return false;
        }
        scan.seen_host = true;
        scan.host_idx = abs_idx;
        return true;
    }
    if wk == WK_CONTENT_LENGTH {
        guard !scan.has_te && check_cl_match(val, scan.first_cl_found, scan.first_cl_val) else {
            return false;
        }
        return true;
    }
    if wk == WK_TRANSFER_ENCODING {
        guard !scan.has_te && !scan.first_cl_found && http::validate_transfer_encoding_value(val) else {
            return false;
        }
        scan.has_te = true;
        scan.te_idx = abs_idx;
        return true;
    }
    if wk == WK_VIA {
        if scan.via_count == 0 { scan.via_first_idx = abs_idx; }
        scan.via_count += 1;
        return true;
    }
    if want_ws && wk == WK_UPGRADE {
        if http::header_has_token(val, "websocket") {
            scan.has_ws_upgrade = true;
        }
    }
    return true;
}

struct ProxyScanFlags {
    want_ws: bool = false,
    want_mf: bool = false,
}

// Single-pass scan over one header entry slice for framing, Via/XFF, WebSocket, and Max-Forwards.
//
// Example:
//   entries = [Host: a.test, Connection: keep-alive], flags = ProxyScanFlags { .. }
//   returns: true, sets scan.seen_host = true
fn scan_proxy_entries_pass(
    entries:   const http::HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    base_idx:  i32,
    flags:     ProxyScanFlags,
    scan:      ProxyReqScan&,
) -> bool {
    for &entry, i in entries {
        let wk = entry.well_known_id;
        if wk < 63 {
            guard wk == WK_HOST || wk == WK_CONTENT_LENGTH || wk == WK_TRANSFER_ENCODING ||
                wk == WK_VIA || (flags.want_ws && wk == WK_UPGRADE) else {
                continue;
            }
            let val = http::resolve_entry_value_buf(stack_raw, spill_raw, entry);
            guard scan_one_wk_entry(wk, val, base_idx + (i as i32), flags.want_ws, scan) else {
                return false;
            }
            continue;
        }
        let h = entry.name_hash;
        if h == HASH_HDR_X_FORWARDED_FOR {
            let name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
            if name.eq_ascii_fold("x-forwarded-for") {
                if scan.xff_count == 0 { scan.xff_first_idx = base_idx + (i as i32); }
                scan.xff_count += 1;
            }
            continue;
        }
        if h == HASH_HDR_X_FORWARDED_HOST {
            let name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
            if name.eq_ascii_fold("x-forwarded-host") && scan.xfh_first_idx < 0 {
                scan.xfh_first_idx = base_idx + (i as i32);
            }
            continue;
        }
        guard flags.want_ws || flags.want_mf else { continue; }
        let name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
        let val = http::resolve_entry_value_buf(stack_raw, spill_raw, entry);
        if flags.want_ws && name.len >= 17 && (name[0] | 32) == 's' {
            record_ws_custom_entry(name, val, scan);
        } else if flags.want_mf && name.len == 12 && (name[0] | 32) == 'm' && name.eq_ascii_fold("max-forwards") {
            record_max_forwards_entry(val, scan);
        }
    }
    return true;
}

// Single-pass scan validating RFC 9110/9112 framing, Connection tokens, WebSocket upgrade,
// Max-Forwards, and indexing Host/Via/X-Forwarded-* entries.
//
// Example:
//   scan_proxy_request_headers(in_headers, empty_spill, "", cfg, "GET", scan)
//   returns: true on valid framing, populates scan.conn and header indices
fn scan_proxy_request_headers(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    config:        const proxy::Config&,
    method:        const u8[:],
    scan:          ProxyReqScan&,
) -> bool {
    collect_proxy_conn_tokens(in_headers, spill_entries, spill_raw, scan.conn);
    // RFC 9110 Section 7.6.1: Connection - MUST NOT send connection option for end-to-end framing or routing fields.
    guard !scan.conn.has_forbidden else { return false; }

    let scan_flags = ProxyScanFlags {
        want_ws: config.upgrade_policy == proxy::UpgradePolicy.AllowWebSocket &&
            scan.conn.has_upgrade &&
            method.eq_ascii_fold("GET") &&
            !config.http_version[..].eq_ascii_fold("HTTP/1.0"),
        want_mf: method.len >= 5 && (method.eq_ascii_fold("TRACE") || method.eq_ascii_fold("OPTIONS")),
    };

    guard scan_proxy_entries_pass(
        in_headers.entries[..], in_headers.raw_buf[..], spill_raw, 0, scan_flags, scan,
    ) else { return false; }
    if spill_entries.len > 0 {
        guard scan_proxy_entries_pass(
            spill_entries, in_headers.raw_buf[..], spill_raw, in_headers.entries.len as i32,
            scan_flags, scan,
        ) else { return false; }
    }
    // RFC 9112 Section 6.3: Message Body Length - reject messages with both Transfer-Encoding and Content-Length.
    guard !(scan.first_cl_found && scan.has_te) else { return false; }
    scan.allow_ws = scan_flags.want_ws && scan.has_ws_upgrade &&
        scan.ws_key_count == 1 && scan.ws_ver_count == 1 &&
        scan.ws_key_valid && scan.ws_ver_valid;
    return true;
}

inline fn resolve_scanned_value(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    abs_idx:       i32,
) -> const u8[:] {
    guard abs_idx >= 0 else { return ""; }
    let idx = abs_idx as i64;
    let stack_n = in_headers.entries.len;
    if idx < stack_n {
        return http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, in_headers.entries[idx]);
    }
    let si = idx - stack_n;
    guard si >= 0 && si < spill_entries.len else { return ""; }
    return http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, spill_entries[si]);
}

// ---- Fast Direct HeaderMap Insertion Helpers (Stack-Only Fast Path) --------

inline fn link_header_chain_tail(out: http::HeaderMap&, start_idx: i64, new_idx: u8) {
    var cur = start_idx;
    for _ in 128 {
        guard cur >= 0 && cur < out.entries.len else { break; }
        if out.entries[cur].next_idx == 0xFF {
            out.entries[cur].next_idx = new_idx;
            break;
        }
        cur = out.entries[cur].next_idx;
    }
}

inline fn link_out_header_entry(
    out:              http::HeaderMap&,
    wk:               u8,
    name:             const u8[:],
    name_hash:        u32,
    new_idx:          u8,
    custom_hash_mask: u64&,
) {
    if wk < 63 {
        let head = out.inline_slots[wk as i64];
        if head == 0xFF {
            out.inline_slots[wk as i64] = new_idx;
            return;
        }
        link_header_chain_tail(out, head, new_idx);
        return;
    }
    let hbit = (1 as u64) << (name_hash & 63);
    if (custom_hash_mask & hbit) == 0 {
        custom_hash_mask |= hbit;
        return;
    }
    for prev_i in out.entries.len {
        let pe .= out.entries[prev_i];
        guard pe.well_known_id >= 63 && pe.name_hash == name_hash else { continue; }
        guard http::entry_name(out, pe).eq_ascii_fold(name) else { continue; }
        link_header_chain_tail(out, prev_i, new_idx);
        break;
    }
}

// Appends a pre-validated header entry into stack `HeaderMap` without re-hashing or sensitive-table rescans.
fn append_out_entry_fast(
    out:              http::HeaderMap&,
    name:             const u8[:],
    val:              const u8[:],
    wk:               u8,
    flags:            u8,
    name_hash:        u32,
    add_bloom:        bool,
    custom_hash_mask: u64&,
) -> bool {
    let pos = out.raw_buf.len;
    let nlen = name.len;
    let vlen = val.len;
    guard out.entries.len < 128 && pos >= 0 && nlen >= 0 && vlen >= 0 &&
        pos <= 8192 && nlen <= 8192 - pos && vlen <= 8192 - pos - nlen else { return false; }
    let end_n = pos + nlen;
    let end_v = end_n + vlen;
    out.raw_buf.append(name);
    out.raw_buf.append(val);
    let new_idx = out.entries.len as u8;
    link_out_header_entry(out, wk, name, name_hash, new_idx, custom_hash_mask);
    out.entries.push(http::HeaderEntry {
        name_begin:    pos as u16,
        name_end:      end_n as u16,
        values_begin:  end_n as u16,
        values_end:    end_v as u16,
        next_idx:      0xFF,
        flags:         flags,
        well_known_id: wk,
        reserved:      http::HEADER_SRC_STACK,
        name_hash:     name_hash,
    });
    out.header_contains_comma.push((flags & http::HEADER_FLAG_CONTAINS_COMMA) != 0);
    if add_bloom {
        out.bloom.add_header(name);
    }
    return true;
}

fn append_injected_header_fast(
    out:              http::HeaderMap&,
    name:             const u8[:],
    raw_val:          const u8[:],
    wk:               u8,
    base_flags:       u8,
    name_hash:        u32,
    add_bloom:        bool,
    custom_hash_mask: u64&,
) -> bool {
    guard is_valid_header_value_swar(raw_val) else { return false; }
    let val = raw_val.trim_lws();
    let cflag: u8 = if val.contains_byte(',') { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
    return append_out_entry_fast(
        out, name, val, wk, base_flags | cflag, name_hash, add_bloom, custom_hash_mask,
    );
}

inline fn should_forward_wk_entry(
    wk:     u8,
    val:    const u8[:],
    config: const proxy::Config&,
    scan:   const ProxyReqScan&,
) -> bool {
    if wk == WK_HOST { return config.preserve_host; }
    if wk == WK_VIA { return false; }
    if wk == WK_CONTENT_LENGTH { return !scan.has_te; }
    if wk == WK_UPGRADE { return scan.allow_ws && !config.strip_hop_by_hop; }
    guard config.strip_hop_by_hop else { return true; }
    if ((WK_MASK_HOP_BY_HOP >> wk) & 1) != 0 {
        // RFC 9110 Section 7.6.1: Connection - TE may only be forwarded if the value is trailers.
        return wk == WK_TE && val.trim_lws().eq_ascii_fold("trailers");
    }
    if ((scan.conn.wk_mask >> wk) & 1) != 0 && ((WK_MASK_PROTECTED_E2E >> wk) & 1) == 0 {
        return false;
    }
    return true;
}

inline fn should_forward_custom_entry(
    name:          const u8[:],
    name_hash:     u32,
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    config:        const proxy::Config&,
    scan:          const ProxyReqScan&,
    is_mf_method:  bool,
) -> bool {
    if proxy::is_forwarded_metadata_header(name) { return false; }
    guard name.len > 0 else { return false; }
    // Defense(underscore-header-smuggling): Drop request headers containing '_' by default
    // (nginx `underscores_in_headers off`) so origins mapping '_' -> '-' cannot treat
    // `Transfer_Encoding` or `Content_Length` as framing headers.
    if !config.underscores_in_headers && goose_core::index_of_byte(name, '_') >= 0 {
        return false;
    }
    let b0 = name[0] | 32;
    if !config.forward_cache_groups && b0 == 'c' && is_cache_group_header(name) {
        return false;
    }
    if b0 == 'm' && name.len == 12 && name.eq_ascii_fold("max-forwards") {
        return is_mf_method;
    }
    if b0 == 's' && name.len >= 14 && name.starts_with_fold("sec-websocket-") {
        return scan.allow_ws;
    }
    guard config.strip_hop_by_hop else { return true; }
    if b0 == 'p' && name.len == 16 && name.eq_ascii_fold("proxy-connection") {
        return false;
    }
    if conn_tokens_match_custom(scan.conn, in_headers, spill_entries, spill_raw, name, name_hash) {
        return false;
    }
    return true;
}

// ---- Reverse Proxy Header, Via & Forwarded Metadata Helpers ---------------

fn format_chained_xff(buf: u8[..1024]&, existing_xff: const u8[:], client_ip: const u8[:]) -> bool {
    var committed = false;
    defer if !committed { buf.clear(); };
    guard buf.try_set(existing_xff) else { return false; }
    guard buf.try_append(", ") else { return false; }
    guard buf.try_append(client_ip) else { return false; }
    committed = true;
    return true;
}

fn append_chained_xff(
    out_headers:  http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    existing_xff: const u8[:],
    client_ip:    const u8[:],
) -> bool {
    var chained: u8[..1024] = [];
    guard format_chained_xff(chained, existing_xff, client_ip) else { return false; }
    return http::append_header_spill(out_headers, out_arena, "X-Forwarded-For", chained[..]);
}

fn append_forwarded_for(
    out_headers:  http::HeaderMap&,
    out_arena:    http::OverflowArena&,
    existing_xff: const u8[:],
    client_ip:    const u8[:],
) -> bool {
    guard client_ip.len > 0 else { return true; }
    if existing_xff.len > 0 {
        return append_chained_xff(out_headers, out_arena, existing_xff, client_ip);
    }
    return http::append_header_spill(out_headers, out_arena, "X-Forwarded-For", client_ip);
}

inline fn is_standard_h2_request_pseudo(name: const u8[:]) -> bool {
    return name == ":method" ||
        name == ":scheme" ||
        name == ":authority" ||
        name == ":path" ||
        name == ":protocol";
}

fn entries_have_header_token(
    entries:    const http::HeaderEntry[:],
    stack_raw:  const u8[:],
    spill_raw:  const u8[:],
    hdr_name:   const u8[:],
    target_tok: const u8[:],
) -> bool {
    for &entry in entries {
        guard http::resolve_entry_name_buf(stack_raw, spill_raw, entry).eq_ascii_fold(hdr_name) else {
            continue;
        }
        let val = http::resolve_entry_value_buf(stack_raw, spill_raw, entry);
        var tok = goose_core::make_byte_tokenizer(val, ',');
        loop {
            let raw_tok, ok = goose_core::token_next(tok);
            guard ok else { break; }
            if raw_tok.trim_lws().eq_ascii_fold(target_tok) {
                return true;
            }
        }
    }
    return false;
}

inline fn header_map_has_token_slices(
    headers:       const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    hdr_name:      const u8[:],
    target_tok:    const u8[:],
) -> bool {
    return entries_have_header_token(headers.entries[..], headers.raw_buf[..], spill_raw, hdr_name, target_tok) ||
        entries_have_header_token(spill_entries, headers.raw_buf[..], spill_raw, hdr_name, target_tok);
}

// Validates `sec-websocket-key` (base64-encoded 16-byte nonce) and `sec-websocket-version` ("13") entries.
//
// Example:
//   entries = [Sec-WebSocket-Key: ..., Sec-WebSocket-Version: 13]
//   returns: key_count = 1, ver_count = 1, key_valid = true, ver_valid = true
fn scan_ws_entries(
    entries:   const http::HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    key_count: i64&,
    ver_count: i64&,
    key_valid: bool&,
    ver_valid: bool&,
) {
    for &entry in entries {
        let name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
        if name.eq_ascii_fold("sec-websocket-key") {
            key_count += 1;
            let ws_key = http::resolve_entry_value_buf(stack_raw, spill_raw, entry).trim_lws();
            var decoded_key: u8[..24] = [];
            key_valid = ws_key.len == 24 &&
                core::base64_decode(ws_key, decoded_key) &&
                decoded_key.len == 16;
        } else if name.eq_ascii_fold("sec-websocket-version") {
            ver_count += 1;
            ver_valid = http::resolve_entry_value_buf(stack_raw, spill_raw, entry).trim_lws() == "13";
        }
    }
}

// Validates RFC 6455 Section 4.1 WebSocket upgrade headers under `UpgradePolicy.AllowWebSocket`.
fn is_valid_websocket_upgrade_headers_slices(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    config:        const proxy::Config&,
    method:        const u8[:] = "GET",
) -> bool {
    guard config.upgrade_policy == proxy::UpgradePolicy.AllowWebSocket else { return false; }
    guard method.eq_ascii_fold("GET") && !config.http_version[..].eq_ascii_fold("HTTP/1.0") else {
        return false;
    }
    let has_conn_upg = http::entries_have_connection_token(
        in_headers.entries[..], in_headers.raw_buf[..], spill_raw, "upgrade",
    ) || http::entries_have_connection_token(
        spill_entries, in_headers.raw_buf[..], spill_raw, "upgrade",
    );
    guard has_conn_upg else { return false; }
    guard header_map_has_token_slices(in_headers, spill_entries, spill_raw, "upgrade", "websocket") else {
        return false;
    }

    var key_count: i64 = 0;
    var ver_count: i64 = 0;
    var key_valid = false;
    var ver_valid = false;
    scan_ws_entries(
        in_headers.entries[..], in_headers.raw_buf[..], spill_raw, key_count, ver_count, key_valid, ver_valid,
    );
    scan_ws_entries(
        spill_entries, in_headers.raw_buf[..], spill_raw, key_count, ver_count, key_valid, ver_valid,
    );
    return key_count == 1 && ver_count == 1 && key_valid && ver_valid;
}

// RFC 9875 Sections 2-3: Cache-Groups and Cache-Group-Invalidation headers.
inline fn is_cache_group_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("cache-groups") ||
        name.eq_ascii_fold("cache-group-invalidation");
}

inline fn check_cl_match(val: const u8[:], first_found: bool&, target_val: i64&) -> bool {
    let parsed_cl, ok_cl = http::validate_content_length_value(val);
    guard ok_cl else { return false; }
    if !first_found {
        target_val = parsed_cl;
        first_found = true;
        return true;
    }
    return parsed_cl == target_val;
}

inline fn format_canonical_content_length(val: const u8[:], out_buf: u8[..24]&) -> bool {
    let parsed_cl, ok_cl = http::validate_content_length_value(val);
    guard ok_cl else { return false; }
    out_buf.clear();
    parsed_cl.format_i64_dec(out_buf);
    return true;
}

inline fn append_canonical_content_length(
    out_headers: http::HeaderMap&,
    name:        const u8[:],
    val:         const u8[:],
) -> bool {
    var cl_buf: u8[..24] = [];
    guard format_canonical_content_length(val, cl_buf) else { return false; }
    return http::append_header(out_headers, name, cl_buf[..]);
}

struct FramingCheckState {
    first_cl_found: bool = false,
    first_cl_val:   i64  = 0,
    has_te:         bool = false,
    seen_host:      bool = false,
}

fn check_framing_entries(
    entries:   const http::HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    state:     FramingCheckState&,
) -> bool {
    for &entry in entries {
        let name = http::resolve_entry_name_buf(stack_raw, spill_raw, entry);
        let val = http::resolve_entry_value_buf(stack_raw, spill_raw, entry);

        if name.eq_ascii_fold("content-length") {
            guard check_cl_match(val, state.first_cl_found, state.first_cl_val) else { return false; }
        }
        if name.eq_ascii_fold("transfer-encoding") {
            guard !state.has_te && http::validate_transfer_encoding_value(val) else { return false; }
            state.has_te = true;
        }
        if name.eq_ascii_fold("host") {
            let trimmed = val.trim_lws();
            // RFC 9112 Section 3.2: Request Target - Reject duplicate or empty Host headers.
            guard !state.seen_host && trimmed.len > 0 && wire::is_valid_h1_host_value(trimmed) else {
                return false;
            }
            state.seen_host = true;
        }
    }
    return true;
}

// Defense(proxy-conn-host-authority): Rejects Connection options naming
// content-length/transfer-encoding/host/max-forwards, brackets bare IPv6 literals, and avoids
// duplicate :port.
fn has_consistent_framing_headers_slices(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
) -> bool {
    var conn = ProxyConnTokens { .. };
    collect_proxy_conn_tokens(in_headers, spill_entries, spill_raw, conn);
    // RFC 9110 Section 7.6.1: Connection - MUST NOT send connection option for end-to-end framing or routing fields.
    guard !conn.has_forbidden else { return false; }

    var state = FramingCheckState { .. };
    guard check_framing_entries(in_headers.entries[..], in_headers.raw_buf[..], spill_raw, state) else {
        return false;
    }
    guard check_framing_entries(spill_entries, in_headers.raw_buf[..], spill_raw, state) else {
        return false;
    }
    // RFC 9112 Section 6.3: Message Body Length - reject messages with both Transfer-Encoding and Content-Length.
    guard !(state.first_cl_found && state.has_te) else { return false; }
    return true;
}

// Validates framing header integrity before forwarding.
fn has_consistent_framing_headers(in_headers: const http::HeaderMap&) -> bool {
    return has_consistent_framing_headers_slices(in_headers, in_headers.entries[..0], "");
}

inline fn append_canonical_cl_fast(
    out_headers:      http::HeaderMap&,
    name:             const u8[:],
    cl_val:           i64,
    emitted_cl:       bool&,
    custom_hash_mask: u64&,
) -> bool {
    if emitted_cl { return true; }
    var cl_buf: u8[..24] = [];
    cl_val.format_i64_dec(cl_buf);
    guard append_out_entry_fast(
        out_headers, name, cl_buf[..], WK_CONTENT_LENGTH, 0, HASH_HDR_CONTENT_LENGTH, false, custom_hash_mask,
    ) else { return false; }
    emitted_cl = true;
    return true;
}

inline fn append_copied_entry_fast(
    in_headers:       const http::HeaderMap&,
    entry:            const http::HeaderEntry&,
    out:              http::HeaderMap&,
    wk:               u8,
    custom_hash_mask: u64&,
) -> bool {
    let nb_in = entry.name_begin as i64;
    let ne_in = entry.name_end as i64;
    let vb_in = entry.values_begin as i64;
    let ve_in = entry.values_end as i64;
    let nlen = ne_in - nb_in;
    let vlen = ve_in - vb_in;
    let pos = out.raw_buf.len;
    guard out.entries.len < 128 && pos >= 0 && nlen >= 0 && vlen >= 0 &&
        pos <= 8192 && nlen <= 8192 - pos && vlen <= 8192 - pos - nlen else { return false; }
    let end_n = pos + nlen;
    let end_v = end_n + vlen;
    if ne_in == vb_in && entry.reserved == http::HEADER_SRC_STACK &&
        nb_in >= 0 && nb_in <= ve_in && ve_in <= in_headers.raw_buf.len {
        out.raw_buf.append(in_headers.raw_buf[nb_in..ve_in]);
    } else {
        out.raw_buf.append(http::entry_name(in_headers, entry));
        out.raw_buf.append(http::entry_value(in_headers, entry));
    }
    let new_idx = out.entries.len as u8;
    if wk < 63 {
        let head = out.inline_slots[wk as i64];
        if head == 0xFF {
            out.inline_slots[wk as i64] = new_idx;
        } else {
            link_header_chain_tail(out, head, new_idx);
        }
    } else {
        link_out_header_entry(
            out, wk, http::entry_name(in_headers, entry), entry.name_hash, new_idx, custom_hash_mask,
        );
    }
    out.entries.push(http::HeaderEntry {
        name_begin:    pos as u16,
        name_end:      end_n as u16,
        values_begin:  end_n as u16,
        values_end:    end_v as u16,
        next_idx:      0xFF,
        flags:         entry.flags,
        well_known_id: wk,
        reserved:      http::HEADER_SRC_STACK,
        name_hash:     entry.name_hash,
    });
    out.header_contains_comma.push((entry.flags & http::HEADER_FLAG_CONTAINS_COMMA) != 0);
    return true;
}

struct CopyStackState {
    is_mf_method:     bool = false,
    raw_buf_valid:    bool = false,
    emitted_cl:       bool = false,
    custom_hash_mask: u64  = 0,
}

inline fn copy_one_stack_entry_fast(
    in_headers:  const http::HeaderMap&,
    entry:       const http::HeaderEntry&,
    empty_spill: const http::HeaderEntry[:],
    out_headers: http::HeaderMap&,
    config:      const proxy::Config&,
    scan:        const ProxyReqScan&,
    state:       CopyStackState&,
) -> bool {
    let name = http::entry_name(in_headers, entry);
    let val = http::entry_value(in_headers, entry);
    let wk = entry.well_known_id;
    if wk < 63 {
        guard state.raw_buf_valid || is_valid_header_value_swar(val) else { return false; }
        guard should_forward_wk_entry(wk, val, config, scan) else { return true; }
        if wk == WK_CONTENT_LENGTH {
            return append_canonical_cl_fast(
                out_headers, name, scan.first_cl_val, state.emitted_cl, state.custom_hash_mask,
            );
        }
        return append_copied_entry_fast(in_headers, entry, out_headers, wk, state.custom_hash_mask);
    }
    if name.len > 0 && name[0] == ':' {
        return is_standard_h2_request_pseudo(name);
    }
    // RFC 9113 Section 8.3: HTTP Control Data - reject non-standard or unstripped pseudo-headers.
    guard http::is_valid_header_name(name) && (state.raw_buf_valid || is_valid_header_value_swar(val)) else {
        return false;
    }
    guard should_forward_custom_entry(
        name, entry.name_hash, in_headers, empty_spill, "", config, scan, state.is_mf_method,
    ) else { return true; }
    return append_copied_entry_fast(in_headers, entry, out_headers, 0xFF, state.custom_hash_mask);
}

fn copy_filtered_entries_stack_fast(
    in_headers:       const http::HeaderMap&,
    out_headers:      http::HeaderMap&,
    config:           const proxy::Config&,
    scan:             const ProxyReqScan&,
    method:           const u8[:],
    raw_buf_valid:    bool,
    custom_hash_mask: u64&,
) -> bool {
    let empty_spill = in_headers.entries[..0];
    var state = CopyStackState {
        is_mf_method:     method.len >= 5 && (method.eq_ascii_fold("TRACE") || method.eq_ascii_fold("OPTIONS")),
        raw_buf_valid:    raw_buf_valid,
        custom_hash_mask: custom_hash_mask,
        ..
    };
    for &entry in in_headers.entries {
        guard copy_one_stack_entry_fast(
            in_headers, entry, empty_spill, out_headers, config, scan, state,
        ) else { return false; }
    }
    custom_hash_mask = state.custom_hash_mask;
    return true;
}

inline fn append_canonical_cl_spill_once(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    name:        const u8[:],
    cl_val:      i64,
    emitted_cl:  bool&,
) -> bool {
    if emitted_cl { return true; }
    var cl_buf: u8[..24] = [];
    cl_val.format_i64_dec(cl_buf);
    guard http::append_header_spill(out_headers, out_arena, name, cl_buf[..]) else { return false; }
    emitted_cl = true;
    return true;
}

struct CopySpillState {
    is_mf_method: bool = false,
    emitted_cl:   bool = false,
}

inline fn copy_one_spill_entry_scanned(
    entry:         const http::HeaderEntry&,
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    config:        const proxy::Config&,
    scan:          const ProxyReqScan&,
    state:         CopySpillState&,
) -> bool {
    let name = http::resolve_entry_name_buf(in_headers.raw_buf[..], spill_raw, entry);
    let val = http::resolve_entry_value_buf(in_headers.raw_buf[..], spill_raw, entry);
    let wk = entry.well_known_id;
    if wk < 63 {
        guard is_valid_header_value_swar(val) else { return false; }
        guard should_forward_wk_entry(wk, val, config, scan) else { return true; }
        if wk == WK_CONTENT_LENGTH {
            return append_canonical_cl_spill_once(out_headers, out_arena, name, scan.first_cl_val, state.emitted_cl);
        }
        return http::append_header_spill(out_headers, out_arena, name, val, entry.flags & http::HEADER_FLAG_SENSITIVE);
    }
    if name.len > 0 && name[0] == ':' {
        return is_standard_h2_request_pseudo(name);
    }
    // RFC 9113 Section 8.3: HTTP Control Data - reject non-standard or unstripped pseudo-headers.
    guard http::is_valid_header_name(name) && is_valid_header_value_swar(val) else { return false; }
    guard should_forward_custom_entry(
        name, entry.name_hash, in_headers, spill_entries, spill_raw, config, scan, state.is_mf_method,
    ) else { return true; }
    return http::append_header_spill(out_headers, out_arena, name, val, entry.flags & http::HEADER_FLAG_SENSITIVE);
}

fn copy_filtered_entries_spill_scanned(
    entries:       const http::HeaderEntry[:],
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    config:        const proxy::Config&,
    scan:          const ProxyReqScan&,
    state:         CopySpillState&,
) -> bool {
    for &entry in entries {
        guard copy_one_spill_entry_scanned(
            entry, in_headers, spill_entries, spill_raw, out_headers, out_arena, config, scan, state,
        ) else { return false; }
    }
    return true;
}

fn copy_filtered_headers_spill_scanned(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    config:        const proxy::Config&,
    scan:          const ProxyReqScan&,
    method:        const u8[:],
) -> bool {
    var state = CopySpillState {
        is_mf_method: method.len >= 5 && (method.eq_ascii_fold("TRACE") || method.eq_ascii_fold("OPTIONS")),
        emitted_cl:   false,
    };
    guard copy_filtered_entries_spill_scanned(
        in_headers.entries[..], in_headers, spill_entries, spill_raw,
        out_headers, out_arena, config, scan, state,
    ) else { return false; }
    if spill_entries.len > 0 {
        return copy_filtered_entries_spill_scanned(
            spill_entries, in_headers, spill_entries, spill_raw,
            out_headers, out_arena, config, scan, state,
        );
    }
    return true;
}

fn format_via(buf: u8[..64]&, pseudonym: const u8[:], http_version: const u8[:]) -> bool {
    let ver_suffix, has_http = http_version.strip_prefix("HTTP/");
    let ver_str = if has_http && ver_suffix.len > 0 {
        ver_suffix
    } else if http_version.len > 0 {
        http_version
    } else {
        "1.1"
    };
    var committed = false;
    defer if !committed { buf.clear(); };
    guard buf.try_set(ver_str) && buf.try_append(" ") && buf.try_append(pseudonym) else {
        return false;
    }
    committed = true;
    return true;
}

// Extracts the `received-by` pseudonym or host[:port] token from a single RFC 9110 Via hop.
//
// Example:
//   hop = "1.1 wing-gw (Goose)"
//   returns: "wing-gw"
abortfree inline fn extract_via_received_by(hop: const u8[:]) -> const u8[:] {
    let trimmed = hop.trim_lws();
    let n = trimmed.len;
    var i: i64 = 0;
    while i >= 0 && i < n && trimmed[i] != ' ' && trimmed[i] != '\t' {
        i += 1;
    }
    while i >= 0 && i < n && (trimmed[i] == ' ' || trimmed[i] == '\t') {
        i += 1;
    }
    let start = i;
    while i >= 0 && i < n && trimmed[i] != ' ' && trimmed[i] != '\t' && trimmed[i] != '(' {
        i += 1;
    }
    guard start >= 0 && start <= i && i <= n else { return ""; }
    return trimmed[start..i];
}

inline fn strip_via_port(received_by: const u8[:]) -> const u8[:] {
    guard received_by.len > 0 else { return ""; }
    if received_by[0] == '[' {
        let close_idx = received_by.index_of_byte(']');
        let after_close = goose_core::add_sat_i64(close_idx, 1);
        if close_idx > 0 && after_close > 0 && after_close <= received_by.len {
            return received_by[..after_close];
        }
        return received_by;
    }
    let col = received_by.last_index_of_byte(':');
    return if col > 0 && col < received_by.len { received_by[..col] } else { received_by };
}

inline fn matches_via_pseudonym(hop: const u8[:], pseudonym: const u8[:]) -> bool {
    let received_by = extract_via_received_by(hop);
    guard received_by.len > 0 else { return false; }
    if received_by.eq_ascii_fold(pseudonym) {
        return true;
    }
    return !pseudonym.contains_byte(':') && strip_via_port(received_by).eq_ascii_fold(pseudonym);
}

// Finds the next unparenthesized comma in an RFC 9110 Section 7.6.3 `Via` header value.
//
// Example:
//   s = "1.1 edge (gw, 1.1 wing), 1.1 backend"
//   returns: 23 (index of the comma after ')')
fn find_next_via_comma(s: const u8[:]) -> i64 {
    let n = s.len;
    var i:           i64 = 0;
    var paren_depth: i64 = 0;
    while i < n {
        guard i >= 0 else { break; }
        let b = s[i];
        if paren_depth > 0 && b == '\\' {
            i += 2;
            continue;
        }
        if b == '(' {
            paren_depth += 1;
        } else if b == ')' && paren_depth > 0 {
            paren_depth -= 1;
        } else if b == ',' && paren_depth == 0 {
            return i;
        }
        i += 1;
    }
    return n;
}

fn has_via_pseudonym_loop(combined_via: const u8[:], pseudonym: const u8[:]) -> bool {
    guard combined_via.len > 0 && pseudonym.len > 0 else { return false; }
    var rem = combined_via;
    while rem.len > 0 {
        let comma_idx = find_next_via_comma(rem);
        guard comma_idx >= 0 && comma_idx <= rem.len else { return false; }
        if matches_via_pseudonym(rem[..comma_idx], pseudonym) {
            return true;
        }
        if comma_idx >= rem.len {
            break;
        }
        rem = rem[comma_idx + 1..];
    }
    return false;
}

// Checks whether parentheses in a `Via` header are balanced (RFC 9110 §5.6.5).
//
// Example:
//   s = "1.1 edge (x, 1.1 wing"
//   returns: false
fn has_balanced_via_comments(s: const u8[:]) -> bool {
    let n = s.len;
    var i:           i64 = 0;
    var paren_depth: i64 = 0;
    while i < n {
        guard i >= 0 else { break; }
        let b = s[i];
        if paren_depth > 0 && b == '\\' {
            guard i + 1 < n else { return false; }
            i += 2;
            continue;
        }
        if b == '(' {
            paren_depth += 1;
        } else if b == ')' {
            guard paren_depth > 0 else { return false; }
            paren_depth -= 1;
        }
        i += 1;
    }
    return paren_depth == 0;
}

// Builds the validated RFC 9110 §7.6.3 `Via` header value into `out_buf`, checking comments and loops.
fn build_via_header_value(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    scan:          const ProxyReqScan&,
    pseudonym:     const u8[:],
    http_version:  const u8[:],
    out_buf:       u8[..1024]&,
) -> proxy::ProxyPrepareStatus {
    out_buf.clear();
    if scan.via_count == 1 {
        let existing = resolve_scanned_value(in_headers, spill_entries, spill_raw, scan.via_first_idx);
        guard existing.len <= 950 && out_buf.try_set(existing) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
    } else if scan.via_count > 1 {
        guard http::get_combined_slices(in_headers, spill_entries, spill_raw, "Via", out_buf, 950) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
    }
    if out_buf.len > 0 {
        guard has_balanced_via_comments(out_buf[..]) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
        // RFC 9110 Section 7.6.3: Via - detect forwarding loops when own pseudonym is already present.
        guard !has_via_pseudonym_loop(out_buf[..], pseudonym) else {
            return proxy::ProxyPrepareStatus.LoopDetected508;
        }
    }
    if pseudonym.len > 0 {
        var via_buf: u8[..64] = [];
        guard format_via(via_buf, pseudonym, http_version) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
        if out_buf.len > 0 {
            guard out_buf.try_append(", ") && out_buf.try_append(via_buf[..]) else {
                return proxy::ProxyPrepareStatus.BadRequest400;
            }
        } else {
            guard out_buf.try_set(via_buf[..]) else {
                return proxy::ProxyPrepareStatus.BadRequest400;
            }
        }
    }
    return proxy::ProxyPrepareStatus.Ok;
}

inline fn via_proto_version(http_version: const u8[:]) -> const u8[:] {
    let ver_suffix, has_http = http_version.strip_prefix("HTTP/");
    if has_http && ver_suffix.len > 0 { return ver_suffix; }
    return if http_version.len > 0 { http_version } else { "1.1" };
}

fn validate_single_via_existing(
    existing:      const u8[:],
    pseudonym:     const u8[:],
    raw_buf_valid: bool,
) -> proxy::ProxyPrepareStatus {
    guard existing.len <= 950 && (raw_buf_valid || is_valid_header_value_swar(existing)) else {
        return proxy::ProxyPrepareStatus.BadRequest400;
    }
    var has_paren = false;
    var has_comma = false;
    for b in existing {
        if b == '(' || b == ')' { has_paren = true; }
        if b == ',' { has_comma = true; }
    }
    if has_paren {
        guard has_balanced_via_comments(existing) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
    }
    // RFC 9110 Section 7.6.3: Via - detect forwarding loops when own pseudonym is already present.
    if !has_comma && !has_paren {
        guard pseudonym.len == 0 || !matches_via_pseudonym(existing, pseudonym) else {
            return proxy::ProxyPrepareStatus.LoopDetected508;
        }
        return proxy::ProxyPrepareStatus.Ok;
    }
    guard !has_via_pseudonym_loop(existing, pseudonym) else {
        return proxy::ProxyPrepareStatus.LoopDetected508;
    }
    return proxy::ProxyPrepareStatus.Ok;
}

fn append_via_entry_direct(
    out:              http::HeaderMap&,
    existing:         const u8[:],
    ver_str:          const u8[:],
    pseudonym:        const u8[:],
    add_bloom:        bool,
    custom_hash_mask: u64&,
) -> bool {
    let has_ex = existing.len > 0;
    let has_ps = pseudonym.len > 0;
    guard has_ex || has_ps else { return true; }
    if has_ps {
        let ver_ok = ver_str == "1.1" || ver_str == "1.0" || is_valid_header_value_swar(ver_str);
        guard ver_str.len + 1 + pseudonym.len <= 64 && ver_ok && is_valid_header_value_swar(pseudonym) else {
            return false;
        }
    }
    let ex_t = if has_ps { existing.trim_lws_start() } else { existing.trim_lws() };
    let ps_t = if has_ps { pseudonym.trim_lws_end() } else { "" };
    let val_len = ex_t.len + (if has_ex && has_ps { 2 } else { 0 }) +
        (if has_ps { ver_str.len + 1 + ps_t.len } else { 0 });
    let pos = out.raw_buf.len;
    guard val_len <= 1024 && out.entries.len < 128 && pos >= 0 && pos <= 8192 &&
        val_len + 3 <= 8192 - pos else { return false; }
    let val_start = pos + 3;
    let end_v = val_start + val_len;
    out.raw_buf.append("Via");
    if has_ex { out.raw_buf.append(ex_t); }
    if has_ex && has_ps { out.raw_buf.append(", "); }
    if has_ps {
        out.raw_buf.append(ver_str);
        out.raw_buf.push(' ');
        out.raw_buf.append(ps_t);
    }
    guard val_start >= 0 && val_start <= end_v && end_v <= out.raw_buf.len else { return false; }
    let has_comma = (has_ex && has_ps) || out.raw_buf[val_start..end_v].contains_byte(',');
    let flags: u8 = if has_comma { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
    let new_idx = out.entries.len as u8;
    link_out_header_entry(out, WK_VIA, "Via", HASH_HDR_VIA, new_idx, custom_hash_mask);
    out.entries.push(http::HeaderEntry {
        name_begin:    pos as u16,
        name_end:      val_start as u16,
        values_begin:  val_start as u16,
        values_end:    end_v as u16,
        next_idx:      0xFF,
        flags:         flags,
        well_known_id: WK_VIA,
        reserved:      http::HEADER_SRC_STACK,
        name_hash:     HASH_HDR_VIA,
    });
    out.header_contains_comma.push(has_comma);
    if add_bloom { out.bloom.add_header("Via"); }
    return true;
}

fn inject_via_header_multi_stack(
    out_headers:      http::HeaderMap&,
    in_headers:       const http::HeaderMap&,
    scan:             const ProxyReqScan&,
    pseudonym:        const u8[:],
    http_version:     const u8[:],
    custom_hash_mask: u64&,
) -> proxy::ProxyPrepareStatus {
    var combined: u8[..1024] = [];
    let st = build_via_header_value(
        in_headers, in_headers.entries[..0], "", scan, pseudonym, http_version, combined,
    );
    guard st == proxy::ProxyPrepareStatus.Ok else { return st; }
    guard combined.len > 0 else { return proxy::ProxyPrepareStatus.Ok; }
    let ok = append_injected_header_fast(
        out_headers, "Via", combined[..], WK_VIA, 0, HASH_HDR_VIA, false, custom_hash_mask,
    );
    return if ok { proxy::ProxyPrepareStatus.Ok } else { proxy::ProxyPrepareStatus.BadRequest400 };
}

fn inject_via_header_stack_fast(
    out_headers:      http::HeaderMap&,
    in_headers:       const http::HeaderMap&,
    scan:             const ProxyReqScan&,
    pseudonym:        const u8[:],
    http_version:     const u8[:],
    raw_buf_valid:    bool,
    custom_hash_mask: u64&,
) -> proxy::ProxyPrepareStatus {
    if scan.via_count > 1 {
        return inject_via_header_multi_stack(
            out_headers, in_headers, scan, pseudonym, http_version, custom_hash_mask,
        );
    }
    let existing = if scan.via_count == 1 {
        resolve_scanned_value(in_headers, in_headers.entries[..0], "", scan.via_first_idx)
    } else {
        ""
    };
    if existing.len > 0 {
        let st = validate_single_via_existing(existing, pseudonym, raw_buf_valid);
        guard st == proxy::ProxyPrepareStatus.Ok else { return st; }
    }
    let ver_str = if http_version == "HTTP/1.1" { "1.1" } else { via_proto_version(http_version) };
    let ok = append_via_entry_direct(
        out_headers, existing, ver_str, pseudonym, scan.via_count == 0, custom_hash_mask,
    );
    return if ok { proxy::ProxyPrepareStatus.Ok } else { proxy::ProxyPrepareStatus.BadRequest400 };
}

inline fn collect_existing_xff_scanned(
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    scan:          const ProxyReqScan&,
    out_buf:       u8[..1024]&,
) -> bool {
    out_buf.clear();
    if scan.xff_count == 1 {
        return out_buf.try_set(resolve_scanned_value(in_headers, spill_entries, spill_raw, scan.xff_first_idx));
    }
    return http::get_combined_slices(in_headers, spill_entries, spill_raw, "X-Forwarded-For", out_buf, 1024);
}

fn append_chained_xff_direct(
    out:              http::HeaderMap&,
    existing_xff:     const u8[:],
    client_ip:        const u8[:],
    custom_hash_mask: u64&,
) -> bool {
    guard is_valid_header_value_swar(existing_xff) && is_valid_header_value_swar(client_ip) else {
        return false;
    }
    let ex_len = existing_xff.len;
    let ip_len = client_ip.len;
    let val_len = ex_len + 2 + ip_len;
    let pos = out.raw_buf.len;
    guard val_len <= 1024 && out.entries.len < 128 && pos >= 0 && pos <= 8192 &&
        ex_len >= 0 && ip_len >= 0 && val_len + 15 <= 8192 - pos else { return false; }
    let val_start = pos + 15;
    let end_v = val_start + val_len;
    out.raw_buf.append("X-Forwarded-For");
    out.raw_buf.append(existing_xff);
    out.raw_buf.push(',');
    out.raw_buf.push(' ');
    out.raw_buf.append(client_ip);
    let buf_len = out.raw_buf.len;
    var trim_s = val_start;
    var trim_e = end_v;
    while trim_s >= 0 && trim_s < trim_e && trim_e <= buf_len &&
        (out.raw_buf[trim_s] == ' ' || out.raw_buf[trim_s] == '\t') { trim_s += 1; }
    while trim_e > trim_s && trim_e <= buf_len &&
        (out.raw_buf[trim_e - 1] == ' ' || out.raw_buf[trim_e - 1] == '\t') { trim_e -= 1; }
    guard trim_s >= 0 && trim_s <= trim_e && trim_e <= buf_len else { return false; }
    let new_idx = out.entries.len as u8;
    link_out_header_entry(out, 0xFF, "X-Forwarded-For", HASH_HDR_X_FORWARDED_FOR, new_idx, custom_hash_mask);
    out.entries.push(http::HeaderEntry {
        name_begin:    pos as u16,
        name_end:      val_start as u16,
        values_begin:  trim_s as u16,
        values_end:    trim_e as u16,
        next_idx:      0xFF,
        flags:         http::HEADER_FLAG_CONTAINS_COMMA,
        well_known_id: 0xFF,
        reserved:      http::HEADER_SRC_STACK,
        name_hash:     HASH_HDR_X_FORWARDED_FOR,
    });
    out.header_contains_comma.push(true);
    return true;
}

fn inject_chained_xff_multi_stack(
    out_headers:      http::HeaderMap&,
    in_headers:       const http::HeaderMap&,
    scan:             const ProxyReqScan&,
    client_ip:        const u8[:],
    custom_hash_mask: u64&,
) -> bool {
    var existing_xff: u8[..1024] = [];
    var chained:      u8[..1024] = [];
    guard collect_existing_xff_scanned(in_headers, in_headers.entries[..0], "", scan, existing_xff) &&
        format_chained_xff(chained, existing_xff[..], client_ip) else { return false; }
    return append_injected_header_fast(
        out_headers, "X-Forwarded-For", chained[..], 0xFF, 0,
        HASH_HDR_X_FORWARDED_FOR, false, custom_hash_mask,
    );
}

fn inject_rfc7239_forwarded_stack(
    out_headers: http::HeaderMap&,
    config:      const proxy::Config&,
    client_ip:   const u8[:],
    orig_host:   const u8[:],
    proto:       const u8[:],
) -> bool {
    var elem = http::ForwardedElement { .. };
    guard elem.by.try_set(config.via_pseudonym[..]) &&
        populate_forwarded_for_node(elem, client_ip) &&
        elem.host.try_set(orig_host) &&
        elem.proto.try_set(proto) else { return false; }
    var fwd_buf: u8[..1024] = [];
    http::format_forwarded_element(elem, fwd_buf);
    guard fwd_buf.len > 0 else { return false; }
    return http::append_header(out_headers, rfc::HEADER_FORWARDED, fwd_buf[..]);
}

fn inject_forwarded_metadata_stack_fast(
    out_headers:      http::HeaderMap&,
    in_headers:       const http::HeaderMap&,
    scan:             const ProxyReqScan&,
    client_ip:        const u8[:],
    proto:            const u8[:],
    config:           const proxy::Config&,
    raw_buf_valid:    bool,
    custom_hash_mask: u64&,
) -> bool {
    let empty_spill = in_headers.entries[..0];
    let trust_xff = config.trust_incoming_xff && config.trusted_proxy_cidrs.len > 0 &&
        client_ip.len > 0 && is_trusted_proxy_peer(config, client_ip);
    if client_ip.len > 0 {
        if trust_xff && scan.xff_count == 1 {
            let ex_xff = resolve_scanned_value(in_headers, empty_spill, "", scan.xff_first_idx);
            guard append_chained_xff_direct(out_headers, ex_xff, client_ip, custom_hash_mask) else {
                return false;
            }
        } else if trust_xff && scan.xff_count > 1 {
            guard inject_chained_xff_multi_stack(
                out_headers, in_headers, scan, client_ip, custom_hash_mask,
            ) else { return false; }
        } else {
            guard append_injected_header_fast(
                out_headers, "X-Forwarded-For", client_ip, 0xFF, 0,
                HASH_HDR_X_FORWARDED_FOR, scan.xff_count == 0, custom_hash_mask,
            ) else { return false; }
        }
    }

    let orig_host = resolve_scanned_value(in_headers, empty_spill, "", scan.host_idx);
    if proto.len > 0 {
        let proto_ok = proto == "https" || proto == "http" || is_valid_header_value_swar(proto);
        guard proto_ok else { return false; }
        let p_trim = if proto == "https" || proto == "http" { proto } else { proto.trim_lws() };
        let cflag: u8 = if p_trim.contains_byte(',') { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
        guard append_out_entry_fast(
            out_headers, "X-Forwarded-Proto", p_trim, 0xFF, cflag,
            HASH_HDR_X_FORWARDED_PROTO, true, custom_hash_mask,
        ) else { return false; }
    }
    let existing_xfh = resolve_scanned_value(in_headers, empty_spill, "", scan.xfh_first_idx);
    if trust_xff && existing_xfh.len > 0 {
        guard raw_buf_valid || is_valid_header_value_swar(existing_xfh) else { return false; }
        let v = existing_xfh.trim_lws();
        let cflag: u8 = if v.contains_byte(',') { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
        guard append_out_entry_fast(
            out_headers, "X-Forwarded-Host", v, 0xFF, cflag,
            HASH_HDR_X_FORWARDED_HOST, false, custom_hash_mask,
        ) else { return false; }
    } else if orig_host.len > 0 && !config.preserve_host {
        guard raw_buf_valid || is_valid_header_value_swar(orig_host) else { return false; }
        let v = orig_host.trim_lws();
        let cflag: u8 = if v.contains_byte(',') { http::HEADER_FLAG_CONTAINS_COMMA } else { 0 };
        guard append_out_entry_fast(
            out_headers, "X-Forwarded-Host", v, 0xFF, cflag,
            HASH_HDR_X_FORWARDED_HOST, scan.xfh_first_idx < 0, custom_hash_mask,
        ) else { return false; }
    }
    if config.emit_rfc7239_forwarded {
        return inject_rfc7239_forwarded_stack(out_headers, config, client_ip, orig_host, proto);
    }
    return true;
}

// Defense(proxy-via-xff-combined): Combines multi-line Via (max 950 B) and X-Forwarded-For (max
// 1024 B) via get_combined_slices and fails closed on overflow.
fn inject_via_header_spill(
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    pseudonym:     const u8[:],
    http_version:  const u8[:],
) -> proxy::ProxyPrepareStatus {
    var combined: u8[..1024] = [];
    let has_existing = http::has_header_slices(in_headers, spill_entries, spill_raw, "Via");
    if has_existing {
        guard http::get_combined_slices(in_headers, spill_entries, spill_raw, "Via", combined, 950) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
        guard has_balanced_via_comments(combined[..]) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
        // RFC 9110 Section 7.6.3: Via - detect forwarding loops when own pseudonym is already present.
        guard !has_via_pseudonym_loop(combined[..], pseudonym) else {
            return proxy::ProxyPrepareStatus.LoopDetected508;
        }
    }
    var via_buf:   u8[..64]    = [];
    var final_via: const u8[:] = combined[..];
    if pseudonym.len > 0 {
        guard format_via(via_buf, pseudonym, http_version) else {
            return proxy::ProxyPrepareStatus.BadRequest400;
        }
        if combined.len > 0 {
            guard combined.try_append(", ") && combined.try_append(via_buf[..]) else {
                return proxy::ProxyPrepareStatus.BadRequest400;
            }
            final_via = combined[..];
        } else {
            final_via = via_buf[..];
        }
    }
    guard final_via.len > 0 else { return proxy::ProxyPrepareStatus.Ok; }
    return if http::append_header_spill(out_headers, out_arena, "Via", final_via) {
        proxy::ProxyPrepareStatus.Ok
    } else {
        proxy::ProxyPrepareStatus.BadRequest400
    };
}

fn is_trusted_proxy_peer(config: const proxy::Config&, client_ip: const u8[:]) -> bool {
    guard config.trust_incoming_xff && config.trusted_proxy_cidrs.len > 0 && client_ip.len > 0 else {
        return false;
    }
    let ip_addr, ok_ip = url::parse_ip_addr(client_ip);
    guard ok_ip else { return false; }
    for &raw_cidr in config.trusted_proxy_cidrs {
        let cidr_s = raw_cidr[..].trim_lws();
        guard cidr_s.len > 0 else { continue; }
        let cidr, ok_c = url::parse_cidr(cidr_s);
        if ok_c && url::cidr_contains_ip(cidr, ip_addr) {
            return true;
        }
        if !ok_c {
            let exact_addr, ok_e = url::parse_ip_addr(cidr_s);
            if ok_e && url::ip_addr_equals(exact_addr, ip_addr) {
                return true;
            }
        }
    }
    return false;
}

fn append_forwarded_metadata_xff_spill(
    out_headers:        http::HeaderMap&,
    out_arena:          http::OverflowArena&,
    in_headers:         const http::HeaderMap&,
    spill_entries:      const http::HeaderEntry[:],
    spill_raw:          const u8[:],
    client_ip:          const u8[:],
    trust_incoming_xff: bool,
) -> bool {
    guard trust_incoming_xff && http::has_header_slices(in_headers, spill_entries, spill_raw, "X-Forwarded-For") else {
        return append_forwarded_for(out_headers, out_arena, "", client_ip);
    }
    var combined_buf: u8[..1024] = [];
    guard http::get_combined_slices(
        in_headers, spill_entries, spill_raw, "X-Forwarded-For", combined_buf, 1024,
    ) else { return false; }
    return append_forwarded_for(out_headers, out_arena, combined_buf[..], client_ip);
}

inline fn populate_forwarded_for_node(elem: http::ForwardedElement&, client_ip: const u8[:]) -> bool {
    // RFC 7239 Section 6: Node Identifiers - IPv6 addresses MUST be enclosed in square brackets.
    if client_ip.contains_byte(':') && !goose_core::starts_with(client_ip, "[") {
        return elem.for_node.try_set("[") &&
            elem.for_node.try_append(client_ip) &&
            elem.for_node.try_push(']');
    }
    return elem.for_node.try_set(client_ip);
}

fn append_rfc7239_forwarded_spill(
    out_headers: http::HeaderMap&,
    out_arena:   http::OverflowArena&,
    client_ip:   const u8[:],
    orig_host:   const u8[:],
    proto:       const u8[:],
    config:      const proxy::Config&,
) -> bool {
    guard config.emit_rfc7239_forwarded else { return true; }
    var elem = http::ForwardedElement { .. };
    guard elem.by.try_set(config.via_pseudonym[..]) else { return false; }
    guard populate_forwarded_for_node(elem, client_ip) else { return false; }
    guard elem.host.try_set(orig_host) else { return false; }
    guard elem.proto.try_set(proto) else { return false; }
    var fwd_buf: u8[..1024] = [];
    http::format_forwarded_element(elem, fwd_buf);
    guard fwd_buf.len > 0 else { return false; }
    return http::append_header_spill(out_headers, out_arena, rfc::HEADER_FORWARDED, fwd_buf[..]);
}

fn inject_forwarded_metadata_spill(
    out_headers:   http::HeaderMap&,
    out_arena:     http::OverflowArena&,
    in_headers:    const http::HeaderMap&,
    spill_entries: const http::HeaderEntry[:],
    spill_raw:     const u8[:],
    client_ip:     const u8[:],
    proto:         const u8[:],
    config:        const proxy::Config&,
) -> bool {
    let trust_xff = is_trusted_proxy_peer(config, client_ip);
    guard append_forwarded_metadata_xff_spill(
        out_headers,
        out_arena,
        in_headers,
        spill_entries,
        spill_raw,
        client_ip,
        trust_xff,
    ) else { return false; }

    let orig_host = http::get_header_slices(in_headers, spill_entries, spill_raw, "Host");
    if proto.len > 0 {
        guard http::append_header_spill(out_headers, out_arena, "X-Forwarded-Proto", proto) else { return false; }
    }
    let existing_xf_host = http::get_header_slices(in_headers, spill_entries, spill_raw, "X-Forwarded-Host");
    if trust_xff && existing_xf_host.len > 0 {
        guard http::append_header_spill(out_headers, out_arena, "X-Forwarded-Host", existing_xf_host) else {
            return false;
        }
    } else if orig_host.len > 0 && !config.preserve_host {
        guard http::append_header_spill(out_headers, out_arena, "X-Forwarded-Host", orig_host) else { return false; }
    }
    return append_rfc7239_forwarded_spill(out_headers, out_arena, client_ip, orig_host, proto, config);
}

fn ensure_forwarded_head_framing_spill(
    in_headers:      const http::HeaderMap&,
    spill_entries:   const http::HeaderEntry[:],
    spill_raw:       const u8[:],
    forward_headers: http::HeaderMap&,
    forward_arena:   http::OverflowArena&,
    method:          const u8[:],
    http_version:    const u8[:],
) -> bool {
    let has_cl = http::has_header_spill(forward_headers, forward_arena, "content-length");
    if http::has_header_slices(in_headers, spill_entries, spill_raw, "transfer-encoding") {
        guard !has_cl && !http_version.eq_ascii_fold("HTTP/1.0") else { return false; }
        if !http::has_header_spill(forward_headers, forward_arena, "transfer-encoding") {
            let te_val = http::get_header_slices(in_headers, spill_entries, spill_raw, "transfer-encoding").trim_lws();
            guard te_val.len > 0 else { return false; }
            return http::append_header_spill(forward_headers, forward_arena, "Transfer-Encoding", te_val);
        }
        return true;
    }
    guard !has_cl else { return true; }
    if method == "POST" || method == "PUT" || method == "PATCH" {
        return http::append_header_spill(forward_headers, forward_arena, "Content-Length", "0");
    }
    return true;
}

// Enforces RFC 9110 Section 7.6.2 Max-Forwards hop decrement and zero-hop halt on stack `HeaderMap`.
fn apply_max_forwards_policy(
    method:          const u8[:],
    forward_headers: http::HeaderMap&,
) -> proxy::ProxyPrepareStatus {
    guard method.eq_ascii_fold("TRACE") || method.eq_ascii_fold("OPTIONS") else {
        return proxy::ProxyPrepareStatus.Ok;
    }
    var found = false;
    var hops = 0 as u64;
    for &entry in forward_headers.entries {
        guard http::entry_name(forward_headers, entry).eq_ascii_fold("max-forwards") else {
            continue;
        }
        let val = http::entry_value(forward_headers, entry).trim_lws();
        let parsed, ok = val.parse_u64_dec();
        guard ok else { return proxy::ProxyPrepareStatus.BadRequest400; }
        if !found {
            hops = parsed;
            found = true;
        } else {
            guard parsed == hops else { return proxy::ProxyPrepareStatus.BadRequest400; }
        }
    }
    guard found else { return proxy::ProxyPrepareStatus.Ok; }
    // RFC 9110 Section 7.6.2: Max-Forwards - MUST NOT forward the request when Max-Forwards is zero.
    guard hops > 0 else { return proxy::ProxyPrepareStatus.MaxForwardsZeroLocal; }
    var mf_buf: u8[..24] = [];
    let next_hops = goose_core::sub_sat_u64(hops, 1);
    next_hops.format_u64_dec(mf_buf);
    return if http::set_or_replace(forward_headers, "Max-Forwards", mf_buf[..]) {
        proxy::ProxyPrepareStatus.Ok
    } else {
        proxy::ProxyPrepareStatus.BadRequest400
    };
}

inline fn is_valid_accel_redirect_target(target: const u8[:]) -> bool {
    return goose_core::starts_with(target, "/") &&
        !goose_core::starts_with(target, "//") &&
        wire::is_valid_h1_request_target(target);
}

inline fn matches_backend_url_prefix(url_val: const u8[:], backend_url_prefix: const u8[:]) -> bool {
    guard backend_url_prefix.len > 0 && url_val.len >= backend_url_prefix.len else {
        return false;
    }
    let scheme_idx = goose_core::find(backend_url_prefix, "://");
    if scheme_idx >= 0 {
        let auth_start = goose_core::add_sat_i64(scheme_idx, 3);
        guard auth_start >= 0 && auth_start < backend_url_prefix.len else { return false; }
        let slash_rel = backend_url_prefix[auth_start..].index_of_byte('/');
        let origin_len = if slash_rel >= 0 {
            goose_core::add_sat_i64(auth_start, slash_rel)
        } else {
            backend_url_prefix.len
        };
        guard origin_len >= 0 && origin_len <= backend_url_prefix.len && origin_len <= url_val.len else {
            return false;
        }
        guard url_val[..origin_len].eq_ascii_fold(backend_url_prefix[..origin_len]) &&
            goose_core::starts_with(url_val[origin_len..], backend_url_prefix[origin_len..]) else {
            return false;
        }
    } else {
        guard goose_core::starts_with(url_val, backend_url_prefix) else { return false; }
    }

    if goose_core::ends_with(backend_url_prefix, "/") {
        return true;
    }
    let rem = url_val[backend_url_prefix.len..];
    return rem.len == 0 || rem[0] == '/' || rem[0] == '?' || rem[0] == '#';
}

fn filter_single_upstream_response_header_with_conn<B>(
    in_headers:           const http::HeaderMap&,
    entry_idx:            i64,
    conn:                 const ProxyConnTokens&,
    backend_url_prefix:   const u8[:],
    public_url_prefix:    const u8[:],
    out_headers:          http::HeaderMap&,
    out_location_buf:     B&,
    accel:                proxy::UpstreamAccelControl&,
    first_loc_entry_idx:  i64&,
    forward_cache_groups: bool = false,
) -> bool {
    guard entry_idx >= 0 && entry_idx < in_headers.entries.len else { return false; }
    let entry .= in_headers.entries[entry_idx];
    let name = http::entry_name(in_headers, entry);
    let val = http::entry_value(in_headers, entry);
    if name == ":status" {
        return true;
    }
    let wk = entry.well_known_id;
    // RFC 9110 Section 5.1: Field Names - reject malformed or unstripped pseudo-headers in responses.
    guard (wk < 63 || http::is_valid_header_name(name)) && is_valid_header_value_swar(val) else {
        return false;
    }

    if wk < 63 {
        if ((WK_MASK_HOP_BY_HOP >> wk) & 1) != 0 { return true; }
        if ((conn.wk_mask >> wk) & 1) != 0 && ((WK_MASK_PROTECTED_E2E >> wk) & 1) == 0 {
            return true;
        }
        if wk == WK_CONTENT_LENGTH {
            if !http::has_header(out_headers, "content-length") {
                return append_canonical_content_length(out_headers, name, val);
            }
            return true;
        }
        if wk == WK_LOCATION {
            // RFC 9110 Section 10.2.2: Location - reject conflicting duplicate Location header fields.
            let clean_loc = val.trim_lws();
            let prev_idx = first_loc_entry_idx;
            if prev_idx >= 0 {
                guard prev_idx >= 0 && prev_idx < in_headers.entries.len else { return false; }
                let prev_loc = http::entry_value(in_headers, in_headers.entries[prev_idx]).trim_lws();
                return clean_loc == prev_loc;
            }
            first_loc_entry_idx = entry_idx;
            let rewritten, ok_loc = proxy::try_rewrite_upstream_url(
                clean_loc, backend_url_prefix, public_url_prefix, out_location_buf,
            );
            guard ok_loc else { return false; }
            return http::append_header(out_headers, name, rewritten);
        }
        if wk == WK_CONTENT_LOCATION {
            // RFC 9110 Section 8.7: Content-Location - rewrite matching internal backend origin prefix.
            var cloc_buf: u8[..512] = [];
            let rewritten_cloc, ok_cloc = proxy::try_rewrite_upstream_url(
                val.trim_lws(), backend_url_prefix, public_url_prefix, cloc_buf,
            );
            guard ok_cloc else { return false; }
            return http::append_header(out_headers, name, rewritten_cloc);
        }
        return http::append_header(out_headers, name, val);
    }

    guard name.len > 0 else { return true; }
    let b0 = name[0] | 32;
    if b0 == 'x' && name.starts_with_fold("x-accel-") {
        return proxy::parse_x_accel_control_header(name, val, accel);
    }
    if !forward_cache_groups && b0 == 'c' && is_cache_group_header(name) {
        return true;
    }
    if b0 == 'p' && name.len == 16 && name.eq_ascii_fold("proxy-connection") {
        return true;
    }
    if conn_tokens_match_custom(conn, in_headers, in_headers.entries[..0], "", name, entry.name_hash) {
        return true;
    }
    return http::append_header(out_headers, name, val);
}

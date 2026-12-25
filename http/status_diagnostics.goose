// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9211 (Cache-Status HTTP Response Header) and RFC 9209 (Proxy-Status HTTP Response Header).
// Provides standardized zero-heap diagnostic inspection and formatting for intermediary caches,
// proxies, CDN edge nodes, and next-hop failure reporting.
// === Cache-Status & Proxy-Status (http/status_diagnostics.goose, RFC 9211/9209) ===
//
//   Cache-Status <-> parse_cache_status_header / format_cache_status
//   Proxy-Status <-> parse_proxy_status_header / format_proxy_status
//
// Usage:
//   var entries: http::CacheStatusEntry[..8] = [];
//   let n = http::parse_cache_status_header("edge; hit", entries);
// ===
namespace wing_http;

import std;
import core;
import http.meta_internal;

namespace http_internal = wing_http_internal;

// ---- RFC 9211 Cache-Status Model -----------------------------------------

struct CacheStatusEntry {
    cache_name: u8[..64]  = [],
    hit:        bool      = false,
    fwd:        u8[..32]  = [],
    fwd_status: i32       = 0,
    ttl:        i64       = 0,
    has_ttl:    bool      = false,
    stored:     bool      = false,
    collapsed:  bool      = false,
    key:        u8[..128] = [],
    detail:     u8[..128] = [],
}

// ---- RFC 9209 Proxy-Status Model -----------------------------------------

struct ProxyStatusEntry {
    proxy_name:      u8[..64]  = [],
    error_type:      u8[..64]  = [],
    next_hop:        u8[..64]  = [],
    details:         u8[..256] = [],
    received_status: i32       = 0,
}

// ---- RFC 9211 Cache-Status Parser and Formatter --------------------------

// Parses a single cache-status entry into out_entry.
// Advances `idx` past the entry.
//
// Example:
//   raw = "OriginCache; hit; ttl=120", idx = 0
//   returns: true, out_entry populated, idx points to end
fn parse_single_cache_status_entry(raw: const u8[:], idx: i64&, out_entry: CacheStatusEntry&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out_entry = CacheStatusEntry { .. };
    };
    guard idx >= 0 && idx <= raw.len else { return false; }
    http_internal::skip_status_list_delims(raw, idx);
    guard idx >= 0 && idx < raw.len else { return false; }

    out_entry = CacheStatusEntry { .. };
    guard http_internal::read_status_target_name_into(raw, idx, out_entry.cache_name) else { return false; }

    loop {
        let cur = idx;
        guard cur >= 0 && cur < raw.len && raw[cur] != ',' else { break; }
        let p_name, p_val, is_quoted, ok = http_internal::read_status_param(raw, idx);
        guard ok else { return false; }
        guard http_internal::apply_cache_status_param(out_entry, p_name, p_val, is_quoted) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Parses a `Cache-Status: OriginCache; hit; ttl=120; key="xyz"` header.
//
// Example:
//   raw = "OriginCache; hit; ttl=120"
//   returns: 1, out_entries contains 1 parsed entry
fn parse_cache_status_header(
    raw:         const u8[:],
    out_entries: CacheStatusEntry[..8]&,
) -> i64 {
    out_entries.clear();
    var idx = 0;
    let raw_len = raw.len;
    while idx < raw_len {
        guard out_entries.len < out_entries.cap else { break; }
        http_internal::skip_status_list_delims(raw, idx);
        if idx >= raw_len { break; }
        var entry = CacheStatusEntry { .. };
        guard parse_single_cache_status_entry(raw, idx, entry) else {
            out_entries.clear();
            return 0;
        }
        out_entries.push(entry);
    }
    return out_entries.len;
}

// Formats a CacheStatusEntry into an RFC 9211 header string.
fn format_cache_status<B>(entry: const CacheStatusEntry&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard http_internal::append_status_target_name(out, entry.cache_name[..]) &&
          http_internal::format_cache_status_flags(entry, out) &&
          http_internal::format_cache_status_meta(entry, out) else {
        return false;
    }
    committed = true;
    return true;
}

// ---- RFC 9209 Proxy-Status Parser and Formatter --------------------------

// Parses a single proxy-status entry into out_entry.
// Advances `idx` past the entry.
//
// Example:
//   raw = "edge1; error=connection_refused", idx = 0
//   returns: true, out_entry populated, idx points to end
fn parse_single_proxy_status_entry(raw: const u8[:], idx: i64&, out_entry: ProxyStatusEntry&) -> bool {
    let saved_idx = idx;
    var committed = false;
    defer if !committed {
        idx = saved_idx;
        out_entry = ProxyStatusEntry { .. };
    };
    guard idx >= 0 && idx <= raw.len else { return false; }
    http_internal::skip_status_list_delims(raw, idx);
    guard idx >= 0 && idx < raw.len else { return false; }

    out_entry = ProxyStatusEntry { .. };
    guard http_internal::read_status_target_name_into(raw, idx, out_entry.proxy_name) else { return false; }

    loop {
        let cur = idx;
        guard cur >= 0 && cur < raw.len && raw[cur] != ',' else { break; }
        let p_name, p_val, is_quoted, ok = http_internal::read_status_param(raw, idx);
        guard ok else { return false; }
        guard http_internal::apply_proxy_status_param(out_entry, p_name, p_val, is_quoted) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Parses a `Proxy-Status: edge1; error=connection_refused; details="upstream tcp rst"` header.
//
// Example:
//   raw = "edge1; error=connection_refused"
//   returns: 1, out_entries contains 1 parsed entry
fn parse_proxy_status_header(
    raw:         const u8[:],
    out_entries: ProxyStatusEntry[..8]&,
) -> i64 {
    out_entries.clear();
    var idx = 0;
    let raw_len = raw.len;
    while idx < raw_len {
        guard out_entries.len < out_entries.cap else { break; }
        http_internal::skip_status_list_delims(raw, idx);
        if idx >= raw_len { break; }
        var entry = ProxyStatusEntry { .. };
        guard parse_single_proxy_status_entry(raw, idx, entry) else {
            out_entries.clear();
            return 0;
        }
        out_entries.push(entry);
    }
    return out_entries.len;
}

// Formats a ProxyStatusEntry into an RFC 9209 header string.
fn format_proxy_status<B>(entry: const ProxyStatusEntry&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard http_internal::append_status_target_name(out, entry.proxy_name[..]) else { return false; }
    if entry.error_type.len > 0 {
        guard http_internal::is_safe_status_token(entry.error_type[..]) &&
              out.try_append("; error=") &&
              out.try_append(entry.error_type[..]) else {
            return false;
        }
    }
    if entry.next_hop.len > 0 {
        guard out.try_append("; next-hop=") &&
              http_internal::append_escaped_status_quoted(out, entry.next_hop[..]) else {
            return false;
        }
    }
    if entry.details.len > 0 {
        guard out.try_append("; details=") &&
              http_internal::append_escaped_status_quoted(out, entry.details[..]) else {
            return false;
        }
    }
    if entry.received_status > 0 {
        var num_buf: u8[..32] = [];
        (entry.received_status as i64).format_i64_dec(num_buf);
        guard out.try_append("; received-status=") && out.try_append(num_buf[..]) else { return false; }
    }
    committed = true;
    return true;
}

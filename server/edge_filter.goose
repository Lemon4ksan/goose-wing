// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Programmable zero-allocation L7 Edge Filter for Goose-Wing.
// Provides sandboxed L7 request inspection, rule evaluation,
// and path/header filtering without heap allocations.
// ============================================================================
// Zero-Allocation L7 Edge Filter (server/edge_filter.goose)
// ----------------------------------------------------------------------------
//   (method, path, HeaderMap) -> EdgeFilterRule[] (scope + constraints)
//     -> EdgeFilterVerdict: Pass | BlockForbidden | ThrottleRate | DropConnection
//
// Usage:
//   let rule = server::make_edge_filter_rule("deny", "/admin",
//       server::EdgeFilterVerdict.BlockForbidden);
//   let _ = server::add_edge_filter_rule(filter, rule);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.headers;
import .router;
import .internal;

namespace core = wing_core;
namespace http = wing_http;
namespace server_internal = wing_server_internal;

// EdgeFilterVerdict is the rule action returned by `evaluate_edge_filter`.
// `edge_filter.goose` only evaluates rules and increments `total_blocked` for any
// non-`Pass` verdict; the caller enforces HTTP 403/429 responses or socket closes.
// Default on `EdgeFilterRule` is `Pass`.
enum EdgeFilterVerdict {
    // Request satisfied active rules (or filter is disabled); allow normal routing.
    Pass,
    // Reject the request (typically HTTP 403 Forbidden). Also returned when the global
    // `max_payload_bytes` cap is exceeded or path canonicalization fails on a `Pass` rule.
    BlockForbidden,
    // Rate-throttle the request (caller-enforced, typically HTTP 429).
    ThrottleRate,
    // Drop the underlying connection without a normal response (caller-enforced).
    DropConnection,
}

struct EdgeFilterRule {
    name:              u8[..64]          = [],
    path_prefix:       u8[..64]          = [],
    method:            u8[..16]          = [],
    required_header:   u8[..64]          = [],
    max_payload_bytes: i64               = 0,
    verdict:           EdgeFilterVerdict = EdgeFilterVerdict.Pass,
    enabled:           bool              = true,
}

struct EdgeFilter {
    rules:             EdgeFilterRule[..16] = [],
    total_inspected:   u64                  = 0,
    total_blocked:     u64                  = 0,
    max_payload_bytes: i64                  = 65536,
    enabled:           bool                 = true,
}

fn add_edge_filter_rule(filter: EdgeFilter&, rule: EdgeFilterRule) -> bool {
    guard rule.enabled && rule.path_prefix.len > 0 else { return false; }
    return filter.rules.try_push(rule);
}

fn make_edge_filter_rule(
    name:        const u8[:],
    path_prefix: const u8[:],
    verdict:     EdgeFilterVerdict,
    method:      const u8[:] = "",
) -> EdgeFilterRule {
    var r = EdgeFilterRule { verdict: verdict, .. };
    if !r.name.try_set(name) || !r.path_prefix.try_set(path_prefix) ||
        (method.len > 0 && !r.method.try_set(method)) {
        r = EdgeFilterRule { enabled: false, .. };
    }
    return r;
}

// Defense(edge-prefix-boundary): Strips trailing slash on rule.path_prefix and requires
// end-of-path or '/' boundary after canonicalization; removing lets '/admin' match
// '/administrator'.
fn edge_rule_scope_matches(
    rule:   const EdgeFilterRule&,
    path:   const u8[:],
    method: const u8[:],
) -> bool, bool {
    guard rule.enabled && rule.path_prefix.len > 0 else { return false, true; }
    // Defense(edge-head-matches-get): Applies GET-scoped rules to HEAD because match_route falls
    // back HEAD -> GET (RFC 9110 Section 9.3.2).
    if rule.method.len > 0 && method.len > 0 &&
        !rule.method[..].eq_ascii_fold(method) &&
        !(rule.method[..].eq_ascii_fold("GET") && method.eq_ascii_fold("HEAD")) {
        return false, true;
    }
    var canon_path: u8[..2048] = [];
    guard canonicalize_route_path(path, canon_path) else { return false, false; }
    let raw_pfx = rule.path_prefix[..];
    let pfx = if raw_pfx.len > 1 && raw_pfx[raw_pfx.len - 1] == '/' {
        raw_pfx[..^1]
    } else {
        raw_pfx
    };
    let path_slice = canon_path[..];
    let pfx_len = pfx.len;
    let matched = path_slice.len >= pfx_len && goose_core::starts_with(path_slice, pfx) &&
        (pfx == "/" || path_slice.len == pfx_len || path_slice[pfx_len] == '/');
    return matched, true;
}

fn eval_edge_rule_constraints(
    rule:        const EdgeFilterRule&,
    headers:     const http::HeaderMap&,
    payload_len: i64,
) -> bool {
    let over_size = rule.max_payload_bytes > 0 && payload_len > rule.max_payload_bytes;
    let has_req_hdr = rule.required_header.len > 0;
    let missing_hdr = has_req_hdr &&
        !server_internal::has_non_empty_header_value(headers, rule.required_header[..]);
    if rule.verdict == EdgeFilterVerdict.Pass {
        return !over_size && !missing_hdr;
    }
    if rule.max_payload_bytes <= 0 && !has_req_hdr {
        return true;
    }
    return over_size || missing_hdr;
}

fn edge_rule_matches(
    rule:        const EdgeFilterRule&,
    path:        const u8[:],
    headers:     const http::HeaderMap&,
    method:      const u8[:] = "",
    payload_len: i64         = 0,
) -> bool {
    let scope_ok, path_ok = edge_rule_scope_matches(rule, path, method);
    guard path_ok else { return rule.verdict != EdgeFilterVerdict.Pass; }
    guard scope_ok else { return false; }
    return eval_edge_rule_constraints(rule, headers, payload_len);
}

// Evaluates request method, path, headers, and payload size against active edge filter rules.
// Returns EdgeFilterVerdict::Pass if allowed, or specific verdict on violation.
fn evaluate_edge_filter(
    filter:      EdgeFilter&,
    method:      const u8[:],
    path:        const u8[:],
    headers:     const http::HeaderMap&,
    payload_len: i64 = 0,
) -> EdgeFilterVerdict {
    guard filter.enabled else { return EdgeFilterVerdict.Pass; }
    filter.total_inspected = goose_core::add_sat_u64(filter.total_inspected, 1);
    if filter.max_payload_bytes > 0 && payload_len > filter.max_payload_bytes {
        filter.total_blocked = goose_core::add_sat_u64(filter.total_blocked, 1);
        return EdgeFilterVerdict.BlockForbidden;
    }
    var verdict = EdgeFilterVerdict.Pass;
    for &rule in filter.rules {
        let scope_ok, path_ok = edge_rule_scope_matches(rule, path, method);
        if !path_ok {
            verdict = if rule.verdict == EdgeFilterVerdict.Pass {
                EdgeFilterVerdict.BlockForbidden
            } else {
                rule.verdict
            };
            break;
        }
        if !scope_ok { continue; }
        if eval_edge_rule_constraints(rule, headers, payload_len) {
            verdict = rule.verdict;
            break;
        }
        if rule.verdict == EdgeFilterVerdict.Pass {
            verdict = EdgeFilterVerdict.BlockForbidden;
            break;
        }
    }
    if verdict != EdgeFilterVerdict.Pass {
        filter.total_blocked = goose_core::add_sat_u64(filter.total_blocked, 1);
    }
    return verdict;
}

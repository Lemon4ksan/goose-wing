// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Programmable zero-allocation L7 Edge Filter for Goose-Wing.
// Provides sandboxed L7 request inspection, rule evaluation,
// and path/header filtering without heap allocations.
namespace wing_server;

import std;
import core;
import http.headers;
import .router;
import .internal;

namespace core = wing_core;
namespace http = wing_http;
namespace server_internal = wing_server_internal;

enum EdgeFilterVerdict {
    Pass,
    BlockForbidden,
    ThrottleRate,
    DropConnection,
}

struct EdgeFilterRule {
    name:            u8[..64]          = [],
    path_prefix:     u8[..64]          = [],
    required_header: u8[..64]          = [],
    verdict:         EdgeFilterVerdict = EdgeFilterVerdict.Pass,
    enabled:         bool              = true,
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
) -> EdgeFilterRule {
    var r = EdgeFilterRule { verdict: verdict, .. };
    if !r.name.try_set(name) || !r.path_prefix.try_set(path_prefix) {
        r = EdgeFilterRule { enabled: false, .. };
    }
    return r;
}

fn edge_rule_matches(
    rule:    const EdgeFilterRule&,
    path:    const u8[:],
    headers: const http::HeaderMap&,
) -> bool {
    guard rule.enabled && rule.path_prefix.len > 0 else { return false; }
    var canon_path: u8[..2048] = [];
    guard canonicalize_route_path(path, canon_path) else {
        return rule.verdict != EdgeFilterVerdict.Pass;
    }
    let raw_pfx = rule.path_prefix[..];
    let pfx = if raw_pfx.len > 1 && raw_pfx[raw_pfx.len - 1] == '/' {
        raw_pfx[..^1]
    } else {
        raw_pfx
    };
    let path_slice = canon_path[..];
    let pfx_len = pfx.len;
    guard path_slice.len >= pfx_len && core::starts_with(path_slice, pfx)
        && (pfx == "/" || path_slice.len == pfx_len || path_slice[pfx_len] == '/') else {
        return false;
    }
    return rule.required_header.len == 0
        || !server_internal::has_non_empty_header_value(headers, rule.required_header[..]);
}

// Evaluates request path and headers against active edge filter rules.
// Returns EdgeFilterVerdict::Pass if allowed, or specific verdict on violation.
fn evaluate_edge_filter(
    filter:  EdgeFilter&,
    method:  const u8[:],
    path:    const u8[:],
    headers: const http::HeaderMap&,
) -> EdgeFilterVerdict {
    guard filter.enabled else { return EdgeFilterVerdict.Pass; }
    filter.total_inspected = core::add_sat_u64(filter.total_inspected, 1);
    var verdict = EdgeFilterVerdict.Pass;
    for &rule in filter.rules {
        if edge_rule_matches(rule, path, headers) {
            verdict = rule.verdict;
            break;
        }
    }
    if verdict != EdgeFilterVerdict.Pass {
        filter.total_blocked = core::add_sat_u64(filter.total_blocked, 1);
    }
    return verdict;
}

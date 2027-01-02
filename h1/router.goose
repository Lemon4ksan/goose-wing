// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Compact Zero-Copy HTTP/1.1 Router ===
//
// Module map:
//   raw_path -> canonicalize_path (RFC 3986 Section 5.2.4)
//   Router (RouteEntry[..64]) -> add_route -> match_route -> RouteMatch
//   precedence: static (3) > param (2) > wildcard (1); HEAD -> GET fallback
//
// Usage:
//   var router = wing_h1::Router { .. };
//   let _ = wing_h1::add_route(router, "GET", "/users/:id", 1);
//   var params = wing_h1::RouteParams { .. };
//   var canon: u8[..128] = [];
//   let m = wing_h1::match_route(router, "GET", "/users/42", params, canon);

// Compact (~11 KB) zero-copy HTTP/1.1 router supporting static, parameterized, and wildcard routes.
// Insertion-order independent precedence (static > param > wildcard) with automatic HEAD->GET fallback.
namespace wing_h1;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import .wire;

namespace core = wing_core;

const MAX_H1_ROUTES:       i64 = 64;
const MAX_H1_ROUTE_PARAMS: i64 = 8;
const MAX_H1_METHOD_LEN:   i64 = 16;

const ROUTE_PRIO_WILDCARD: u8 = 1;
const ROUTE_PRIO_PARAM:    u8 = 2;
const ROUTE_PRIO_STATIC:   u8 = 3;

// Zero-copy parameter span referencing offsets inside the canonicalized request path.
struct RouteParamSpan {
    name:      u8[..24] = [],
    val_start: u16      = 0,
    val_end:   u16      = 0,
}

struct RouteParams {
    spans: RouteParamSpan[8] = [RouteParamSpan { .. }; 8],
    len:   i64               = 0,
}

// Looks up a captured route parameter by `name`, returning a zero-copy slice of `path`.
fn param_by_name(params: const RouteParams&, name: const u8[:], path: const u8[:]) -> const u8[:], bool {
    let limit = min(params.len, MAX_H1_ROUTE_PARAMS);
    for i in limit {
        if params.spans[i].name[..] == name {
            let s = params.spans[i].val_start as i64;
            let e = params.spans[i].val_end as i64;
            guard s <= e && e <= path.len else { return "", false; }
            return path[s..e], true;
        }
    }
    return "", false;
}

inline fn push_route_param(params: RouteParams&, name: const u8[:], val_start: i64, val_end: i64) -> bool {
    let idx = params.len;
    guard idx >= 0 && idx < MAX_H1_ROUTE_PARAMS && idx < params.spans.len else { return false; }
    guard val_start >= 0 && val_end >= val_start && val_end <= 65535 else { return false; }
    let sp .= params.spans[idx];
    guard buf_set(sp.name, name) else { return false; }
    sp.val_start = val_start as u16;
    sp.val_end = val_end as u16;
    params.len = goose_core::add_sat_i64(idx, 1);
    return true;
}

struct RouteEntry {
    method:     u8[..16]  = [],
    pattern:    u8[..128] = [],
    handler_id: i32       = -1,
    stage_mask: u64       = 0,
    priority:   u8        = ROUTE_PRIO_STATIC,
}

// ~11 KB fixed-capacity HTTP/1.1 routing table (vs ~410 KB for server::RadixRouter).
struct Router {
    routes: RouteEntry[..64] = [],
}

// Result returned by match_route after canonicalizing raw_path and ranking all RouteEntry candidates.
// Exact method matches beat HEAD->GET fallback; within the same match kind, static > param > wildcard.
enum RouteMatch {
    // A route matched method (or GET for HEAD) and path. Dispatch using handler_id and stage_mask.
    Found {
        handler_id: i32,
        stage_mask: u64,
    },
    // No registered route pattern matched the canonicalized path (or canonicalize_path failed).
    NotFound,
    // At least one route matched the path, but none matched the method (or GET for HEAD).
    // allow holds the comma-separated matching methods (truncated if it exceeds 64 bytes).
    MethodNotAllowed {
        allow: u8[..64],
    },
}

// Applies one normalized path segment (skip `.`, pop on `..`, or append `/seg`) into `out`.
inline fn apply_canonical_segment<B>(seg: const u8[:], out: B&) -> bool {
    if seg == "." || goose_core::eq_ascii_fold(seg, "%2e") {
        return true;
    }
    if seg == ".." ||
       goose_core::eq_ascii_fold(seg, "%2e%2e") ||
       goose_core::eq_ascii_fold(seg, ".%2e") ||
       goose_core::eq_ascii_fold(seg, "%2e.") {
        pop_last_path_segment(out);
        return true;
    }
    return buf_push(out, '/') && buf_append(out, seg);
}

// Resolves `.` and `..` dot-segments, collapses duplicate slashes, and strips query/fragment (RFC 3986 Section 5.2.4).
// Always produces a path starting with `/`. Rolls back `out` on capacity overflow.
//
// Example:
//   raw_path = "/api/v1/../users//42?active=1", out = []
//   returns: true, out = "/api/users/42"
fn canonicalize_path<B>(raw_path: const u8[:], out: B&) -> bool {
    var committed = false;
    defer if !committed { out.clear(); };
    out.clear();
    guard raw_path.len > 0 else {
        guard buf_push(out, '/') else { return false; }
        committed = true;
        return true;
    }

    let no_frag, _, _ = goose_core::split_once_byte(raw_path, '#');
    let path_only, _, _ = goose_core::split_once_byte(no_frag, '?');
    var idx: i64 = 0;
    for _ in path_only.len {
        guard idx >= 0 && idx < path_only.len else { break; }
        let seg_start, seg_end = next_path_segment_bounds(path_only, idx);
        if seg_end > seg_start && seg_start >= 0 && seg_end <= path_only.len {
            guard apply_canonical_segment(path_only[seg_start..seg_end], out) else { return false; }
        }
    }
    if out.len == 0 {
        guard buf_push(out, '/') else { return false; }
    }
    committed = true;
    return true;
}

inline fn pop_last_path_segment<B>(out: B&) {
    guard out.len > 0 else { return; }
    var pos = out.len - 1;
    for _ in out.len {
        guard pos > 0 && pos < out.len && out[pos] != '/' else { break; }
        pos -= 1;
    }
    out.resize(pos);
}

// Classifies a route pattern segment: returns `(param_name, is_param, is_wildcard)`.
fn inspect_pattern_segment(seg: const u8[:]) -> const u8[:], bool, bool {
    guard seg.len >= 2 else { return "", false, false; }
    if seg[0] == ':' {
        return seg[1..], true, false;
    }
    if seg[0] == '*' {
        return seg[1..], false, true;
    }
    if seg.len >= 3 {
        let last = seg.len - 1;
        if seg[0] == '{' && seg[last] == '}' {
            if seg.len >= 4 && seg[1] == '*' {
                return seg[2..last], false, true;
            }
            return seg[1..last], true, false;
        }
    }
    return "", false, false;
}

// Computes precedence tier (`ROUTE_PRIO_STATIC`, `ROUTE_PRIO_PARAM`, or `ROUTE_PRIO_WILDCARD`) for `pattern`.
fn classify_route_priority(pattern: const u8[:]) -> u8 {
    var prio: u8 = ROUTE_PRIO_STATIC;
    var rem = if pattern.len > 0 && pattern[0] == '/' { pattern[1..] } else { pattern };
    while rem.len > 0 {
        let seg, tail, has_slash = goose_core::split_once_byte(rem, '/');
        let _, is_param, is_wild = inspect_pattern_segment(seg);
        if is_wild { return ROUTE_PRIO_WILDCARD; }
        if is_param { prio = ROUTE_PRIO_PARAM; }
        if !has_slash { break; }
        rem = tail;
    }
    return prio;
}

// Rejects catch-all wildcard segments that are followed by additional pattern segments.
inline fn is_valid_route_pattern(pattern: const u8[:]) -> bool {
    var pos: i64 = 0;
    for _ in pattern.len {
        guard pos >= 0 && pos < pattern.len else { break; }
        let ps, pe = next_path_segment_bounds(pattern, pos);
        guard ps >= 0 && ps <= pe && pe <= pattern.len else { return false; }
        let _, _, is_wild = inspect_pattern_segment(pattern[ps..pe]);
        if is_wild && pos < pattern.len {
            return false;
        }
    }
    return true;
}

inline fn canonicalize_route_pattern(pattern: const u8[:], out: u8[..128]&) -> bool {
    return canonicalize_path(pattern, out) && is_valid_route_pattern(out[..]);
}

// Registers a route pattern (`method`, `pattern`, `handler_id`, optional per-route `stage_mask`).
fn add_route(
    router:     Router&,
    method:     const u8[:],
    pattern:    const u8[:],
    handler_id: i32,
    stage_mask: u64 = 0,
) -> bool {
    guard is_valid_token(method) && method.len <= MAX_H1_METHOD_LEN && pattern.len > 0 && pattern[0] == '/' else {
        return false;
    }
    guard router.routes.len < MAX_H1_ROUTES else { return false; }
    var canon: u8[..128] = [];
    guard canonicalize_route_pattern(pattern, canon) else { return false; }
    var entry = RouteEntry {
        handler_id: handler_id,
        stage_mask: stage_mask,
        priority:   classify_route_priority(canon[..]),
        ..
    };
    guard buf_set(entry.method, method) && buf_set(entry.pattern, canon[..]) else { return false; }
    router.routes.push(entry);
    return true;
}

// Advances one slash-delimited segment starting at `pos` inside `s`, returning `(seg_start, seg_end)`.
//
// Example:
//   s = "/users/42", pos = 0
//   returns: 1, 6 (segment "users"), pos = 6
fn next_path_segment_bounds(s: const u8[:], pos: i64&) -> i64, i64 {
    var cur = pos;
    guard cur >= 0 && cur <= s.len else { return s.len, s.len; }
    if cur < s.len && s[cur] == '/' {
        cur += 1;
    }
    let start = cur;
    guard start >= 0 && start <= s.len else { return s.len, s.len; }
    let rel = goose_core::index_of_byte(s[start..], '/');
    if rel >= 0 {
        let slash_i = start + rel;
        guard slash_i >= start && slash_i <= s.len else { return start, s.len; }
        pos = slash_i;
        return start, slash_i;
    }
    pos = s.len;
    return start, s.len;
}

inline fn match_wildcard_tail(path: const u8[:], r_cur: i64, pname: const u8[:], params: RouteParams&) -> bool {
    let tail_start = if r_cur >= 0 && r_cur < path.len && path[r_cur] == '/' {
        goose_core::add_sat_i64(r_cur, 1)
    } else {
        r_cur
    };
    return push_route_param(params, pname, tail_start, path.len);
}

// Matches a canonicalized `path` against `pattern`, recording zero-copy param offsets into `params`.
fn match_pattern_segments(pattern: const u8[:], path: const u8[:], params: RouteParams&) -> bool {
    params.len = 0;
    if pattern == "/" {
        return path == "/";
    }
    var p_cur: i64 = 0;
    var r_cur: i64 = 0;
    for _ in pattern.len {
        guard p_cur >= 0 && p_cur < pattern.len else { break; }
        let ps, pe = next_path_segment_bounds(pattern, p_cur);
        guard ps >= 0 && ps <= pe && pe <= pattern.len else { return false; }
        let p_seg = pattern[ps..pe];
        let pname, is_param, is_wild = inspect_pattern_segment(p_seg);
        if is_wild {
            return match_wildcard_tail(path, r_cur, pname, params);
        }
        guard r_cur >= 0 && r_cur < path.len else { return false; }
        let rs, re = next_path_segment_bounds(path, r_cur);
        guard rs >= 0 && rs <= re && re <= path.len else { return false; }
        if is_param {
            guard re > rs && push_route_param(params, pname, rs, re) else { return false; }
            continue;
        }
        guard path[rs..re] == p_seg else { return false; }
    }
    return r_cur >= path.len;
}

inline fn append_allow_method(allow: u8[..64]&, method: const u8[:]) {
    guard !header_value_has_token(allow[..], method) else { return; }
    if allow.len > 0 {
        let _ = buf_append(allow, ", ");
    }
    let _ = buf_append(allow, method);
}

// Ranks route candidates so exact methods beat HEAD->GET fallback and static > param > wildcard.
inline fn is_better_route_candidate(
    best_idx:  i64,
    best_prio: u8,
    best_head: bool,
    prio:      u8,
    exact_m:   bool,
) -> bool {
    if best_idx < 0 { return true; }
    if exact_m && best_head { return true; }
    return exact_m == !best_head && prio > best_prio;
}

// Matches `method` and `raw_path` against `router` with insertion-order independent precedence.
// Writes the canonicalized path into `out_canon` and zero-copy parameter spans into `params`.
fn match_route<B>(
    router:    const Router&,
    method:    const u8[:],
    raw_path:  const u8[:],
    params:    RouteParams&,
    out_canon: B&,
) -> RouteMatch {
    params.len = 0;
    guard canonicalize_path(raw_path, out_canon) else { return RouteMatch.NotFound; }
    let canon = out_canon[..];
    var best_idx:        i64 = -1;
    var best_handler_id: i32 = -1;
    var best_stage_mask = 0 as u64;
    var best_prio: u8       = 0;
    var best_head: bool     = false;
    var allow:     u8[..64] = [];
    var tmp = RouteParams { .. };

    var i: i64 = 0;
    for &rt in router.routes {
        if !match_pattern_segments(rt.pattern[..], canon, tmp) {
            i += 1;
            continue;
        }
        let r_meth = rt.method[..];
        append_allow_method(allow, r_meth);
        let exact_m = r_meth == method;
        let head_fb = !exact_m && method == "HEAD" && r_meth == "GET";
        if !exact_m && !head_fb {
            i += 1;
            continue;
        }
        let prio = rt.priority;
        if is_better_route_candidate(best_idx, best_prio, best_head, prio, exact_m) {
            best_idx = i;
            best_handler_id = rt.handler_id;
            best_stage_mask = rt.stage_mask;
            best_prio = prio;
            best_head = head_fb;
            params = tmp;
        }
        i += 1;
    }

    if best_idx >= 0 {
        return RouteMatch.Found {
            handler_id: best_handler_id,
            stage_mask: best_stage_mask,
        };
    }
    if allow.len > 0 {
        return RouteMatch.MethodNotAllowed { allow: allow };
    }
    return RouteMatch.NotFound;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compressed radix trie router with parameter extraction and path canonicalization.
// ============================================================================
// Method-Segregated Radix Router & L0 Table (server/router.goose)
// ----------------------------------------------------------------------------
//   add_route / add_static_route / RouteGroup -> L0RegisterTable + RadixTree
//     -> canonicalize_route_path -> match_route -> Found | NotFound | 405
//
// Usage:
//   var r = server::new_radix_router();
//   let _ = server::add_route(r, "GET", "/users/:id", 10);
//   let m = server::match_route(r, "GET", "/users/42", params);
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import http.bind;
import wire.pipeline;
import .router_internal;
import .router_l0_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

// Ingress Stages (Bits 0..31): Inbound filters executed prior to route handler
const STAGE_INGRESS_SLOWLORIS: u64 = (1 as u64) << 0; // RFC 9112 Connection liveliness timeout

const STAGE_INGRESS_EXPECT_100: u64 = (1 as u64) << 1; // RFC 9110 Section 10.1.1: Expect validation

const STAGE_INGRESS_IP_RATELIMIT: u64 = (1 as u64) << 2; // Global GCRA IP rate limiter

const STAGE_INGRESS_CORS_PREFLIGHT: u64 = (1 as u64) << 3; // W3C CORS preflight and header application

const STAGE_INGRESS_FETCH_CSRF: u64 = (1 as u64) << 4; // W3C Sec-Fetch-* isolation check

const STAGE_INGRESS_AUTH_COOKIE: u64 = (1 as u64) << 5; // PrivateJar cookie decryption

const STAGE_INGRESS_AUTH_JWT: u64 = (1 as u64) << 6; // RFC 7519 / RFC 9449 DPoP JWT validation

const STAGE_INGRESS_ROUTE_RATELIMIT: u64 = (1 as u64) << 7; // Per-route GCRA quota check

// Egress Stages (Bits 32..63): Outbound response transformations
const STAGE_EGRESS_COMPRESS_BROTLI: u64 = (1 as u64) << 32; // RFC 7932 Brotli body compression

const STAGE_EGRESS_COMPRESS_ZSTD: u64 = (1 as u64) << 33; // RFC 8878 Zstandard body compression

const STAGE_EGRESS_COMPRESS_GZIP: u64 = (1 as u64) << 34; // RFC 1952 Gzip body compression

const STAGE_EGRESS_ETAG: u64 = (1 as u64) << 35; // RFC 9110 Section 8.8.3: Entity Tag calculation

const STAGE_EGRESS_SECURITY_HEADERS: u64 = (1 as u64) << 36; // HSTS, CSP, X-Content-Type-Options

const STAGE_EGRESS_METRICS: u64 = (1 as u64) << 37; // Microsecond latency and status recording

const STAGE_EGRESS_ACCESS_LOG: u64 = (1 as u64) << 38; // Zero-allocation access log sink

const STAGE_INGRESS_ALL: u64 = 0x00000000FFFFFFFF;

const STAGE_EGRESS_ALL: u64 = 0xFFFFFFFF00000000;

const DEFAULT_ROUTE_PSO_MASK: u64 =
    STAGE_INGRESS_SLOWLORIS |
    STAGE_INGRESS_EXPECT_100 |
    STAGE_INGRESS_IP_RATELIMIT |
    STAGE_INGRESS_CORS_PREFLIGHT |
    STAGE_INGRESS_FETCH_CSRF |
    STAGE_INGRESS_AUTH_COOKIE;

// Flat Register Routing Table (16-slot Structure of Arrays).
// First 592 bytes match C wing_l0_table_t (w0.._pad2).
// Hardware registers: w0 (first 8 bytes) and w1 (next 8 bytes) of ASCII path.
struct L0RegisterTable {
    w0:           u64[16] = [0; 16],
    w1:           u64[16] = [0; 16],
    len:          u16[16] = [0; 16],
    method_id:    u8[16]  = [0; 16],
    _pad1:        u8[16]  = [0; 16],
    handler_id:   i32[16] = [-1; 16],
    entries_mask: u32[16] = [0; 16],
    pso_mask:     u64[16] = [0; 16],
    active_mask:  u16     = 0,
    count:        u16     = 0,
    _pad2:        u8[12]  = [0; 12],
    ingress_mask: u64[16] = [wire::STAGE_SRV_IN_DEFAULT_MASK; 16],
    egress_mask:  u64[16] = [wire::STAGE_SRV_OUT_DEFAULT_MASK; 16],
}

struct RadixTree {
    nodes:    server_internal::RadixNode[..128] = [],
    root_idx: i32                               = -1,
}

fn new_radix_tree() -> RadixTree {
    var tree = RadixTree { root_idx: 0, .. };
    tree.nodes.push(server_internal::RadixNode { node_type: server_internal::NodeType.Root, .. });
    return tree;
}

// insert_route inserts a route path into the RadixTree with automatic common-prefix compression.
//
// Supports:
// - Static routes: "/api/v1/users"
// - Named parameters: "/users/{id}" and suffix patterns "/files/{name}.png"
// - Greedy catch-alls: "/static/{*filepath}"
//
// Invariant: Insertion order does not alter matching precedence; static routes always precede dynamic parameters.
// Defense(route-brace-validation): Rejects unclosed, stray, nested braces and '/' inside param
// names via has_valid_route_braces; removing silently registers malformed static literals.
fn insert_route(
    tree:         RadixTree&,
    path:         const u8[:],
    handler_id:   i32,
    entries_mask: u32 = 0,
    pso_mask:     u64 = 0,
    ingress_mask: u64 = wire::STAGE_SRV_IN_DEFAULT_MASK,
    egress_mask:  u64 = wire::STAGE_SRV_OUT_DEFAULT_MASK,
) -> bool {
    guard handler_id >= 0 && path.len > 0 && path[0] == '/' && tree.root_idx >= 0
        && server_internal::has_valid_route_braces(path) else { return false; }
    let ep = server_internal::RouteEndpoint {
        handler_id:   handler_id, entries_mask: entries_mask, pso_mask: pso_mask,
        ingress_mask: ingress_mask, egress_mask: egress_mask,
    };
    var cur_idx = tree.root_idx;
    var rem = path;

    while rem.len > 0 {
        guard cur_idx >= 0 && cur_idx < tree.nodes.len else { return false; }
        tree.nodes[cur_idx].priority += 1;
        let pm = server_internal::find_param_delimiter(rem);
        if pm.start < 0 {
            guard server_internal::traverse_or_insert_static(tree, cur_idx, rem) else { return false; }
            return server_internal::set_endpoint_handler(tree, cur_idx, ep);
        }
        let ds = server_internal::split_dynamic_route_segment(rem, pm);
        guard ds.ok && server_internal::traverse_or_insert_static(tree, cur_idx, ds.static_pfx) else {
            return false;
        }
        let step = server_internal::insert_route_dynamic_step(tree, cur_idx, ds, ep);
        if step != server_internal::RouteInsertStep.Advance {
            return step == server_internal::RouteInsertStep.DoneOk;
        }
        rem = ds.suffix;
    }
    return true;
}

// Resolves dot-segments (. and ..), collapses duplicate slashes, and strips query strings and fragments.
// Output always begins with '/' and clamps at root boundary (RFC 3986 Section 5.2.4).
//
// Example:
//   raw_path = "/api/v1/../users//42?active=1"
//   returns: ok = true, out = "/api/users/42"
fn canonicalize_route_path<B>(raw_path: const u8[:], out: B&) -> bool {
    guard out.cap >= 1 else { return false; }
    guard raw_path.len > 0 else {
        return out.try_set("/");
    }
    out.clear();

    let s, ok_comp = server_internal::extract_valid_route_path_component(raw_path);
    guard ok_comp else { return false; }

    var rem = s.trim_start_byte('/');
    while rem.len > 0 {
        let seg, tail, has_slash = rem.split_once_byte('/');
        rem = if has_slash { tail.trim_start_byte('/') } else { "" };

        if seg == "." || seg.eq_ascii_fold("%2e") {
            continue;
        }
        if server_internal::is_dot_dot_segment(seg) {
            out.resize(max(out[..].last_index_of_byte('/'), 0));
            continue;
        }
        guard out.try_push('/') && out.try_append(seg) else {
            out.clear();
            return false;
        }
    }

    if out.len == 0 {
        return out.try_push('/');
    }
    return true;
}

// RouteMatchResult is the tagged lookup result returned by `RadixTree` and
// `PackedRoute` matchers.
enum RouteMatchResult {
    // Path matched a registered route; carries handler ID and stage masks.
    // `match_route` checks the method (falling back from HEAD to GET when no HEAD route is
    // registered); `match_packed_route` takes no method and matches path only.
    Found {
        handler_id:   i32,
        entries_mask: u32,
        pso_mask:     u64,
        ingress_mask: u64,
        egress_mask:  u64,
    },
    // No route matched the canonicalized path.
    NotFound,
    // Path matched one or more routes under other methods; emit HTTP 405 with `Allow`.
    MethodNotAllowed { allow_header: u8[..64] },
    // `OPTIONS *` matched global registered methods; emit HTTP 200/204 with `Allow`.
    OptionsStar { allow_header: u8[..64] },
}

fn is_match_found(res: const RouteMatchResult&) -> bool {
    return match res {
        Found _ => true,
        _ => false,
    };
}

inline fn match_path_resolved(
    tree:     const RadixTree&,
    eff_path: const u8[:],
    params:   http::ZeroAllocParams&,
) -> RouteMatchResult {
    guard tree.root_idx >= 0 && eff_path.len > 0 else { return RouteMatchResult.NotFound; }
    params.clear();

    var st = server_internal::RouteMatchState { cur_idx: tree.root_idx, .. };

    while st.cur_idx >= 0 {
        var res = RouteMatchResult.NotFound;
        let step = server_internal::step_route_node(tree, eff_path, st, params, res);
        if step == server_internal::RouteStep.Matched { return res; }
        if step == server_internal::RouteStep.Advanced { continue; }
        let status = server_internal::pop_route_backtrack(tree, eff_path, st, params, res);
        if status == server_internal::BacktrackStatus.Exhausted { break; }
        if status == server_internal::BacktrackStatus.CatchAllMatched { return res; }
        st.skip_pfx = true;
    }

    return RouteMatchResult.NotFound;
}

// Matches path against the RadixTree, recording parameter spans into params and writing `out_canon_path`.
fn match_path<B>(
    tree:           const RadixTree&,
    path:           const u8[:],
    params:         http::ZeroAllocParams&,
    out_canon_path: B&,
) -> RouteMatchResult {
    let eff_path, ok_path = server_internal::resolve_effective_route_path(path, out_canon_path);
    guard ok_path else { return RouteMatchResult.NotFound; }
    return match_path_resolved(tree, eff_path, params);
}

inline fn collect_raw_non_dot_segments(
    clean_raw: const u8[:],
    seg_offs:  u16[..64]&,
    seg_lens:  u16[..64]&,
) -> bool {
    let raw_n = clean_raw.len;
    var cur: i64 = 0;
    while cur < raw_n {
        while cur < raw_n && clean_raw[cur] == '/' { cur += 1; }
        guard cur < raw_n else { break; }
        let seg_start = cur;
        while cur < raw_n && clean_raw[cur] != '/' { cur += 1; }
        let seg = clean_raw[seg_start..cur];
        if seg == "." || seg.eq_ascii_fold("%2e") { continue; }
        if server_internal::is_dot_dot_segment(seg) {
            if seg_offs.len > 0 {
                let _ = seg_offs.pop();
                let _ = seg_lens.pop();
            }
            continue;
        }
        // Defense(router-u16-bounds): Prevents silent u16 truncation on >65,535-byte collapsing paths.
        guard seg_start >= 0 && seg_start <= 65535 && seg.len <= 65535 else { return false; }
        guard seg_offs.try_push(seg_start as u16) && seg_lens.try_push(seg.len as u16) else { return false; }
    }
    return seg_offs.len > 0;
}

inline fn collect_canon_seg_bounds(
    canon_path: const u8[:],
    c_starts:   u16[..64]&,
    c_ends:     u16[..64]&,
) -> bool {
    let canon_n = canon_path.len;
    var c_pos: i64 = 0;
    while c_pos < canon_n {
        while c_pos < canon_n && canon_path[c_pos] == '/' { c_pos += 1; }
        guard c_pos < canon_n else { break; }
        let cs = c_pos;
        while c_pos < canon_n && canon_path[c_pos] != '/' { c_pos += 1; }
        guard cs >= 0 && cs <= 65535 && c_pos <= 65535 else { return false; }
        guard c_starts.try_push(cs as u16) && c_ends.try_push(c_pos as u16) else { return false; }
    }
    return true;
}

fn remap_canon_param_spans(
    canon_path: const u8[:],
    raw_path:   const u8[:],
    params:     http::ZeroAllocParams&,
) {
    guard params.len > 0 && canon_path.len > 0 && canon_path != raw_path else { return; }
    let clean_raw_full = server_internal::strip_query_and_fragment(raw_path);
    // Defense(router-abs-uri-remap): Strips scheme+authority before segment matching while preserving raw_path offsets.
    let no_auth = server_internal::strip_scheme_and_authority(clean_raw_full);
    let auth_off = clean_raw_full.len - no_auth.len;
    let clean_raw = no_auth;
    if auth_off == 0 && canon_path.len <= clean_raw.len && clean_raw[..canon_path.len] == canon_path {
        return;
    }
    var seg_raw_offs: u16[..64] = [];
    var seg_raw_lens: u16[..64] = [];
    var c_starts:     u16[..64] = [];
    var c_ends:       u16[..64] = [];
    guard collect_raw_non_dot_segments(clean_raw, seg_raw_offs, seg_raw_lens) &&
        collect_canon_seg_bounds(canon_path, c_starts, c_ends) &&
        c_starts.len == seg_raw_offs.len && c_ends.len == c_starts.len else {
        params.clear();
        return;
    }
    for idx in min(params.len, params.spans.len) {
        let sp .= params.spans[idx];
        let s = sp.val_start as i64;
        let e = sp.val_end as i64;
        var mapped_s: i64 = -1;
        var mapped_e: i64 = -1;
        let n_segs = min(c_starts.len, min(c_ends.len, seg_raw_offs.len));
        for si in n_segs {
            guard si < c_starts.len && si < c_ends.len && si < seg_raw_offs.len else { break; }
            let cs = c_starts[si] as i64;
            let ce = c_ends[si] as i64;
            let rs = auth_off + seg_raw_offs[si];
            if mapped_s < 0 && s >= cs && s <= ce { mapped_s = rs + (s - cs); }
            if e >= cs && e <= ce { mapped_e = rs + (e - cs); }
        }
        guard mapped_s >= 0 && mapped_e >= mapped_s && mapped_e <= raw_path.len &&
            mapped_s <= 65535 && mapped_e <= 65535 else {
            params.clear();
            return;
        }
        sp.val_start = mapped_s as u16;
        sp.val_end = mapped_e as u16;
    }
}

// Matches path against the RadixTree without copying already-canonical paths.
//
// Example:
//   path = "/users/42" -> returns Found with param "id"="42" without copying `path` into stack scratch
fn match_path(
    tree:   const RadixTree&,
    path:   const u8[:],
    params: http::ZeroAllocParams&,
) -> RouteMatchResult {
    var canon_path: u8[..2048] = [];
    let eff_path, ok_path = server_internal::resolve_effective_route_path_borrow(path, canon_path);
    guard ok_path else { return RouteMatchResult.NotFound; }
    let res = match_path_resolved(tree, eff_path, params);
    if canon_path.len > 0 && canon_path[..] != path {
        remap_canon_param_spans(canon_path[..], path, params);
    }
    return res;
}

// Method-segregated radix routing table supporting static, parameterized, and wildcard routes.
struct MethodTree {
    method: u8[..8]   = "GET",
    tree:   RadixTree = RadixTree { .. },
}

struct StaticRoutePayload {
    handler_id:    i32       = 0,
    content_type:  u8[..64]  = [],
    body:          u8[..512] = [],
    payload_keep:  u8[..640] = [],
    payload_close: u8[..640] = [],
}

const DEFAULT_PLAINTEXT_PAYLOAD: const u8[:] = "Hello, World!";

const DEFAULT_JSON_PAYLOAD: const u8[:] = "{\"message\":\"Hello, World!\"}";

const DEFAULT_METRICS_PAYLOAD: const u8[:] =
    "{\"engine\":\"goose-wing\",\"memory_allocations\":0,\"heap_bytes\":0,\"architecture\":\"zero_alloc_stack\"}";

struct RadixRouter {
    trees:           MethodTree[..9]          = [],
    l0_table:        L0RegisterTable          = L0RegisterTable { .. },
    static_payloads: StaticRoutePayload[..32] = [],
}

// Populates standard built-in static payload slots (handler IDs 1001..1003) for
// health/plaintext checks, JSON probes, and zero-allocation engine telemetry metrics.
fn init_default_static_payloads(r: RadixRouter&) {
    let _ = set_static_route_payload(r, 1001, "text/plain", DEFAULT_PLAINTEXT_PAYLOAD);
    let _ = set_static_route_payload(r, 1002, "application/json", DEFAULT_JSON_PAYLOAD);
    let _ = set_static_route_payload(r, 1003, "application/json", DEFAULT_METRICS_PAYLOAD);
}

fn init_radix_router_inplace(r: RadixRouter&) {
    r.trees.clear();
    // RFC 9110 Section 9.3 & RFC 10008 Section 2 standard HTTP methods + slot 8 custom extension bucket
    let methods: const u8[:][9] = ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "QUERY", "*"];
    for m in methods {
        var mt = MethodTree { method: [], tree: new_radix_tree() };
        mt.method.append(m);
        r.trees.push(mt);
    }
    init_default_static_payloads(r);
}

fn new_radix_router() -> RadixRouter {
    var r = RadixRouter { .. };
    init_radix_router_inplace(r);
    return r;
}

// Registers a route pattern for an HTTP method in the router.
// Supports static routes ("/users"), parameters ("/:id" or "/{id}"), and wildcards ("/*path").
// Route paths are canonicalized consistently with request matching (RFC 3986 §5.2.4).
fn add_route(
    router:       RadixRouter&,
    method:       const u8[:],
    path:         const u8[:],
    handler_id:   i32,
    entries_mask: u32 = 0,
    pso_mask:     u64 = DEFAULT_ROUTE_PSO_MASK,
) -> bool {
    return server_internal::add_route_masks(
        router, method, path, handler_id, entries_mask, pso_mask,
        server_internal::pso_mask_to_srv_ingress(pso_mask),
        server_internal::pso_mask_to_srv_egress(pso_mask),
    );
}

// Registers a route pattern with an explicit Pre-Baked Pipeline State Object (PSO) mask.
fn add_route_pso(
    router:     RadixRouter&,
    method:     const u8[:],
    path:       const u8[:],
    handler_id: i32,
    pso_mask:   u64,
) -> bool {
    return add_route(router, method, path, handler_id, 0, pso_mask);
}

// Registers a route pattern with explicit Server Ingress and Egress 64-bit stage masks.
fn add_route_pso(
    router:       RadixRouter&,
    method:       const u8[:],
    path:         const u8[:],
    handler_id:   i32,
    ingress_mask: u64,
    egress_mask:  u64,
) -> bool {
    return server_internal::add_route_masks(
        router, method, path, handler_id, 0,
        server_internal::srv_masks_to_pso_mask(ingress_mask, egress_mask),
        ingress_mask, egress_mask,
    );
}

// Attaches or updates a static payload for a given `handler_id` in `router.static_payloads`.
fn set_static_route_payload(
    router:       RadixRouter&,
    handler_id:   i32,
    content_type: const u8[:],
    body:         const u8[:],
) -> bool {
    let idx = server_internal::find_static_payload_index(router, handler_id);
    if idx >= 0 && idx < router.static_payloads.len {
        let sp .= router.static_payloads[idx];
        guard sp.content_type.try_set(content_type) && sp.body.try_set(body) else { return false; }
        server_internal::build_static_route_payload_frames(sp, content_type, body);
        return true;
    }
    var sp = StaticRoutePayload { handler_id: handler_id, .. };
    guard sp.content_type.try_set(content_type) && sp.body.try_set(body) else { return false; }
    server_internal::build_static_route_payload_frames(sp, content_type, body);
    return router.static_payloads.try_push(sp);
}

// Defense(static-route-txn): Prechecks payload sizes and static_payloads capacity before
// add_route; removing leaves dangling route entries.
fn add_static_route(
    router:       RadixRouter&,
    method:       const u8[:],
    path:         const u8[:],
    content_type: const u8[:],
    body:         const u8[:],
    handler_id:   i32 = 0,
) -> bool {
    guard content_type.len <= 64 && body.len <= 512 else { return false; }
    // Defense(static-route-id-alloc): Finds first free ID in 2048..2079 instead of indexing by len
    // so explicit IDs are never overwritten.
    var eff_id = handler_id;
    if eff_id == 0 {
        eff_id = -1;
        for off in 32 {
            let cand = 2048 | (off as i32);
            if server_internal::find_static_payload_index(router, cand) < 0 {
                eff_id = cand;
                break;
            }
        }
    }
    guard eff_id >= 0 else { return false; }
    guard server_internal::find_static_payload_index(router, eff_id) >= 0
        || router.static_payloads.len < router.static_payloads.cap else { return false; }
    guard add_route(router, method, path, eff_id, 0, DEFAULT_ROUTE_PSO_MASK) else { return false; }
    return set_static_route_payload(router, eff_id, content_type, body);
}

// Matches a request method and path against registered routes.
// Automatically canonicalizes path before matching.
// Automatic HEAD routing: if a route matches GET, HEAD requests route to GET handler (RFC 9110 §9.3.2).
// Returns RouteMatchResult: Found with handler_id, NotFound, or MethodNotAllowed with Allow header.
fn match_route<B>(
    router:         const RadixRouter&,
    method:         const u8[:],
    path:           const u8[:],
    params:         http::ZeroAllocParams&,
    out_canon_path: B&,
) -> RouteMatchResult {
    guard router.trees.len > 0 else { return RouteMatchResult.NotFound; }
    let clean_path = server_internal::strip_query_and_fragment(path);
    let target_tree_idx = server_internal::find_router_method_tree_index(router, method);
    if method == "OPTIONS" && clean_path == "*" {
        var allow_buf: u8[..64] = [];
        if !server_internal::build_allow_header(router, target_tree_idx, method, "*", allow_buf) {
            let _ = allow_buf.try_set("OPTIONS");
        }
        return RouteMatchResult.OptionsStar { allow_header: allow_buf };
    }

    if target_tree_idx >= 0 && clean_path != "*" {
        let res = if target_tree_idx == 8 {
            server_internal::match_custom_method_tree(router, method, clean_path, params, out_canon_path)
        } else {
            server_internal::match_tree_with_l0(router, target_tree_idx, clean_path, params, out_canon_path)
        };
        if is_match_found(res) { return res; }
    }

    // Automatic HEAD routing: if method is HEAD and no explicit HEAD route matched,
    // route to GET handler if a GET route matches (RFC 9110 §9.3.2).
    if method == "HEAD" && clean_path != "*" && router.trees.len > 0 {
        let mt0 .= router.trees[0];
        if mt0.method[..] == "GET" {
            let res_get = server_internal::match_tree_with_l0(router, 0, clean_path, params, out_canon_path);
            if is_match_found(res_get) { return res_get; }
        }
    }

    return server_internal::resolve_method_not_allowed_or_not_found(router, target_tree_idx, method, clean_path);
}

fn match_route(
    router: const RadixRouter&,
    method: const u8[:],
    path:   const u8[:],
    params: http::ZeroAllocParams&,
) -> RouteMatchResult {
    var canon_path: u8[..2048] = [];
    let res = match_route(router, method, path, params, canon_path);
    if canon_path.len > 0 && canon_path[..] != path {
        remap_canon_param_spans(canon_path[..], path, params);
    }
    return res;
}

// Matches an already-canonicalized path against `router` without allocating a 2 KiB stack scratch buffer.
fn match_route_canonical(
    router:     const RadixRouter&,
    method:     const u8[:],
    canon_path: const u8[:],
    params:     http::ZeroAllocParams&,
) -> RouteMatchResult {
    guard router.trees.len > 0 else { return RouteMatchResult.NotFound; }
    let clean_path = server_internal::strip_query_and_fragment(canon_path);
    let target_tree_idx = server_internal::find_router_method_tree_index(router, method);
    if method == "OPTIONS" && clean_path == "*" {
        var allow_buf: u8[..64] = [];
        if !server_internal::build_allow_header(router, target_tree_idx, method, "*", allow_buf) {
            let _ = allow_buf.try_set("OPTIONS");
        }
        return RouteMatchResult.OptionsStar { allow_header: allow_buf };
    }
    if target_tree_idx >= 0 && clean_path != "*" && target_tree_idx < router.trees.len {
        let res = if target_tree_idx == 8 {
            server_internal::match_custom_method_canonical(router, method, clean_path, params)
        } else {
            match_path_resolved(router.trees[target_tree_idx].tree, clean_path, params)
        };
        if is_match_found(res) { return res; }
    }
    if method == "HEAD" && clean_path != "*" && router.trees.len > 0 {
        let mt0 .= router.trees[0];
        if mt0.method[..] == "GET" {
            let res_get = match_path_resolved(mt0.tree, clean_path, params);
            if is_match_found(res_get) { return res_get; }
        }
    }
    return server_internal::resolve_method_not_allowed_or_not_found(router, target_tree_idx, method, clean_path);
}

const ROUTE_ENTRY_CONN: u32 = 1 << 0;

const ROUTE_ENTRY_PARAMS: u32 = 1 << 1;

const ROUTE_ENTRY_COOKIES: u32 = 1 << 2;

const ROUTE_ENTRY_SECURITY: u32 = 1 << 3;

struct InferredRouteMasks {
    entries_mask: u32 = 0,
    pso_mask:     u64 = 0,
    ingress_mask: u64 = 0,
    egress_mask:  u64 = 0,
}

// Inspects fields of a user-defined request contract struct `T` at compile time
// (e.g. `params`, `cookies`, `session`, `claims`, `jwt`, `peer_ip`, `etag`) and
// computes narrow extractor (`entries_mask`) and PSO (`pso_mask`) bitmasks.
fn infer_contract_masks<T>(base_pso: u64 = DEFAULT_ROUTE_PSO_MASK) -> InferredRouteMasks {
    var entries: u32 = 0;
    var pso = base_pso & ~(STAGE_INGRESS_AUTH_COOKIE | STAGE_INGRESS_AUTH_JWT);

    const for <Name, Acc> in fields<T> {
        if Name == "params" {
            entries |= ROUTE_ENTRY_PARAMS;
        } else if Name == "cookies" || Name == "session" {
            entries |= ROUTE_ENTRY_COOKIES;
            pso |= STAGE_INGRESS_AUTH_COOKIE;
        } else if Name == "claims" || Name == "jwt" {
            entries |= ROUTE_ENTRY_SECURITY;
            pso |= STAGE_INGRESS_AUTH_JWT;
        } else if Name == "peer_ip" {
            entries |= ROUTE_ENTRY_CONN;
        } else if Name == "etag" {
            pso |= STAGE_EGRESS_ETAG;
        }
    }

    return InferredRouteMasks {
        entries_mask: entries,
        pso_mask:     pso,
        ingress_mask: server_internal::pso_mask_to_srv_ingress(pso),
        egress_mask:  server_internal::pso_mask_to_srv_egress(pso),
    };
}

// Opt-in router registration overload combining inferred masks with explicit overrides.
fn add_route_for_contract<Contract>(
    router:     RadixRouter&,
    method:     const u8[:],
    path:       const u8[:],
    handler_id: i32,
    extra_pso:  u64 = 0,
) -> bool {
    let inferred = infer_contract_masks<Contract>();
    return add_route(
        router,
        method,
        path,
        handler_id,
        inferred.entries_mask,
        inferred.pso_mask | extra_pso,
    );
}

// Lightweight, non-owning route registration group sharing a URL prefix and PSO stage masks.
struct RouteGroup {
    prefix:       u8[..128] = [],
    entries_mask: u32       = 0,
    pso_mask:     u64       = DEFAULT_ROUTE_PSO_MASK,
}

fn make_route_group(
    prefix:       const u8[:],
    pso_mask:     u64 = DEFAULT_ROUTE_PSO_MASK,
    entries_mask: u32 = 0,
) -> RouteGroup, bool {
    var grp = RouteGroup { entries_mask: entries_mask, pso_mask: pso_mask, .. };
    guard canonicalize_route_path(prefix, grp.prefix) else { return grp, false; }
    return grp, true;
}

// Joins a canonical group prefix ("/api/v1") and sub-path ("/users/:id") into `out`.
//
// Example:
//   prefix = "/api/v1", sub_path = "/users", out = []
//   out becomes "/api/v1/users", returns true
fn join_route_prefix<B>(prefix: const u8[:], sub_path: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    let stripped, has_trail = prefix.strip_suffix("/");
    let pfx = if prefix.len > 1 && has_trail { stripped } else { prefix };
    if pfx.len > 0 && pfx != "/" {
        guard out.try_append(pfx) else { out.resize(saved_len); return false; }
    }
    if sub_path.len == 0 || sub_path == "/" {
        if out.len == saved_len {
            guard out.try_push('/') else { out.resize(saved_len); return false; }
        }
        return true;
    }
    if sub_path[0] != '/' {
        guard out.try_push('/') else { out.resize(saved_len); return false; }
    }
    guard out.try_append(sub_path) else { out.resize(saved_len); return false; }
    return true;
}

// Expands a trailing optional parameter ("/users/:id?" or "/users/{id?}") into
// its base path ("/users") and required-param path ("/users/:id").
//
// Example:
//   pattern = "/api/animals/:type?"
//   base_out = "/api/animals", full_out = "/api/animals/:type", returns true
fn split_trailing_optional_param<B>(
    pattern:  const u8[:],
    base_out: B&,
    full_out: B&,
) -> bool {
    let saved_base = base_out.len;
    let saved_full = full_out.len;
    let slash_idx = pattern.last_index_of_byte('/');
    guard slash_idx >= 0 && pattern.len >= 3 && slash_idx < pattern.len - 2 else { return false; }
    let seg = pattern[slash_idx + 1..];
    let base_slice = if slash_idx == 0 { "/" } else { pattern[..slash_idx] };
    if seg[0] == ':' && seg.len >= 3 && goose_core::ends_with(seg, "?") {
        let ok = base_out.try_append(base_slice) && full_out.try_append(pattern[..^1]);
        if !ok {
            base_out.resize(saved_base);
            full_out.resize(saved_full);
        }
        return ok;
    }
    if seg[0] == '{' && seg.len >= 4 && goose_core::ends_with(seg, "?}") {
        let ok = base_out.try_append(base_slice)
            && full_out.try_append(pattern[..^2])
            && full_out.try_push('}');
        if !ok {
            base_out.resize(saved_base);
            full_out.resize(saved_full);
        }
        return ok;
    }
    return false;
}

// Registers a route supporting an optional trailing parameter (`:param?` or `{param?}`).
fn add_optional_route(
    router:       RadixRouter&,
    method:       const u8[:],
    pattern:      const u8[:],
    handler_id:   i32,
    entries_mask: u32 = 0,
    pso_mask:     u64 = DEFAULT_ROUTE_PSO_MASK,
) -> bool {
    var base_path: u8[..512] = [];
    var full_path: u8[..512] = [];
    if split_trailing_optional_param(pattern, base_path, full_path) {
        guard add_route(router, method, base_path[..], handler_id, entries_mask, pso_mask) else {
            return false;
        }
        return add_route(router, method, full_path[..], handler_id, entries_mask, pso_mask);
    }
    return add_route(router, method, pattern, handler_id, entries_mask, pso_mask);
}

// Registers a route within `group`, inheriting its prefix, `entries_mask`, and `pso_mask`.
fn add_group_route(
    router:     RadixRouter&,
    group:      const RouteGroup&,
    method:     const u8[:],
    sub_path:   const u8[:],
    handler_id: i32,
) -> bool {
    var merged: u8[..512] = [];
    guard join_route_prefix(group.prefix[..], sub_path, merged) else { return false; }
    return add_optional_route(
        router,
        method,
        merged[..],
        handler_id,
        group.entries_mask,
        group.pso_mask,
    );
}

// Registers `pattern` across an explicit list of HTTP methods (Hono `app.on(methods, path)`).
fn add_route_methods(
    router:       RadixRouter&,
    methods:      const (const u8[:])[:],
    pattern:      const u8[:],
    handler_id:   i32,
    entries_mask: u32 = 0,
    pso_mask:     u64 = DEFAULT_ROUTE_PSO_MASK,
) -> bool {
    guard methods.len > 0 else { return false; }
    for m in methods {
        guard add_optional_route(router, m, pattern, handler_id, entries_mask, pso_mask) else {
            return false;
        }
    }
    return true;
}

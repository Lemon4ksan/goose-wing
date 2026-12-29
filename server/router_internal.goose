// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal radix trie, L0 SWAR matching, and route canonicalization helpers for `server/router.goose`.
// ============================================================================
// Internal Radix Trie & Path Helpers (server/router_internal.goose)
// ----------------------------------------------------------------------------
//   PSO/ingress/egress mask codecs | path normalization & dot-dot checks
//     -> traverse_or_insert_static / insert_route_dynamic_step
//     -> step_route_node / pop_route_backtrack
//
// Usage:
//   let mask = server_internal::pso_mask_to_srv_ingress(pso_mask);
//   let clean, ok = server_internal::extract_valid_route_path_component(raw);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import .router;
import .router_l0_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace server = wing_server;
namespace wire = wing_wire;

// Maps a combined 64-bit PSO mask (bits 0..31 ingress, bits 32..63 egress) to role-scoped server ingress_mask.
inline fn pso_mask_to_srv_ingress(pso_mask: u64) -> u64 {
    if pso_mask == 0 {
        return wire::STAGE_SRV_IN_ROUTE_MATCH;
    }
    var m = wire::STAGE_SRV_IN_ROUTE_MATCH | wire::STAGE_SRV_IN_EDGE_FILTER
        | (pso_mask & (server::STAGE_INGRESS_SLOWLORIS | server::STAGE_INGRESS_EXPECT_100));
    if (pso_mask & server::STAGE_INGRESS_IP_RATELIMIT) != 0 { m |= wire::STAGE_SRV_IN_RATELIMIT_IP; }
    if (pso_mask & server::STAGE_INGRESS_ROUTE_RATELIMIT) != 0 { m |= wire::STAGE_SRV_IN_RATELIMIT_ROUTE; }
    if (pso_mask & server::STAGE_INGRESS_CORS_PREFLIGHT) != 0 { m |= wire::STAGE_SRV_IN_CORS; }
    if (pso_mask & server::STAGE_INGRESS_FETCH_CSRF) != 0 { m |= wire::STAGE_SRV_IN_CSRF; }
    if (pso_mask & server::STAGE_INGRESS_AUTH_COOKIE) != 0 { m |= wire::STAGE_SRV_IN_AUTH_COOKIE; }
    if (pso_mask & server::STAGE_INGRESS_AUTH_JWT) != 0 { m |= wire::STAGE_SRV_IN_AUTH_JWT; }
    return m;
}

// Maps a combined 64-bit PSO mask (bits 0..31 ingress, bits 32..63 egress) to role-scoped server egress_mask.
inline fn pso_mask_to_srv_egress(pso_mask: u64) -> u64 {
    var m = if (pso_mask & server::STAGE_EGRESS_ETAG) != 0 { wire::STAGE_SRV_OUT_ETAG } else { 0 };
    if (pso_mask & server::STAGE_EGRESS_COMPRESS_GZIP) != 0 { m |= wire::STAGE_SRV_OUT_COMPRESS_GZIP; }
    if (pso_mask & server::STAGE_EGRESS_COMPRESS_BROTLI) != 0 { m |= wire::STAGE_SRV_OUT_COMPRESS_BR; }
    if (pso_mask & server::STAGE_EGRESS_COMPRESS_ZSTD) != 0 { m |= wire::STAGE_SRV_OUT_COMPRESS_ZSTD; }
    if (pso_mask & server::STAGE_EGRESS_SECURITY_HEADERS) != 0 { m |= wire::STAGE_SRV_OUT_SECURITY_HEADERS; }
    if (pso_mask & server::STAGE_EGRESS_METRICS) != 0 { m |= wire::STAGE_SRV_OUT_METRICS; }
    if (pso_mask & server::STAGE_EGRESS_ACCESS_LOG) != 0 { m |= wire::STAGE_SRV_OUT_ACCESS_LOG; }
    return m;
}

// Maps role-scoped server ingress_mask and egress_mask to a combined 64-bit PSO mask.
inline fn srv_masks_to_pso_mask(ingress_mask: u64, egress_mask: u64) -> u64 {
    var pso = ingress_mask & (wire::STAGE_SRV_IN_SLOWLORIS | wire::STAGE_SRV_IN_EXPECT_100);
    if (ingress_mask & wire::STAGE_SRV_IN_RATELIMIT_IP) != 0 { pso |= server::STAGE_INGRESS_IP_RATELIMIT; }
    if (ingress_mask & wire::STAGE_SRV_IN_RATELIMIT_ROUTE) != 0 { pso |= server::STAGE_INGRESS_ROUTE_RATELIMIT; }
    if (ingress_mask & wire::STAGE_SRV_IN_CORS) != 0 { pso |= server::STAGE_INGRESS_CORS_PREFLIGHT; }
    if (ingress_mask & wire::STAGE_SRV_IN_CSRF) != 0 { pso |= server::STAGE_INGRESS_FETCH_CSRF; }
    if (ingress_mask & wire::STAGE_SRV_IN_AUTH_COOKIE) != 0 { pso |= server::STAGE_INGRESS_AUTH_COOKIE; }
    if (ingress_mask & wire::STAGE_SRV_IN_AUTH_JWT) != 0 { pso |= server::STAGE_INGRESS_AUTH_JWT; }
    if (egress_mask & wire::STAGE_SRV_OUT_ETAG) != 0 { pso |= server::STAGE_EGRESS_ETAG; }
    if (egress_mask & wire::STAGE_SRV_OUT_COMPRESS_GZIP) != 0 { pso |= server::STAGE_EGRESS_COMPRESS_GZIP; }
    if (egress_mask & wire::STAGE_SRV_OUT_COMPRESS_BR) != 0 { pso |= server::STAGE_EGRESS_COMPRESS_BROTLI; }
    if (egress_mask & wire::STAGE_SRV_OUT_COMPRESS_ZSTD) != 0 { pso |= server::STAGE_EGRESS_COMPRESS_ZSTD; }
    if (egress_mask & wire::STAGE_SRV_OUT_SECURITY_HEADERS) != 0 { pso |= server::STAGE_EGRESS_SECURITY_HEADERS; }
    if (egress_mask & wire::STAGE_SRV_OUT_METRICS) != 0 { pso |= server::STAGE_EGRESS_METRICS; }
    if (egress_mask & wire::STAGE_SRV_OUT_ACCESS_LOG) != 0 { pso |= server::STAGE_EGRESS_ACCESS_LOG; }
    return pso;
}

// NodeType classifies a builder `RadixNode` inside `server/router_internal.goose`.
// Compiled runtime trees in `server/packed_router.goose` use `PackedRoute` instead,
// splitting static nodes into `Leaf` and `Branch`. Default on `RadixNode` is `Static`.
enum NodeType {
    // Tree root node.
    Root,
    // Literal static path segment node.
    Static,
    // Single-segment parameter node (`:name`). When `suffix` is true, matching splits
    // before a static suffix following the parameter (matchit #83 fix).
    Param { suffix: bool },
    // Wildcard catch-all node (`*name`) consuming the remainder of the path.
    CatchAll,
}

struct RadixNode {
    prefix:          u8[..64]  = [],
    indices:         u8[..16]  = [],
    children:        i32[..16] = [],
    priority:        u32       = 0,
    wild_child:      bool      = false,
    param_child:     i32       = -1,
    catch_all_child: i32       = -1,
    node_type:       NodeType  = NodeType.Static,
    handler_id:      i32       = -1,
    entries_mask:    u32       = 0,
    pso_mask:        u64       = 0,
    ingress_mask:    u64       = wire::STAGE_SRV_IN_DEFAULT_MASK,
    egress_mask:     u64       = wire::STAGE_SRV_OUT_DEFAULT_MASK,
    param_name:      u8[..32]  = [],
    static_suffix:   u8[..32]  = [],
}

// Allocates a new node in the arena pool
fn alloc_node(tree: server::RadixTree&, n_type: NodeType) -> i32 {
    guard tree.nodes.try_push(RadixNode { node_type: n_type, .. }) else { return -1; }
    return (tree.nodes.len - 1) as i32;
}

// Monotonic suffix preservation during node insertion/splitting (Fixes matchit Issue #83)
fn update_param_suffix_flag(existing_type: NodeType, new_suffix: const u8[:]) -> NodeType {
    let prev = match existing_type {
        Param p => p.suffix,
        _ => false,
    };
    return NodeType.Param { suffix: (new_suffix.len > 0 && new_suffix != "/") || prev };
}

// Searches the static indices array of a node for a child matching first_byte.
inline fn find_child_by_byte(node: const RadixNode&, b: u8) -> i32 {
    let idx = node.indices[..].index_of_byte(b);
    return if idx >= 0 && idx < node.children.len { node.children[idx] } else { -1 };
}

// Splits an existing node at common_len, creating a child node with the remaining prefix and edges.
fn split_radix_node(
    tree:          server::RadixTree&,
    cur_idx:       i32,
    common_len:    i64,
    common_prefix: const u8[:],
) -> bool {
    let c_idx = cur_idx as i64;
    guard c_idx >= 0 && c_idx < tree.nodes.len else { return false; }
    let orig = tree.nodes[c_idx];
    guard common_len >= 0 && common_len < orig.prefix.len && common_prefix.len <= 64 else { return false; }
    let rem_sfx = orig.prefix[common_len..];
    var child = orig;
    guard rem_sfx.len > 0 && child.prefix.try_set(rem_sfx) else { return false; }
    child.priority = max(orig.priority, 1) - 1;
    let first_split_byte = rem_sfx[0];

    guard tree.nodes.try_push(child) else { return false; }
    let split_child_idx = (tree.nodes.len - 1) as i32;
    guard c_idx < tree.nodes.len else { return false; }
    let cur .= tree.nodes[c_idx];
    cur = RadixNode { priority: orig.priority, node_type: NodeType.Static, .. };
    return cur.prefix.try_set(common_prefix)
        && cur.indices.try_push(first_split_byte)
        && cur.children.try_push(split_child_idx);
}

inline fn is_empty_root_node(n: const RadixNode&) -> bool {
    return n.prefix.len == 0 && n.node_type == NodeType.Root && n.indices.len == 0
        && n.children.len == 0 && n.param_child < 0 && n.catch_all_child < 0 && n.handler_id < 0;
}

inline fn common_prefix_len(a: const u8[:], b: const u8[:]) -> i64 {
    let max_c = min(a.len, b.len);
    for i in max_c {
        if a[i] != b[i] { return i; }
    }
    return max_c;
}

inline fn advance_static_child_or_append(
    tree:    server::RadixTree&,
    c_idx:   i64,
    cur_idx: i32&,
    tail:    const u8[:],
) -> i32 {
    guard tail.len > 0 else { return 1; }
    guard c_idx >= 0 && c_idx < tree.nodes.len else { return -1; }
    let parent .= tree.nodes[c_idx];
    let child_idx = find_child_by_byte(parent, tail[0]);
    if child_idx >= 0 {
        let ch = child_idx as i64;
        guard ch < tree.nodes.len else { return -1; }
        cur_idx = child_idx;
        tree.nodes[ch].priority += 1;
        return 0;
    }
    guard parent.children.len < parent.children.cap else { return -1; }
    let new_idx = alloc_node(tree, NodeType.Static);
    let n_idx = new_idx as i64;
    guard n_idx >= 0 && n_idx < tree.nodes.len && c_idx < tree.nodes.len else { return -1; }
    let chunk_len = min(tail.len, 64);
    let child .= tree.nodes[n_idx];
    guard child.prefix.try_set(tail[..chunk_len]) else { return -1; }
    child.priority = 1;
    let parent .= tree.nodes[c_idx];
    guard parent.indices.try_push(tail[0]) && parent.children.try_push(new_idx) else { return -1; }
    cur_idx = new_idx;
    return if tail.len <= 64 { 1 } else { 0 };
}

// Traverses or inserts a static path segment into the trie, updating cur_idx to the endpoint node.
fn traverse_or_insert_static(tree: server::RadixTree&, cur_idx: i32&, seg: const u8[:]) -> bool {
    var rem = seg;
    while rem.len > 0 {
        let c_idx = cur_idx as i64;
        guard c_idx >= 0 && c_idx < tree.nodes.len else { return false; }
        let node .= tree.nodes[c_idx];
        if is_empty_root_node(node) {
            let chunk_len = min(rem.len, 64);
            guard node.prefix.try_set(rem[..chunk_len]) else { return false; }
            if chunk_len == rem.len { return true; }
        }
        let updated_prefix = node.prefix[..];
        let common_len = common_prefix_len(rem, updated_prefix);
        guard common_len >= 0 && common_len <= rem.len else { return false; }
        if common_len < updated_prefix.len {
            guard split_radix_node(tree, cur_idx, common_len, rem[..common_len]) else { return false; }
        }
        let tail = rem[common_len..];
        let status = advance_static_child_or_append(tree, c_idx, cur_idx, tail);
        if status != 0 { return status > 0; }
        rem = tail;
    }
    return true;
}

// Validates that a route pattern has balanced, non-nested `{...}` delimiters without `/` inside parameter names.
fn has_valid_route_braces(path: const u8[:]) -> bool {
    var in_brace = false;
    for b in path {
        if b == '{' {
            if in_brace { return false; }
            in_brace = true;
        } else if b == '}' {
            if !in_brace { return false; }
            in_brace = false;
        } else if in_brace && b == '/' {
            return false;
        }
    }
    return !in_brace;
}

struct RouteParamMatch {
    start:       i64  = -1,
    end:         i64  = -1,
    is_catchall: bool = false,
    is_brace:    bool = false,
}

struct DynamicRouteSlice {
    ok:          bool        = false,
    is_catchall: bool        = false,
    static_pfx:  const u8[:] = "",
    name:        const u8[:] = "",
    suffix:      const u8[:] = "",
}

inline fn find_colon_param_end(rem: const u8[:], start: i64) -> i64 {
    for k in start..rem.len {
        let ch = rem[k];
        if ch == '/' || ch == '.' || ch == ':' || ch == '{' { return k; }
    }
    return rem.len;
}

// Locates the first parameter (`{param}` or `:param`) or catch-all (`{*param}` or `*param`) delimiter.
//
// Example:
//   rem = "/users/:id/posts" -> start = 7, end = 10, is_catchall = false, is_brace = false
fn find_param_delimiter(rem: const u8[:]) -> RouteParamMatch {
    var m = RouteParamMatch { .. };
    for b, i in rem {
        if b == '{' && m.start < 0 {
            m.start = i;
            m.is_brace = true;
            m.is_catchall = (i + 1 < rem.len && rem[i + 1] == '*');
        } else if b == '}' && m.start >= 0 && m.is_brace {
            return RouteParamMatch { start: m.start, end: i, is_catchall: m.is_catchall, is_brace: true };
        } else if (b == ':' || b == '*') && m.start < 0 {
            let ca = (b == '*');
            return RouteParamMatch {
                start:       i, end: if ca { rem.len } else { find_colon_param_end(rem, i + 1) },
                is_catchall: ca, is_brace: false,
            };
        }
    }
    return m;
}

inline fn split_dynamic_route_segment(rem: const u8[:], pm: RouteParamMatch) -> DynamicRouteSlice {
    let p_start = pm.start;
    let p_end_abs = pm.end;
    guard p_start >= 0 && p_start <= rem.len && p_end_abs > p_start && p_end_abs <= rem.len else {
        return DynamicRouteSlice { .. };
    }
    let seg = rem[p_start..];
    let p_end = p_end_abs - p_start;
    let name_start: i64 = if pm.is_brace && pm.is_catchall { 2 } else { 1 };
    let after_idx = if pm.is_brace { p_end + 1 } else { p_end };
    guard name_start >= 0 && p_end > name_start && p_end <= seg.len
        && after_idx >= 0 && after_idx <= seg.len else {
        return DynamicRouteSlice { .. };
    }
    return DynamicRouteSlice {
        ok:         true, is_catchall: pm.is_catchall,
        static_pfx: rem[..p_start], name: seg[name_start..p_end], suffix: seg[after_idx..],
    };
}

struct RouteEndpoint {
    handler_id:   i32 = -1,
    entries_mask: u32 = 0,
    pso_mask:     u64 = 0,
    ingress_mask: u64 = wire::STAGE_SRV_IN_DEFAULT_MASK,
    egress_mask:  u64 = wire::STAGE_SRV_OUT_DEFAULT_MASK,
}

inline fn assign_node_endpoint(node: RadixNode&, ep: RouteEndpoint) {
    node.handler_id = ep.handler_id;
    node.entries_mask = ep.entries_mask;
    node.pso_mask = ep.pso_mask;
    node.ingress_mask = ep.ingress_mask;
    node.egress_mask = ep.egress_mask;
}

// Inserts a catch-all route node '{*param}', marking it as a wild child.
fn insert_catch_all_child(
    tree:    server::RadixTree&,
    cur_idx: i32,
    name:    const u8[:],
    ep:      RouteEndpoint,
) -> bool {
    let cur = cur_idx as i64;
    guard name.len > 0 && name.len <= 32 && cur >= 0 && cur < tree.nodes.len else { return false; }
    let prev_ca = tree.nodes[cur].catch_all_child;
    if prev_ca >= 0 {
        let prev = prev_ca as i64;
        guard prev < tree.nodes.len else { return false; }
        let pnode .= tree.nodes[prev];
        guard pnode.handler_id < 0 || (pnode.handler_id == ep.handler_id && pnode.param_name[..] == name) else {
            return false;
        }
        assign_node_endpoint(pnode, ep);
        return true;
    }

    let ca_idx = alloc_node(tree, NodeType.CatchAll);
    let ca = ca_idx as i64;
    guard ca >= 0 && ca < tree.nodes.len && cur < tree.nodes.len else { return false; }
    let cnode .= tree.nodes[ca];
    guard cnode.param_name.try_set(name) else { return false; }
    assign_node_endpoint(cnode, ep);
    tree.nodes[cur].catch_all_child = ca_idx;
    tree.nodes[cur].wild_child = true;
    return true;
}

// Inserts or updates a parameterized route node '{param}' with suffix preservation.
fn insert_or_update_param_child(
    tree:          server::RadixTree&,
    cur_idx:       i32,
    name:          const u8[:],
    suffix_after:  const u8[:],
    out_param_idx: i32&,
) -> bool {
    let cur = cur_idx as i64;
    guard name.len > 0 && name.len <= 32 && cur >= 0 && cur < tree.nodes.len else { return false; }
    let has_suffix = (suffix_after.len > 0 && suffix_after != "/");
    var param_node_idx = tree.nodes[cur].param_child;

    if param_node_idx < 0 {
        param_node_idx = alloc_node(tree, NodeType.Param { suffix: has_suffix });
        let p = param_node_idx as i64;
        guard p >= 0 && p < tree.nodes.len && cur < tree.nodes.len else { return false; }
        guard tree.nodes[p].param_name.try_set(name) else { return false; }
        tree.nodes[cur].param_child = param_node_idx;
        tree.nodes[cur].wild_child = true;
    } else {
        let p = param_node_idx as i64;
        guard p < tree.nodes.len else { return false; }
        let pnode .= tree.nodes[p];
        guard pnode.param_name[..] == name else { return false; }
        pnode.node_type = update_param_suffix_flag(pnode.node_type, suffix_after);
    }

    out_param_idx = param_node_idx;
    return true;
}

// RouteInsertStep reports the step outcome of inserting a dynamic route segment into
// the builder `RadixTree` via `insert_route_dynamic_step`.
enum RouteInsertStep {
    // Route endpoint inserted successfully; stop walking segments.
    DoneOk,
    // Conflict, invalid suffix after catch-all, or arena capacity error; abort insert.
    DoneErr,
    // Parameter node inserted/updated with trailing static suffix; keep walking segments.
    Advance,
}

inline fn set_endpoint_handler(tree: server::RadixTree&, node_idx: i32, ep: RouteEndpoint) -> bool {
    let n = node_idx as i64;
    guard n >= 0 && n < tree.nodes.len else { return false; }
    let node .= tree.nodes[n];
    guard node.handler_id < 0 || node.handler_id == ep.handler_id else { return false; }
    assign_node_endpoint(node, ep);
    return true;
}

inline fn insert_route_dynamic_step(
    tree:    server::RadixTree&,
    cur_idx: i32&,
    ds:      const DynamicRouteSlice&,
    ep:      RouteEndpoint,
) -> RouteInsertStep {
    if ds.is_catchall {
        guard ds.suffix.len == 0 && insert_catch_all_child(tree, cur_idx, ds.name, ep) else {
            return RouteInsertStep.DoneErr;
        }
        return RouteInsertStep.DoneOk;
    }
    var param_node_idx: i32 = -1;
    guard insert_or_update_param_child(tree, cur_idx, ds.name, ds.suffix, param_node_idx) else {
        return RouteInsertStep.DoneErr;
    }
    if ds.suffix.len > 0 {
        cur_idx = param_node_idx;
        return RouteInsertStep.Advance;
    }
    return if set_endpoint_handler(tree, param_node_idx, ep) {
        RouteInsertStep.DoneOk
    } else {
        RouteInsertStep.DoneErr
    };
}

// Strips query string '?' and fragment '#' from a path (RFC 3986 Section 3).
fn strip_query_and_fragment(path: const u8[:]) -> const u8[:] {
    for b, i in path {
        if b == '?' || b == '#' { return path[..i]; }
    }
    return path;
}

inline fn find_scheme_colon_slash(path: const u8[:]) -> i64 {
    for i in path.len {
        if path[i] == '/' { break; }
        if path[i] == ':' && i + 2 < path.len && path[i + 1] == '/' && path[i + 2] == '/' { return i; }
    }
    return -1;
}

// Strips absolute-URI scheme and authority if present (RFC 9112 Section 3.2.2).
fn strip_scheme_and_authority(path: const u8[:]) -> const u8[:] {
    let colon_slash = find_scheme_colon_slash(path);
    let rest_off = colon_slash + 3;
    guard colon_slash > 0 && rest_off >= 0 && rest_off <= path.len else { return path; }
    let after_scheme = path[rest_off..];
    for b, j in after_scheme {
        if b == '/' { return after_scheme[j..]; }
    }
    return "";
}

// Tests if a segment is a dot-dot segment (RFC 3986 Section 5.2.4).
fn is_dot_dot_segment(seg: const u8[:]) -> bool {
    return seg == ".." || seg.eq_ascii_fold(".%2e")
        || seg.eq_ascii_fold("%2e.") || seg.eq_ascii_fold("%2e%2e");
}

inline fn is_valid_suffix_segment_end(tree: const server::RadixTree&, node_idx: i32) -> bool {
    let idx = node_idx as i64;
    guard idx >= 0 && idx < tree.nodes.len else { return false; }
    let n .= tree.nodes[idx];
    return n.handler_id >= 0 || find_child_by_byte(n, '/') >= 0
        || n.param_child >= 0 || n.catch_all_child >= 0;
}

// Verifies that `rem_seg` matches a chain of static children starting at `child_idx`.
// Defense(router-suffix-end-seg): Requires has_more_segs before accepting a partial prefix ending in '/'.
fn matches_static_suffix_chain(
    tree:          const server::RadixTree&,
    child_idx:     i32,
    rem_seg:       const u8[:],
    has_more_segs: bool,
) -> bool {
    var cur = child_idx;
    var tail = rem_seg;
    while tail.len > 0 && cur >= 0 {
        let c_idx = cur as i64;
        guard c_idx >= 0 && c_idx < tree.nodes.len else { return false; }
        let node .= tree.nodes[c_idx];
        let pfx = node.prefix[..];
        guard pfx.len > 0 else { return false; }
        if tail.len < pfx.len {
            return has_more_segs && pfx[..tail.len] == tail && pfx[tail.len] == '/';
        }
        if tail.len == pfx.len {
            return pfx == tail && is_valid_suffix_segment_end(tree, cur);
        }
        guard tail[..pfx.len] == pfx else { return false; }
        tail = tail[pfx.len..];
        guard tail.len > 0 else { break; }
        cur = find_child_by_byte(node, tail[0]);
    }
    return tail.len == 0 && cur >= 0 && is_valid_suffix_segment_end(tree, cur);
}

// Scans current path segment for a static child suffix attached to `p_idx`.
fn find_param_suffix_split(tree: const server::RadixTree&, p_idx: i32, rem: const u8[:], seg_end: i64) -> i64 {
    let p = p_idx as i64;
    guard p >= 0 && p < tree.nodes.len && seg_end >= 0 && seg_end <= rem.len else { return rem.len; }
    let pnode .= tree.nodes[p];
    let has_more_segs = seg_end < rem.len;
    for i in 1..seg_end {
        let child_idx = find_child_by_byte(pnode, rem[i]);
        guard child_idx >= 0 else { continue; }
        if matches_static_suffix_chain(tree, child_idx, rem[i..seg_end], has_more_segs) {
            return i;
        }
    }
    return seg_end;
}

// Extracts a dynamic parameter segment and records its span into params.
fn match_param_child(
    tree:    const server::RadixTree&,
    p_idx:   i32,
    rem:     const u8[:],
    cursor:  u16,
    params:  http::ZeroAllocParams&,
    val_len: i64&,
) -> bool {
    let p = p_idx as i64;
    guard p >= 0 && p < tree.nodes.len else { return false; }
    let pnode .= tree.nodes[p];
    let is_suffix = match pnode.node_type {
        Param sp => sp.suffix,
        _ => false,
    };

    let slash_idx = rem.index_of_byte('/');
    let seg_end = if slash_idx >= 0 { slash_idx } else { rem.len };
    let val_end = if is_suffix {
        find_param_suffix_split(tree, p_idx, rem, seg_end)
    } else {
        seg_end
    };

    let end_u16, ok_end = checked_route_u16_add(cursor, val_end);
    guard val_end > 0 && ok_end else { return false; }
    guard http::add_param(params, pnode.param_name[..], 0, 0, cursor, end_u16) else {
        return false;
    }
    val_len = val_end;
    return true;
}

// Captures remainder path into catch-all parameter and yields handler result.
fn match_catch_all_child(
    tree:   const server::RadixTree&,
    ca_idx: i32,
    rem:    const u8[:],
    cursor: u16,
    params: http::ZeroAllocParams&,
) -> server::RouteMatchResult {
    let ca = ca_idx as i64;
    guard rem.len > 0 && ca >= 0 && ca < tree.nodes.len else { return server::RouteMatchResult.NotFound; }
    let ca_node .= tree.nodes[ca];
    guard ca_node.handler_id >= 0 else { return server::RouteMatchResult.NotFound; }

    let has_slash = rem[0] == '/';
    let catch_val = if has_slash { rem[1..] } else { rem };
    guard catch_val.len > 0 else { return server::RouteMatchResult.NotFound; }

    let start_off, ok_st = checked_route_u16_add(cursor, if has_slash { 1 } else { 0 });
    let end_off, ok_end = checked_route_u16_add(start_off, catch_val.len);
    guard ok_st && ok_end else { return server::RouteMatchResult.NotFound; }
    guard http::add_param(params, ca_node.param_name[..], 0, 0, start_off, end_off) else {
        return server::RouteMatchResult.NotFound;
    }
    return make_found_route(ca_node);
}

fn checked_route_u16_add(base: u16, delta: i64) -> u16, bool {
    guard delta >= 0 && delta <= 65535 else { return 0, false; }
    let sum = goose_core::add_sat_u64(base, delta as u64);
    guard sum <= 65535 else { return 0, false; }
    return sum as u16, true;
}

// Defense(router-pct-ctl): Rejects percent-encoded ASCII CTLs (0x00..0x1F, 0x7F) as well as '\', '/', ';'.
inline fn is_valid_route_pct_triplet(h1: u8, h2: u8) -> bool {
    guard goose_core::is_ascii_hexdigit(h1) && goose_core::is_ascii_hexdigit(h2) else { return false; }
    let d1 = goose_core::hex_digit_to_val(h1);
    let d2 = goose_core::hex_digit_to_val(h2);
    guard d1 >= 0 && d2 >= 0 else { return false; }
    let b = ((d1 << 4) | d2) as u8;
    return b >= 0x20 && b != 0x7F && b != 0x5C && b != 0x2F && b != 0x3B;
}

inline fn is_valid_canonical_path_component(s: const u8[:]) -> bool {
    var rem = s;
    while rem.len > 0 {
        let b = rem[0];
        guard b >= 0x20 && b != 0x7F && b != '\\' && b != ';' else { return false; }
        if b == '%' {
            guard rem.len >= 3 && is_valid_route_pct_triplet(rem[1], rem[2]) else { return false; }
            rem = rem[3..];
            continue;
        }
        rem = rem[1..];
    }
    return true;
}

// Strips query/fragment and scheme/authority, rejecting raw CTLs, '\', ';',
// malformed %XX triplets, and encoded %5C/%2F/%3B in the path component.
//
// Example:
//   raw_path = "http://ex.com/a%20b?x=1"
//   returns: "/a%20b", ok = true
fn extract_valid_route_path_component(raw_path: const u8[:]) -> const u8[:], bool {
    let s = strip_scheme_and_authority(strip_query_and_fragment(raw_path));
    if is_valid_canonical_path_component(s) { return s, true; }
    return "", false;
}

inline fn is_already_canonical_route_path(path: const u8[:]) -> bool {
    guard path.len > 0 && path[0] == '/' else { return false; }
    guard !(path.len > 1 && path[path.len - 1] == '/') else { return false; }
    for i in 1..path.len {
        let b = path[i];
        if b < 0x20 || b == 0x7F || b == '.' || b == '?' || b == '#' || b == '%'
            || b == '\\' || b == ';' {
            return false;
        }
        if b == '/' && path[i - 1] == '/' { return false; }
    }
    return true;
}

// Resolves canonical path into `out`, populating `out` even when `path` is already canonical.
//
// Example:
//   path = "/users/42", out = [] -> returns ("/users/42", true), out = "/users/42"
fn resolve_effective_route_path<B>(path: const u8[:], out: B&) -> const u8[:], bool {
    if is_already_canonical_route_path(path) {
        guard out.try_set(path) else { return "", false; }
        return path, true;
    }
    out.clear();
    guard server::canonicalize_route_path(path, out) else { return "", false; }
    return out[..], true;
}

// Borrows `path` directly with zero copy when already canonical; otherwise canonicalizes into `scratch`.
//
// Example:
//   path = "/users/42" -> returns ("/users/42", true) with untouched `scratch`
fn resolve_effective_route_path_borrow<B>(path: const u8[:], scratch: B&) -> const u8[:], bool {
    if is_already_canonical_route_path(path) {
        return path, true;
    }
    scratch.clear();
    guard server::canonicalize_route_path(path, scratch) else { return "", false; }
    return scratch[..], true;
}

inline fn make_found_route(n: const RadixNode&) -> server::RouteMatchResult {
    return server::RouteMatchResult.Found {
        handler_id:   n.handler_id,
        entries_mask: n.entries_mask,
        pso_mask:     n.pso_mask,
        ingress_mask: n.ingress_mask,
        egress_mask:  n.egress_mask,
    };
}

// BacktrackStatus reports the result of popping the explicit backtrack stack inside
// `match_path_resolved` (`server/router.goose`).
enum BacktrackStatus {
    // Backtrack stack is empty; no alternative dynamic branch remains (return NotFound).
    Exhausted,
    // Switched to an untried `Param` child; caller sets `skip_pfx = true` and continues.
    ParamBranch,
    // Matched a `CatchAll` child; `res` holds the `RouteMatchResult.Found` payload.
    CatchAllMatched,
}

struct RouteBacktrackEntry {
    node_idx:    i32  = -1,
    cursor:      u16  = 0,
    param_len:   i64  = 0,
    tried_param: bool = false,
}

struct RouteMatchState {
    cur_idx:  i32                       = -1,
    cursor:   u16                       = 0,
    skip_pfx: bool                      = false,
    bt_stack: RouteBacktrackEntry[..32] = [],
}

inline fn try_backtrack_param_branch(
    tree:   const server::RadixTree&,
    rem:    const u8[:],
    bt:     const RouteBacktrackEntry&,
    top_i:  i64,
    st:     RouteMatchState&,
    params: http::ZeroAllocParams&,
) -> bool {
    let b_idx = bt.node_idx as i64;
    guard !bt.tried_param && b_idx >= 0 && b_idx < tree.nodes.len && top_i >= 0 && top_i < st.bt_stack.len else {
        return false;
    }
    st.bt_stack[top_i].tried_param = true;
    let bnode .= tree.nodes[b_idx];
    let p_idx = bnode.param_child;
    guard p_idx >= 0 else { return false; }
    var val_len: i64 = 0;
    guard match_param_child(tree, p_idx, rem, bt.cursor, params, val_len) else { return false; }
    let next_cur, ok_cur = checked_route_u16_add(bt.cursor, val_len);
    guard ok_cur else { return false; }
    if bnode.catch_all_child < 0 {
        st.bt_stack.resize(top_i);
    }
    st.cur_idx = p_idx;
    st.cursor = next_cur;
    return true;
}

// Defense(radix-backtrack-stack): Maintains a 32-entry bt_stack restoring params.len and
// preserving catch-all frames across static dead-ends; removing breaks deep wildcard matching.
inline fn pop_route_backtrack(
    tree:       const server::RadixTree&,
    eff_path:   const u8[:],
    st:         RouteMatchState&,
    params:     http::ZeroAllocParams&,
    out_ca_res: server::RouteMatchResult&,
) -> BacktrackStatus {
    while st.bt_stack.len > 0 {
        let top_i = st.bt_stack.len - 1;
        let bt = st.bt_stack[top_i];
        params.len = bt.param_len;
        let b_idx = bt.node_idx as i64;
        let b_cur = bt.cursor as i64;
        guard b_idx >= 0 && b_idx < tree.nodes.len && b_cur >= 0 && b_cur <= eff_path.len else {
            st.bt_stack.resize(top_i);
            continue;
        }
        let ca_idx = tree.nodes[b_idx].catch_all_child;
        let rem = eff_path[b_cur..];

        if try_backtrack_param_branch(tree, rem, bt, top_i, st, params) {
            return BacktrackStatus.ParamBranch;
        }

        st.bt_stack.resize(top_i);
        if ca_idx >= 0 {
            out_ca_res = match_catch_all_child(tree, ca_idx, rem, bt.cursor, params);
            if server::is_match_found(out_ca_res) { return BacktrackStatus.CatchAllMatched; }
        }
    }
    return BacktrackStatus.Exhausted;
}

inline fn push_wildcard_backtrack_if_any(
    node:        const RadixNode&,
    st:          RouteMatchState&,
    param_len:   i64,
    tried_param: bool = false,
) {
    if (!tried_param && node.param_child >= 0) || node.catch_all_child >= 0 {
        let _ = st.bt_stack.try_push(RouteBacktrackEntry {
            node_idx: st.cur_idx, cursor: st.cursor, param_len: param_len, tried_param: tried_param,
        });
    }
}

inline fn try_advance_static_or_param_node(
    tree:   const server::RadixTree&,
    node:   const RadixNode&,
    rem:    const u8[:],
    st:     RouteMatchState&,
    params: http::ZeroAllocParams&,
) -> bool {
    guard rem.len > 0 else { return false; }
    let next_child = find_child_by_byte(node, rem[0]);
    let nc = next_child as i64;
    if nc >= 0 && nc < tree.nodes.len {
        let nnode .= tree.nodes[nc];
        let next_pfx = nnode.prefix[..];
        if rem.len >= next_pfx.len && rem[..next_pfx.len] == next_pfx {
            let next_cur, ok_cur = checked_route_u16_add(st.cursor, next_pfx.len);
            guard ok_cur else { return false; }
            push_wildcard_backtrack_if_any(node, st, params.len, false);
            st.cur_idx = next_child;
            st.cursor = next_cur;
            st.skip_pfx = true;
            return true;
        }
    }
    push_wildcard_backtrack_if_any(node, st, params.len, true);
    let p_idx = node.param_child;
    if p_idx >= 0 {
        var val_len: i64 = 0;
        if match_param_child(tree, p_idx, rem, st.cursor, params, val_len) {
            let next_cur, ok_cur = checked_route_u16_add(st.cursor, val_len);
            guard ok_cur else { return false; }
            st.cur_idx = p_idx;
            st.cursor = next_cur;
            st.skip_pfx = true;
            return true;
        }
    }
    return false;
}

// RouteStep reports the result of evaluating one radix node in `step_route_node`
// during iterative route matching.
enum RouteStep {
    // Terminal match found; `out_res` is populated.
    Matched,
    // Moved to a child node; continue the match loop.
    Advanced,
    // Current node failed to match; call `pop_route_backtrack`.
    Backtrack,
}

inline fn step_route_node(
    tree:     const server::RadixTree&,
    eff_path: const u8[:],
    st:       RouteMatchState&,
    params:   http::ZeroAllocParams&,
    out_res:  server::RouteMatchResult&,
) -> RouteStep {
    let c_idx = st.cur_idx as i64;
    let c_pos = st.cursor as i64;
    guard c_idx >= 0 && c_idx < tree.nodes.len && c_pos >= 0 && c_pos <= eff_path.len else {
        return RouteStep.Backtrack;
    }
    let node .= tree.nodes[c_idx];
    if st.skip_pfx {
        st.skip_pfx = false;
    } else {
        let prefix = node.prefix[..];
        if prefix.len > 0 {
            let rem_before = eff_path[c_pos..];
            guard rem_before.len >= prefix.len && rem_before[..prefix.len] == prefix else {
                return RouteStep.Backtrack;
            }
            let next_cur, ok_cur = checked_route_u16_add(st.cursor, prefix.len);
            guard ok_cur else { return RouteStep.Backtrack; }
            st.cursor = next_cur;
        }
    }
    let adv_pos: i64 = st.cursor;
    guard adv_pos >= 0 && adv_pos <= eff_path.len else { return RouteStep.Backtrack; }
    if adv_pos == eff_path.len {
        guard node.handler_id >= 0 else { return RouteStep.Backtrack; }
        out_res = make_found_route(node);
        return RouteStep.Matched;
    }
    return if try_advance_static_or_param_node(tree, node, eff_path[adv_pos..], st, params) {
        RouteStep.Advanced
    } else {
        RouteStep.Backtrack
    };
}

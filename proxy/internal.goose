// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal load-balancer, health-check, and upstream wire exchange helpers for package proxy.
// ============================================================================
// Proxy Shared Internals (proxy/internal.goose)
// ----------------------------------------------------------------------------
//   LB helpers: select_{round_robin,weighted_rr_dynamic,least_connections,p2c}
//     -> evaluate_circuit_breaker / Ketama insert & lookup / GCD WRR step
//   Probe helpers: find/init/clear_in_flight / run_active_probe_io / async TLS
//   Upstream IO: acquire_or_dial_upstream_conn -> exchange_prepared_wire_impl
//     -> finalize_proxy_upstream_conn / drain_warm_upstream_pool
//
// Usage:
//   let ok = proxy_internal::is_valid_upstream_host(host);
// ============================================================================
namespace wing_proxy_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.transport;
import net.pool;
import net.upstream_pool;
import net.internal;
import wire.h1;
import wire.h1_exchange;
import tls.types;
import tls.backend;
import tls.session;
import tls.client_handshake;
import .load_balancer;
import .health_check;
import .reverse_proxy;
import .h2_upstream;
import .stream_relay;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace tls = wing_tls;

// ---- Internal Constants ----------------------------------------------------

const NO_UPSTREAM_TARGET:       i32 = -1;
const KETAMA_POINTS_PER_WEIGHT: u32 = 16;
const HEALTH_SLOT_NONE:         i32 = -1;

// ---- Load Balancer & Ketama Helpers ----------------------------------------

inline fn is_valid_upstream_host(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    for b in host {
        guard b > 0x20 && b < 0x7F &&
              b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' && b != ',' else {
            return false;
        }
    }
    return true;
}

inline fn record_target_dispatch(target: proxy::UpstreamTarget&) {
    target.active_conns = min(goose_core::add_sat_i64(max(target.active_conns, 0), 1), 2147483647) as i32;
    target.total_requests = goose_core::add_sat_u64(target.total_requests, 1);
}

inline fn dec_active_conns(target: proxy::UpstreamTarget&) {
    guard target.active_conns > 0 else { return; }
    target.active_conns -= 1;
}

inline fn inc_target_successes(target: proxy::UpstreamTarget&) -> i32 {
    target.successes = min(goose_core::add_sat_i64(max(target.successes, 0), 1), 2147483647) as i32;
    return target.successes;
}

inline fn inc_target_fails(target: proxy::UpstreamTarget&) -> i32 {
    target.fails = min(goose_core::add_sat_i64(max(target.fails, 0), 1), 2147483647) as i32;
    return target.fails;
}

inline fn current_monotonic_ms() -> i64 {
    return core::as_millis(core::duration_since(core::monotonic_now(), core::MonotonicInstant {}));
}

inline fn is_backend_routable(target: const proxy::UpstreamTarget&, now_ms: i64) -> bool {
    guard !target.draining else { return false; }
    if target.ejected_until_ms > 0 && now_ms < target.ejected_until_ms {
        return false;
    }
    return target.is_healthy || target.health_state == proxy::UpstreamHealthState.Probing;
}

inline fn is_target_selectable(target: const proxy::UpstreamTarget&) -> bool {
    let now_ms = if target.ejected_until_ms > 0 { current_monotonic_ms() } else { 0 };
    return is_backend_routable(target, now_ms);
}

fn select_round_robin(cluster: proxy::UpstreamCluster&, n: i32) -> i32, bool {
    let lim = min(n as i64, cluster.targets.len);
    guard lim > 0 else { return NO_UPSTREAM_TARGET, false; }
    for _ in lim {
        var idx = cluster.rr_index as i64;
        if idx < 0 || idx >= lim {
            idx = 0;
        }
        cluster.rr_index = if idx + 1 >= lim { 0 } else { (idx + 1) as i32 };
        let target .= cluster.targets[idx];
        if is_target_selectable(target) {
            record_target_dispatch(target);
            return idx as i32, true;
        }
    }
    return NO_UPSTREAM_TARGET, false;
}

// Selects next healthy target via `DynamicWeightBalancer` (smooth GCD WRR with error penalty/reward).
fn sync_dyn_balancer_with_cluster(cluster: proxy::UpstreamCluster&) {
    if cluster.dyn_balancer.entries.len != cluster.targets.len {
        cluster.dyn_balancer.entries.clear();
        var max_w: i32 = 1;
        for &t in cluster.targets {
            let w = max(t.weight as i32, 1);
            max_w = max(max_w, w);
            let _ = cluster.dyn_balancer.entries.try_push(proxy::DynamicWeightEntry {
                effective_weight: w,
                active_inflight:  t.active_conns,
                need_drain:       !is_target_selectable(t),
            });
        }
        cluster.dyn_balancer.max_weight_per_server = max_w;
        proxy::recompute_balancer_ratios(cluster.dyn_balancer);
        return;
    }
    var max_w: i32 = 1;
    for i in cluster.targets.len {
        let t .= cluster.targets[i];
        let e .= cluster.dyn_balancer.entries[i];
        let nom = max(t.weight as i32, 1);
        max_w = max(max_w, nom);
        e.need_drain = !is_target_selectable(t);
        if e.effective_weight <= 0 {
            e.effective_weight = nom;
        } else if e.effective_weight > nom {
            e.effective_weight = nom;
        }
    }
    cluster.dyn_balancer.max_weight_per_server = max_w;
}

fn select_weighted_rr_dynamic(cluster: proxy::UpstreamCluster&, n: i32) -> i32, bool {
    sync_dyn_balancer_with_cluster(cluster);
    let idx64, ok = proxy::select_weighted_upstream(cluster.dyn_balancer);
    guard ok && idx64 >= 0 && idx64 < cluster.targets.len && idx64 < n else {
        return NO_UPSTREAM_TARGET, false;
    }
    let chosen = idx64 as i32;
    record_target_dispatch(cluster.targets[chosen]);
    if chosen < cluster.dyn_balancer.entries.len {
        let cur_inf = cluster.dyn_balancer.entries[chosen].active_inflight;
        cluster.dyn_balancer.entries[chosen].active_inflight =
            min(goose_core::add_sat_i64(max(cur_inf, 0), 1), 2147483647) as i32;
    }
    return chosen, true;
}

fn find_least_conn_target(cluster: const proxy::UpstreamCluster&, n: i32) -> i32 {
    let lim = min(n as i64, cluster.targets.len);
    var best_idx: i32 = NO_UPSTREAM_TARGET;

    for i in lim {
        guard is_target_selectable(cluster.targets[i]) else { continue; }
        if best_idx < 0 || best_idx >= cluster.targets.len {
            best_idx = i as i32;
        } else {
            best_idx = proxy::evaluate_two_choice(
                cluster.targets[best_idx],
                best_idx,
                cluster.targets[i],
                i as i32,
            );
        }
    }
    return best_idx;
}

fn select_least_connections(cluster: proxy::UpstreamCluster&, n: i32) -> i32, bool {
    let best_idx = find_least_conn_target(cluster, n);
    guard best_idx >= 0 && best_idx < cluster.targets.len else { return NO_UPSTREAM_TARGET, false; }
    record_target_dispatch(cluster.targets[best_idx]);
    return best_idx, true;
}

// Fast Lemire reduction without division or modulo.
inline fn pick_random_index(cluster: proxy::UpstreamCluster&, n: i32) -> i32 {
    let r_val = proxy::next_prng(cluster.rng_state);
    return (((r_val & 0xFFFFFFFF) * (n as u64)) >> 32) as i32;
}

fn pick_two_distinct(cluster: proxy::UpstreamCluster&, n: i32) -> i32, i32 {
    let r1 = pick_random_index(cluster, n);
    var r2 = pick_random_index(cluster, n);
    if r2 == r1 {
        r2 = if r1 + 1 >= n { 0 } else { r1 + 1 };
    }
    return r1, r2;
}

fn select_p2c(cluster: proxy::UpstreamCluster&, n: i32) -> i32, bool {
    let lim = min(n as i64, cluster.targets.len);
    if lim <= 1 {
        if lim == 1 && is_target_selectable(cluster.targets[0]) {
            record_target_dispatch(cluster.targets[0]);
            return 0, true;
        }
        return NO_UPSTREAM_TARGET, false;
    }

    let r1, r2 = pick_two_distinct(cluster, lim as i32);
    guard r1 >= 0 && r1 < lim && r2 >= 0 && r2 < lim else {
        return select_least_connections(cluster, n);
    }
    let h1 = is_target_selectable(cluster.targets[r1]);
    let h2 = is_target_selectable(cluster.targets[r2]);
    var chosen = r1;
    if h1 && h2 {
        chosen = proxy::evaluate_two_choice(cluster.targets[r1], r1, cluster.targets[r2], r2);
    } else if h2 {
        chosen = r2;
    } else if !h1 {
        // Fallback to least-connections scan when both random choices are unhealthy
        // to prevent dropping traffic when other cluster targets remain healthy.
        return select_least_connections(cluster, n);
    }
    guard chosen >= 0 && chosen < cluster.targets.len else { return NO_UPSTREAM_TARGET, false; }
    record_target_dispatch(cluster.targets[chosen]);
    return chosen, true;
}

// Evaluates target circuit breaker state against consecutive healthy/unhealthy thresholds.
fn evaluate_circuit_breaker(target: proxy::UpstreamTarget&, max_fails_override: i32 = 0) -> bool {
    let unhealthy_thresh = if target.unhealthy_threshold > 0 {
        target.unhealthy_threshold
    } else if max_fails_override > 0 {
        max_fails_override
    } else {
        3
    };
    let healthy_thresh = if target.healthy_threshold > 0 { target.healthy_threshold } else { 2 };

    if target.fails >= unhealthy_thresh {
        target.health_state = proxy::UpstreamHealthState.Down;
        target.is_healthy = false;
        return false;
    }

    if target.health_state == proxy::UpstreamHealthState.Down {
        if target.successes > 0 {
            target.health_state = proxy::UpstreamHealthState.Probing;
        } else {
            target.is_healthy = false;
            return false;
        }
    }

    if target.health_state == proxy::UpstreamHealthState.Probing {
        if target.successes >= healthy_thresh {
            target.health_state = proxy::UpstreamHealthState.Up;
            target.is_healthy = true;
            return true;
        }
        target.is_healthy = false;
        return false;
    }

    target.health_state = proxy::UpstreamHealthState.Up;
    target.is_healthy = true;
    return true;
}

fn update_cluster_circuit_state(cluster: proxy::UpstreamCluster&) {
    var any_healthy = false;
    for &t in cluster.targets {
        if is_target_selectable(t) {
            any_healthy = true;
            break;
        }
    }
    cluster.circuit_open = !any_healthy;
}

inline fn ketama_lower_bound(ring: const proxy::KetamaRing&, key_hash: u32) -> i64 {
    var lo: i64 = 0;
    var hi = ring.points.len;
    while lo < hi {
        let mid = lo + ((hi - lo) / 2);
        guard mid >= 0 && mid < ring.points.len else { break; }
        if ring.points[mid].hash < key_hash {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return lo;
}

// Inserts `pt` into sorted `ring.points`, deduplicating identical 32-bit hash positions.
fn insert_ketama_point(ring: proxy::KetamaRing&, pt: proxy::KetamaPoint) {
    let lo = ketama_lower_bound(ring, pt.hash);
    guard lo >= 0 && lo <= ring.points.len else { return; }
    if lo < ring.points.len && ring.points[lo].hash == pt.hash {
        return;
    }
    guard ring.points.try_push(pt) else { return; }
    let last = ring.points.len - 1;
    guard lo <= last else { return; }
    var pos = last;
    while pos > lo {
        ring.points[pos] = ring.points[pos - 1];
        pos -= 1;
    }
    ring.points[lo] = pt;
}

inline fn calc_ketama_target_points(w: i64, total_weight: i64, target_count: i64, ring_cap: i64) -> i64 {
    let pts_per_w = KETAMA_POINTS_PER_WEIGHT as i64;
    let raw_total = goose_core::mul_sat_i64(total_weight, pts_per_w);
    if raw_total <= ring_cap {
        return goose_core::mul_sat_i64(w, pts_per_w);
    }
    let avail = max(goose_core::sub_sat_i64(ring_cap, target_count), 0);
    let scaled = goose_core::div_euclid_i64(goose_core::mul_sat_i64(w, avail), max(total_weight, 1));
    return goose_core::add_sat_i64(1, scaled);
}

// Binary-searches `ring.points` for the first point with `hash >= key_hash`, wrapping to index 0.
fn find_ketama_start_idx(ring: const proxy::KetamaRing&, key_hash: u32) -> i64 {
    let lo = ketama_lower_bound(ring, key_hash);
    return if lo >= ring.points.len { 0 } else { lo };
}

fn gcd_positive_i32(a_in: i32, b_in: i32) -> i32 {
    var a = max(a_in, 1);
    var b = max(b_in, 1);
    while b != 0 {
        let rem = a % b;
        a = b;
        b = rem;
    }
    return max(a, 1);
}

inline fn step_weighted_round_robin(bal: proxy::DynamicWeightBalancer&, n: i32) -> i64 {
    let next_idx = goose_core::add_sat_i64(bal.current_index, 1);
    bal.current_index = if next_idx >= n || next_idx < 0 { 0 } else { next_idx as i32 };
    if bal.current_index == 0 {
        let dec = goose_core::sub_sat_i64(bal.current_weight, bal.weight_gcd);
        bal.current_weight = min(max(dec, 0), 2147483647) as i32;
        if bal.current_weight <= 0 {
            bal.current_weight = bal.max_effective_weight;
        }
    }
    return bal.current_index;
}

// ---- Health Check Helpers --------------------------------------------------

inline fn handle_probing_success(health: proxy::UpstreamHealth&, successes: u32, threshold: u32) {
    if successes >= threshold {
        health.state = proxy::HealthState.Up;
    }
}

inline fn handle_down_success(health: proxy::UpstreamHealth&, successes: u32, threshold: u32) {
    health.state = proxy::HealthState.Probing;
    if successes >= threshold {
        health.state = proxy::HealthState.Up;
    }
}

inline fn is_valid_probe_path(path: const u8[:]) -> bool {
    guard path.len > 0 && path[0] == '/' else { return false; }
    for b in path {
        guard b > 0x20 && b < 0x7F else { return false; }
    }
    return true;
}

inline fn is_valid_probe_reason_phrase(reason: const u8[:]) -> bool {
    for b in reason {
        guard (b >= 0x20 && b <= 0x7E) || b >= 0x80 || b == '\t' else { return false; }
    }
    return true;
}

fn drain_warm_upstream_pool(warm_pool: net::UpstreamPool&) {
    net_internal::native_net_pool_lock();
    defer net_internal::native_net_pool_unlock();
    for &cur in warm_pool.entries {
        if cur.in_use {
            cur.epoll_events |= net::EPOLLRDHUP;
        } else if cur.healthy || cur.fd > 0 {
            if cur.fd > 0 {
                net::fd_close(cur.fd);
            }
            cur.fd = -1;
            cur.healthy = false;
        }
    }
}

fn find_probe_slot(checker: const proxy::ClusterHealthChecker&, target_idx: i32) -> i32 {
    guard target_idx >= 0 else { return HEALTH_SLOT_NONE; }
    for &slot, i in checker.slots {
        if slot.in_use && slot.target_idx == target_idx {
            return i as i32;
        }
    }
    return HEALTH_SLOT_NONE;
}

inline fn init_probe_slot(slot: proxy::TargetProbeSlot&, target_idx: i32) {
    slot.target_idx = target_idx;
    slot.health = proxy::UpstreamHealth { .. };
    slot.active_in_flight = false;
    slot.probe_start_ms = 0;
    slot.in_use = true;
}

inline fn clear_in_flight(slot: proxy::TargetProbeSlot&) {
    slot.active_in_flight = false;
    slot.probe_start_ms = 0;
}

// Defense(health-counter-sync): Preserves failure and probe success counters across threshold
// transitions instead of resetting to 0/1.
inline fn sync_cluster_target_health(
    cluster:    proxy::UpstreamCluster&,
    target_idx: i32,
    health:     const proxy::UpstreamHealth&,
    new_state:  proxy::HealthState,
) {
    guard target_idx >= 0 && target_idx < cluster.targets.len else { return; }
    let target .= cluster.targets[target_idx];
    let is_up = (new_state == proxy::HealthState.Up);
    target.is_healthy = is_up;
    let fails_i32 = min(health.consecutive_failures, 2147483647) as i32;
    let succ_i32 = min(health.consecutive_successes, 2147483647) as i32;
    if is_up {
        if health.consecutive_failures == 0 {
            target.fails = 0;
        } else {
            target.fails = max(target.fails, fails_i32);
        }
        target.health_state = proxy::UpstreamHealthState.Up;
    } else if new_state == proxy::HealthState.Probing {
        target.health_state = proxy::UpstreamHealthState.Probing;
        target.successes = max(succ_i32, 1);
    } else {
        target.fails = max(cluster.max_fails, fails_i32);
        target.health_state = proxy::UpstreamHealthState.Down;
    }
    if target_idx < cluster.dyn_balancer.entries.len {
        cluster.dyn_balancer.entries[target_idx].need_drain = !is_target_selectable(target);
        proxy::recompute_balancer_ratios(cluster.dyn_balancer);
    }
    update_cluster_circuit_state(cluster);
}

inline fn inc_timeouts_count(cnt: i32&) {
    let cur: i64 = cnt;
    cnt = min(goose_core::add_sat_i64(max(cur, 0), 1), 2147483647) as i32;
}

// ---- Upstream Authority & Connection Exchange Helpers ---------------------

inline fn is_target_concurrency_saturated(target: const proxy::UpstreamTarget&, max_conns: i32) -> bool {
    guard max_conns > 0 else { return false; }
    return target.active_conns > max_conns;
}

// UpstreamScheme selects the default port (80 vs 443) when formatting upstream `Host`
// authority headers in `format_upstream_authority`.
enum UpstreamScheme {
    // Plaintext HTTP upstream (default port 80).
    Http,
    // TLS HTTPS upstream (default port 443).
    Https,
}

fn append_upstream_authority_host(host: const u8[:], out: u8[..160]&) -> bool, bool {
    let _, after_colon, has_colon = host.split_once_byte(':');
    let is_bracketed = host[0] == '[';
    let is_bare_ipv6 = !is_bracketed && has_colon && after_colon.contains_byte(':');
    let has_port = if is_bracketed { goose_core::find(host, "]:") >= 0 } else { has_colon && !is_bare_ipv6 };
    if is_bare_ipv6 {
        guard out.try_set("[") && out.try_append(host) && out.try_push(']') else {
            return false, false;
        }
    } else {
        guard out.try_set(host) else { return false, false; }
    }
    return has_port, true;
}

// Formats upstream Host authority per RFC 9110 §7.2 and RFC 3986 §3.2.2,
// bracketing bare IPv6 literals and avoiding duplicate :port suffixes.
fn format_upstream_authority(
    host:          const u8[:],
    port:          u16,
    scheme:        UpstreamScheme,
    preserve_host: bool,
    out:           u8[..160]&,
) -> bool {
    guard host.len > 0 && host.len <= 128 else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };
    let has_port, ok_host = append_upstream_authority_host(host, out);
    guard ok_host else { return false; }
    let default_port: u16 = if scheme == UpstreamScheme.Https { 443 } else { 80 };
    if !preserve_host && !has_port && port != default_port && port > 0 {
        guard out.try_append(":") else { return false; }
        port.format_u64_dec(out);
    }
    committed = true;
    return true;
}

inline fn transport_from_upstream_fd(fd: i64) -> net::Transport {
    let pipe_slot, is_b_end, is_virt = net::decode_virtual_pipe_fd(fd);
    if is_virt {
        let p_gen = ((fd >> 16) & 0xFFF) as u32;
        return net::Transport.Virtual { pipe_slot: pipe_slot, gen: p_gen, is_b_end: is_b_end };
    }
    return net::Transport.Tcp { fd: fd };
}

fn acquire_warm_upstream_conn(
    pool:      net::StreamPool&,
    warm_pool: net::UpstreamPool&,
    pool_key:  const net::PoolKey&,
    now_ns:    i64,
    out_conn:  net::PooledConnection&,
) -> i32, i64, bool {
    let warm_fd, has_warm = net::acquire_upstream_conn(warm_pool, pool_key.origin_endpoint, 0, 0);
    guard has_warm && warm_fd > 0 else { return -1, -1, false; }

    let warm_t = transport_from_upstream_fd(warm_fd);
    let warm_cid = net::register_connection(
        pool, pool_key, net::NegotiatedProtocol.Http11, "", 1, now_ns,
    );
    if warm_cid > 0 {
        let w_idx = pool.find_connection_index(warm_cid);
        if w_idx >= 0 && w_idx < pool.conns.len {
            pool.conns[w_idx].transport = warm_t;
            return warm_cid, warm_fd, true;
        }
        pool.close_pooled_connection(warm_cid);
        let _ = net::release_upstream_conn(warm_pool, warm_fd, net::EPOLLRDHUP);
        return -1, -1, false;
    }

    out_conn = net::PooledConnection {
        conn_id:            0,
        key:                pool_key,
        protocol:           net::NegotiatedProtocol.Http11,
        transport:          warm_t,
        active_allocations: 1,
        ..
    };
    return 0, warm_fd, true;
}

inline fn build_upstream_pool_key(target: const proxy::UpstreamTarget&) -> net::PoolKey {
    let scheme = if target.use_tls {
        net::PoolScheme.Https
    } else if target.use_h2 {
        net::PoolScheme.H2c
    } else {
        net::PoolScheme.Http
    };
    let use_sni = target.use_tls && target.sni_host.len > 0;
    let key_host = if use_sni { target.sni_host[..] } else { target.host[..] };
    var tls_policy = net::TlsAndDnsPolicy { .. };
    if use_sni {
        let host_hash = core::wyhash64(target.host[..], 0x57494E47);
        tls_policy.target_network_id = if host_hash == 0 { 1 } else { host_hash };
    }
    return net::new_pool_key(
        scheme,
        key_host,
        target.port,
        net::new_direct_proxy_chain(),
        net::NetworkAnonymizationKey { .. },
        tls_policy,
    );
}

inline fn is_ip_literal_or_localhost(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    if host.eq_ascii_fold("localhost") { return true; }
    let _, ok_ip = url::parse_ip_addr(host);
    return ok_ip;
}

inline fn compute_upstream_tls_policy_hash(
    up_tls:   const proxy::UpstreamTlsConfig&,
    ca_store: tls::TrustStoreHandle,
    alpn_csv: const u8[:],
) -> u64 {
    var h = core::wyhash64(alpn_csv, 0x544C5350);
    h = core::hash_combine_u64(h, if up_tls.insecure_skip_verify { 1 } else { 0 });
    h = core::hash_combine_u64(h, if up_tls.use_system_roots { 1 } else { 0 });
    if up_tls.ca_pem_file.len > 0 {
        h = core::hash_combine_u64(h, core::wyhash64(up_tls.ca_pem_file[..], 0x43414631));
    }
    if up_tls.client_cert_pem_file.len > 0 {
        h = core::hash_combine_u64(h, core::wyhash64(up_tls.client_cert_pem_file[..], 0x4D544C53));
    }
    if up_tls.client_cert_der.len > 0 {
        h = core::hash_combine_u64(h, core::wyhash64(up_tls.client_cert_der[..], 0x44455231));
    }
    if tls::trust_store_is_valid(ca_store) {
        h = core::hash_combine_u64(h, tls::trust_store_len(ca_store) as u64);
        h = core::hash_combine_u64(h, tls::trust_store_policy_hash(ca_store));
    }
    return h;
}

// UpstreamProtoMode controls which ALPN protocol list `resolve_alpn_csv_for_mode`
// offers when dialing a TLS upstream.
enum UpstreamProtoMode {
    // Use configured `up_tls.alpn`, or `"h2,http/1.1"` when `allow_h2`, else `"http/1.1"`.
    Any,
    // Restrict ALPN to `"http/1.1"` (fails if explicit `up_tls.alpn` excludes `"http/1.1"`).
    Http1Only,
}

inline fn alpn_csv_has_token(alpn_csv: const u8[:], target: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(alpn_csv, ',');
    loop {
        let raw_tok, ok = goose_core::token_next(tok);
        guard ok else { break; }
        if raw_tok.trim_lws().eq_ascii_fold(target) {
            return true;
        }
    }
    return false;
}

fn resolve_alpn_csv_for_mode(
    up_tls:     const proxy::UpstreamTlsConfig&,
    allow_h2:   bool,
    proto_mode: UpstreamProtoMode,
) -> const u8[:], bool {
    if proto_mode == UpstreamProtoMode.Http1Only {
        if up_tls.alpn.len > 0 && !alpn_csv_has_token(up_tls.alpn[..], "http/1.1") {
            return "", false;
        }
        return "http/1.1", true;
    }
    if up_tls.alpn.len > 0 {
        return up_tls.alpn[..], true;
    }
    if allow_h2 {
        return "h2,http/1.1", true;
    }
    return "http/1.1", true;
}

inline fn build_upstream_pool_key_with_cfg(
    target:     const proxy::UpstreamTarget&,
    cfg:        const proxy::Config&,
    ca_store:   tls::TrustStoreHandle,
    proto_mode: UpstreamProtoMode = UpstreamProtoMode.Any,
) -> net::PoolKey {
    var pk = build_upstream_pool_key(target);
    if !target.use_tls {
        if proto_mode == UpstreamProtoMode.Http1Only {
            pk.scheme = net::PoolScheme.Http;
        } else if target.use_h2 || cfg.enable_h2_upstream {
            pk.scheme = net::PoolScheme.H2c;
        }
        return pk;
    }
    let up_tls .= cfg.upstream_tls;
    let alpn_csv, ok_alpn = resolve_alpn_csv_for_mode(
        up_tls, cfg.enable_h2_upstream || target.use_h2, proto_mode,
    );
    let eff_alpn = if ok_alpn { alpn_csv } else { "http/1.1" };
    let has_custom_ca = tls::trust_store_is_valid(ca_store) || up_tls.ca_pem_file.len > 0;
    let has_mtls = up_tls.client_cert_der.len > 0 || up_tls.client_cert_pem_file.len > 0;
    pk.tls_and_dns_policy.has_mtls_or_custom_ca = has_custom_ca || has_mtls;
    pk.tls_and_dns_policy.tls_policy_hash = compute_upstream_tls_policy_hash(up_tls, ca_store, eff_alpn);
    return pk;
}

fn bind_or_fallback_upstream_conn(
    pool:                  net::StreamPool&,
    pool_key:              const net::PoolKey&,
    neg_proto:             net::NegotiatedProtocol,
    max_streams:           i32,
    now_ns:                i64,
    trans:                 net::Transport&,
    ownership_transferred: bool&,
    out_conn:              net::PooledConnection&,
) -> i32, i64, bool {
    let new_cid = net::register_connection(pool, pool_key, neg_proto, "", max_streams, now_ns);
    if new_cid <= 0 {
        out_conn = net::PooledConnection {
            conn_id:                0,
            key:                    pool_key,
            protocol:               neg_proto,
            transport:              trans,
            active_allocations:     1,
            max_concurrent_streams: max_streams,
            ..
        };
        ownership_transferred = true;
        return 0, -1, true;
    }
    let c_idx = pool.find_connection_index(new_cid);
    guard c_idx >= 0 && c_idx < pool.conns.len else {
        pool.close_pooled_connection(new_cid);
        return -1, -1, false;
    }
    pool.conns[c_idx].transport = trans;
    match trans {
        Tls tl => tls::copy_slot_san_hosts(tl.cipher_slot, pool.conns[c_idx].san_hosts),
        _ => {},
    };
    ownership_transferred = true;
    return new_cid, -1, true;
}

fn dial_and_register_upstream_conn(
    pool:       net::StreamPool&,
    pool_key:   const net::PoolKey&,
    target:     const proxy::UpstreamTarget&,
    timeout_ms: u32,
    now_ns:     i64,
    ca_store:   tls::TrustStoreHandle,
    cfg:        const proxy::Config&,
    out_conn:   net::PooledConnection&,
    proto_mode: UpstreamProtoMode = UpstreamProtoMode.Any,
) -> i32, i64, bool {
    if proto_mode == UpstreamProtoMode.Http1Only && !target.use_tls &&
        (target.use_h2 || cfg.enable_h2_upstream) {
        return -1, -1, false;
    }
    let sock = net::tcp_connect(target.host[..], target.port, timeout_ms);
    guard sock > 0 else { return -1, -1, false; }
    var trans: net::Transport = net::Transport.Tcp { fd: sock };
    var ownership_transferred = false;
    defer if !ownership_transferred { trans.close(); };

    var neg_proto = if !target.use_tls && (target.use_h2 || cfg.enable_h2_upstream) {
        net::NegotiatedProtocol.Http2
    } else {
        net::NegotiatedProtocol.Http11
    };
    if target.use_tls {
        let tls_trans, neg_alpn, ok_tls = setup_upstream_tls_transport(
            sock, target, timeout_ms, ca_store, cfg.upstream_tls, cfg.enable_h2_upstream, proto_mode,
        );
        guard ok_tls else { return -1, -1, false; }
        trans = tls_trans;
        if neg_alpn[..] == "h2" { neg_proto = net::NegotiatedProtocol.Http2; }
    }
    if proto_mode == UpstreamProtoMode.Http1Only && neg_proto == net::NegotiatedProtocol.Http2 {
        return -1, -1, false;
    }

    let max_streams: i32 = if neg_proto == net::NegotiatedProtocol.Http2 { 128 } else { 1 };
    return bind_or_fallback_upstream_conn(
        pool, pool_key, neg_proto, max_streams, now_ns, trans, ownership_transferred, out_conn,
    );
}

struct AcquiredUpstreamConn {
    conn_id: i32  = -1,
    warm_fd: i64  = -1,
    reused:  bool = false,
    ok:      bool = false,
}

fn acquire_or_dial_upstream_conn(
    pool:       net::StreamPool&,
    warm_pool:  net::UpstreamPool&,
    target:     const proxy::UpstreamTarget&,
    timeout_ms: u32,
    now_ns:     i64,
    ca_store:   tls::TrustStoreHandle,
    out_conn:   net::PooledConnection&,
    cfg:        const proxy::Config& = proxy::Config { .. },
    skip_pool:  bool                 = false,
    proto_mode: UpstreamProtoMode    = UpstreamProtoMode.Any,
) -> AcquiredUpstreamConn {
    out_conn = net::PooledConnection { .. };
    if proto_mode == UpstreamProtoMode.Http1Only && !target.use_tls &&
        (target.use_h2 || cfg.enable_h2_upstream) {
        return AcquiredUpstreamConn { .. };
    }
    let pool_key = build_upstream_pool_key_with_cfg(target, cfg, ca_store, proto_mode);
    if !skip_pool {
        let existing_cid, has_pooled = net::acquire_pooled_connection(pool, pool_key, "", now_ns);
        if has_pooled && existing_cid > 0 {
            let c_idx = pool.find_connection_index(existing_cid);
            let is_h2_mismatch = proto_mode == UpstreamProtoMode.Http1Only &&
                c_idx >= 0 && c_idx < pool.conns.len &&
                pool.conns[c_idx].protocol == net::NegotiatedProtocol.Http2;
            if !is_h2_mismatch {
                return AcquiredUpstreamConn { conn_id: existing_cid, warm_fd: -1, reused: true, ok: true };
            }
            pool.release_connection(existing_cid, now_ns);
        }
        if !target.use_tls && !target.use_h2 && !cfg.enable_h2_upstream {
            let w_cid, w_fd, ok_warm = acquire_warm_upstream_conn(pool, warm_pool, pool_key, now_ns, out_conn);
            if ok_warm {
                return AcquiredUpstreamConn { conn_id: w_cid, warm_fd: w_fd, reused: true, ok: true };
            }
        }
    }

    let cid, wfd, ok_dial = dial_and_register_upstream_conn(
        pool, pool_key, target, timeout_ms, now_ns, ca_store, cfg, out_conn, proto_mode,
    );
    return AcquiredUpstreamConn { conn_id: cid, warm_fd: wfd, reused: false, ok: ok_dial };
}

inline fn finalize_proxy_upstream_conn(
    rp:        proxy::ReverseProxy&,
    pool:      net::StreamPool&,
    conn_id:   i32,
    c_idx:     i64,
    warm_fd:   i64,
    can_reuse: bool,
    now_ns:    i64,
) {
    if warm_fd > 0 {
        if c_idx >= 0 && c_idx < pool.conns.len {
            pool.conns[c_idx].transport = net::Transport.Disconnected;
        }
        pool.close_pooled_connection(conn_id);
        let ev: u32 = if can_reuse { 0 } else { net::EPOLLRDHUP };
        let _ = net::release_upstream_conn(rp.warm_upstreams, warm_fd, ev);
        return;
    }
    if can_reuse {
        pool.release_connection(conn_id, now_ns);
    } else if proxy::h2_pool_has_active_streams(rp.h2_pool, conn_id) {
        if c_idx >= 0 && c_idx < pool.conns.len {
            pool.conns[c_idx].no_new_exchanges = true;
        }
        pool.release_connection(conn_id, now_ns);
    } else {
        proxy::h2_pool_close_conn(rp.h2_pool, conn_id);
        pool.close_pooled_connection(conn_id);
    }
}

fn read_and_parse_upstream_headers<B>(
    conn:       net::PooledConnection&,
    hdr_buf:    B&,
    out_resp:   http::Response&,
    timeout_ms: u32,
) -> i64, bool {
    let hdr_end_idx, ok_hdr = wing::read_response_headers_into(conn, hdr_buf, timeout_ms);
    let rx = hdr_buf[..];
    guard ok_hdr && hdr_end_idx >= 0 && hdr_end_idx <= rx.len - 4 else { return -1, false; }
    guard wing::parse_response_headers(rx[..hdr_end_idx], out_resp) else { return -1, false; }
    return hdr_end_idx + 4, true;
}

// HintCaptureMode controls whether `exchange_prepared_wire_impl` records interim
// HTTP 103 Early Hints headers while reading up to 5 consecutive 1xx responses.
enum HintCaptureMode {
    // Discard interim 1xx headers without populating `out_early_hints`.
    Ignore,
    // Populate `out_early_hints` from interim 103 responses before the final response.
    Capture,
}

// Defense(proxy-exchange-1xx-cap): Resets out_resp, stages and clears conn.rx_buf before pumping
// body, and caps consecutive interim 1xx responses at 5.
fn exchange_prepared_wire_impl(
    conn:            net::PooledConnection&,
    method:          const u8[:],
    wire_req:        const u8[:],
    out_resp:        http::Response&,
    out_early_hints: http::EarlyHintsResponse&,
    hint_mode:       HintCaptureMode,
    timeout_ms:      u32,
) -> proxy::WireReuse, bool {
    http::reset_response(out_resp);
    out_early_hints = http::EarlyHintsResponse { .. };
    guard wing::send_all(conn.transport, wire_req) else { return proxy::WireReuse.Close, false; }

    var hdr_buf: u8[..16384] = [];
    if conn.rx_buf.len > 0 {
        guard hdr_buf.try_append(conn.rx_buf[..]) else { return proxy::WireReuse.Close, false; }
        conn.rx_buf.clear();
    }

    var parsed_req = http::new_request(method, "/");
    let crlf_end = goose_core::fast_find_crlfcrlf(wire_req);
    if crlf_end >= 0 {
        let hdr_end = min(max(goose_core::add_sat_i64(crlf_end, 4), 0), wire_req.len);
        let _ = http::parse_request_headers(wire_req[..hdr_end], parsed_req.headers);
    }
    // RFC 9110 Section 15.2: Informational 1xx - cap consecutive 1xx interim responses to 5.
    for _ in 5 {
        let leftover_start, ok_hdr = read_and_parse_upstream_headers(conn, hdr_buf, out_resp, timeout_ms);
        let rx = hdr_buf[..];
        guard ok_hdr && leftover_start >= 0 && leftover_start <= rx.len else {
            return proxy::WireReuse.Close, false;
        }
        let sc = out_resp.status_code;
        let is_interim = sc >= 100 && sc < 200 && sc != 101;
        guard is_interim else {
            let ok_body, keep_alive = wing::pump_response_body(
                conn, parsed_req, out_resp, rx[leftover_start..], timeout_ms,
            );
            let is_tunnel_or_upgrade = (sc == 101) ||
                (method.eq_ascii_fold("CONNECT") && sc >= 200 && sc < 300);
            let reuse = if keep_alive && !is_tunnel_or_upgrade {
                proxy::WireReuse.KeepAlive
            } else {
                proxy::WireReuse.Close
            };
            return reuse, ok_body;
        }
        // RFC 9112 Section 6.3: Message Body Length - 1xx responses MUST NOT carry Transfer-Encoding or Content-Length.
        guard !out_resp.had_te_cl_conflict &&
            !http::has_header(out_resp.headers, "Transfer-Encoding") &&
            !http::has_header(out_resp.headers, "Content-Length") else {
            return proxy::WireReuse.Close, false;
        }
        if sc == 103 && hint_mode == HintCaptureMode.Capture {
            var up_tmp = proxy::UpstreamResponse { early_hints: out_early_hints, .. };
            proxy::capture_upstream_early_hints(out_resp, up_tmp);
            out_early_hints = up_tmp.early_hints;
        }
        hdr_buf.compact_wire_buffer(leftover_start);
    }
    return proxy::WireReuse.Close, false;
}

// ---- Active Probe I/O & RTT Helpers ----------------------------------------

inline fn calc_probe_rtt_us(start_inst: core::MonotonicInstant) -> u32 {
    let elapsed_us = core::as_micros(core::duration_since(core::monotonic_now(), start_inst));
    return min(max(elapsed_us, 1), 0xFFFFFFFF) as u32;
}

fn setup_pure_upstream_tls_transport(
    fd:         i64,
    sni:        const u8[:],
    alpn_csv:   const u8[:],
    timeout_ms: u32,
    ca_store:   tls::TrustStoreHandle,
    up_tls:     const proxy::UpstreamTlsConfig&,
) -> net::Transport, u8[..64], bool {
    var neg_alpn: u8[..64] = [];
    var tls_cfg = tls::ClientHandshakeConfig {
        use_system_roots:     up_tls.use_system_roots,
        insecure_skip_verify: up_tls.insecure_skip_verify,
        handshake_timeout_ms: timeout_ms,
        ..
    };
    defer core::secure_zeroize_32(tls_cfg.client_priv_seed);
    guard tls_cfg.server_name.try_set(sni) else { return net::Transport.Tcp { fd: fd }, neg_alpn, false; }
    guard tls_cfg.alpn.try_set(alpn_csv) else { return net::Transport.Tcp { fd: fd }, neg_alpn, false; }
    if tls::trust_store_is_valid(ca_store) {
        tls_cfg.trust_store = ca_store;
        tls_cfg.use_system_roots = false;
    }
    if up_tls.client_cert_der.len > 0 {
        guard tls_cfg.client_cert_der.try_set(up_tls.client_cert_der[..]) else {
            return net::Transport.Tcp { fd: fd }, neg_alpn, false;
        }
        tls_cfg.client_priv_seed = up_tls.client_priv_seed;
        tls_cfg.client_key_kind = up_tls.client_key_kind;
    }
    let slot_idx, ok_tls = tls::client_handshake(fd, tls_cfg);
    guard ok_tls else { return net::Transport.Tcp { fd: fd }, neg_alpn, false; }
    let _ = neg_alpn.try_set(tls::session_alpn(slot_idx));
    return net::Transport.Tls {
        fd:            fd,
        record_seq_rx: 0,
        record_seq_tx: 0,
        cipher_slot:   slot_idx,
        cipher_gen:    tls::cipher_slot_generation(slot_idx),
    }, neg_alpn, true;
}

fn setup_backend_upstream_tls_transport(
    fd:         i64,
    sni:        const u8[:],
    alpn_csv:   const u8[:],
    timeout_ms: u32,
    ca_store:   tls::TrustStoreHandle,
    up_tls:     const proxy::UpstreamTlsConfig&,
) -> net::Transport, u8[..64], bool {
    var empty_alpn: u8[..64] = [];
    var bcfg = tls::TlsBackendConfig {
        kind:                 up_tls.backend,
        is_server:            false,
        use_system_roots:     up_tls.use_system_roots,
        insecure_skip_verify: up_tls.insecure_skip_verify,
        ..
    };
    defer core::secure_zeroize_32(bcfg.priv_seed);
    guard bcfg.server_name.try_set(sni) else { return net::Transport.Tcp { fd: fd }, empty_alpn, false; }
    guard encode_alpn_csv_to_wire_64(alpn_csv, bcfg.alpn_wire) else {
        return net::Transport.Tcp { fd: fd }, empty_alpn, false;
    }
    if tls::trust_store_is_valid(ca_store) {
        bcfg.trust_store = ca_store;
        bcfg.use_system_roots = false;
    }
    if up_tls.ca_pem_file.len > 0 {
        guard bcfg.ca_file.try_set(up_tls.ca_pem_file[..]) else {
            return net::Transport.Tcp { fd: fd }, empty_alpn, false;
        }
        bcfg.use_system_roots = false;
    }
    if up_tls.client_cert_pem_file.len > 0 || up_tls.client_key_pem_file.len > 0 {
        guard up_tls.client_cert_pem_file.len > 0 && up_tls.client_key_pem_file.len > 0 &&
            bcfg.cert_pem_file.try_set(up_tls.client_cert_pem_file[..]) &&
            bcfg.key_pem_file.try_set(up_tls.client_key_pem_file[..]) else {
            return net::Transport.Tcp { fd: fd }, empty_alpn, false;
        }
    }
    if up_tls.client_cert_der.len > 0 {
        guard bcfg.cert_der.try_set(up_tls.client_cert_der[..]) else {
            return net::Transport.Tcp { fd: fd }, empty_alpn, false;
        }
        bcfg.priv_seed = up_tls.client_priv_seed;
        bcfg.key_kind = up_tls.client_key_kind;
    }
    let ep_slot, neg_alpn, st = tls::endpoint_client_handshake_fd(fd, bcfg, timeout_ms);
    guard st == tls::TlsBackendStatus.Ok && ep_slot >= 0 else {
        return net::Transport.Tcp { fd: fd }, empty_alpn, false;
    }
    return net::Transport.TlsBackend { fd: fd, endpoint_slot: ep_slot }, neg_alpn, true;
}

fn setup_upstream_tls_transport(
    fd:         i64,
    target:     const proxy::UpstreamTarget&,
    timeout_ms: u32,
    ca_store:   tls::TrustStoreHandle,
    up_tls:     const proxy::UpstreamTlsConfig&,
    enable_h2:  bool,
    proto_mode: UpstreamProtoMode = UpstreamProtoMode.Any,
) -> net::Transport, u8[..64], bool {
    let sni = if target.sni_host.len > 0 { target.sni_host[..] } else { target.host[..] };
    let alpn_csv, ok_alpn = resolve_alpn_csv_for_mode(up_tls, enable_h2 || target.use_h2, proto_mode);
    guard ok_alpn else {
        var empty_alpn: u8[..64] = [];
        return net::Transport.Tcp { fd: fd }, empty_alpn, false;
    }
    let has_pem_files = up_tls.ca_pem_file.len > 0 ||
        up_tls.client_cert_pem_file.len > 0 ||
        up_tls.client_key_pem_file.len > 0;
    let prefer_pure = !has_pem_files &&
        (up_tls.backend == tls::TlsBackendKind.PureGoose ||
         up_tls.client_cert_der.len > 0 ||
         tls::trust_store_is_valid(ca_store));
    if prefer_pure {
        return setup_pure_upstream_tls_transport(fd, sni, alpn_csv, timeout_ms, ca_store, up_tls);
    }
    return setup_backend_upstream_tls_transport(fd, sni, alpn_csv, timeout_ms, ca_store, up_tls);
}

fn setup_probe_tls_transport(
    fd:         i64,
    target:     const proxy::UpstreamTarget&,
    timeout_ms: u32,
    ca_store:   tls::TrustStoreHandle,
    up_tls:     const proxy::UpstreamTlsConfig& = proxy::DEFAULT_UPSTREAM_TLS,
) -> net::Transport, bool {
    var probe_tls = up_tls;
    defer core::secure_zeroize_32(probe_tls.client_priv_seed);
    let _ = probe_tls.alpn.try_set("http/1.1");
    let trans, _, ok = setup_upstream_tls_transport(
        fd, target, timeout_ms, ca_store, probe_tls, false, UpstreamProtoMode.Http1Only,
    );
    return trans, ok;
}

fn read_probe_status_wire(
    trans:       net::Transport&,
    rx_buf:      u8[..512]&,
    start_inst:  core::MonotonicInstant,
    eff_timeout: u32,
) {
    let eff_timeout_ms: i64 = eff_timeout;
    var chunk: u8[512] = [0; 512];
    while rx_buf.len < rx_buf.cap {
        let raw_elapsed = core::as_millis(core::duration_since(core::monotonic_now(), start_inst));
        let elapsed_ms = max(raw_elapsed, 0);
        guard elapsed_ms < eff_timeout_ms else { break; }
        let remaining_ms = (eff_timeout_ms - elapsed_ms) as u32;
        let rem = rx_buf.cap - rx_buf.len;
        let n = trans.recv_slice(chunk[..rem], remaining_ms);
        guard n > 0 && n <= chunk.len else { break; }
        guard rx_buf.try_append(chunk[..n]) else { break; }
        if goose_core::find_crlf(rx_buf[..]) >= 0 { break; }
    }
}

fn run_active_probe_io(
    target:          const proxy::UpstreamTarget&,
    req_wire:        const u8[:],
    expected_status: u16,
    timeout_ms:      u64,
    ca_store:        tls::TrustStoreHandle,
    up_tls:          const proxy::UpstreamTlsConfig& = proxy::DEFAULT_UPSTREAM_TLS,
) -> u32, bool {
    let eff_timeout = min(max(timeout_ms, 1), 0xFFFFFFFF) as u32;
    let start_inst = core::monotonic_now();
    let fd = net::tcp_connect(target.host[..], target.port, eff_timeout);
    guard fd > 0 else { return 0, false; }

    var trans: net::Transport = net::Transport.Tcp { fd: fd };
    defer trans.close();

    if target.use_tls {
        let tls_trans, ok_tls = setup_probe_tls_transport(fd, target, eff_timeout, ca_store, up_tls);
        guard ok_tls else { return 0, false; }
        trans = tls_trans;
    }

    guard wing::send_all(trans, req_wire) else { return 0, false; }

    var rx_buf: u8[..512] = [];
    read_probe_status_wire(trans, rx_buf, start_inst, eff_timeout);
    guard proxy::evaluate_probe_response(rx_buf[..], expected_status) else { return 0, false; }
    return calc_probe_rtt_us(start_inst), true;
}

// ---- Async Non-Blocking Active Probe Helpers -------------------------------

fn encode_alpn_csv_to_wire_64(alpn_csv: const u8[:], out_wire: u8[..64]&) -> bool {
    out_wire.clear();
    var committed = false;
    defer if !committed { out_wire.clear(); };
    var tok = goose_core::make_byte_tokenizer(alpn_csv, ',');
    loop {
        let raw_tok, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let proto = raw_tok.trim_lws();
        guard proto.len > 0 && proto.len <= 255 else { continue; }
        guard out_wire.try_push(proto.len as u8) && out_wire.try_append(proto) else {
            return false;
        }
    }
    committed = true;
    return out_wire.len > 0;
}

fn cleanup_async_probe_slot(slot: proxy::TargetProbeSlot&) {
    if !slot.tls_ep.closed {
        tls::tls_endpoint_close(slot.tls_ep);
    }
    if slot.probe_fd > 0 {
        net::fd_close(slot.probe_fd);
        slot.probe_fd = -1;
    }
    slot.use_tls_ep = false;
    slot.stage = proxy::AsyncProbeStage.Idle;
    slot.tx_buf.clear();
    slot.tx_sent = 0;
    slot.tls_tx_buf.clear();
    slot.tls_tx_sent = 0;
    slot.rx_buf.clear();
}

fn open_async_probe_tls(
    slot:     proxy::TargetProbeSlot&,
    target:   const proxy::UpstreamTarget&,
    ca_store: tls::TrustStoreHandle,
    up_tls:   const proxy::UpstreamTlsConfig& = proxy::DEFAULT_UPSTREAM_TLS,
) -> bool {
    var bcfg = tls::TlsBackendConfig {
        kind:                 up_tls.backend,
        is_server:            false,
        use_system_roots:     up_tls.use_system_roots,
        insecure_skip_verify: up_tls.insecure_skip_verify,
        ..
    };
    defer core::secure_zeroize_32(bcfg.priv_seed);
    let sni = if target.sni_host.len > 0 { target.sni_host[..] } else { target.host[..] };
    guard bcfg.server_name.try_set(sni) else { return false; }
    guard encode_alpn_csv_to_wire_64("http/1.1", bcfg.alpn_wire) else { return false; }
    if tls::trust_store_is_valid(ca_store) {
        bcfg.trust_store = ca_store;
        bcfg.use_system_roots = false;
    }
    if up_tls.ca_pem_file.len > 0 {
        guard bcfg.ca_file.try_set(up_tls.ca_pem_file[..]) else { return false; }
        bcfg.use_system_roots = false;
    }
    if up_tls.client_cert_pem_file.len > 0 || up_tls.client_key_pem_file.len > 0 {
        guard up_tls.client_cert_pem_file.len > 0 && up_tls.client_key_pem_file.len > 0 &&
            bcfg.cert_pem_file.try_set(up_tls.client_cert_pem_file[..]) &&
            bcfg.key_pem_file.try_set(up_tls.client_key_pem_file[..]) else {
            return false;
        }
    }
    if up_tls.client_cert_der.len > 0 {
        guard bcfg.cert_der.try_set(up_tls.client_cert_der[..]) else { return false; }
        bcfg.priv_seed = up_tls.client_priv_seed;
        bcfg.key_kind = up_tls.client_key_kind;
    }
    let ep, st = tls::tls_endpoint_open(bcfg);
    guard st == tls::TlsBackendStatus.Ok else { return false; }
    slot.tls_ep = ep;
    slot.use_tls_ep = true;
    return true;
}

inline fn send_async_probe_tls_tx_buf(slot: proxy::TargetProbeSlot&) -> i32 {
    let tx_len = slot.tls_tx_buf.len;
    while slot.tls_tx_sent >= 0 && slot.tls_tx_sent < tx_len {
        let tx_off = slot.tls_tx_sent;
        guard tx_off >= 0 && tx_off < slot.tls_tx_buf.len else { break; }
        let rem = slot.tls_tx_buf[tx_off..];
        let sent = net::fd_send(slot.probe_fd, rem);
        if sent == -2 { return 0; }
        guard sent > 0 && sent <= rem.len else { return -1; }
        slot.tls_tx_sent += sent;
    }
    slot.tls_tx_buf.clear();
    slot.tls_tx_sent = 0;
    return 1;
}

fn flush_async_probe_tls_tx(slot: proxy::TargetProbeSlot&) -> i32 {
    var tmp: u8[2048] = [0; 2048];
    for _ in 32 {
        let rc = send_async_probe_tls_tx_buf(slot);
        guard rc > 0 else { return rc; }
        let n, st = tls::tls_endpoint_drain_wire(slot.tls_ep, tmp[..]);
        guard st == tls::TlsBackendStatus.Ok else { return -1; }
        if n == 0 { return 1; }
        guard n > 0 && n <= tmp.len && slot.tls_tx_buf.try_set(tmp[..n]) else { return -1; }
    }
    return 0;
}

inline fn feed_async_probe_hs_rx(slot: proxy::TargetProbeSlot&, rx_tmp: u8[4096]&) -> i32 {
    let n_rx = net::fd_recv(slot.probe_fd, rx_tmp[..], 0);
    if n_rx == -2 { return 0; }
    guard n_rx > 0 && n_rx <= rx_tmp.len else { return -1; }
    let _, fed_st = tls::tls_endpoint_feed_wire(slot.tls_ep, rx_tmp[..n_rx]);
    guard fed_st == tls::TlsBackendStatus.Ok || fed_st == tls::TlsBackendStatus.WantWrite else {
        return -1;
    }
    return 2;
}

inline fn step_async_probe_tls_once(slot: proxy::TargetProbeSlot&, rx_tmp: u8[4096]&) -> i32 {
    let fl = flush_async_probe_tls_tx(slot);
    guard fl > 0 else { return fl; }
    let st = tls::tls_endpoint_step_handshake(slot.tls_ep);
    let fl2 = flush_async_probe_tls_tx(slot);
    guard fl2 >= 0 else { return -1; }
    if st == tls::TlsBackendStatus.Ok { return if fl2 == 1 { 1 } else { 0 }; }
    if st == tls::TlsBackendStatus.WantWrite { return if fl2 == 0 { 0 } else { 2 }; }
    guard st == tls::TlsBackendStatus.WantRead else { return -1; }
    return feed_async_probe_hs_rx(slot, rx_tmp);
}

fn step_async_probe_tls_hs(slot: proxy::TargetProbeSlot&) -> i32 {
    var rx_tmp: u8[4096] = [0; 4096];
    for _ in 16 {
        let step = step_async_probe_tls_once(slot, rx_tmp);
        if step != 2 { return step; }
    }
    return 0;
}

inline fn step_async_probe_send_plain(slot: proxy::TargetProbeSlot&) -> i32 {
    let tx_len = slot.tx_buf.len;
    while slot.tx_sent >= 0 && slot.tx_sent < tx_len {
        let tx_off = slot.tx_sent;
        guard tx_off >= 0 && tx_off < slot.tx_buf.len else { break; }
        let rem = slot.tx_buf[tx_off..];
        let sent = net::fd_send(slot.probe_fd, rem);
        if sent == -2 { return 0; }
        guard sent > 0 && sent <= rem.len else { return -1; }
        slot.tx_sent += sent;
    }
    return 1;
}

inline fn step_async_probe_send_tls(slot: proxy::TargetProbeSlot&) -> i32 {
    let tx_len = slot.tx_buf.len;
    for _ in 64 {
        let tx_off = slot.tx_sent;
        guard tx_off >= 0 && tx_off < tx_len && tx_off < slot.tx_buf.len else { break; }
        let nw, st = tls::tls_endpoint_write_app(slot.tls_ep, slot.tx_buf[tx_off..]);
        let fl = flush_async_probe_tls_tx(slot);
        guard fl >= 0 else { return -1; }
        if nw > 0 {
            slot.tx_sent += min(nw, tx_len - tx_off);
            if fl == 0 { return 0; }
            continue;
        }
        guard st == tls::TlsBackendStatus.WantWrite else { return -1; }
        if fl == 0 { return 0; }
    }
    guard slot.tx_sent >= tx_len else { return -1; }
    return flush_async_probe_tls_tx(slot);
}

fn step_async_probe_send(slot: proxy::TargetProbeSlot&) -> i32 {
    if !slot.use_tls_ep {
        return step_async_probe_send_plain(slot);
    }
    return step_async_probe_send_tls(slot);
}

fn step_async_probe_recv_plain(slot: proxy::TargetProbeSlot&, expected_status: u16) -> i32 {
    var chunk: u8[512] = [0; 512];
    let rem = goose_core::sub_sat_i64(slot.rx_buf.cap, slot.rx_buf.len);
    let take = min(rem, chunk.len);
    guard take > 0 && take <= chunk.len else {
        return if proxy::evaluate_probe_response(slot.rx_buf[..], expected_status) { 1 } else { -1 };
    }
    let n = net::fd_recv(slot.probe_fd, chunk[..take], 0);
    if n == -2 { return 0; }
    if n == 0 {
        return if proxy::evaluate_probe_response(slot.rx_buf[..], expected_status) { 1 } else { -1 };
    }
    guard n > 0 && n <= take && slot.rx_buf.try_append(chunk[..n]) else { return -1; }
    if goose_core::find_crlf(slot.rx_buf[..]) >= 0 {
        return if proxy::evaluate_probe_response(slot.rx_buf[..], expected_status) { 1 } else { -1 };
    }
    return 0;
}

fn feed_async_probe_tls_wire(slot: proxy::TargetProbeSlot&) -> i64, bool {
    var wire_in: u8[2048] = [0; 2048];
    let n_w = net::fd_recv(slot.probe_fd, wire_in[..], 0);
    guard n_w != -1 else { return -1, false; }
    if n_w > 0 && n_w <= wire_in.len {
        let fed_n, fst = tls::tls_endpoint_feed_wire(slot.tls_ep, wire_in[..n_w]);
        guard fed_n == n_w && (fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantWrite) else {
            return n_w, false;
        }
    }
    return n_w, true;
}

inline fn read_async_probe_tls_app_step(
    slot:  proxy::TargetProbeSlot&,
    n_w:   i64,
    chunk: u8[512]&,
) -> i32 {
    let rem = goose_core::sub_sat_i64(slot.rx_buf.cap, slot.rx_buf.len);
    let take = min(rem, chunk.len);
    guard take > 0 && take <= chunk.len else { return 2; }
    let nr, rst = tls::tls_endpoint_read_app(slot.tls_ep, chunk[..take]);
    if nr > 0 && nr <= take {
        guard slot.rx_buf.try_append(chunk[..nr]) else { return -1; }
        return if goose_core::find_crlf(slot.rx_buf[..]) >= 0 { 2 } else { 3 };
    }
    if rst == tls::TlsBackendStatus.Ok { return 3; }
    if rst == tls::TlsBackendStatus.Closed { return 2; }
    guard rst == tls::TlsBackendStatus.WantRead else { return -1; }
    return if n_w == 0 { 2 } else { 0 };
}

fn step_async_probe_recv_tls(slot: proxy::TargetProbeSlot&, expected_status: u16) -> i32 {
    let n_w, ok_feed = feed_async_probe_tls_wire(slot);
    guard ok_feed else { return -1; }
    var chunk: u8[512] = [0; 512];
    for _ in 16 {
        let rc = read_async_probe_tls_app_step(slot, n_w, chunk);
        if rc == 3 { continue; }
        if rc == 2 {
            return if proxy::evaluate_probe_response(slot.rx_buf[..], expected_status) { 1 } else { -1 };
        }
        return rc;
    }
    return 0;
}

fn step_async_probe_recv(slot: proxy::TargetProbeSlot&, expected_status: u16) -> i32 {
    if !slot.use_tls_ep {
        return step_async_probe_recv_plain(slot, expected_status);
    }
    return step_async_probe_recv_tls(slot, expected_status);
}

inline fn step_async_probe_connect(
    slot:     proxy::TargetProbeSlot&,
    target:   const proxy::UpstreamTarget&,
    ca_store: tls::TrustStoreHandle,
    up_tls:   const proxy::UpstreamTlsConfig& = proxy::DEFAULT_UPSTREAM_TLS,
) -> i32 {
    let p = net::tcp_connect_poll(slot.probe_fd);
    if p == 1 { return 0; }
    guard p == 0 && net_internal::tcp_connect_finish(slot.probe_fd) else { return -1; }
    if slot.use_tls_ep {
        guard open_async_probe_tls(slot, target, ca_store, up_tls) else { return -1; }
        slot.stage = proxy::AsyncProbeStage.TlsHandshaking;
    } else {
        slot.stage = proxy::AsyncProbeStage.SendingRequest;
    }
    return 1;
}

fn step_async_probe_state(
    slot:            proxy::TargetProbeSlot&,
    target:          const proxy::UpstreamTarget&,
    expected_status: u16,
    ca_store:        tls::TrustStoreHandle,
    up_tls:          const proxy::UpstreamTlsConfig& = proxy::DEFAULT_UPSTREAM_TLS,
) -> i32 {
    if slot.stage == proxy::AsyncProbeStage.Connecting {
        let rc = step_async_probe_connect(slot, target, ca_store, up_tls);
        if rc <= 0 { return rc; }
    }
    if slot.stage == proxy::AsyncProbeStage.TlsHandshaking {
        let hs = step_async_probe_tls_hs(slot);
        if hs <= 0 { return hs; }
        slot.stage = proxy::AsyncProbeStage.SendingRequest;
    }
    if slot.stage == proxy::AsyncProbeStage.SendingRequest {
        let snd = step_async_probe_send(slot);
        if snd <= 0 { return snd; }
        slot.stage = proxy::AsyncProbeStage.ReadingResponse;
    }
    if slot.stage == proxy::AsyncProbeStage.ReadingResponse {
        return step_async_probe_recv(slot, expected_status);
    }
    return -1;
}

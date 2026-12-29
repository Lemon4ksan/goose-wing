// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Layer 7 Active Background Health Check Prober and Target Lifecycle Engine.
// Implements active background health probing, HTTP wire probe generation,
// response status code validation, consecutive success/failure thresholds,
// and state machine transitions: UP, DOWN, PROBING (RFC 9110).
// ============================================================================
// Active Health Checker (proxy/health_check.goose, RFC 9110)
// ----------------------------------------------------------------------------
//   Down --(healthy_threshold passes)--> Up
//   Up --(unhealthy_threshold fails/timeouts)--> Down
//   Down / Up -> enter_probing_state -> Probing -> on_probe_{success,failure}
//   ClusterHealthChecker: sync_cluster_targets -> step_async_health_probes
//
// Usage:
//   var hc = proxy::new_cluster_health_checker();
//   let _ = hc.register_target_for_probing(0);
// ============================================================================
namespace wing_proxy;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import net.tcp;
import net.transport;
import tls.types;
import tls.backend;
import .load_balancer;
import .internal;

namespace core = wing_core;
namespace net = wing_net;
namespace proxy_internal = wing_proxy_internal;
namespace tls = wing_tls;

// HealthState tracks the active health-checker state machine inside `UpstreamHealth`
// (`proxy/health_check.goose`). Separate from `UpstreamHealthState` in
// `proxy/load_balancer.goose`; `sync_slot_from_cluster` and `sync_cluster_target_health`
// keep the two in sync. Default is `Up`.
enum HealthState {
    // Target is healthy and eligible for traffic.
    Up,
    // Target failed `unhealthy_threshold` consecutive probes (or failed while `Probing`).
    Down,
    // Half-open verification state: a single failure drops back to `Down`, while
    // `healthy_threshold` consecutive successes restore `Up`.
    Probing,
}

struct HealthCheckConfig {
    interval_ms:         u64      = 5000,
    timeout_ms:          u64      = 2000,
    healthy_threshold:   u32      = 2,
    unhealthy_threshold: u32      = 3,
    expected_status:     u16      = 200,
    path:                u8[..64] = "/healthz",
}

// Configures health check probing parameters with safety bounds.
fn new_health_check_config(
    interval_ms:      u64 = 5000,
    timeout_ms:       u64 = 2000,
    healthy_thresh:   u32 = 2,
    unhealthy_thresh: u32 = 3,
) -> HealthCheckConfig {
    return HealthCheckConfig {
        interval_ms:         if interval_ms > 0 { interval_ms } else { 5000 },
        timeout_ms:          if timeout_ms > 0 { timeout_ms } else { 2000 },
        healthy_threshold:   if healthy_thresh > 0 { healthy_thresh } else { 2 },
        unhealthy_threshold: if unhealthy_thresh > 0 { unhealthy_thresh } else { 3 },
        expected_status:     200,
        ..
    };
}

struct UpstreamHealth {
    state:                 HealthState = HealthState.Up,
    consecutive_successes: u32         = 0,
    consecutive_failures:  u32         = 0,
    last_probe_time_ms:    u64         = 0,
    last_rtt_us:           u32         = 0,
    total_probes:          u64         = 0,
    failed_probes:         u64         = 0,
}

// Transitions target state upon probe or request success.
fn record_probe_success(health: UpstreamHealth&, rtt_us: u32, config: const HealthCheckConfig&) -> HealthState {
    health.consecutive_failures = 0;
    let successes = goose_core::add_sat_u32(health.consecutive_successes, 1);
    health.consecutive_successes = successes;
    health.total_probes = goose_core::add_sat_u64(health.total_probes, 1);
    health.last_rtt_us = rtt_us;

    if health.state == HealthState.Probing {
        proxy_internal::handle_probing_success(health, successes, config.healthy_threshold);
    } else if health.state == HealthState.Down {
        proxy_internal::handle_down_success(health, successes, config.healthy_threshold);
    }

    return health.state;
}

// Transitions target state upon probe or request failure.
fn record_probe_failure(health: UpstreamHealth&, config: const HealthCheckConfig&) -> HealthState {
    health.consecutive_successes = 0;
    let fails = goose_core::add_sat_u32(health.consecutive_failures, 1);
    health.consecutive_failures = fails;
    health.total_probes = goose_core::add_sat_u64(health.total_probes, 1);
    health.failed_probes = goose_core::add_sat_u64(health.failed_probes, 1);

    if fails >= config.unhealthy_threshold || health.state == HealthState.Probing {
        health.state = HealthState.Down;
    }

    return health.state;
}

// Initiates probing state for a down target.
fn enter_probing_state(health: UpstreamHealth&) -> bool {
    guard health.state == HealthState.Down else { return false; }
    health.state = HealthState.Probing;
    health.consecutive_successes = 0;
    return true;
}

// Serializes HTTP/1.1 GET health probe request into `out`.
fn format_health_probe_request<B>(host: const u8[:], path: const u8[:], out: B&) -> bool {
    let safe_path = if proxy_internal::is_valid_probe_path(path) { path } else { "/healthz" };
    let safe_host = if proxy_internal::is_valid_upstream_host(host) { host } else { "localhost" };
    guard out.try_set("GET ") else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_append(safe_path) else { return false; }
    guard out.try_append(" HTTP/1.1\r\nHost: ") else { return false; }
    guard out.try_append(safe_host) else { return false; }
    guard out.try_append("\r\nUser-Agent: wing-health-probe\r\nConnection: close\r\nAccept: */*\r\n\r\n") else {
        return false;
    }
    committed = true;
    return true;
}

// Extracts 3-digit HTTP status code from HTTP/1.x response wire buffer without allocations.
//
// Example:
//   wire = "HTTP/1.1 200 OK\r\n"
//   returns: 200, true
// Defense(health-sync-and-parse): Syncs Up/Probing state with cluster circuit_open, guards
// register_target_for_probing index >= 0, and requires strict HTTP/1.x 3-digit SP status lines.
fn parse_probe_status_code(wire: const u8[:]) -> u16, bool {
    // RFC 9112 Section 4: Status Line - status-line = HTTP-version SP status-code SP [ reason-phrase ] CRLF.
    let status_line, _, has_crlf = wire.split_once("\r\n");
    guard has_crlf && status_line.len >= 13 else { return 0, false; }
    let ok_ver = status_line[..8] == "HTTP/1.1" || status_line[..8] == "HTTP/1.0";
    guard ok_ver && status_line[8] == ' ' && status_line[12] == ' ' else { return 0, false; }
    guard proxy_internal::is_valid_probe_reason_phrase(status_line[13..]) else { return 0, false; }

    let status_u32, ok = status_line[9..12].parse_u32_dec();
    guard ok && status_u32 >= 100 && status_u32 <= 599 else { return 0, false; }
    return status_u32 as u16, true;
}

// Validates probe response against expected HTTP status code.
fn evaluate_probe_response(wire: const u8[:], expected_status: u16) -> bool {
    let status, ok = parse_probe_status_code(wire);
    guard ok else { return false; }
    return status == expected_status;
}

// AsyncProbeStage tracks the non-blocking socket and TLS phase of an in-flight probe
// slot inside `TargetProbeSlot`. Default is `Idle`.
enum AsyncProbeStage {
    // No active probe socket is open for this slot.
    Idle,
    // Non-blocking TCP `connect()` is in progress.
    Connecting,
    // Non-blocking TLS handshake is in progress (only for `target.use_tls`).
    TlsHandshaking,
    // Writing the serialized HTTP/1.1 GET health probe request.
    SendingRequest,
    // Reading and parsing the upstream HTTP/1.x status line.
    ReadingResponse,
}

// Active background prober managing up to 16 upstream cluster targets.
struct TargetProbeSlot {
    target_idx:       i32                    = proxy_internal::HEALTH_SLOT_NONE,
    target_host:      u8[..128]              = [],
    target_port:      u16                    = 0,
    target_use_tls:   bool                   = false,
    target_sni_host:  u8[..128]              = [],
    resolved_ip:      u8[..64]               = [],
    dns_attempted:    bool                   = false,
    health:           UpstreamHealth         = UpstreamHealth { .. },
    active_in_flight: bool                   = false,
    probe_start_ms:   u64                    = 0,
    in_use:           bool                   = false,
    stage:            AsyncProbeStage        = AsyncProbeStage.Idle,
    probe_fd:         i64                    = -1,
    tls_ep:           tls::TlsEndpoint       = tls::TlsEndpoint { closed: true, .. },
    use_tls_ep:       bool                   = false,
    tx_buf:           u8[..512]              = [],
    tx_sent:          i64                    = 0,
    tls_tx_buf:       u8[..2048]             = [],
    tls_tx_sent:      i64                    = 0,
    rx_buf:           u8[..512]              = [],
    probe_start_inst: core::MonotonicInstant = core::MonotonicInstant {},
}

struct ClusterHealthChecker {
    config:                  HealthCheckConfig     = HealthCheckConfig { .. },
    slots:                   TargetProbeSlot[..16] = [],
    total_checks_dispatched: u64                   = 0,
}

fn new_cluster_health_checker(
    config: HealthCheckConfig = HealthCheckConfig { .. },
) -> ClusterHealthChecker {
    return ClusterHealthChecker {
        config: config,
        ..
    };
}

fn register_target_for_probing(checker: ClusterHealthChecker&, target_idx: i32) -> bool {
    guard target_idx >= 0 && target_idx < 16 else { return false; }
    let existing = proxy_internal::find_probe_slot(checker, target_idx);
    guard existing == proxy_internal::HEALTH_SLOT_NONE else { return true; }

    var new_slot = TargetProbeSlot { .. };
    proxy_internal::init_probe_slot(new_slot, target_idx);
    return checker.slots.try_push(new_slot);
}

// Defense(health-down-sync): Forces Probing/Up slots back to Down and clears
// consecutive_successes when cluster_state is Down; skipping Probing lets stale successes revive
// failed targets.
inline fn sync_slot_from_cluster(slot: TargetProbeSlot&, cluster_state: UpstreamHealthState) {
    if cluster_state == UpstreamHealthState.Down {
        if slot.health.state != HealthState.Down {
            slot.health.state = HealthState.Down;
            slot.health.consecutive_successes = 0;
        }
    } else if cluster_state == UpstreamHealthState.Probing && slot.health.state == HealthState.Up {
        slot.health.state = HealthState.Probing;
        slot.health.consecutive_successes = 0;
    } else if cluster_state == UpstreamHealthState.Up && slot.health.state != HealthState.Up {
        slot.health.state = HealthState.Up;
        slot.health.consecutive_failures = 0;
    }
}

inline fn slot_matches_target(slot: const TargetProbeSlot&, target: const UpstreamTarget&) -> bool {
    if slot.target_host.len == 0 {
        return true;
    }
    return slot.target_port == target.port &&
        slot.target_use_tls == target.use_tls &&
        slot.target_host[..] == target.host[..] &&
        slot.target_sni_host[..] == target.sni_host[..];
}

inline fn bind_slot_target_identity(slot: TargetProbeSlot&, target: const UpstreamTarget&) {
    let _ = slot.target_host.try_set(target.host[..]);
    slot.target_port = target.port;
    slot.target_use_tls = target.use_tls;
    let _ = slot.target_sni_host.try_set(target.sni_host[..]);
    if target.resolved_ip.len > 0 {
        let _ = slot.resolved_ip.try_set(target.resolved_ip[..]);
        slot.dns_attempted = true;
    } else if proxy_internal::is_ip_literal_or_localhost(target.host[..]) {
        let _ = slot.resolved_ip.try_set(target.host[..]);
        slot.dns_attempted = true;
    }
}

// Records passive traffic success/failure without disturbing any in-flight active probe.
fn record_passive_health_outcome(
    checker:    ClusterHealthChecker&,
    cluster:    UpstreamCluster&,
    target_idx: i32,
    success:    bool,
    rtt_us:     u32 = 0,
) -> HealthState {
    guard target_idx >= 0 && target_idx < cluster.targets.len else {
        return HealthState.Down;
    }
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx >= 0 && slot_idx < checker.slots.len else {
        return HealthState.Down;
    }
    let slot .= checker.slots[slot_idx];
    guard slot_matches_target(slot, cluster.targets[target_idx]) else {
        return HealthState.Down;
    }
    sync_slot_from_cluster(slot, cluster.targets[target_idx].health_state);
    let new_state = if success {
        record_probe_success(slot.health, rtt_us, checker.config)
    } else {
        record_probe_failure(slot.health, checker.config)
    };
    proxy_internal::sync_cluster_target_health(cluster, target_idx, slot.health, new_state);
    return new_state;
}

// Handles successful probe completion.
// Defense(probe-target-bounds): Guards target_idx < cluster.targets.len before indexing; stale
// slot indices after target removal trigger runtime bounds aborts.
fn on_probe_success(
    checker:    ClusterHealthChecker&,
    cluster:    UpstreamCluster&,
    target_idx: i32,
    rtt_us:     u32,
) -> HealthState {
    let tidx = target_idx as i64;
    guard tidx >= 0 && tidx < cluster.targets.len else {
        return HealthState.Down;
    }
    let target .= cluster.targets[tidx];
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx >= 0 && slot_idx < checker.slots.len else {
        return HealthState.Down;
    }

    let slot .= checker.slots[slot_idx];
    proxy_internal::cleanup_async_probe_slot(slot);
    proxy_internal::clear_in_flight(slot);
    guard slot_matches_target(slot, target) else {
        return HealthState.Down;
    }
    sync_slot_from_cluster(slot, target.health_state);
    let new_state = record_probe_success(slot.health, rtt_us, checker.config);
    proxy_internal::sync_cluster_target_health(cluster, target_idx, slot.health, new_state);
    return new_state;
}

// Handles failed probe completion.
// Defense(probe-target-bounds): Guards target_idx < cluster.targets.len before indexing; stale
// slot indices after target removal trigger runtime bounds aborts.
fn on_probe_failure(
    checker:    ClusterHealthChecker&,
    cluster:    UpstreamCluster&,
    target_idx: i32,
) -> HealthState {
    let tidx = target_idx as i64;
    guard tidx >= 0 && tidx < cluster.targets.len else {
        return HealthState.Down;
    }
    let target .= cluster.targets[tidx];
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx >= 0 && slot_idx < checker.slots.len else {
        return HealthState.Down;
    }

    let slot .= checker.slots[slot_idx];
    proxy_internal::cleanup_async_probe_slot(slot);
    proxy_internal::clear_in_flight(slot);
    guard slot_matches_target(slot, target) else {
        return HealthState.Down;
    }
    sync_slot_from_cluster(slot, target.health_state);
    let new_state = record_probe_failure(slot.health, checker.config);
    proxy_internal::sync_cluster_target_health(cluster, target_idx, slot.health, new_state);
    return new_state;
}

// Checks for probe timeouts in flight.
// Defense(probe-target-bounds): Guards target_idx < cluster.targets.len before indexing and
// cleans up invalid slots; removing aborts after target removal.
fn check_probe_timeouts(
    checker: ClusterHealthChecker&,
    cluster: UpstreamCluster&,
    now_ms:  u64,
) -> i32 {
    var timed_out_count: i32 = 0;

    for &slot in checker.slots {
        guard slot.in_use && slot.active_in_flight else { continue; }
        let elapsed: u64 = if now_ms >= slot.probe_start_ms { now_ms - slot.probe_start_ms } else { 0 };
        guard elapsed >= checker.config.timeout_ms else { continue; }
        let t_idx = slot.target_idx;
        guard t_idx >= 0 && t_idx < cluster.targets.len else {
            proxy_internal::cleanup_async_probe_slot(slot);
            proxy_internal::clear_in_flight(slot);
            continue;
        }
        sync_slot_from_cluster(slot, cluster.targets[t_idx].health_state);
        proxy_internal::cleanup_async_probe_slot(slot);
        proxy_internal::clear_in_flight(slot);
        let new_state = record_probe_failure(slot.health, checker.config);
        proxy_internal::sync_cluster_target_health(cluster, t_idx, slot.health, new_state);
        proxy_internal::inc_timeouts_count(timed_out_count);
    }
    return timed_out_count;
}

// Unregisters `target_idx` from active probing, compacts slots, and shifts higher indices down by 1.
fn unregister_target_for_probing(checker: ClusterHealthChecker&, target_idx: i32) -> bool {
    guard target_idx >= 0 else { return false; }
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx != proxy_internal::HEALTH_SLOT_NONE && slot_idx >= 0 && slot_idx < checker.slots.len else {
        return false;
    }

    proxy_internal::cleanup_async_probe_slot(checker.slots[slot_idx]);
    let n = checker.slots.len;
    guard n > 0 && slot_idx < n else { return false; }
    let last = n - 1;
    for i in (slot_idx as i64)..last {
        guard i >= 0 && i + 1 < checker.slots.len else { break; }
        checker.slots[i] = checker.slots[i + 1];
    }
    checker.slots.resize(last);

    for &slot in checker.slots {
        if slot.in_use && slot.target_idx > target_idx {
            slot.target_idx -= 1;
        }
    }
    return true;
}

// Executes a live HTTP/HTTPS health probe against `cluster.targets[target_idx]` and updates health state.
fn execute_active_health_probe(
    checker:      ClusterHealthChecker&,
    cluster:      UpstreamCluster&,
    target_idx:   i32,
    now_ms:       u64,
    ca_store:     tls::TrustStoreHandle    = tls::TrustStoreHandle { .. },
    upstream_tls: const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> HealthState {
    guard target_idx >= 0 && target_idx < cluster.targets.len else { return HealthState.Down; }
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx >= 0 && slot_idx < checker.slots.len else {
        return HealthState.Down;
    }

    checker.total_checks_dispatched = goose_core::add_sat_u64(checker.total_checks_dispatched, 1);
    checker.slots[slot_idx].health.last_probe_time_ms = now_ms;

    let target .= cluster.targets[target_idx];
    var host_buf: u8[..160] = [];
    var req_buf:  u8[..512] = [];
    let up_scheme = if target.use_tls { proxy_internal::UpstreamScheme.Https } else {
        proxy_internal::UpstreamScheme.Http
    };
    let ok_fmt = proxy_internal::format_upstream_authority(
        target.host[..], target.port, up_scheme, false, host_buf,
    ) && format_health_probe_request(host_buf[..], checker.config.path[..], req_buf);
    guard ok_fmt else {
        return on_probe_failure(checker, cluster, target_idx);
    }

    let rtt_us, ok_probe = proxy_internal::run_active_probe_io(
        target,
        req_buf[..],
        checker.config.expected_status,
        checker.config.timeout_ms,
        ca_store,
        upstream_tls,
    );
    if ok_probe {
        return on_probe_success(checker, cluster, target_idx, rtt_us);
    }
    return on_probe_failure(checker, cluster, target_idx);
}

// Executes active probes for all registered slots whose probe interval has elapsed at `now_ms`.
fn step_due_health_probes(
    checker:      ClusterHealthChecker&,
    cluster:      UpstreamCluster&,
    now_ms:       u64,
    ca_store:     tls::TrustStoreHandle    = tls::TrustStoreHandle { .. },
    upstream_tls: const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> i32 {
    var executed: i32 = 0;
    for i in checker.slots.len {
        guard checker.slots[i].in_use else { continue; }
        let t_idx = checker.slots[i].target_idx;
        guard t_idx >= 0 && t_idx < cluster.targets.len else { continue; }
        let last_ms = checker.slots[i].health.last_probe_time_ms;
        let total = checker.slots[i].health.total_probes;
        let elapsed: u64 = if now_ms >= last_ms { now_ms - last_ms } else { 0 };
        guard total == 0 || elapsed >= checker.config.interval_ms else { continue; }
        let _ = execute_active_health_probe(checker, cluster, t_idx, now_ms, ca_store, upstream_tls);
        executed += 1;
    }
    return executed;
}

inline fn resolve_slot_dns_once(slot: TargetProbeSlot&, target: const UpstreamTarget&) {
    bind_slot_target_identity(slot, target);
    guard slot.resolved_ip.len == 0 && !slot.dns_attempted else { return; }
    slot.dns_attempted = true;
    var ips: u8[..64][..16] = [];
    if net::resolve_host_ips(target.host[..], ips) {
        for &ip in ips {
            let _ = slot.resolved_ip.try_set(ip[..]);
            break;
        }
    }
}

inline fn find_matching_target_idx(
    slot:    const TargetProbeSlot&,
    cluster: const UpstreamCluster&,
    used:    const bool[16]&,
) -> i32 {
    let cur = slot.target_idx;
    if cur >= 0 && cur < cluster.targets.len && cur < 16 &&
        !used[cur] && slot_matches_target(slot, cluster.targets[cur]) {
        return cur;
    }
    for i in cluster.targets.len {
        guard i < 16 else { break; }
        if !used[i] && slot_matches_target(slot, cluster.targets[i]) {
            return i as i32;
        }
    }
    return proxy_internal::HEALTH_SLOT_NONE;
}

inline fn remove_probe_slot_at(checker: ClusterHealthChecker&, slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < checker.slots.len else { return; }
    proxy_internal::cleanup_async_probe_slot(checker.slots[slot_idx]);
    let last = checker.slots.len - 1;
    for i in slot_idx..last {
        guard i >= 0 && i + 1 < checker.slots.len else { break; }
        checker.slots[i] = checker.slots[i + 1];
    }
    checker.slots.resize(last);
}

// Synchronizes `checker` probe slots with all targets currently registered in `cluster`.
fn sync_cluster_targets_with_health_checker(
    checker: ClusterHealthChecker&,
    cluster: const UpstreamCluster&,
) -> i32 {
    var matched_target: bool[16] = [false; 16];
    var s_idx:          i64      = 0;
    loop {
        guard s_idx >= 0 && s_idx < checker.slots.len else { break; }
        guard checker.slots[s_idx].in_use else {
            remove_probe_slot_at(checker, s_idx);
            continue;
        }
        let m_idx = find_matching_target_idx(checker.slots[s_idx], cluster, matched_target);
        if m_idx < 0 || m_idx >= cluster.targets.len || m_idx >= 16 {
            remove_probe_slot_at(checker, s_idx);
            continue;
        }
        matched_target[m_idx] = true;
        checker.slots[s_idx].target_idx = m_idx;
        resolve_slot_dns_once(checker.slots[s_idx], cluster.targets[m_idx]);
        s_idx += 1;
    }
    var registered: i32 = 0;
    let n_targets = min(cluster.targets.len, 16) as i32;
    for i in n_targets {
        guard i >= 0 && i < cluster.targets.len && i < 16 else { break; }
        guard !matched_target[i] else { continue; }
        if register_target_for_probing(checker, i) {
            let new_s = proxy_internal::find_probe_slot(checker, i);
            let t_idx = i as i64;
            if new_s >= 0 && new_s < checker.slots.len && t_idx >= 0 && t_idx < cluster.targets.len {
                resolve_slot_dns_once(checker.slots[new_s], cluster.targets[t_idx]);
            }
            registered += 1;
        }
    }
    return registered;
}

inline fn init_async_probe_slot(
    slot:       TargetProbeSlot&,
    target:     const UpstreamTarget&,
    fd:         i64,
    conn_state: i32,
    now_ms:     u64,
    ca_store:   tls::TrustStoreHandle,
    up_tls:     const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> bool {
    slot.health.last_probe_time_ms = now_ms;
    slot.active_in_flight = true;
    slot.probe_start_ms = now_ms;
    slot.probe_start_inst = core::monotonic_now();
    slot.probe_fd = fd;
    slot.tx_sent = 0;
    slot.tls_tx_buf.clear();
    slot.tls_tx_sent = 0;
    slot.rx_buf.clear();
    slot.use_tls_ep = target.use_tls;
    if conn_state != 0 {
        slot.stage = AsyncProbeStage.Connecting;
        return true;
    }
    slot.stage = if target.use_tls { AsyncProbeStage.TlsHandshaking } else { AsyncProbeStage.SendingRequest };
    if target.use_tls {
        return proxy_internal::open_async_probe_tls(slot, target, ca_store, up_tls);
    }
    return true;
}

fn select_probe_connect_host(
    slot:   const TargetProbeSlot&,
    target: const UpstreamTarget&,
) -> const u8[:], bool {
    if target.resolved_ip.len > 0 && proxy_internal::is_ip_literal_or_localhost(target.resolved_ip[..]) {
        return target.resolved_ip[..], true;
    }
    if slot.resolved_ip.len > 0 && proxy_internal::is_ip_literal_or_localhost(slot.resolved_ip[..]) {
        return slot.resolved_ip[..], true;
    }
    if proxy_internal::is_ip_literal_or_localhost(target.host[..]) {
        return target.host[..], true;
    }
    return "", false;
}

// Initiates a non-blocking HTTP/HTTPS health probe against `cluster.targets[target_idx]`.
fn start_async_health_probe(
    checker:      ClusterHealthChecker&,
    cluster:      UpstreamCluster&,
    target_idx:   i32,
    now_ms:       u64,
    ca_store:     tls::TrustStoreHandle    = tls::TrustStoreHandle { .. },
    upstream_tls: const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> bool {
    guard target_idx >= 0 && target_idx < cluster.targets.len else { return false; }
    let slot_idx = proxy_internal::find_probe_slot(checker, target_idx);
    guard slot_idx >= 0 && slot_idx < checker.slots.len else { return false; }
    let slot .= checker.slots[slot_idx];
    guard !slot.active_in_flight else { return false; }
    slot.health.last_probe_time_ms = now_ms;

    let target .= cluster.targets[target_idx];
    bind_slot_target_identity(slot, target);
    var host_buf: u8[..160] = [];
    let up_scheme = if target.use_tls { proxy_internal::UpstreamScheme.Https } else {
        proxy_internal::UpstreamScheme.Http
    };
    let ok_fmt = proxy_internal::format_upstream_authority(
        target.host[..], target.port, up_scheme, false, host_buf,
    ) && format_health_probe_request(host_buf[..], checker.config.path[..], slot.tx_buf);
    guard ok_fmt else {
        let _ = on_probe_failure(checker, cluster, target_idx);
        return false;
    }

    let dial_host, ok_dial_host = select_probe_connect_host(slot, target);
    guard ok_dial_host else {
        let _ = on_probe_failure(checker, cluster, target_idx);
        return false;
    }

    var conn_state: i32 = -1;
    let fd = net::tcp_connect_begin(dial_host, target.port, conn_state);
    guard fd > 0 && conn_state >= 0 else {
        if fd > 0 { net::fd_close(fd); }
        let _ = on_probe_failure(checker, cluster, target_idx);
        return false;
    }

    checker.total_checks_dispatched = goose_core::add_sat_u64(checker.total_checks_dispatched, 1);
    guard init_async_probe_slot(slot, target, fd, conn_state, now_ms, ca_store, upstream_tls) else {
        let _ = on_probe_failure(checker, cluster, target_idx);
        return false;
    }
    return true;
}

// Advances an in-flight non-blocking probe by one non-blocking poll step.
// Returns `true` when the probe completed (passed, failed, or timed out), `false` if still pending.
fn poll_async_health_probe(
    checker:      ClusterHealthChecker&,
    cluster:      UpstreamCluster&,
    slot_idx:     i32,
    now_ms:       u64,
    ca_store:     tls::TrustStoreHandle    = tls::TrustStoreHandle { .. },
    upstream_tls: const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> bool {
    guard slot_idx >= 0 && slot_idx < checker.slots.len else { return false; }
    let slot .= checker.slots[slot_idx];
    guard slot.in_use && slot.active_in_flight else { return false; }
    let t_idx = slot.target_idx;
    guard t_idx >= 0 && t_idx < cluster.targets.len && slot_matches_target(slot, cluster.targets[t_idx]) else {
        proxy_internal::cleanup_async_probe_slot(slot);
        proxy_internal::clear_in_flight(slot);
        return true;
    }

    let elapsed: u64 = if now_ms >= slot.probe_start_ms { now_ms - slot.probe_start_ms } else { 0 };
    if elapsed >= checker.config.timeout_ms {
        let _ = on_probe_failure(checker, cluster, t_idx);
        return true;
    }

    let res = proxy_internal::step_async_probe_state(
        slot, cluster.targets[t_idx], checker.config.expected_status, ca_store, upstream_tls,
    );
    if res == 1 {
        let rtt_us = proxy_internal::calc_probe_rtt_us(slot.probe_start_inst);
        let _ = on_probe_success(checker, cluster, t_idx, rtt_us);
        return true;
    }
    if res < 0 {
        let _ = on_probe_failure(checker, cluster, t_idx);
        return true;
    }
    return false;
}

inline fn step_probe_slot_once(
    checker:         ClusterHealthChecker&,
    cluster:         UpstreamCluster&,
    slot_idx:        i32,
    now_ms:          u64,
    ca_store:        tls::TrustStoreHandle,
    upstream_tls:    const UpstreamTlsConfig&,
    active_count:    i32&,
    completed_count: i32&,
) {
    guard slot_idx >= 0 && slot_idx < checker.slots.len else { return; }
    let slot .= checker.slots[slot_idx];
    guard slot.in_use else { return; }
    let t_idx = slot.target_idx;
    guard t_idx >= 0 && t_idx < cluster.targets.len else { return; }
    if !slot.active_in_flight {
        let last_ms = slot.health.last_probe_time_ms;
        let elapsed: u64 = if now_ms >= last_ms { now_ms - last_ms } else { 0 };
        guard slot.health.total_probes == 0 || elapsed >= checker.config.interval_ms else { return; }
        guard start_async_health_probe(checker, cluster, t_idx, now_ms, ca_store, upstream_tls) else {
            completed_count += 1;
            return;
        }
    }
    active_count += 1;
    if poll_async_health_probe(checker, cluster, slot_idx, now_ms, ca_store, upstream_tls) {
        completed_count += 1;
    }
}

// Advances all in-flight non-blocking probes and launches newly due probes without blocking.
// Returns `(active_or_started, completed)`.
fn step_async_health_probes(
    checker:      ClusterHealthChecker&,
    cluster:      UpstreamCluster&,
    now_ms:       u64,
    ca_store:     tls::TrustStoreHandle    = tls::TrustStoreHandle { .. },
    upstream_tls: const UpstreamTlsConfig& = DEFAULT_UPSTREAM_TLS,
) -> i32, i32 {
    var active_count:    i32 = 0;
    var completed_count: i32 = 0;
    for i in checker.slots.len {
        step_probe_slot_once(
            checker, cluster, i as i32, now_ms, ca_store, upstream_tls, active_count, completed_count,
        );
    }
    return active_count, completed_count;
}

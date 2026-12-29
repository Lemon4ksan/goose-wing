// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Happy Eyeballs v2 (RFC 8305) and v3 connection racing, DNS resolution delay,
// CAD pacing with absolute floor, candidate interleaving, and Chromium AttemptManager coordination.
// ============================================================================
// Happy Eyeballs v2/v3 Racing (net/happy_eyeballs.goose)
// ----------------------------------------------------------------------------
//   DnsRaceTask (AAAA/A + HTTPS SVCB) -> interleave_candidates_he / hev3
//     -> AttemptManager (CAD floor >= 10 ms) -> tcp_connect_happy_eyeballs
//
// Usage:
//   var mgr = net::new_attempt_manager(rfc::HE_DEFAULT_CAD_MS);
//   net::start_attempt_race(mgr, candidates, now_ms);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import os;
import core;
import dns.svcb;
import .driver.types;
import .internal;
import .pool_internal;
import .tcp;
import .poller;

namespace core = wing_core;
namespace dns = wing_dns;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;

// ---- RFC 8305 and HEv3 normative constants ------------------------------

// Computes Connection Attempt Delay (CAD) strictly enforcing the >= 10 ms absolute floor.
fn compute_effective_cad_ms(
    observed_rtt_ms: i64,
    rtt_known:       bool,
    min_cad_ms:      i64 = rfc::HE_MIN_CAD_MS,
    max_cad_ms:      i64 = rfc::HE_MAX_CAD_MS,
) -> i64 {
    let eff_min = goose_core::ct_max_i64(min_cad_ms, rfc::HE_ABSOLUTE_FLOOR_CAD_MS);
    let eff_max = goose_core::ct_max_i64(max_cad_ms, eff_min);

    if !rtt_known {
        return rfc::HE_DEFAULT_CAD_MS;
    }

    let clamped = goose_core::clamp_i64(observed_rtt_ms, eff_min, eff_max);
    return goose_core::ct_max_i64(clamped, rfc::HE_ABSOLUTE_FLOOR_CAD_MS);
}

// ---- DNS query models and candidate classification ----------------------

// IP address family for Happy Eyeballs candidate racing and preference cache
// (RFC 8305). Distinct from net::IpFamily (Auto/Ipv4Only/Ipv6Only) and
// url::IpFamily (V4/V6). Default on DnsCandidate and AddressFamilyCacheEntry
// is IPv6 (matching RFC 8305 asymmetric IPv6 preference).
enum AddressFamily {
    // IPv6 address candidate (AAAA record or literal containing ':').
    IPv6,
    // IPv4 address candidate (A record or dotted-quad literal).
    IPv4,
}

// Layer-4 transport protocol assigned to a Happy Eyeballs DnsCandidate.
// interleave_protocols_hev3 emits QuicUdp before Tcp for each input candidate.
// Default on DnsCandidate.l4_proto is Tcp.
enum L4Protocol {
    // Stream transport over TCP (used for HTTP/1.1, HTTP/2, and HEv3 fallback).
    Tcp,
    // Datagram transport over UDP for QUIC / HTTP/3 racing in HEv3.
    QuicUdp,
}

// Lifecycle status of an individual DNS lookup (AAAA, A, or HTTPS/SVCB) inside
// DnsRaceTask. Default is Pending; new_dns_race_task initializes all three to
// InFlight.
enum DnsQueryStatus {
    // Query not yet started (initial struct default before new_dns_race_task).
    Pending,
    // Query has been dispatched and no response has arrived yet.
    InFlight,
    // Query returned one or more usable address records.
    Success,
    // Query completed with no usable records (empty answer / NODATA).
    Negative,
    // Query failed (defined for callers; handlers in this file currently set
    // Success or Negative only).
    Failed,
}

// Record mode extracted from an RFC 9460 HTTPS/SVCB DNS resource record by
// extract_https_svcb_metadata. Default on ConnectionEndpointMetadata is None.
enum SvcbMode {
    // No usable mode (default, or AliasMode with "." or self-referential target).
    None,
    // RFC 9460 Section 2.4.2 AliasMode (priority == 0); follow alias_target.
    AliasMode,
    // RFC 9460 Section 2.5.2 ServiceMode (priority > 0); use target_name, ALPN,
    // ECH, port, and IP hints.
    ServiceMode,
}

// Metadata parsed from HTTPS/SVCB DNS resource records.
struct ConnectionEndpointMetadata {
    mode:               SvcbMode      = SvcbMode.None,
    alias_target:       u8[..256]     = [],
    target_name:        u8[..256]     = [],
    alpn_h3:            bool          = false,
    alpn_h2:            bool          = false,
    ech_config_present: bool          = false,
    ipv6_hints:         u8[..64][..4] = [],
    ipv4_hints:         u8[..64][..4] = [],
}

// Extracts Happy Eyeballs v3 endpoint metadata and effective port from an RFC 9460 HTTPS/SVCB record.
//
// Example:
//   rec = dns::HttpsRecord { priority: 1, port: 8443, alpns: ["h3", "h2"], has_ech: true, .. }, default_port = 443
//   returns: meta = { mode: ServiceMode, alpn_h3: true, alpn_h2: true, ech_config_present: true, .. }, eff_port = 8443
fn extract_https_svcb_metadata(
    rec:          const dns::HttpsRecord&,
    default_port: u16         = 443,
    owner_name:   const u8[:] = "",
) -> ConnectionEndpointMetadata, u16 {
    var meta = ConnectionEndpointMetadata { .. };
    let is_root_target = rec.target_name.len == 0 || rec.target_name[..] == ".";
    if rec.priority == 0 {
        // RFC 9460 Section 2.4.2: AliasMode - TargetName "." indicates service is not available
        guard !is_root_target else { return meta, default_port; }
        let clean_target, _ = rec.target_name[..].strip_suffix(".");
        let clean_owner, _ = owner_name.strip_suffix(".");
        guard clean_owner.len == 0 || !clean_target.eq_ascii_fold(clean_owner) else {
            return meta, default_port;
        }
        meta.mode = SvcbMode.AliasMode;
        guard meta.alias_target.try_append(rec.target_name[..]) else {
            return ConnectionEndpointMetadata { .. }, default_port;
        }
        return meta, default_port;
    }
    meta.mode = SvcbMode.ServiceMode;
    // RFC 9460 Section 2.5.2: ServiceMode - TargetName "." resolves to the record's owner name
    if is_root_target {
        if owner_name.len > 0 {
            guard meta.target_name.try_append(owner_name) else {
                return ConnectionEndpointMetadata { .. }, default_port;
            }
        }
    } else {
        guard meta.target_name.try_append(rec.target_name[..]) else {
            return ConnectionEndpointMetadata { .. }, default_port;
        }
    }
    meta.ech_config_present = rec.has_ech && rec.ech_config_list.len > 0;
    net_internal::populate_svcb_alpn_flags(rec, meta);
    net_internal::populate_svcb_ip_hints(rec, meta);
    let eff_port: u16 = if rec.port > 0 { rec.port } else { default_port };
    return meta, eff_port;
}

struct DnsCandidate {
    family:     AddressFamily = AddressFamily.IPv6,
    l4_proto:   L4Protocol    = L4Protocol.Tcp,
    ip:         u8[..256]     = [],
    port:       u16           = 80,
    scope_id:   i32           = 0,
    precedence: i32           = 40,
    valid:      bool          = true,
}

fn new_dns_candidate(
    fam:      AddressFamily,
    ip_str:   const u8[:],
    port_num: u16,
    proto:    L4Protocol = L4Protocol.Tcp,
    prec:     i32        = 40,
) -> DnsCandidate {
    var c = DnsCandidate {
        family:     fam,
        l4_proto:   proto,
        port:       port_num,
        precedence: prec,
        ..
    };
    guard c.ip.try_append(ip_str) else {
        c.valid = false;
        return c;
    }
    return c;
}

// ---- RFC 6724 sorting & address interleaving ----------------------------

// Interleaves candidate addresses enforcing First Address Family Count = 1 (IPv6_1 -> IPv4_1 -> IPv6_2 -> IPv4_2).
fn interleave_candidates_he(
    ipv6_list:          const DnsCandidate[:],
    ipv4_list:          const DnsCandidate[:],
    out:                DnsCandidate[..32]&,
    first_family_count: i32 = rfc::HE_FIRST_ADDRESS_FAMILY_COUNT,
) {
    out.clear();
    var idx6: i64 = 0;
    var idx4: i64 = 0;
    let n6 = ipv6_list.len;
    let n4 = ipv4_list.len;

    // First, emit first_family_count from preferred family (IPv6)
    let first_limit: i64 = max(first_family_count, 0);
    while idx6 < n6 && idx6 < first_limit {
        guard idx6 >= 0 && idx6 < ipv6_list.len else { break; }
        guard out.try_push(copy(ipv6_list[idx6])) else { return; }
        idx6 += 1;
    }

    // Interleave remaining 1-by-1
    while idx6 < n6 || idx4 < n4 {
        guard out.len < 32 else { break; }
        if idx4 >= 0 && idx4 < ipv4_list.len {
            guard out.try_push(copy(ipv4_list[idx4])) else { return; }
            idx4 += 1;
        }
        if idx6 >= 0 && idx6 < ipv6_list.len {
            guard out.try_push(copy(ipv6_list[idx6])) else { return; }
            idx6 += 1;
        }
    }
}

// Interleaves candidate addresses honoring a cached winning address family (RFC 8305 §5).
fn interleave_candidates_by_preference(
    ipv6_list:          const DnsCandidate[:],
    ipv4_list:          const DnsCandidate[:],
    preferred_family:   AddressFamily,
    out:                DnsCandidate[..32]&,
    first_family_count: i32 = rfc::HE_FIRST_ADDRESS_FAMILY_COUNT,
) {
    if preferred_family == AddressFamily.IPv4 {
        interleave_candidates_he(ipv4_list, ipv6_list, out, first_family_count);
        return;
    }
    interleave_candidates_he(ipv6_list, ipv4_list, out, first_family_count);
}

// Interleaves transport protocols (HEv3 QUIC/UDP vs TCP) so UDP firewalls do not block TCP.
fn interleave_protocols_hev3(candidates: const DnsCandidate[:], out: DnsCandidate[..32]&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    for &cand in candidates {
        guard cand.valid && cand.ip.len > 0 else { return false; }
        // Emit QUIC attempt first
        var quic_c = copy(cand);
        quic_c.l4_proto = L4Protocol.QuicUdp;
        guard out.try_push(quic_c) else { return false; }
        // Emit TCP fallback attempt
        var tcp_c = copy(cand);
        tcp_c.l4_proto = L4Protocol.Tcp;
        guard out.try_push(tcp_c) else { return false; }
    }
    committed = true;
    return true;
}

// ---- Phase 1: DNS race task & 50 ms Resolution Delay (RD) ---------------

struct DnsRaceTask {
    target_port:      u16                        = 443,
    aaaa_status:      DnsQueryStatus             = DnsQueryStatus.Pending,
    a_status:         DnsQueryStatus             = DnsQueryStatus.Pending,
    https_status:     DnsQueryStatus             = DnsQueryStatus.Pending,
    rd_timer_armed:   bool                       = false,
    rd_deadline_ms:   i64                        = 0,
    ipv6_candidates:  DnsCandidate[..8]          = [],
    ipv4_candidates:  DnsCandidate[..8]          = [],
    metadata:         ConnectionEndpointMetadata = ConnectionEndpointMetadata { .. },
    ready_to_connect: bool                       = false,
}

fn new_dns_race_task(target_port: u16 = 443) -> DnsRaceTask {
    return DnsRaceTask {
        target_port:  target_port,
        aaaa_status:  DnsQueryStatus.InFlight,
        a_status:     DnsQueryStatus.InFlight,
        https_status: DnsQueryStatus.InFlight,
        ..
    };
}

// Handles incoming AAAA response, cancelling RD timer if positive.
fn on_dns_aaaa_response(task: DnsRaceTask&, ips: const u8[:][:], now_ms: i64) {
    if ips.len > 0 {
        task.aaaa_status = DnsQueryStatus.Success;
        task.ipv6_candidates.clear();
        for ip in ips {
            let cand = new_dns_candidate(AddressFamily.IPv6, ip, task.target_port, L4Protocol.Tcp, 50);
            guard cand.valid else { continue; }
            guard task.ipv6_candidates.try_push(cand) else { break; }
        }
        // Asymmetric IPv6 Priority: cancel RD timer immediately
        task.rd_timer_armed = false;
        task.ready_to_connect = true;
    } else {
        task.aaaa_status = DnsQueryStatus.Negative;
        task.rd_timer_armed = false;
        // If A already succeeded, negative AAAA immediately unblocks IPv4
        if task.a_status == DnsQueryStatus.Success {
            task.ready_to_connect = true;
        }
    }
}

// Handles incoming A response: if A arrives first, arms 50 ms RD timer.
// Defense(he-rd-cad-floor): Unblocks IPv4 immediately when AAAA already settled (Failed/Negative)
// and floors CAD at 10ms per RFC 8305 Section 8; omitting stalls IPv4 for 50ms or causes bursts.
fn on_dns_a_response(task: DnsRaceTask&, ips: const u8[:][:], now_ms: i64) {
    if ips.len > 0 {
        task.a_status = DnsQueryStatus.Success;
        task.ipv4_candidates.clear();
        for ip in ips {
            let cand = new_dns_candidate(AddressFamily.IPv4, ip, task.target_port, L4Protocol.Tcp, 40);
            guard cand.valid else { continue; }
            guard task.ipv4_candidates.try_push(cand) else { break; }
        }

        // If AAAA already arrived, we are ready to connect
        if task.aaaa_status != DnsQueryStatus.Pending && task.aaaa_status != DnsQueryStatus.InFlight {
            task.ready_to_connect = true;
        } else {
            // A arrived first! Arm Resolution Delay (RD = 50 ms) to wait for AAAA
            task.rd_timer_armed = true;
            task.rd_deadline_ms = goose_core::add_sat_i64(now_ms, rfc::HE_RESOLUTION_DELAY_MS);
        }
    } else {
        task.a_status = DnsQueryStatus.Negative;
    }
}

// Checks RD timer expiration. If 50 ms elapsed without AAAA, unblocks IPv4.
fn check_dns_resolution_delay_tick(task: DnsRaceTask&, now_ms: i64) -> bool {
    if task.rd_timer_armed && now_ms >= task.rd_deadline_ms {
        guard task.a_status == DnsQueryStatus.Success else { return false; }
        task.rd_timer_armed = false;
        task.ready_to_connect = true;
        return true;
    }
    return false;
}

// Injects late DNS responses into an already running candidate list.
fn inject_late_dns_candidates(
    pending_queue:  DnsCandidate[..32]&,
    new_candidates: const DnsCandidate[:],
) {
    for &nc in new_candidates {
        guard pending_queue.try_push(copy(nc)) else { break; }
    }
}

// ---- Phase 3 & 4: AttemptManager, JobController & Last Resort -----------

// Lifecycle state of a single ConnectionAttempt raced by AttemptManager.
// Default on ConnectionAttempt.state is Queued. bind_winner_attempt refuses
// to promote Failed or Cancelled attempts to Connected.
enum AttemptState {
    // Scheduled in pending/attempt queue before socket dial begins.
    Queued,
    // L4 connect (TCP SYN or QUIC Initial) is in flight.
    Connecting,
    // Defined for callers tracking post-TCP TLS handshake before declaring a
    // winner; not assigned by helpers in net/happy_eyeballs.goose.
    TlsHandshaking,
    // Winning attempt selected by bind_winner_attempt.
    Connected,
    // Attempt failed before winning; cannot be promoted by bind_winner_attempt.
    Failed,
    // Losing attempt cancelled when another attempt won in bind_winner_attempt;
    // cannot be promoted later.
    Cancelled,
}

struct ConnectionAttempt {
    attempt_id:    i32          = 0,
    candidate:     DnsCandidate = DnsCandidate { .. },
    start_time_ms: i64          = 0,
    state:         AttemptState = AttemptState.Queued,
}

// Winner address family cache (TTL = 600s, RFC 8305 §5)
const HE_ADDRESS_FAMILY_CACHE_TTL_SEC: i64 = 600;

struct AddressFamilyCacheEntry {
    host:             u8[..256]     = [],
    preferred_family: AddressFamily = AddressFamily.IPv6,
    expires_at_sec:   i64           = 0,
}

struct AddressFamilyCache {
    entries: AddressFamilyCacheEntry[..16] = [],
}

// Looks up a fresh cached preferred address family for `host` (RFC 8305 §5).
fn lookup_preferred_family(
    cache:   const AddressFamilyCache&,
    host:    const u8[:],
    now_sec: i64,
) -> AddressFamily, bool {
    for &entry in cache.entries {
        if entry.expires_at_sec > now_sec && entry.host[..].eq_ascii_fold(host) {
            return entry.preferred_family, true;
        }
    }
    return AddressFamily.IPv6, false;
}

// Records the winning address family for `host` with a 600-second TTL (RFC 8305 §5).
fn record_preferred_family(
    cache:   AddressFamilyCache&,
    host:    const u8[:],
    family:  AddressFamily,
    now_sec: i64,
) {
    guard host.len > 0 && host.len <= 256 else { return; }
    let exp = goose_core::add_sat_i64(now_sec, HE_ADDRESS_FAMILY_CACHE_TTL_SEC);
    for &entry in cache.entries {
        if entry.host[..].eq_ascii_fold(host) {
            entry.preferred_family = family;
            entry.expires_at_sec = exp;
            return;
        }
    }
    for &entry in cache.entries {
        if entry.expires_at_sec <= now_sec {
            guard entry.host.try_set(host) else { return; }
            entry.preferred_family = family;
            entry.expires_at_sec = exp;
            return;
        }
    }
    var new_entry = AddressFamilyCacheEntry {
        preferred_family: family,
        expires_at_sec:   exp,
        ..
    };
    guard new_entry.host.try_set(host) else { return; }
    let _ = cache.entries.try_push(new_entry);
}

struct AttemptManager {
    attempts:                ConnectionAttempt[..4] = [],
    pending_candidates:      DnsCandidate[..32]     = [],
    effective_cad_ms:        i64                    = rfc::HE_DEFAULT_CAD_MS,
    next_attempt_start_ms:   i64                    = 0,
    current_attempt_idx:     i64                    = 0,
    winner_attempt_id:       i32                    = -1,
    has_winner:              bool                   = false,
    alt_svc_broken:          bool                   = false,
    enable_nat64_synthesis:  bool                   = true,
    last_resort_armed:       bool                   = false,
    last_resort_deadline_ms: i64                    = 0,
    last_resort_triggered:   bool                   = false,
    next_id:                 i32                    = 1,
}

fn new_attempt_manager(cad_ms: i64 = rfc::HE_DEFAULT_CAD_MS) -> AttemptManager {
    return AttemptManager {
        effective_cad_ms: max(cad_ms, rfc::HE_ABSOLUTE_FLOOR_CAD_MS),
        ..
    };
}

// Starts the Happy Eyeballs socket racing sequence.
fn start_attempt_race(manager: AttemptManager&, candidates: const DnsCandidate[:], now_ms: i64) {
    manager.attempts.clear();
    manager.pending_candidates.clear();
    for &c in candidates {
        guard manager.pending_candidates.try_push(copy(c)) else { break; }
    }
    manager.current_attempt_idx = 0;
    manager.has_winner = false;
    manager.winner_attempt_id = -1;
    manager.last_resort_armed = false;
    manager.last_resort_deadline_ms = 0;
    manager.last_resort_triggered = false;

    // Launch first attempt immediately
    let _ = net_internal::launch_next_candidate_attempt(manager, now_ms);
}

// Advances the connection racing state machine on monotonic time ticks.
fn tick_attempt_manager(manager: AttemptManager&, now_ms: i64) -> bool {
    if manager.has_winner { return false; }

    // Check if Last Resort Local Synthesis Delay expired (2000 ms)
    if manager.enable_nat64_synthesis && manager.last_resort_armed && !manager.last_resort_triggered &&
        now_ms >= manager.last_resort_deadline_ms {
        manager.last_resort_triggered = true;
        net_internal::synthesize_nat64_candidate(manager);
    }

    // Launch next connection attempt if CAD interval has passed or all active attempts failed
    if manager.current_attempt_idx < manager.pending_candidates.len &&
       (now_ms >= manager.next_attempt_start_ms || !net_internal::has_in_flight_attempt(manager)) {
        return net_internal::launch_next_candidate_attempt(manager, now_ms);
    }

    return false;
}

// Declares an attempt the winner, cancelling all other running sockets (BindJob parity).
// Defense(he-winner-state): Rejects Failed or Cancelled attempts before setting Connected;
// removing this guard lets dead sockets win the Happy Eyeballs race.
fn bind_winner_attempt(manager: AttemptManager&, winner_id: i32, is_alternative_h3: bool = false) -> bool {
    var found = false;
    for &att in manager.attempts {
        if att.attempt_id == winner_id {
            guard att.state != AttemptState.Failed && att.state != AttemptState.Cancelled else {
                return false;
            }
            att.state = AttemptState.Connected;
            manager.winner_attempt_id = winner_id;
            manager.has_winner = true;
            found = true;
            break;
        }
    }

    if found {
        // Cancel all other losing attempts and capture their cancellation state
        for &att in manager.attempts {
            if att.attempt_id != winner_id && att.state != AttemptState.Connected && att.state != AttemptState.Failed {
                att.state = AttemptState.Cancelled;
            }
        }
    }

    return found;
}

// Options controlling HTTP/3 DNS ALPN racing job creation.
struct H3JobOptions {
    is_https:                   bool = false,
    quic_enabled:               bool = false,
    uses_proxy:                 bool = false,
    has_available_quic_session: bool = false,
}

// Chromium JobController parity: rules governing the creation of dns_alpn_h3_job.
fn should_create_dns_alpn_h3_job(opts: H3JobOptions) -> bool {
    // Only created on HTTPS, when QUIC is enabled, no proxy is configured,
    // and no existing QUIC session can be synchronously reused.
    return opts.is_https && opts.quic_enabled && !opts.uses_proxy && !opts.has_available_quic_session;
}

// Computes main_job handicap delay: cancelled (0 ms) if an open TCP socket is already in pool.
fn compute_main_job_waiting_delay_ms(
    has_open_tcp_in_pool:        bool,
    configured_quic_delay_ms:    i64,
    dns_alpn_h3_failed_no_match: bool = false,
) -> i64 {
    // Optimization: if TCP socket already exists or ALPN confirms no HTTP/3, cancel waiting delay
    if has_open_tcp_in_pool || dns_alpn_h3_failed_no_match {
        return 0;
    }
    return configured_quic_delay_ms;
}

// ---- RFC 8305 Concurrent Non-Blocking Happy Eyeballs Dialer ----------------

fn he_resolve_ordered_candidates(host: const u8[:], port: u16, ordered: DnsCandidate[..32]&) -> bool {
    ordered.clear();
    var ips: u8[..64][..16] = [];
    guard resolve_host_ips(host, ips, IpFamily.Auto) else { return false; }

    var v6_list: DnsCandidate[..16] = [];
    var v4_list: DnsCandidate[..16] = [];
    for &ip in ips {
        if ip[..].contains_byte(':') {
            let cand = new_dns_candidate(AddressFamily.IPv6, ip[..], port, L4Protocol.Tcp, 0);
            if cand.valid {
                let _ = v6_list.try_push(cand);
            }
        } else {
            let cand = new_dns_candidate(AddressFamily.IPv4, ip[..], port, L4Protocol.Tcp, 0);
            if cand.valid {
                let _ = v4_list.try_push(cand);
            }
        }
    }
    guard v6_list.len > 0 || v4_list.len > 0 else { return false; }
    interleave_candidates_he(v6_list[..], v4_list[..], ordered);
    return ordered.len > 0;
}

fn he_launch_next_attempt(
    poller:     Poller&,
    ordered:    const DnsCandidate[..32]&,
    port:       u16,
    fds:        i64[16]&,
    next_idx:   i64&,
    active_cnt: i64&,
    win_ip:     u8[..64]&,
) -> i64 {
    let cands = ordered[..];
    let limit = min(cands.len, 16);
    while next_idx >= 0 && next_idx < limit {
        let slot = next_idx;
        next_idx += 1;
        guard slot >= 0 && slot < cands.len && slot < 16 else { break; }
        let cand .= cands[slot];
        let ip_slice = cand.ip[..];
        var st: i32 = -1;
        let fd = tcp_connect_begin(ip_slice, port, st);
        if st == 0 && fd > 0 {
            let _ = win_ip.try_set(ip_slice);
            return fd;
        }
        if st == 1 && fd > 0 && poller_register_fd(poller, fd, core::POLL_WRITE, slot as u64) {
            fds[slot] = fd;
            active_cnt += 1;
            return 0;
        }
        if fd > 0 {
            tcp_close(fd);
        }
    }
    return 0;
}

fn he_poll_round(
    poller:     Poller&,
    ordered:    const DnsCandidate[..32]&,
    fds:        i64[16]&,
    active_cnt: i64&,
    wait_ms:    i64,
    now_ns:     u64,
    win_ip:     u8[..64]&,
) -> i64 {
    var ready_ev: core::PollReadyEvent[..64] = [];
    let n = poll_events(poller, wait_ms, now_ns, ready_ev);
    guard n > 0 else { return 0; }
    let cands = ordered[..];
    for &ev in ready_ev {
        let slot = ev.tag as i64;
        guard slot >= 0 && slot < cands.len && slot < 16 && fds[slot] > 0 else { continue; }
        let cand .= cands[slot];
        let ip_slice = cand.ip[..];
        let fd = fds[slot];
        let err_only = (ev.events & (core::POLL_ERROR | core::POLL_HANGUP)) != 0 &&
            (ev.events & core::POLL_WRITE) == 0;
        if !err_only && net_internal::tcp_connect_finish(fd) {
            let _ = poller_deregister_fd(poller, fd);
            fds[slot] = -1;
            if active_cnt > 0 { active_cnt -= 1; }
            let _ = win_ip.try_set(ip_slice);
            return fd;
        }
        let _ = poller_deregister_fd(poller, fd);
        tcp_close(fd);
        fds[slot] = -1;
        if active_cnt > 0 { active_cnt -= 1; }
    }
    return 0;
}

inline fn he_compute_wait_ms(
    active_cnt:     i64,
    next_idx:       i64,
    ordered_len:    i64,
    next_launch_ns: u64,
    deadline_ns:    u64,
) -> i64 {
    guard active_cnt > 0 else { return 0; }
    var wake_ns = deadline_ns;
    if next_idx < ordered_len && next_launch_ns < wake_ns {
        wake_ns = next_launch_ns;
    }
    let cur_ns = max(clock_ns(), 0) as u64;
    let rem_ns = goose_core::sub_sat_u64(wake_ns, cur_ns);
    return min(max((rem_ns + 999999) / 1000000, 1), 250) as i64;
}

inline fn he_run_race_loop(
    poller:           Poller&,
    ordered:          const DnsCandidate[..32]&,
    port:             u16,
    fds:              i64[16]&,
    deadline_ns:      u64,
    cad_ns:           u64,
    out_connected_ip: u8[..64]&,
) -> i64 {
    var next_idx:   i64 = 0;
    var active_cnt: i64 = 0;
    var next_launch_ns = max(clock_ns(), 0) as u64;
    let max_attempts = min(ordered.len, fds.len);

    loop {
        let now_ns = max(clock_ns(), 0) as u64;
        guard now_ns < deadline_ns else { break; }
        if next_idx < max_attempts && (active_cnt == 0 || now_ns >= next_launch_ns) {
            let imm_fd = he_launch_next_attempt(poller, ordered, port, fds, next_idx, active_cnt, out_connected_ip);
            if imm_fd > 0 { return imm_fd; }
            let launch_ns = max(clock_ns(), 0) as u64;
            let rem_u64 = 0xFFFFFFFFFFFFFFFF - launch_ns;
            next_launch_ns = if cad_ns > rem_u64 { 0xFFFFFFFFFFFFFFFF } else { launch_ns + cad_ns };
        }
        guard active_cnt > 0 || next_idx < max_attempts else { break; }
        let wait_ms = he_compute_wait_ms(active_cnt, next_idx, max_attempts, next_launch_ns, deadline_ns);
        let cur_ns = max(clock_ns(), 0) as u64;
        let win_fd = he_poll_round(poller, ordered, fds, active_cnt, wait_ms, cur_ns, out_connected_ip);
        if win_fd > 0 { return win_fd; }
    }
    return -1;
}

// Connects to `host:port` using staggered concurrent RFC 8305 Happy Eyeballs
// racing (`tcp_connect_begin` + `Poller`). Populates `out_connected_ip` and
// returns the winning connected socket (> 0), or -1 if all attempts fail.
fn tcp_connect_happy_eyeballs(
    host:             const u8[:],
    port:             u16,
    out_connected_ip: u8[..64]&,
    timeout_ms:       u32 = 5000,
    cad_ms:           i64 = rfc::HE_DEFAULT_CAD_MS,
) -> i64 {
    out_connected_ip.clear();
    guard host.len > 0 && port != 0 else { return -1; }

    var ordered: DnsCandidate[..32] = [];
    guard he_resolve_ordered_candidates(host, port, ordered) else { return -1; }

    let cfg = net_internal::TransportDriverConfig {
        active_kind: net_internal::TransportDriverKind.Standard,
        is_probed:   true,
        ..
    };
    var poller = new_poller(cfg);
    var fds: i64[16] = [-1; 16];
    defer {
        for &fd in fds {
            if fd > 0 { tcp_close(fd); fd = -1; }
        }
        close_poller(poller);
    };

    let start_ns = max(clock_ns(), 0) as u64;
    let eff_timeout_ms: u64 = if timeout_ms > 0 { timeout_ms } else { 5000 };
    let deadline_ns = goose_core::add_sat_u64(start_ns, goose_core::mul_sat_u64(eff_timeout_ms, 1000000));
    let cad_ns = goose_core::mul_sat_u64(max(cad_ms, rfc::HE_ABSOLUTE_FLOOR_CAD_MS) as u64, 1000000);
    return he_run_race_loop(poller, ordered, port, fds, deadline_ns, cad_ns, out_connected_ip);
}

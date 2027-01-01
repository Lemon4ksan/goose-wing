// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic Simulation Testing (DST) network, timer, clock, and fault-injection engine.
// Controlled by a single `seed: u64` across L4 TCP streams, UDP datagrams, virtual timers,
// per-endpoint clock skew/jumps, `net::Host` virtual pairs, and deterministic trace digests.
// ============================================================================
// Deterministic Simulation Testing API (net/dst.goose)
// ----------------------------------------------------------------------------
//   DstWorld (single u64 seed) -> endpoints / TCP & UDP links / fault configs
//     -> dst_tcp_send / dst_udp_send / dst_schedule_timer -> dst_step / run
//
// Usage:
//   var world = net::DstWorld { .. };
//   net::dst_init(world, 0xC0FFEE_2026, 1700000000000000000);
//   let _ = net::dst_run_until(world, world.now_ns + 500000000);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .transport;
import .io_host;
import .io_host_internal;
import .dst_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

// Directional selector on a bidirectional DstTcpLink or DstUdpLink.
// Default on DstStepResult and DstEvent is AToB. Note: dst_step also records
// AToB for Timer events and dst_jump_clock, and BToA for dst_step_wall_clock
// in the trace digest.
enum DstDir {
    // Traffic flowing from endpoint ep_a toward endpoint ep_b.
    AToB,
    // Traffic flowing from endpoint ep_b toward endpoint ep_a.
    BToA,
}

// Preset deterministic fault-injection profiles accepted by dst_fault_profile.
// Each preset returns a populated DstFaultConfig value; callers can override
// individual fields before passing it to dst_open_tcp_link or dst_open_udp_link.
enum DstFaultProfile {
    // Low latency (1-2 ms) with no drops, reordering, or resets. Keeps default
    // tcp_frag_min_bytes = 1 and tcp_frag_max_bytes = 0, so multi-byte TCP sends
    // can still split into multiple TcpData events.
    Clean,
    // 0.5-3 ms latency with 1-byte TCP segmentation on every send.
    ByteFragmented,
    // 2-12 ms latency with UDP drop (15%), reorder (25%), dup (10%), corrupt
    // (5%), and NAT port rebind (10%) probabilities.
    LossyQuic,
    // 0.5-2 ms latency with 1-7 byte TCP segments and an injected RST once
    // 32 bytes have been sent in a direction.
    MidStreamRst,
    // Combined hostile TCP and UDP profile: 1-25 ms latency, 1-13 byte TCP
    // chunks, 2.5% RST chance, 512 B RX window, plus heavy UDP drop/reorder/
    // dup/corrupt/NAT-rebind rates.
    AdversarialChaos,
}

// Discrete simulation event kinds queued inside DstWorld and returned in
// DstStepResult.kind by dst_step. Default value is None (returned when the
// world is inactive or no events are queued).
enum DstEventKind {
    // No event fired (world inactive or event queue empty).
    None,
    // Fragmented TCP payload segment ready to deliver into rx ring or bridge pipe.
    TcpData,
    // Graceful TCP half-close FIN (or unclean EOF when tls_unclean_eof is set).
    TcpFin,
    // Abrupt TCP RST aborting the direction and closing bridged virtual pipes.
    TcpRst,
    // Scheduled UDP datagram ready to append into world.udp_inbox.
    UdpDatagram,
    // Virtual timer expiration carrying owner and tag; increments timers_fired.
    Timer,
}

// Fault-injection parameters for TCP stream links and UDP datagram links.
struct DstFaultConfig {
    min_latency_ns:          u64  = 1000000,
    max_latency_ns:          u64  = 5000000,
    tcp_frag_min_bytes:      i64  = 1,
    tcp_frag_max_bytes:      i64  = 0,
    tcp_rst_prob_ppm:        u32  = 0,
    tcp_rst_at_byte:         u64  = 0,
    tcp_rx_window_bytes:     i64  = 4096,
    udp_drop_prob_ppm:       u32  = 0,
    udp_reorder_prob_ppm:    u32  = 0,
    udp_reorder_spread_ns:   u64  = 15000000,
    udp_dup_prob_ppm:        u32  = 0,
    udp_corrupt_prob_ppm:    u32  = 0,
    udp_nat_rebind_prob_ppm: u32  = 0,
    short_sendfile:          bool = false,
    eintr_every_n:           u32  = 0,
    uring_eagain:            bool = false,
    mtu_blackhole_bytes:     u16  = 0,
    ecn_bleach:              bool = false,
    ecn_ce_all:              bool = false,
    tls_unclean_eof:         bool = false,
}

// Virtual network endpoint with independent IPv4 address, port, and clock skew.
struct DstEndpoint {
    ip4:           u32  = 0x7F000001,
    port:          u16  = 0,
    clock_skew_ns: i64  = 0,
    in_use:        bool = false,
}

// Bidirectional fault-injecting virtual TCP link inside `DstWorld`.
struct DstTcpLink {
    ep_a:                    u16              = 0,
    ep_b:                    u16              = 0,
    faults:                  DstFaultConfig   = DstFaultConfig { .. },
    rx_a_to_b:               core::RingBuffer = core::RingBuffer { .. },
    rx_b_to_a:               core::RingBuffer = core::RingBuffer { .. },
    inflight_a_to_b:         i64              = 0,
    inflight_b_to_a:         i64              = 0,
    sent_bytes_a_to_b:       u64              = 0,
    sent_bytes_b_to_a:       u64              = 0,
    last_sched_ns_a_to_b:    u64              = 0,
    last_sched_ns_b_to_a:    u64              = 0,
    rx_window_a_to_b:        i64              = 4096,
    rx_window_b_to_a:        i64              = 4096,
    rx_paused_a_to_b:        bool             = false,
    rx_paused_b_to_a:        bool             = false,
    fin_sent_a_to_b:         bool             = false,
    fin_sent_b_to_a:         bool             = false,
    fin_recv_a_to_b:         bool             = false,
    fin_recv_b_to_a:         bool             = false,
    rst_sent_a_to_b:         bool             = false,
    rst_sent_b_to_a:         bool             = false,
    rst_recv_a_to_b:         bool             = false,
    rst_recv_b_to_a:         bool             = false,
    unclean_eof_recv_a_to_b: bool             = false,
    unclean_eof_recv_b_to_a: bool             = false,
    io_op_seq:               u32              = 0,
    bridge_pipe_slot:        i32              = -1,
    bridge_pipe_gen:         u32              = 0,
    in_use:                  bool             = false,
}

// Bidirectional fault-injecting virtual UDP channel for QUIC and HTTP/3.
struct DstUdpLink {
    ep_a:      u16            = 0,
    ep_b:      u16            = 0,
    io_op_seq: u32            = 0,
    faults:    DstFaultConfig = DstFaultConfig { .. },
    in_use:    bool           = false,
}

// Cumulative counters collected across a simulation run.
struct DstStats {
    events_scheduled:        u64 = 0,
    events_dispatched:       u64 = 0,
    tcp_segments_sent:       u64 = 0,
    tcp_segments_delivered:  u64 = 0,
    tcp_bytes_sent:          u64 = 0,
    tcp_bytes_delivered:     u64 = 0,
    tcp_rsts_injected:       u64 = 0,
    tcp_fins_delivered:      u64 = 0,
    tcp_backpressure_stalls: u64 = 0,
    udp_packets_sent:        u64 = 0,
    udp_packets_delivered:   u64 = 0,
    udp_packets_dropped:     u64 = 0,
    udp_packets_reordered:   u64 = 0,
    udp_packets_duplicated:  u64 = 0,
    udp_packets_corrupted:   u64 = 0,
    udp_nat_rebinds:         u64 = 0,
    timers_fired:            u64 = 0,
    clock_jumps:             u64 = 0,
    virtual_time_skipped_ns: u64 = 0,
    eintr_injected:          u64 = 0,
    uring_eagains_injected:  u64 = 0,
    ecn_packets_modified:    u64 = 0,
    unclean_eofs_injected:   u64 = 0,
}

// Outcome returned by `dst_step`.
struct DstStepResult {
    fired:    bool         = false,
    kind:     DstEventKind = DstEventKind.None,
    now_ns:   u64          = 0,
    link_id:  u16          = 0,
    dir:      DstDir       = DstDir.AToB,
    timer_id: u64          = 0,
    owner:    u16          = 0,
    tag:      u64          = 0,
    bytes:    i32          = 0,
}

// Root owner holding deterministic simulation state, event queue, links, and trace digest.
root struct DstWorld {
    seed:          u64                                 = 0,
    now_ns:        u64                                 = 0,
    wall_ns:       i64                                 = 0,
    next_seq:      u64                                 = 1,
    trace_digest:  u64                                 = core::FNV1A_64_OFFSET,
    rng:           goose_core::WyRand                  = goose_core::WyRand { .. },
    stats:         DstStats                            = DstStats { .. },
    endpoints:     DstEndpoint[>..]                    = [],
    tcp_links:     DstTcpLink[>..]                     = [],
    udp_links:     DstUdpLink[>..]                     = [],
    udp_inbox:     net_internal::DstUdpInboxItem[>..<] = [],
    events:        net_internal::DstEvent[>..<]        = [],
    payload_arena: u8[>..]                             = [],
    active:        bool                                = false,
}

// Returns a pre-configured `DstFaultConfig` for common simulation fault profiles.
fn dst_fault_profile(profile: DstFaultProfile) -> DstFaultConfig {
    return match profile {
        Clean => DstFaultConfig {
            min_latency_ns: 1000000,
            max_latency_ns: 2000000,
            ..
        },
        ByteFragmented => DstFaultConfig {
            min_latency_ns:     500000,
            max_latency_ns:     3000000,
            tcp_frag_min_bytes: 1,
            tcp_frag_max_bytes: 1,
            ..
        },
        LossyQuic => DstFaultConfig {
            min_latency_ns:          2000000,
            max_latency_ns:          12000000,
            udp_drop_prob_ppm:       150000,
            udp_reorder_prob_ppm:    250000,
            udp_reorder_spread_ns:   20000000,
            udp_dup_prob_ppm:        100000,
            udp_corrupt_prob_ppm:    50000,
            udp_nat_rebind_prob_ppm: 100000,
            ..
        },
        MidStreamRst => DstFaultConfig {
            min_latency_ns:     500000,
            max_latency_ns:     2000000,
            tcp_frag_min_bytes: 1,
            tcp_frag_max_bytes: 7,
            tcp_rst_at_byte:    32,
            ..
        },
        AdversarialChaos => DstFaultConfig {
            min_latency_ns:          1000000,
            max_latency_ns:          25000000,
            tcp_frag_min_bytes:      1,
            tcp_frag_max_bytes:      13,
            tcp_rst_prob_ppm:        25000,
            tcp_rx_window_bytes:     512,
            udp_drop_prob_ppm:       200000,
            udp_reorder_prob_ppm:    350000,
            udp_reorder_spread_ns:   30000000,
            udp_dup_prob_ppm:        150000,
            udp_corrupt_prob_ppm:    80000,
            udp_nat_rebind_prob_ppm: 150000,
            ..
        },
    };
}

// Initializes `world` from `seed` and enables deterministic virtual clock and simulation CSPRNG.
fn dst_init(world: DstWorld&, seed: u64, start_ns: u64 = 1000000000) {
    world.seed = seed;
    world.now_ns = start_ns;
    world.wall_ns = min(start_ns, 0x7FFFFFFFFFFFFFFF) as i64;
    world.next_seq = 1;
    world.trace_digest = core::FNV1A_64_OFFSET ^ seed;
    world.rng = goose_core::new_wyrand(seed);
    world.stats = DstStats { .. };
    world.endpoints.clear();
    world.tcp_links.clear();
    world.udp_links.clear();
    world.udp_inbox.clear();
    world.events.clear();
    world.payload_arena.clear();
    world.active = true;
    let clamped = min(start_ns, 0x7FFFFFFFFFFFFFFF) as i64;
    core::sim_clock_enable(clamped);
    core::sim_rng_enable(seed);
}

// Disables deterministic simulation clock/entropy hooks and clears `world` buffers.
fn dst_shutdown(world: DstWorld&) {
    core::sim_clock_disable();
    core::sim_rng_disable();
    world.endpoints.clear();
    world.tcp_links.clear();
    world.udp_links.clear();
    world.udp_inbox.clear();
    world.events.clear();
    world.payload_arena.clear();
    world.active = false;
}

// Registers a simulated endpoint with IPv4 address, port, and optional signed clock skew.
fn dst_add_endpoint(
    world:         DstWorld&,
    ip4:           u32,
    port:          u16,
    clock_skew_ns: i64 = 0,
) -> u16, bool {
    guard world.active && world.endpoints.len < net_internal::DST_MAX_ENDPOINTS else {
        return 0, false;
    }
    let idx = world.endpoints.len;
    world.endpoints.push(DstEndpoint {
        ip4:           ip4,
        port:          port,
        clock_skew_ns: clock_skew_ns,
        in_use:        true,
    });
    return (idx & 0xFFFF) as u16, true;
}

// Updates the per-endpoint signed clock skew in nanoseconds.
fn dst_set_endpoint_skew(world: DstWorld&, ep_id: u16, skew_ns: i64) -> bool {
    let idx = ep_id as i64;
    guard idx >= 0 && idx < world.endpoints.len && world.endpoints[idx].in_use else { return false; }
    world.endpoints[idx].clock_skew_ns = skew_ns;
    return true;
}

// Computes the endpoint's local virtual clock in nanoseconds (global clock plus endpoint skew).
fn dst_endpoint_now_ns(world: const DstWorld&, ep_id: u16) -> u64 {
    let idx = ep_id as i64;
    guard idx >= 0 && idx < world.endpoints.len && world.endpoints[idx].in_use else {
        return world.now_ns;
    }
    let skew = world.endpoints[idx].clock_skew_ns;
    if skew >= 0 {
        return goose_core::add_sat_u64(world.now_ns, skew as u64);
    }
    let neg_mag = goose_core::sub_sat_i64(0, skew) as u64;
    return goose_core::sub_sat_u64(world.now_ns, neg_mag);
}

// Computes the endpoint's local virtual clock in whole seconds.
fn dst_endpoint_now_sec(world: const DstWorld&, ep_id: u16) -> i64 {
    let ns = min(dst_endpoint_now_ns(world, ep_id), 0x7FFFFFFFFFFFFFFF) as i64;
    return core::unix_nano(ns).wall_sec;
}

// Instantly jumps the global virtual clock forward by `delta_ns` nanoseconds.
fn dst_jump_clock(world: DstWorld&, delta_ns: u64) {
    guard world.active && delta_ns > 0 else { return; }
    let next_ns = goose_core::add_sat_u64(world.now_ns, delta_ns);
    net_internal::dst_sync_clock(world, next_ns);
    world.stats.clock_jumps = goose_core::add_sat_u64(world.stats.clock_jumps, 1);
    net_internal::dst_mix_event(world, net_internal::DST_DIGEST_CLOCK_JUMP, 0, DstDir.AToB, next_ns, "");
}

// Adjusts the simulated wall clock by signed `delta_ns` (including backward jumps) without moving `now_ns`.
fn dst_step_wall_clock(world: DstWorld&, delta_ns: i64) {
    guard world.active && delta_ns != 0 else { return; }
    world.wall_ns = goose_core::add_sat_i64(world.wall_ns, delta_ns);
    world.stats.clock_jumps = goose_core::add_sat_u64(world.stats.clock_jumps, 1);
    net_internal::dst_mix_event(
        world, net_internal::DST_DIGEST_WALL_JUMP, 0, DstDir.BToA, world.wall_ns as! u64, "",
    );
}

// Positions the virtual monotonic clock `ticks_before_wrap` nanoseconds below `u64` wraparound.
fn dst_set_monotonic_near_wrap(world: DstWorld&, ticks_before_wrap: u64) {
    guard world.active else { return; }
    let target_ns = goose_core::sub_sat_u64(0xFFFFFFFFFFFFFFFF, ticks_before_wrap);
    net_internal::dst_sync_clock(world, target_ns);
    world.stats.clock_jumps = goose_core::add_sat_u64(world.stats.clock_jumps, 1);
    net_internal::dst_mix_event(world, net_internal::DST_DIGEST_CLOCK_JUMP, 0, DstDir.AToB, target_ns, "");
}

// Opens a bidirectional fault-injecting virtual TCP link between `ep_a` and `ep_b`.
fn dst_open_tcp_link(
    world:  DstWorld&,
    ep_a:   u16,
    ep_b:   u16,
    faults: const DstFaultConfig&,
) -> u16, bool {
    guard world.active && world.tcp_links.len < net_internal::DST_MAX_TCP_LINKS else {
        return 0, false;
    }
    let ia = ep_a as i64;
    let ib = ep_b as i64;
    guard ia >= 0 && ia < world.endpoints.len && ib >= 0 && ib < world.endpoints.len else {
        return 0, false;
    }
    let win = if faults.tcp_rx_window_bytes > 0 {
        min(faults.tcp_rx_window_bytes, net_internal::DST_MAX_TCP_WINDOW)
    } else {
        net_internal::DST_MAX_TCP_WINDOW
    };
    let idx = world.tcp_links.len;
    world.tcp_links.push(DstTcpLink {
        ep_a:             ep_a,
        ep_b:             ep_b,
        faults:           faults,
        rx_window_a_to_b: win,
        rx_window_b_to_a: win,
        in_use:           true,
        ..
    });
    return (idx & 0xFFFF) as u16, true;
}

// Bridges a `DstTcpLink` onto a `net::Host` virtual link pair so delivered segments/FIN/RST
// surface as `core::LinkEvent` push notifications (`Data`, `Eof`, `Closed`).
fn dst_attach_host_pair(
    world:   DstWorld&,
    host:    Host&,
    link_id: u16,
    owner_a: u16,
    owner_b: u16,
) -> core::IoLink, core::IoLink, bool {
    let idx = link_id as i64;
    guard world.active && idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else {
        return core::IoLink { .. }, core::IoLink { .. }, false;
    }
    guard world.tcp_links[idx].bridge_pipe_slot < 0 else {
        return core::IoLink { .. }, core::IoLink { .. }, false;
    }
    let la, lb, ok = open_virtual_pair(host, owner_a, owner_b, link_id, link_id);
    guard ok else { return core::IoLink { .. }, core::IoLink { .. }, false; }
    let slot_a, ok_sa = net_internal::host_match_link(host, la);
    guard ok_sa && slot_a >= 0 && slot_a < host.links.len else {
        return core::IoLink { .. }, core::IoLink { .. }, false;
    }
    let pidx = host.links[slot_a].virtual_pair;
    world.tcp_links[idx].bridge_pipe_slot = pidx;
    if pidx >= 0 && pidx < g_virtual_pipes.len {
        world.tcp_links[idx].bridge_pipe_gen = g_virtual_pipes[pidx as i64].generation;
    }
    return la, lb, true;
}

// Replaces the active `DstFaultConfig` on an open TCP link.
fn dst_set_tcp_faults(world: DstWorld&, link_id: u16, faults: const DstFaultConfig&) -> bool {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return false; }
    world.tcp_links[idx].faults = faults;
    if faults.tcp_rx_window_bytes > 0 {
        let win = min(faults.tcp_rx_window_bytes, net_internal::DST_MAX_TCP_WINDOW);
        world.tcp_links[idx].rx_window_a_to_b = win;
        world.tcp_links[idx].rx_window_b_to_a = win;
    }
    return true;
}

// Configures the receive-window cap (bytes) for throttling/backpressure in direction `dir`.
fn dst_tcp_set_rx_window(world: DstWorld&, link_id: u16, dir: DstDir, window_bytes: i64) -> bool {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return false; }
    let clamped = min(max(0, window_bytes), net_internal::DST_MAX_TCP_WINDOW);
    if dir == DstDir.BToA {
        world.tcp_links[idx].rx_window_b_to_a = clamped;
    } else {
        world.tcp_links[idx].rx_window_a_to_b = clamped;
    }
    return true;
}

// Pauses or resumes receiver acceptance for direction `dir` (triggers `WouldBlock` backpressure).
fn dst_tcp_set_rx_paused(world: DstWorld&, link_id: u16, dir: DstDir, paused: bool) -> bool {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return false; }
    if dir == DstDir.BToA {
        world.tcp_links[idx].rx_paused_b_to_a = paused;
    } else {
        world.tcp_links[idx].rx_paused_a_to_b = paused;
    }
    return true;
}

inline fn dst_tcp_is_dir_closed(link: const DstTcpLink&, dir: DstDir) -> bool {
    if link.rst_recv_a_to_b || link.rst_recv_b_to_a { return true; }
    return if dir == DstDir.BToA {
        link.fin_sent_b_to_a || link.rst_sent_b_to_a
    } else {
        link.fin_sent_a_to_b || link.rst_sent_a_to_b
    };
}

fn dst_tcp_short_result(world: DstWorld&, idx: i64, dir: DstDir, sent: i64) -> i64, core::IoError {
    guard idx >= 0 && idx < world.tcp_links.len else { return sent, core::IoError.ShortWrite; }
    let rst_now = if dir == DstDir.BToA {
        world.tcp_links[idx].rst_sent_b_to_a
    } else {
        world.tcp_links[idx].rst_sent_a_to_b
    };
    if rst_now { return sent, core::IoError.Closed; }
    world.stats.tcp_backpressure_stalls = goose_core::add_sat_u64(world.stats.tcp_backpressure_stalls, 1);
    return sent, if sent == 0 { core::IoError.BufferFull } else { core::IoError.ShortWrite };
}

// Enqueues TCP stream bytes for fragmented, delayed, and fault-injected delivery in `dir`.
fn dst_tcp_send(
    world:   DstWorld&,
    link_id: u16,
    dir:     DstDir,
    data:    const u8[:],
) -> i64, core::IoError {
    let idx = link_id as i64;
    guard world.active && idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else {
        return 0, core::IoError.InvalidArgument;
    }
    guard data.len > 0 else { return 0, core::IoError.None; }
    guard !dst_tcp_is_dir_closed(world.tcp_links[idx], dir) else { return 0, core::IoError.Closed; }
    let cfg = world.tcp_links[idx].faults;
    if net_internal::dst_check_transient_io_fault(world, cfg, world.tcp_links[idx].io_op_seq) {
        return 0, core::IoError.WouldBlock;
    }

    let avail, unpaused = net_internal::dst_tcp_dir_avail_window(world.tcp_links[idx], dir);
    if !unpaused || avail <= 0 {
        world.stats.tcp_backpressure_stalls = goose_core::add_sat_u64(world.stats.tcp_backpressure_stalls, 1);
        net_internal::dst_mix_event(world, net_internal::DST_DIGEST_STALL_TCP, link_id, dir, world.now_ns, "");
        return 0, core::IoError.WouldBlock;
    }
    var budget = min(data.len, avail);
    if cfg.short_sendfile && budget > 1 {
        budget = max(1, budget / 2);
    }
    let sent = net_internal::dst_schedule_tcp_chunks(world, link_id, dir, data[..budget]);
    guard sent < data.len else { return sent, core::IoError.None; }
    return dst_tcp_short_result(world, idx, dir, sent);
}

// Reads delivered TCP stream bytes for direction `dir` into `dst`.
// Returns `(bytes, IoError.None)`, `(0, IoError.WouldBlock)`, `(0, IoError.Eof)`, or `(0, IoError.Closed)` on RST.
fn dst_tcp_recv(
    world:   DstWorld&,
    link_id: u16,
    dir:     DstDir,
    dst:     u8[:],
) -> i32, core::IoError {
    let idx = link_id as i64;
    guard world.active && idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else {
        return 0, core::IoError.InvalidArgument;
    }
    guard dst.len > 0 else { return 0, core::IoError.None; }
    let cfg = world.tcp_links[idx].faults;
    if net_internal::dst_check_transient_io_fault(world, cfg, world.tcp_links[idx].io_op_seq) {
        return 0, core::IoError.WouldBlock;
    }
    let is_b_to_a = dir == DstDir.BToA;
    var rb .= world.tcp_links[idx].rx_a_to_b;
    if is_b_to_a {
        rb .= world.tcp_links[idx].rx_b_to_a;
    }
    if rb.count > 0 {
        let n_read, _ = core::read(rb, dst);
        return (n_read & 0x7FFFFFFF) as i32, core::IoError.None;
    }
    let got_rst = if is_b_to_a { world.tcp_links[idx].rst_recv_b_to_a } else { world.tcp_links[idx].rst_recv_a_to_b };
    if got_rst { return 0, core::IoError.Closed; }
    let got_unclean = if is_b_to_a {
        world.tcp_links[idx].unclean_eof_recv_b_to_a
    } else {
        world.tcp_links[idx].unclean_eof_recv_a_to_b
    };
    if got_unclean { return 0, core::IoError.UnexpectedEof; }
    let got_fin = if is_b_to_a { world.tcp_links[idx].fin_recv_b_to_a } else { world.tcp_links[idx].fin_recv_a_to_b };
    if got_fin { return 0, core::IoError.Eof; }
    return 0, core::IoError.WouldBlock;
}

// Schedules a graceful TCP half-close FIN in direction `dir` after in-flight segments.
fn dst_tcp_shutdown_write(world: DstWorld&, link_id: u16, dir: DstDir) -> bool {
    let idx = link_id as i64;
    guard world.active && idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return false; }
    if dir == DstDir.BToA {
        guard !world.tcp_links[idx].fin_sent_b_to_a else { return false; }
    } else {
        guard !world.tcp_links[idx].fin_sent_a_to_b else { return false; }
    }
    let deliver_ns = net_internal::dst_tcp_next_fifo_ns(world, link_id, dir);
    let ev = net_internal::DstEvent {
        deliver_ns: deliver_ns,
        link_id:    link_id,
        kind:       DstEventKind.TcpFin,
        dir:        dir,
        ..
    };
    guard net_internal::dst_push_event(world, ev) else { return false; }
    if dir == DstDir.BToA {
        world.tcp_links[idx].fin_sent_b_to_a = true;
    } else {
        world.tcp_links[idx].fin_sent_a_to_b = true;
    }
    return true;
}

// Schedules an explicit mid-stream TCP RST in direction `dir` after `delay_ns`.
fn dst_tcp_inject_rst(world: DstWorld&, link_id: u16, dir: DstDir, delay_ns: u64 = 0) -> bool {
    guard world.active else { return false; }
    let deliver_ns = goose_core::add_sat_u64(world.now_ns, delay_ns);
    return net_internal::dst_tcp_schedule_rst(world, link_id, dir, deliver_ns);
}

// Opens a bidirectional fault-injecting virtual UDP channel for QUIC / HTTP/3 simulation.
fn dst_open_udp_link(
    world:  DstWorld&,
    ep_a:   u16,
    ep_b:   u16,
    faults: const DstFaultConfig&,
) -> u16, bool {
    guard world.active && world.udp_links.len < net_internal::DST_MAX_UDP_LINKS else {
        return 0, false;
    }
    let ia = ep_a as i64;
    let ib = ep_b as i64;
    guard ia >= 0 && ia < world.endpoints.len && ib >= 0 && ib < world.endpoints.len else {
        return 0, false;
    }
    let idx = world.udp_links.len;
    world.udp_links.push(DstUdpLink {
        ep_a:   ep_a,
        ep_b:   ep_b,
        faults: faults,
        in_use: true,
    });
    return (idx & 0xFFFF) as u16, true;
}

// Explicitly rebinds an endpoint's UDP port (deterministic NAT migration trigger).
fn dst_udp_rebind_endpoint_port(world: DstWorld&, ep_id: u16, new_port: u16) -> bool {
    let idx = ep_id as i64;
    guard world.active && idx >= 0 && idx < world.endpoints.len && world.endpoints[idx].in_use && new_port != 0 else {
        return false;
    }
    world.endpoints[idx].port = new_port;
    world.stats.udp_nat_rebinds = goose_core::add_sat_u64(world.stats.udp_nat_rebinds, 1);
    net_internal::dst_mix_event(world, net_internal::DST_DIGEST_UDP_REBIND, ep_id, DstDir.AToB, new_port, "");
    return true;
}

inline fn dst_udp_deliver_delay_ns(world: DstWorld&, cfg: const DstFaultConfig&) -> u64 {
    var delay = net_internal::dst_sample_latency_ns(world.rng, cfg.min_latency_ns, cfg.max_latency_ns);
    if cfg.udp_reorder_spread_ns > 0 && net_internal::dst_roll_ppm(world.rng, cfg.udp_reorder_prob_ppm) {
        let extra = goose_core::add_sat_u64(
            1,
            goose_core::fast_range_biased_u64(goose_core::next_u64(world.rng), cfg.udp_reorder_spread_ns),
        );
        delay = goose_core::add_sat_u64(delay, extra);
        world.stats.udp_packets_reordered = goose_core::add_sat_u64(world.stats.udp_packets_reordered, 1);
    }
    return delay;
}

inline fn dst_udp_maybe_dup(
    world:      DstWorld&,
    link_id:    u16,
    dir:        DstDir,
    src_ip4:    u32,
    src_port:   u16,
    deliver_ns: u64,
    data:       const u8[:],
    cfg:        const DstFaultConfig&,
    eff_ecn:    u8,
) {
    guard net_internal::dst_roll_ppm(world.rng, cfg.udp_dup_prob_ppm) else { return; }
    let dup_extra = net_internal::dst_sample_latency_ns(world.rng, 100000, max(100000, cfg.max_latency_ns));
    let dup_ns = goose_core::add_sat_u64(deliver_ns, dup_extra);
    if net_internal::dst_schedule_udp_copy(
        world, link_id, dir, src_ip4, src_port, dup_ns, data, cfg.udp_corrupt_prob_ppm, eff_ecn,
    ) {
        world.stats.udp_packets_duplicated = goose_core::add_sat_u64(world.stats.udp_packets_duplicated, 1);
    }
}

// Sends a UDP datagram across `link_id` with explicit ECN codepoint (`ecn_in` & 3),
// applying transient I/O, MTU blackhole, drop, reorder, duplicate, corrupt, ECN, and NAT rebind faults.
fn dst_udp_send_ecn(
    world:   DstWorld&,
    link_id: u16,
    dir:     DstDir,
    data:    const u8[:],
    ecn_in:  u8 = 0,
) -> bool {
    let idx = link_id as i64;
    guard world.active && idx >= 0 && idx < world.udp_links.len && world.udp_links[idx].in_use else { return false; }
    guard data.len > 0 && data.len <= net_internal::DST_MAX_UDP_PAYLOAD else { return false; }

    let cfg = world.udp_links[idx].faults;
    guard !net_internal::dst_check_transient_io_fault(world, cfg, world.udp_links[idx].io_op_seq) else { return false; }
    let src_ep = if dir == DstDir.BToA { world.udp_links[idx].ep_b } else { world.udp_links[idx].ep_a };
    let ep_idx = src_ep as i64;
    guard ep_idx >= 0 && ep_idx < world.endpoints.len else { return false; }

    world.stats.udp_packets_sent = goose_core::add_sat_u64(world.stats.udp_packets_sent, 1);
    net_internal::dst_maybe_rebind_udp_port(world, src_ep, cfg.udp_nat_rebind_prob_ppm);
    let src_ip4 = world.endpoints[ep_idx].ip4;
    let src_port = world.endpoints[ep_idx].port;

    if (cfg.mtu_blackhole_bytes > 0 && data.len > cfg.mtu_blackhole_bytes) ||
       net_internal::dst_roll_ppm(world.rng, cfg.udp_drop_prob_ppm) {
        world.stats.udp_packets_dropped = goose_core::add_sat_u64(world.stats.udp_packets_dropped, 1);
        net_internal::dst_mix_event(world, net_internal::DST_DIGEST_UDP_DROP, link_id, dir, world.now_ns, data);
        return true;
    }
    let eff_ecn = net_internal::dst_apply_ecn_fault(world, cfg, ecn_in);
    let deliver_ns = goose_core::add_sat_u64(world.now_ns, dst_udp_deliver_delay_ns(world, cfg));
    guard net_internal::dst_schedule_udp_copy(
        world, link_id, dir, src_ip4, src_port, deliver_ns, data, cfg.udp_corrupt_prob_ppm, eff_ecn,
    ) else { return false; }
    dst_udp_maybe_dup(world, link_id, dir, src_ip4, src_port, deliver_ns, data, cfg, eff_ecn);
    return true;
}

// Sends a UDP datagram across `link_id` applying drop, reorder, duplicate, corruption, ECN, and NAT rebind faults.
fn dst_udp_send(world: DstWorld&, link_id: u16, dir: DstDir, data: const u8[:]) -> bool {
    return dst_udp_send_ecn(world, link_id, dir, data, 0);
}

inline fn dst_udp_copy_payload(pkt: const net_internal::DstUdpInboxItem&, dst: u8[:]) -> i64 {
    let copy_len = min(pkt.payload.len, dst.len);
    if copy_len > 0 && copy_len <= dst.len && copy_len <= pkt.payload.len {
        let dst_slice = dst[0..copy_len];
        dst_slice.copy_from(pkt.payload[0..copy_len]);
    }
    return copy_len;
}

// Pops the next delivered UDP datagram for (link_id, dir) into dst, writes its
// ECN bits into out_ecn (cleared to 0 on miss), and returns (len, src_ip4,
// src_port, ok). Use dst_udp_recv if ECN metadata is not needed.
fn dst_udp_recv_ecn(
    world:   DstWorld&,
    link_id: u16,
    dir:     DstDir,
    dst:     u8[:],
    out_ecn: u8&,
) -> i32, u32, u16, bool {
    out_ecn = 0;
    guard world.active && dst.len > 0 else { return 0, 0, 0, false; }
    var match_idx: i64 = -1;
    var src_ip4:   u32 = 0;
    var src_port:  u16 = 0;
    var copy_len:  i64 = 0;
    for &pkt, i in world.udp_inbox {
        if pkt.link_id == link_id && pkt.dir == dir {
            match_idx = i;
            src_ip4 = pkt.src_ip4;
            src_port = pkt.src_port;
            out_ecn = pkt.ecn;
            copy_len = dst_udp_copy_payload(pkt, dst);
            break;
        }
    }
    guard match_idx >= 0 else { return 0, 0, 0, false; }
    let last = world.udp_inbox.len - 1;
    var pos = match_idx;
    while pos < last {
        let next_pos = pos + 1;
        if next_pos < world.udp_inbox.len {
            world.udp_inbox[pos] = world.udp_inbox[next_pos];
        }
        pos = next_pos;
    }
    world.udp_inbox.resize(last);
    return (copy_len & 0x7FFFFFFF) as i32, src_ip4, src_port, true;
}

// Pops the next delivered UDP datagram for `(link_id, dir)` into `dst`, returning `(len, src_ip4, src_port, ok)`.
fn dst_udp_recv(world: DstWorld&, link_id: u16, dir: DstDir, dst: u8[:]) -> i32, u32, u16, bool {
    var unused_ecn: u8 = 0;
    return dst_udp_recv_ecn(world, link_id, dir, dst, unused_ecn);
}

// Schedules a virtual timer event firing after `delay_ns` nanoseconds.
fn dst_schedule_timer(
    world:    DstWorld&,
    timer_id: u64,
    delay_ns: u64,
    owner:    u16,
    tag:      u64,
) -> bool {
    guard world.active && timer_id != 0 else { return false; }
    let ev = net_internal::DstEvent {
        deliver_ns: goose_core::add_sat_u64(world.now_ns, delay_ns),
        timer_id:   timer_id,
        tag:        tag,
        owner:      owner,
        kind:       DstEventKind.Timer,
        ..
    };
    return net_internal::dst_push_event(world, ev);
}

// Cancels pending virtual timer events matching `timer_id`.
fn dst_cancel_timer(world: DstWorld&, timer_id: u64) -> bool {
    guard world.active && timer_id != 0 else { return false; }
    var removed = false;
    var i: i64 = 0;
    loop {
        guard i >= 0 && i < world.events.len else { break; }
        if world.events[i].kind == DstEventKind.Timer && world.events[i].timer_id == timer_id {
            let last = world.events.len - 1;
            if i != last && last >= 0 && last < world.events.len {
                world.events[i] = world.events[last];
            }
            world.events.resize(last);
            removed = true;
            continue;
        }
        i += 1;
    }
    net_internal::dst_maybe_reclaim_arena(world);
    return removed;
}

// Returns the timestamp of the next scheduled event in `world`, or `(0, false)` when idle.
fn dst_next_event_ns(world: const DstWorld&) -> u64, bool {
    let idx = net_internal::dst_find_earliest_event_idx(world);
    guard idx >= 0 && idx < world.events.len else { return 0, false; }
    return world.events[idx].deliver_ns, true;
}

// Advances virtual time directly to the next scheduled event and dispatches it.
fn dst_step(world: DstWorld&) -> DstStepResult {
    guard world.active else { return DstStepResult { .. }; }
    let ev, ok = net_internal::dst_pop_earliest_event(world);
    guard ok else { return DstStepResult { now_ns: world.now_ns, .. }; }

    net_internal::dst_sync_clock(world, ev.deliver_ns);
    world.stats.events_dispatched = goose_core::add_sat_u64(world.stats.events_dispatched, 1);

    var delivered_bytes: i32 = 0;
    if ev.kind == DstEventKind.TcpData {
        delivered_bytes = net_internal::dst_dispatch_tcp_data(world, ev);
    } else if ev.kind == DstEventKind.TcpFin {
        net_internal::dst_dispatch_tcp_fin(world, ev);
    } else if ev.kind == DstEventKind.TcpRst {
        net_internal::dst_dispatch_tcp_rst(world, ev);
    } else if ev.kind == DstEventKind.UdpDatagram {
        delivered_bytes = net_internal::dst_dispatch_udp_dgram(world, ev);
    } else if ev.kind == DstEventKind.Timer {
        world.stats.timers_fired = goose_core::add_sat_u64(world.stats.timers_fired, 1);
        net_internal::dst_mix_event(world, net_internal::DST_DIGEST_TIMER, ev.owner, DstDir.AToB, ev.timer_id, "");
    }
    net_internal::dst_maybe_reclaim_arena(world);
    return DstStepResult {
        fired:    true,
        kind:     ev.kind,
        now_ns:   world.now_ns,
        link_id:  ev.link_id,
        dir:      ev.dir,
        timer_id: ev.timer_id,
        owner:    ev.owner,
        tag:      ev.tag,
        bytes:    delivered_bytes,
    };
}

// Dispatches all scheduled events up to `max_ns`, then fast-forwards virtual time to `max_ns`.
fn dst_run_until(world: DstWorld&, max_ns: u64, max_steps: i64 = 100000) -> i64 {
    guard world.active && max_steps > 0 else { return 0; }
    var steps: i64 = 0;
    while steps < max_steps {
        let next_ns, has_ev = dst_next_event_ns(world);
        guard has_ev && next_ns <= max_ns else { break; }
        let res = dst_step(world);
        guard res.fired else { break; }
        steps += 1;
    }
    net_internal::dst_sync_clock(world, max_ns);
    return steps;
}

// Jumps virtual time to the earliest pending `DstWorld` event or `net::Host` timer,
// dispatches due network deliveries into bridged virtual pipes, and polls `host`.
fn dst_step_host<D>(world: DstWorld&, host: Host&, driver: D&) -> i32 {
    guard world.active && host.is_open else { return 0; }
    let w_ns, has_w = dst_next_event_ns(world);
    let h_ns, has_h = host_next_timer_ns(host);
    if has_w && (!has_h || w_ns <= h_ns) {
        let _ = dst_step(world);
    } else if has_h {
        net_internal::dst_sync_clock(world, h_ns);
    }
    return link_poll_dispatch(host, driver, 0, world.now_ns);
}

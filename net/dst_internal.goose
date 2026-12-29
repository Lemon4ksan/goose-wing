// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal event queue, deterministic fault sampling, trace digesting, and link delivery helpers for `net::DstWorld`.
// ============================================================================
// DST Event Queue & Fault Internals (net/dst_internal.goose)
// ----------------------------------------------------------------------------
//   DstEvent arena -> pop earliest (deliver_ns, seq) -> sync virtual clock
//     -> dispatch tcp_data / tcp_fin / tcp_rst / udp_dgram + trace digest
//
// Usage:
//   let ev, ok = net_internal::dst_pop_earliest_event(world);
//   let _ = net_internal::dst_dispatch_tcp_data(world, ev);
// ============================================================================
namespace wing_net_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .transport;
import .io_host;
import .dst;

namespace core = wing_core;
namespace net = wing_net;

const DST_MAX_ENDPOINTS:   i64 = 64;
const DST_MAX_TCP_LINKS:   i64 = 32;
const DST_MAX_UDP_LINKS:   i64 = 32;
const DST_MAX_EVENTS:      i64 = 65536;
const DST_MAX_UDP_INBOX:   i64 = 4096;
const DST_MAX_UDP_PAYLOAD: i64 = 1500;
const DST_MAX_TCP_WINDOW:  i64 = 4096;
const DST_PPM_SCALE:       u32 = 1000000;
const DST_MIN_EPHEMERAL:   u16 = 1024;
const DST_EPHEMERAL_SPAN:  u32 = 64511;

const DST_DIGEST_SCHED_TCP:   u64 = 0x5443505343484544;
const DST_DIGEST_DELIV_TCP:   u64 = 0x54435044454C4956;
const DST_DIGEST_FIN_TCP:     u64 = 0x54435046494E0001;
const DST_DIGEST_RST_TCP:     u64 = 0x5443505253540002;
const DST_DIGEST_STALL_TCP:   u64 = 0x5443505354414C4C;
const DST_DIGEST_UDP_SCHED:   u64 = 0x5544505343484544;
const DST_DIGEST_UDP_DELIV:   u64 = 0x55445044454C4956;
const DST_DIGEST_UDP_DROP:    u64 = 0x55445044524F5003;
const DST_DIGEST_UDP_CORRUPT: u64 = 0x554450434F525204;
const DST_DIGEST_UDP_REBIND:  u64 = 0x554450524542494E;
const DST_DIGEST_TIMER:       u64 = 0x54494D4552464952;
const DST_DIGEST_CLOCK_JUMP:  u64 = 0x434C4F434B4A4D50;
const DST_DIGEST_WALL_JUMP:   u64 = 0x57414C4C4A554D50;

struct DstEvent {
    deliver_ns:  u64               = 0,
    seq:         u64               = 0,
    timer_id:    u64               = 0,
    tag:         u64               = 0,
    payload_off: i64               = 0,
    payload_len: i32               = 0,
    src_ip4:     u32               = 0,
    pipe_gen:    u32               = 0,
    src_port:    u16               = 0,
    link_id:     u16               = 0,
    owner:       u16               = 0,
    ecn:         u8                = 0,
    kind:        net::DstEventKind = net::DstEventKind.None,
    dir:         net::DstDir       = net::DstDir.AToB,
}

struct DstUdpInboxItem {
    link_id:  u16         = 0,
    dir:      net::DstDir = net::DstDir.AToB,
    src_ip4:  u32         = 0,
    src_port: u16         = 0,
    ecn:      u8          = 0,
    payload:  u8[..1500]  = [],
}

inline fn dst_dir_code(dir: net::DstDir) -> u64 {
    return if dir == net::DstDir.BToA { 1 } else { 0 };
}

fn dst_mix_event(
    world:    net::DstWorld&,
    tag_kind: u64,
    link_id:  u16,
    dir:      net::DstDir,
    ts_ns:    u64,
    payload:  const u8[:],
) {
    var h = core::hash_combine_u64(world.trace_digest, tag_kind);
    h = core::hash_combine_u64(h, link_id);
    h = core::hash_combine_u64(h, dst_dir_code(dir));
    h = core::hash_combine_u64(h, ts_ns);
    h = core::hash_combine_u64(h, payload.len as u64);
    if payload.len > 0 {
        h = core::hash_combine_u64(h, core::wyhash64(payload, h));
    }
    world.trace_digest = h;
}

inline fn dst_roll_ppm(rng: goose_core::WyRand&, prob_ppm: u32) -> bool {
    if prob_ppm == 0 { return false; }
    if prob_ppm >= DST_PPM_SCALE { return true; }
    return goose_core::fast_range_unbiased_u32(rng, DST_PPM_SCALE) < prob_ppm;
}

inline fn dst_sample_latency_ns(rng: goose_core::WyRand&, min_ns: u64, max_ns: u64) -> u64 {
    guard max_ns > min_ns else { return min_ns; }
    let span = goose_core::sub_sat_u64(max_ns, min_ns);
    let span_inc = goose_core::add_sat_u64(span, 1);
    let jitter = goose_core::fast_range_biased_u64(goose_core::next_u64(rng), span_inc);
    return goose_core::add_sat_u64(min_ns, jitter);
}

inline fn dst_sample_frag_len(rng: goose_core::WyRand&, cfg: const net::DstFaultConfig&, remaining: i64) -> i64 {
    guard remaining > 0 else { return 0; }
    let lo = max(1, cfg.tcp_frag_min_bytes);
    let hi = if cfg.tcp_frag_max_bytes >= lo { cfg.tcp_frag_max_bytes } else { remaining };
    let capped_hi = min(hi, remaining);
    let capped_lo = min(lo, capped_hi);
    guard capped_hi > capped_lo else { return capped_lo; }
    let span = goose_core::add_sat_i64(goose_core::sub_sat_i64(capped_hi, capped_lo), 1) as u64;
    let delta = goose_core::fast_range_biased_u64(goose_core::next_u64(rng), span) as i64;
    return goose_core::add_sat_i64(capped_lo, delta);
}

inline fn dst_sync_clock(world: net::DstWorld&, target_ns: u64) {
    if target_ns > world.now_ns {
        let skipped = goose_core::sub_sat_u64(target_ns, world.now_ns);
        world.stats.virtual_time_skipped_ns = goose_core::add_sat_u64(world.stats.virtual_time_skipped_ns, skipped);
        let wall_delta = min(skipped, 0x7FFFFFFFFFFFFFFF) as i64;
        world.wall_ns = goose_core::add_sat_i64(world.wall_ns, wall_delta);
        world.now_ns = target_ns;
    }
    let clamped = min(world.now_ns, 0x7FFFFFFFFFFFFFFF) as i64;
    core::sim_clock_set(clamped);
}

const DST_MAX_PAYLOAD_ARENA:       i64 = 16777216; // 16 MiB cap on queued simulation payload bytes
const DST_ARENA_COMPACT_THRESHOLD: i64 = 65536;

fn dst_compact_payload_arena(world: net::DstWorld&) {
    if world.events.len == 0 {
        world.payload_arena.clear();
        return;
    }
    var min_off = world.payload_arena.len;
    for i in world.events.len {
        let ev .= world.events[i];
        if ev.payload_len > 0 && ev.payload_off >= 0 && ev.payload_off < min_off {
            min_off = ev.payload_off;
        }
    }
    if min_off >= world.payload_arena.len {
        world.payload_arena.clear();
        return;
    }
    guard min_off > 0 && min_off <= world.payload_arena.len else { return; }
    let rem = world.payload_arena.len - min_off;
    guard rem >= 0 && rem <= world.payload_arena.len else { return; }
    world.payload_arena[..rem].move_from(world.payload_arena[min_off..]);
    world.payload_arena.resize(rem);
    for i in world.events.len {
        if world.events[i].payload_len > 0 && world.events[i].payload_off >= min_off {
            world.events[i].payload_off -= min_off;
        }
    }
}

fn dst_append_payload(world: net::DstWorld&, data: const u8[:]) -> i64, i32, bool {
    guard world.events.len < DST_MAX_EVENTS else { return 0, 0, false; }
    if goose_core::add_sat_i64(world.payload_arena.len, data.len) > DST_MAX_PAYLOAD_ARENA {
        dst_compact_payload_arena(world);
    }
    guard goose_core::add_sat_i64(world.payload_arena.len, data.len) <= DST_MAX_PAYLOAD_ARENA else {
        return 0, 0, false;
    }
    let off = world.payload_arena.len;
    if data.len > 0 {
        world.payload_arena.append(data);
    }
    return off, min(data.len, 0x7FFFFFFF) as i32, true;
}

const DST_DEAD_PIPE_GEN: u32 = 0xFFFFFFFF;

inline fn dst_capture_tcp_pipe_gen(world: const net::DstWorld&, ev: const DstEvent&) -> u32 {
    let is_tcp = ev.kind == net::DstEventKind.TcpData ||
        ev.kind == net::DstEventKind.TcpFin ||
        ev.kind == net::DstEventKind.TcpRst;
    guard is_tcp else { return 0; }
    let lidx = ev.link_id as i64;
    guard lidx >= 0 && lidx < world.tcp_links.len else { return 0; }
    let pidx = world.tcp_links[lidx].bridge_pipe_slot as i64;
    guard pidx >= 0 else { return 0; }
    let pinned_gen = world.tcp_links[lidx].bridge_pipe_gen;
    guard pidx < net::g_virtual_pipes.len && net::g_virtual_pipes[pidx].in_use &&
        (pinned_gen == 0 || net::g_virtual_pipes[pidx].generation == pinned_gen) else {
        return DST_DEAD_PIPE_GEN;
    }
    return net::g_virtual_pipes[pidx].generation;
}

inline fn dst_push_event(world: net::DstWorld&, ev: const DstEvent&) -> bool {
    guard world.events.len < DST_MAX_EVENTS else { return false; }
    var item = ev;
    if item.pipe_gen == 0 {
        item.pipe_gen = dst_capture_tcp_pipe_gen(world, ev);
    }
    item.seq = world.next_seq;
    world.next_seq = goose_core::add_sat_u64(world.next_seq, 1);
    world.events.push(item);
    world.stats.events_scheduled = goose_core::add_sat_u64(world.stats.events_scheduled, 1);
    return true;
}

inline fn dst_find_earliest_event_idx(world: const net::DstWorld&) -> i64 {
    guard world.events.len > 0 else { return -1; }
    var best_idx: i64 = 0;
    var best_ns = world.events[0].deliver_ns;
    var best_seq = world.events[0].seq;
    for i in world.events.len {
        let ev .= world.events[i];
        if ev.deliver_ns < best_ns || (ev.deliver_ns == best_ns && ev.seq < best_seq) {
            best_idx = i;
            best_ns = ev.deliver_ns;
            best_seq = ev.seq;
        }
    }
    return best_idx;
}

fn dst_pop_earliest_event(world: net::DstWorld&) -> DstEvent, bool {
    let idx = dst_find_earliest_event_idx(world);
    guard idx >= 0 && idx < world.events.len else { return DstEvent { .. }, false; }
    let ev = world.events[idx];
    let last = goose_core::sub_sat_i64(world.events.len, 1);
    if idx != last && last >= 0 && last < world.events.len {
        world.events[idx] = world.events[last];
    }
    world.events.resize(last);
    return ev, true;
}

inline fn dst_maybe_reclaim_arena(world: net::DstWorld&) {
    if world.events.len == 0 {
        world.payload_arena.clear();
        return;
    }
    if world.payload_arena.len >= DST_ARENA_COMPACT_THRESHOLD {
        dst_compact_payload_arena(world);
    }
}

fn dst_tcp_dir_avail_window(link: const net::DstTcpLink&, dir: net::DstDir) -> i64, bool {
    let pidx = link.bridge_pipe_slot as i64;
    let has_pipe = pidx >= 0 && pidx < net::g_virtual_pipes.len && net::g_virtual_pipes[pidx].in_use &&
        (link.bridge_pipe_gen == 0 || net::g_virtual_pipes[pidx].generation == link.bridge_pipe_gen);
    if dir == net::DstDir.BToA {
        guard !link.rx_paused_b_to_a else { return 0, false; }
        let pipe_used: i64 = if has_pipe && pidx >= 0 && pidx < net::g_virtual_pipes.len {
            net::g_virtual_pipes[pidx].b_to_a.count
        } else {
            0
        };
        let used = goose_core::add_sat_i64(
            goose_core::add_sat_i64(link.rx_b_to_a.count, pipe_used),
            link.inflight_b_to_a,
        );
        return max(0, goose_core::sub_sat_i64(link.rx_window_b_to_a, used)), true;
    }
    guard !link.rx_paused_a_to_b else { return 0, false; }
    let pipe_used: i64 = if has_pipe && pidx >= 0 && pidx < net::g_virtual_pipes.len {
        net::g_virtual_pipes[pidx].a_to_b.count
    } else {
        0
    };
    let used = goose_core::add_sat_i64(goose_core::add_sat_i64(link.rx_a_to_b.count, pipe_used), link.inflight_a_to_b);
    return max(0, goose_core::sub_sat_i64(link.rx_window_a_to_b, used)), true;
}

inline fn dst_tcp_next_fifo_ns(
    world:   net::DstWorld&,
    link_id: u16,
    dir:     net::DstDir,
) -> u64 {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len else { return world.now_ns; }
    let delay = dst_sample_latency_ns(
        world.rng,
        world.tcp_links[idx].faults.min_latency_ns,
        world.tcp_links[idx].faults.max_latency_ns,
    );
    let raw_ns = goose_core::add_sat_u64(world.now_ns, delay);
    if dir == net::DstDir.BToA {
        let prev = world.tcp_links[idx].last_sched_ns_b_to_a;
        let eff = max(raw_ns, prev);
        world.tcp_links[idx].last_sched_ns_b_to_a = eff;
        return eff;
    }
    let prev = world.tcp_links[idx].last_sched_ns_a_to_b;
    let eff = max(raw_ns, prev);
    world.tcp_links[idx].last_sched_ns_a_to_b = eff;
    return eff;
}

fn dst_tcp_schedule_rst(
    world:      net::DstWorld&,
    link_id:    u16,
    dir:        net::DstDir,
    deliver_ns: u64,
) -> bool {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return false; }
    if dir == net::DstDir.BToA {
        guard !world.tcp_links[idx].rst_sent_b_to_a else { return false; }
    } else {
        guard !world.tcp_links[idx].rst_sent_a_to_b else { return false; }
    }
    let ev = DstEvent {
        deliver_ns: deliver_ns,
        link_id:    link_id,
        kind:       net::DstEventKind.TcpRst,
        dir:        dir,
        ..
    };
    guard dst_push_event(world, ev) else { return false; }
    if dir == net::DstDir.BToA {
        world.tcp_links[idx].rst_sent_b_to_a = true;
    } else {
        world.tcp_links[idx].rst_sent_a_to_b = true;
    }
    dst_mix_event(world, DST_DIGEST_RST_TCP, link_id, dir, deliver_ns, "");
    return true;
}

fn dst_emit_single_tcp_chunk(
    world:   net::DstWorld&,
    link_id: u16,
    dir:     net::DstDir,
    chunk:   const u8[:],
) -> bool {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && chunk.len > 0 else { return false; }
    let deliver_ns = dst_tcp_next_fifo_ns(world, link_id, dir);
    let off, plen, ok_app = dst_append_payload(world, chunk);
    guard ok_app else { return false; }
    let ev = DstEvent {
        deliver_ns:  deliver_ns,
        payload_off: off,
        payload_len: plen,
        link_id:     link_id,
        kind:        net::DstEventKind.TcpData,
        dir:         dir,
        ..
    };
    guard dst_push_event(world, ev) else {
        world.payload_arena.resize(off);
        return false;
    }
    guard idx >= 0 && idx < world.tcp_links.len else { return false; }
    if dir == net::DstDir.BToA {
        world.tcp_links[idx].inflight_b_to_a = goose_core::add_sat_i64(world.tcp_links[idx].inflight_b_to_a, chunk.len);
        world.tcp_links[idx].sent_bytes_b_to_a = goose_core::add_sat_u64(
            world.tcp_links[idx].sent_bytes_b_to_a,
            chunk.len as u64,
        );
    } else {
        world.tcp_links[idx].inflight_a_to_b = goose_core::add_sat_i64(world.tcp_links[idx].inflight_a_to_b, chunk.len);
        world.tcp_links[idx].sent_bytes_a_to_b = goose_core::add_sat_u64(
            world.tcp_links[idx].sent_bytes_a_to_b,
            chunk.len as u64,
        );
    }
    world.stats.tcp_segments_sent = goose_core::add_sat_u64(world.stats.tcp_segments_sent, 1);
    world.stats.tcp_bytes_sent = goose_core::add_sat_u64(world.stats.tcp_bytes_sent, chunk.len as u64);
    dst_mix_event(world, DST_DIGEST_SCHED_TCP, link_id, dir, deliver_ns, chunk);
    return true;
}

const DST_BIT_MASKS: u8[8] = [1, 2, 4, 8, 16, 32, 64, 128];

// Per-chunk reset decision returned by dst_eval_tcp_chunk_rst while
// dst_schedule_tcp_chunks segments an outbound TCP write. Determines whether
// to emit the current chunk, truncate and reset after it, or reset immediately.
enum DstChunkRstAction {
    // Emit the current chunk and keep scheduling remaining bytes.
    Continue,
    // Truncate take so sent_so_far reaches tcp_rst_at_byte, emit that final
    // chunk, then schedule a TcpRst and stop sending.
    SendThenRst,
    // Schedule a TcpRst immediately and stop without emitting the current chunk
    // (triggered when already at/past tcp_rst_at_byte or tcp_rst_prob_ppm hits).
    RstNow,
}

inline fn dst_eval_tcp_chunk_rst(
    rng:         goose_core::WyRand&,
    cfg:         const net::DstFaultConfig&,
    sent_so_far: u64,
    take:        i64&,
) -> DstChunkRstAction {
    if cfg.tcp_rst_at_byte > 0 {
        if sent_so_far >= cfg.tcp_rst_at_byte {
            return DstChunkRstAction.RstNow;
        }
        let dist = goose_core::sub_sat_u64(cfg.tcp_rst_at_byte, sent_so_far);
        if dist <= (take as u64) {
            take = dist as i64;
            return DstChunkRstAction.SendThenRst;
        }
    }
    if dst_roll_ppm(rng, cfg.tcp_rst_prob_ppm) {
        return DstChunkRstAction.RstNow;
    }
    return DstChunkRstAction.Continue;
}

inline fn dst_tcp_sent_bytes_for_dir(link: const net::DstTcpLink&, dir: net::DstDir) -> u64 {
    if dir == net::DstDir.BToA { return link.sent_bytes_b_to_a; }
    return link.sent_bytes_a_to_b;
}

fn dst_schedule_tcp_chunks(
    world:   net::DstWorld&,
    link_id: u16,
    dir:     net::DstDir,
    data:    const u8[:],
) -> i64 {
    let idx = link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len else { return 0; }
    let data_len = data.len;
    var off: i64 = 0;
    while off < data_len {
        guard idx >= 0 && idx < world.tcp_links.len else { break; }
        let cfg = world.tcp_links[idx].faults;
        var take = dst_sample_frag_len(world.rng, cfg, data_len - off);
        guard take > 0 else { break; }
        let sent_so_far = dst_tcp_sent_bytes_for_dir(world.tcp_links[idx], dir);
        let action = dst_eval_tcp_chunk_rst(world.rng, cfg, sent_so_far, take);
        if action == DstChunkRstAction.RstNow {
            let _ = dst_tcp_schedule_rst(world, link_id, dir, dst_tcp_next_fifo_ns(world, link_id, dir));
            break;
        }
        let next_off = off + take;
        guard off >= 0 && next_off >= off && next_off <= data.len else { break; }
        guard dst_emit_single_tcp_chunk(world, link_id, dir, data[off..next_off]) else { break; }
        off = next_off;
        if action == DstChunkRstAction.SendThenRst {
            let _ = dst_tcp_schedule_rst(world, link_id, dir, dst_tcp_next_fifo_ns(world, link_id, dir));
            break;
        }
    }
    return off;
}

inline fn dst_bridge_pipe_valid(pidx: i64, ev_gen: u32) -> bool {
    guard pidx >= 0 && pidx < net::g_virtual_pipes.len && net::g_virtual_pipes[pidx].in_use else {
        return false;
    }
    guard ev_gen != DST_DEAD_PIPE_GEN else { return false; }
    return ev_gen == 0 || net::g_virtual_pipes[pidx].generation == ev_gen;
}

inline fn dst_flush_bridge_rx(link: net::DstTcpLink&, pidx: i64, is_b_to_a: bool) -> bool {
    var rb .= link.rx_a_to_b;
    if is_b_to_a {
        rb .= link.rx_b_to_a;
    }
    while rb.count > 0 {
        let span = core::contiguous_readable_slice(rb);
        guard span.len > 0 else { break; }
        let sent = net::virtual_pipe_send(pidx as u16, is_b_to_a, span);
        if sent > 0 {
            let _ = core::discard(rb, sent);
            continue;
        }
        return false;
    }
    return true;
}

inline fn dst_deliver_tcp_to_bridge(
    link:      net::DstTcpLink&,
    pidx:      i64,
    ev_gen:    u32,
    is_b_to_a: bool,
    seg:       const u8[:],
) -> bool {
    guard dst_bridge_pipe_valid(pidx, ev_gen) else { return false; }
    var sent_n: i64 = 0;
    if dst_flush_bridge_rx(link, pidx, is_b_to_a) {
        let rc = net::virtual_pipe_send(pidx as u16, is_b_to_a, seg);
        guard rc != -1 else { return false; }
        if rc > 0 {
            sent_n = min(rc as i64, seg.len);
        }
    }
    if sent_n < seg.len {
        let rem = seg[sent_n..];
        if is_b_to_a {
            let _, _ = core::write(link.rx_b_to_a, rem);
        } else {
            let _, _ = core::write(link.rx_a_to_b, rem);
        }
    }
    return true;
}

fn dst_dispatch_tcp_data(world: net::DstWorld&, ev: const DstEvent&) -> i32 {
    let idx = ev.link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return 0; }
    let plen = ev.payload_len as i64;
    let end_off = goose_core::add_sat_i64(ev.payload_off, plen);
    guard ev.payload_off >= 0 && plen > 0 && ev.payload_off <= end_off && end_off <= world.payload_arena.len else {
        return 0;
    }

    let is_b_to_a = ev.dir == net::DstDir.BToA;
    if is_b_to_a {
        let rem_ba = goose_core::sub_sat_i64(world.tcp_links[idx].inflight_b_to_a, plen);
        world.tcp_links[idx].inflight_b_to_a = max(0, rem_ba);
        guard !world.tcp_links[idx].rst_recv_b_to_a else { return 0; }
    } else {
        let rem_ab = goose_core::sub_sat_i64(world.tcp_links[idx].inflight_a_to_b, plen);
        world.tcp_links[idx].inflight_a_to_b = max(0, rem_ab);
        guard !world.tcp_links[idx].rst_recv_a_to_b else { return 0; }
    }
    let start_off = ev.payload_off;
    guard start_off >= 0 && plen > 0 && start_off <= end_off && end_off <= world.payload_arena.len else {
        return 0;
    }
    let seg = world.payload_arena[start_off..end_off];
    let pidx = world.tcp_links[idx].bridge_pipe_slot as i64;
    if pidx >= 0 {
        guard dst_deliver_tcp_to_bridge(world.tcp_links[idx], pidx, ev.pipe_gen, is_b_to_a, seg) else {
            return 0;
        }
    } else if is_b_to_a {
        let _, _ = core::write(world.tcp_links[idx].rx_b_to_a, seg);
    } else {
        let _, _ = core::write(world.tcp_links[idx].rx_a_to_b, seg);
    }
    world.stats.tcp_segments_delivered = goose_core::add_sat_u64(world.stats.tcp_segments_delivered, 1);
    world.stats.tcp_bytes_delivered = goose_core::add_sat_u64(world.stats.tcp_bytes_delivered, plen as u64);
    dst_mix_event(world, DST_DIGEST_DELIV_TCP, ev.link_id, ev.dir, ev.deliver_ns, seg);
    return ev.payload_len;
}

inline fn dst_check_transient_io_fault(
    world:     net::DstWorld&,
    cfg:       const net::DstFaultConfig&,
    io_op_seq: u32&,
) -> bool {
    io_op_seq = if io_op_seq == 0xFFFFFFFF { 1 } else { io_op_seq + 1 };
    if cfg.eintr_every_n > 0 && (io_op_seq % cfg.eintr_every_n) == 0 {
        world.stats.eintr_injected = goose_core::add_sat_u64(world.stats.eintr_injected, 1);
        return true;
    }
    if cfg.uring_eagain && (io_op_seq & 1) == 1 {
        world.stats.uring_eagains_injected = goose_core::add_sat_u64(world.stats.uring_eagains_injected, 1);
        return true;
    }
    return false;
}

inline fn dst_apply_ecn_fault(
    world:  net::DstWorld&,
    cfg:    const net::DstFaultConfig&,
    ecn_in: u8,
) -> u8 {
    let base = ecn_in & 0x03;
    if cfg.ecn_bleach {
        if base != 0 {
            world.stats.ecn_packets_modified = goose_core::add_sat_u64(world.stats.ecn_packets_modified, 1);
        }
        return 0;
    }
    if cfg.ecn_ce_all {
        if base != 3 {
            world.stats.ecn_packets_modified = goose_core::add_sat_u64(world.stats.ecn_packets_modified, 1);
        }
        return 3;
    }
    return base;
}

inline fn dst_apply_fin_to_bridge(
    link:       net::DstTcpLink&,
    ev_gen:     u32,
    dir:        net::DstDir,
    is_unclean: bool,
) {
    let is_b_to_a = dir == net::DstDir.BToA;
    let pidx = link.bridge_pipe_slot as i64;
    guard pidx >= 0 && pidx < net::g_virtual_pipes.len && dst_bridge_pipe_valid(pidx, ev_gen) else { return; }
    let _ = dst_flush_bridge_rx(link, pidx, is_b_to_a);
    guard pidx >= 0 && pidx < net::g_virtual_pipes.len else { return; }
    if is_unclean {
        let _ = net::virtual_pipe_inject_rst(pidx as u16, is_b_to_a);
    } else if is_b_to_a {
        net::g_virtual_pipes[pidx].closed_b = true;
    } else {
        net::g_virtual_pipes[pidx].closed_a = true;
    }
}

fn dst_dispatch_tcp_fin(world: net::DstWorld&, ev: const DstEvent&) {
    let idx = ev.link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return; }
    let is_b_to_a = ev.dir == net::DstDir.BToA;
    let is_unclean = world.tcp_links[idx].faults.tls_unclean_eof;
    if is_unclean {
        if is_b_to_a {
            world.tcp_links[idx].unclean_eof_recv_b_to_a = true;
        } else {
            world.tcp_links[idx].unclean_eof_recv_a_to_b = true;
        }
        world.stats.unclean_eofs_injected = goose_core::add_sat_u64(world.stats.unclean_eofs_injected, 1);
    } else if is_b_to_a {
        world.tcp_links[idx].fin_recv_b_to_a = true;
    } else {
        world.tcp_links[idx].fin_recv_a_to_b = true;
    }
    dst_apply_fin_to_bridge(world.tcp_links[idx], ev.pipe_gen, ev.dir, is_unclean);
    world.stats.tcp_fins_delivered = goose_core::add_sat_u64(world.stats.tcp_fins_delivered, 1);
    dst_mix_event(world, DST_DIGEST_FIN_TCP, ev.link_id, ev.dir, ev.deliver_ns, "");
}

fn dst_dispatch_tcp_rst(world: net::DstWorld&, ev: const DstEvent&) {
    let idx = ev.link_id as i64;
    guard idx >= 0 && idx < world.tcp_links.len && world.tcp_links[idx].in_use else { return; }
    let is_b_to_a = ev.dir == net::DstDir.BToA;
    if is_b_to_a {
        world.tcp_links[idx].rst_recv_b_to_a = true;
    } else {
        world.tcp_links[idx].rst_recv_a_to_b = true;
    }
    let pidx = world.tcp_links[idx].bridge_pipe_slot as i64;
    if dst_bridge_pipe_valid(pidx, ev.pipe_gen) {
        let _ = net::virtual_pipe_inject_rst(pidx as u16, is_b_to_a);
    }
    world.stats.tcp_rsts_injected = goose_core::add_sat_u64(world.stats.tcp_rsts_injected, 1);
    dst_mix_event(world, DST_DIGEST_RST_TCP, ev.link_id, ev.dir, ev.deliver_ns, "");
}

fn dst_maybe_rebind_udp_port(world: net::DstWorld&, ep_id: u16, prob_ppm: u32) {
    guard dst_roll_ppm(world.rng, prob_ppm) else { return; }
    let idx = ep_id as i64;
    guard idx >= 0 && idx < world.endpoints.len && world.endpoints[idx].in_use else { return; }
    let cur = world.endpoints[idx].port;
    let delta = goose_core::fast_range_unbiased_u32(world.rng, DST_EPHEMERAL_SPAN);
    var next_port = goose_core::add_sat_u64(DST_MIN_EPHEMERAL, delta) as u16;
    if next_port == cur {
        next_port = if cur >= 65534 { DST_MIN_EPHEMERAL } else { goose_core::add_sat_u64(cur, 1) as u16 };
    }
    world.endpoints[idx].port = next_port;
    world.stats.udp_nat_rebinds = goose_core::add_sat_u64(world.stats.udp_nat_rebinds, 1);
    dst_mix_event(world, DST_DIGEST_UDP_REBIND, ep_id, net::DstDir.AToB, next_port, "");
}

fn dst_schedule_udp_copy(
    world:       net::DstWorld&,
    link_id:     u16,
    dir:         net::DstDir,
    src_ip4:     u32,
    src_port:    u16,
    deliver_ns:  u64,
    data:        const u8[:],
    corrupt_ppm: u32,
    ecn:         u8 = 0,
) -> bool {
    let off, plen, ok_pay = dst_append_payload(world, data);
    guard ok_pay else { return false; }
    if data.len > 0 && dst_roll_ppm(world.rng, corrupt_ppm) {
        let byte_idx = goose_core::fast_range_biased_u64(goose_core::next_u64(world.rng), data.len as u64) as i64;
        let bit_idx = (goose_core::next_u32(world.rng) & 7) as i64;
        let abs_idx = goose_core::add_sat_i64(off, byte_idx);
        if abs_idx >= 0 && abs_idx < world.payload_arena.len {
            world.payload_arena[abs_idx] = world.payload_arena[abs_idx] ^ DST_BIT_MASKS[bit_idx];
            world.stats.udp_packets_corrupted = goose_core::add_sat_u64(world.stats.udp_packets_corrupted, 1);
            dst_mix_event(world, DST_DIGEST_UDP_CORRUPT, link_id, dir, abs_idx as u64, "");
        }
    }
    let ev = DstEvent {
        deliver_ns:  deliver_ns,
        payload_off: off,
        payload_len: plen,
        src_ip4:     src_ip4,
        src_port:    src_port,
        link_id:     link_id,
        ecn:         ecn,
        kind:        net::DstEventKind.UdpDatagram,
        dir:         dir,
        ..
    };
    guard dst_push_event(world, ev) else {
        world.payload_arena.resize(off);
        return false;
    }
    let end_off = goose_core::add_sat_i64(off, plen);
    if off >= 0 && off <= end_off && end_off <= world.payload_arena.len {
        dst_mix_event(world, DST_DIGEST_UDP_SCHED, link_id, dir, deliver_ns, world.payload_arena[off..end_off]);
    }
    return true;
}

fn dst_dispatch_udp_dgram(world: net::DstWorld&, ev: const DstEvent&) -> i32 {
    let idx = ev.link_id as i64;
    guard idx >= 0 && idx < world.udp_links.len && world.udp_links[idx].in_use else { return 0; }
    guard world.udp_inbox.len < DST_MAX_UDP_INBOX else { return 0; }
    let plen = ev.payload_len as i64;
    let end_off = goose_core::add_sat_i64(ev.payload_off, plen);
    guard ev.payload_off >= 0 && plen >= 0 && plen <= DST_MAX_UDP_PAYLOAD &&
          ev.payload_off <= end_off && end_off <= world.payload_arena.len else {
        return 0;
    }
    var item = DstUdpInboxItem {
        link_id:  ev.link_id,
        dir:      ev.dir,
        src_ip4:  ev.src_ip4,
        src_port: ev.src_port,
        ecn:      ev.ecn,
        ..
    };
    let start_off = ev.payload_off;
    guard start_off >= 0 && plen >= 0 && start_off <= end_off && end_off <= world.payload_arena.len else {
        return 0;
    }
    let dgram = world.payload_arena[start_off..end_off];
    guard item.payload.try_set(dgram) else { return 0; }
    world.udp_inbox.push(item);
    world.stats.udp_packets_delivered = goose_core::add_sat_u64(world.stats.udp_packets_delivered, 1);
    dst_mix_event(world, DST_DIGEST_UDP_DELIV, ev.link_id, ev.dir, ev.deliver_ns, dgram);
    return ev.payload_len;
}

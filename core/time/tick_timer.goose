// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// 1-byte modular tick wheel connection timeout sweeper (modulo 240, uSockets loop.c pattern).
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.math;

const TICK_TIMER_DISARMED:  u8 = 255;
const TICK_TIMER_MODULO:    u8 = 240;
const TICK_TIMER_MAX_DELTA: u8 = 239;

struct TickTimerWheel {
    current_tick:     u8  = 0,
    prev_tick:        u8  = 0,
    last_elapsed:     u32 = 0,
    idle_timeout_sec: u8  = 10,
}

inline fn clamp_tick_delta(d: u8) -> u8 {
    return min(max(d, 1), TICK_TIMER_MAX_DELTA);
}

// Arms a connection slot timeout for `delay_sec` seconds (0 uses `wheel.idle_timeout_sec`).
inline fn tick_timer_arm(wheel: const TickTimerWheel&, delay_sec: u8 = 0) -> u8 {
    let raw = if delay_sec > 0 { delay_sec } else { wheel.idle_timeout_sec };
    let d:   u64 = clamp_tick_delta(raw);
    let cur: u64 = wheel.current_tick;
    let m:   u64 = TICK_TIMER_MODULO;
    let sum = goose_core::add_sat_u64(cur, d);
    return (if sum >= m { goose_core::sub_sat_u64(sum, m) } else { sum }) as u8;
}

// Disarms a connection slot timeout.
inline fn tick_timer_disarm() -> u8 {
    return TICK_TIMER_DISARMED;
}

// Advances the tick counter by `elapsed_seconds`.
fn tick_timer_advance(wheel: TickTimerWheel&, elapsed_seconds: u32 = 1) -> u8 {
    wheel.prev_tick = wheel.current_tick;
    wheel.last_elapsed = elapsed_seconds;
    let cur: i64 = wheel.current_tick;
    let el:  i64 = elapsed_seconds;
    let m:   i64 = TICK_TIMER_MODULO;
    wheel.current_tick = goose_core::rem_euclid_i64(goose_core::add_sat_i64(cur, el), m) as u8;
    return wheel.current_tick;
}

inline fn is_slot_in_elapsed_range(slot: u8, prev: u8, elapsed: u32) -> bool {
    let m = TICK_TIMER_MODULO as u64;
    guard elapsed < m else { return true; }
    let s = slot as u64;
    let p = prev as u64;
    let raw = goose_core::sub_sat_u64(goose_core::add_sat_u64(s, m), p);
    let dist = if raw >= m { goose_core::sub_sat_u64(raw, m) } else { raw };
    return dist > 0 && dist <= elapsed;
}

// Checks if an armed slot has reached its timeout.
inline fn tick_timer_is_expired(wheel: const TickTimerWheel&, slot_timeout: u8) -> bool {
    if slot_timeout == TICK_TIMER_DISARMED {
        return false;
    }
    return is_slot_in_elapsed_range(slot_timeout, wheel.prev_tick, wheel.last_elapsed);
}

// ---- O(1) Intrusive Timer Wheel (modulo 4096, delays up to 4095s) --------

const INTRUSIVE_TIMER_BUCKETS:   i64 = 4096;
const INTRUSIVE_TIMER_MASK:      u32 = 4095;
const INTRUSIVE_TIMER_MAX_DELAY: u16 = 4095;
const INTRUSIVE_TIMER_EMPTY:     i32 = 0;
const INTRUSIVE_TIMER_PENDING:   u16 = 4096;
const INTRUSIVE_TIMER_MAX_SLOTS: i64 = 1048576;

// Nodes and bucket heads store 1-based slot IDs (`slot + 1`, 0 = empty) so the
// 4096-entry wheel default-initializes with zero bytes instead of -1 loops.
struct IntrusiveTimerNode {
    prev_p1: i32  = INTRUSIVE_TIMER_EMPTY,
    next_p1: i32  = INTRUSIVE_TIMER_EMPTY,
    bucket:  u16  = 0,
    armed:   bool = false,
}

struct IntrusiveTimerWheel {
    buckets:      i32[4096]               = [0; 4096],
    current_tick: u16                     = 0,
    active_count: u32                     = 0,
    pending_head: i32                     = INTRUSIVE_TIMER_EMPTY,
    nodes:        IntrusiveTimerNode[>..] = [],
}

// Unlinks `slot` from its active wheel bucket or pending overflow list in O(1).
fn intrusive_timer_disarm(wheel: IntrusiveTimerWheel&, slot: i32) -> bool {
    let s = slot as i64;
    guard s >= 0 && s < wheel.nodes.len && wheel.nodes[s].armed else { return false; }
    let self_p1 = slot + 1;
    let prev_p1 = wheel.nodes[s].prev_p1;
    let next_p1 = wheel.nodes[s].next_p1;
    let bucket_idx = wheel.nodes[s].bucket as i64;
    if prev_p1 > 0 && (prev_p1 - 1) < wheel.nodes.len {
        wheel.nodes[prev_p1 - 1].next_p1 = next_p1;
    } else if bucket_idx >= 0 && bucket_idx < wheel.buckets.len {
        if wheel.buckets[bucket_idx] == self_p1 {
            wheel.buckets[bucket_idx] = next_p1;
        }
    } else if wheel.pending_head == self_p1 {
        wheel.pending_head = next_p1;
    }
    if next_p1 > 0 && (next_p1 - 1) < wheel.nodes.len {
        wheel.nodes[next_p1 - 1].prev_p1 = prev_p1;
    }
    wheel.nodes[s] = IntrusiveTimerNode { .. };
    if wheel.active_count > 0 {
        wheel.active_count -= 1;
    }
    return true;
}

// Arms `slot` to expire `delay_sec` seconds (1..=4095) from `wheel.current_tick` in O(1).
// Re-arming an already armed slot first unlinks it from its previous bucket.
fn intrusive_timer_arm(wheel: IntrusiveTimerWheel&, slot: i32, delay_sec: u16) -> bool {
    let s = slot as i64;
    guard s >= 0 && s < INTRUSIVE_TIMER_MAX_SLOTS else { return false; }
    guard delay_sec >= 1 && delay_sec <= INTRUSIVE_TIMER_MAX_DELAY else { return false; }
    if s < wheel.nodes.len && wheel.nodes[s].armed {
        let _ = intrusive_timer_disarm(wheel, slot);
    }
    if s >= wheel.nodes.len {
        wheel.nodes.resize(s + 1, IntrusiveTimerNode { .. });
    }
    guard s >= 0 && s < wheel.nodes.len else { return false; }
    let cur_u32: u32 = wheel.current_tick;
    let target = ((cur_u32 + delay_sec) & INTRUSIVE_TIMER_MASK) as i64;
    guard target >= 0 && target < wheel.buckets.len else { return false; }
    let self_p1 = slot + 1;
    let old_head = wheel.buckets[target];
    wheel.nodes[s] = IntrusiveTimerNode {
        prev_p1: INTRUSIVE_TIMER_EMPTY,
        next_p1: old_head,
        bucket:  target as u16,
        armed:   true,
    };
    if old_head > 0 && (old_head - 1) < wheel.nodes.len {
        wheel.nodes[old_head - 1].prev_p1 = self_p1;
    }
    wheel.buckets[target] = self_p1;
    wheel.active_count = goose_core::add_sat_u64(wheel.active_count, 1) as u32;
    return true;
}

inline fn intrusive_timer_drain_chain(
    wheel:       IntrusiveTimerWheel&,
    head_p1:     i32,
    out_expired: i32[:],
    emitted:     i64&,
) {
    var cur_p1 = head_p1;
    while cur_p1 > 0 {
        let idx = (cur_p1 - 1) as i64;
        guard idx >= 0 && idx < wheel.nodes.len else { break; }
        let nxt_p1 = wheel.nodes[idx].next_p1;
        if emitted >= 0 && emitted < out_expired.len {
            wheel.nodes[idx] = IntrusiveTimerNode { .. };
            if wheel.active_count > 0 {
                wheel.active_count -= 1;
            }
            out_expired[emitted] = cur_p1 - 1;
            emitted += 1;
        } else {
            let phead = wheel.pending_head;
            wheel.nodes[idx].prev_p1 = INTRUSIVE_TIMER_EMPTY;
            wheel.nodes[idx].next_p1 = phead;
            wheel.nodes[idx].bucket = INTRUSIVE_TIMER_PENDING;
            if phead > 0 && (phead - 1) < wheel.nodes.len {
                wheel.nodes[phead - 1].prev_p1 = cur_p1;
            }
            wheel.pending_head = cur_p1;
        }
        cur_p1 = nxt_p1;
    }
}

// Advances `wheel` by `elapsed_sec` seconds and collects expired slot IDs into `out_expired`.
// Any overflow past `out_expired.len` is preserved on `pending_head` for subsequent advances.
fn intrusive_timer_advance(
    wheel:       IntrusiveTimerWheel&,
    elapsed_sec: u32,
    out_expired: i32[:],
) -> i32 {
    var emitted: i64 = 0;
    if wheel.pending_head != INTRUSIVE_TIMER_EMPTY {
        let p = wheel.pending_head;
        wheel.pending_head = INTRUSIVE_TIMER_EMPTY;
        intrusive_timer_drain_chain(wheel, p, out_expired, emitted);
    }
    guard elapsed_sec > 0 else { return min(emitted, 2147483647) as i32; }
    let cur_u64: u64 = wheel.current_tick;
    let next_tick = ((cur_u64 + elapsed_sec) & INTRUSIVE_TIMER_MASK) as u16;
    if wheel.active_count == 0 {
        wheel.current_tick = next_tick;
        return min(emitted, 2147483647) as i32;
    }
    let steps = min(elapsed_sec as i64, INTRUSIVE_TIMER_BUCKETS);
    let base_tick = wheel.current_tick as u32;
    for step in steps {
        let b_idx = ((base_tick + ((step + 1) as u32)) & INTRUSIVE_TIMER_MASK) as i64;
        guard b_idx >= 0 && b_idx < wheel.buckets.len else { break; }
        let head = wheel.buckets[b_idx];
        if head != INTRUSIVE_TIMER_EMPTY {
            wheel.buckets[b_idx] = INTRUSIVE_TIMER_EMPTY;
            intrusive_timer_drain_chain(wheel, head, out_expired, emitted);
        }
    }
    wheel.current_tick = next_tick;
    return min(emitted, 2147483647) as i32;
}

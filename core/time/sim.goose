// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic virtual clock and CSPRNG override layer for simulation testing (DST).
// When inactive (default), adds a single predicted branch before OS clock/entropy calls.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import os;

const SIM_RNG_DOMAIN_MIX: u64 = 0x517cc1b727220a95;

struct SimControlState {
    clock_active: bool               = false,
    clock_ns:     i64                = 0,
    rng_active:   bool               = false,
    rng_epoch:    u64                = 0,
    rng_state:    goose_core::WyRand = goose_core::WyRand { state: 0x9e3779b97f4a7c15 },
}

var g_sim: SimControlState = SimControlState { .. };

// Enables the deterministic virtual monotonic clock starting at `start_ns`.
fn sim_clock_enable(start_ns: i64) {
    g_sim.clock_ns = max(0, start_ns);
    g_sim.clock_active = true;
}

// Disables the deterministic virtual clock and restores live OS `clock_ns()`.
fn sim_clock_disable() {
    g_sim.clock_active = false;
}

// Reports whether the deterministic virtual clock is currently active.
inline fn sim_clock_is_active() -> bool {
    return g_sim.clock_active;
}

// Sets the deterministic virtual clock directly to `now_ns`.
fn sim_clock_set(now_ns: i64) {
    g_sim.clock_ns = max(0, now_ns);
}

// Advances the deterministic virtual clock forward by `delta_ns` nanoseconds.
fn sim_clock_advance(delta_ns: i64) -> i64 {
    if delta_ns > 0 {
        g_sim.clock_ns = goose_core::add_sat_i64(g_sim.clock_ns, delta_ns);
    }
    return g_sim.clock_ns;
}

// Returns virtual time in nanoseconds when simulation mode is enabled, or OS `clock_ns()`.
inline fn sim_now_ns() -> i64 {
    if g_sim.clock_active {
        return g_sim.clock_ns;
    }
    return clock_ns();
}

// Enables deterministic simulation entropy derived solely from `seed`.
fn sim_rng_enable(seed: u64) {
    var sm = seed ^ SIM_RNG_DOMAIN_MIX;
    let mixed = goose_core::splitmix64(sm);
    g_sim.rng_state = goose_core::new_wyrand(mixed);
    g_sim.rng_epoch = goose_core::add_sat_u64(g_sim.rng_epoch, 1);
    g_sim.rng_active = true;
}

// Disables deterministic simulation entropy and restores OS CSPRNG calls.
fn sim_rng_disable() {
    g_sim.rng_active = false;
}

// Reports whether deterministic simulation entropy is currently active.
inline fn sim_rng_is_active() -> bool {
    return g_sim.rng_active;
}

// Returns the monotonic activation epoch incremented on every `sim_rng_enable` call.
inline fn sim_rng_epoch() -> u64 {
    return g_sim.rng_epoch;
}

// Draws the next 64-bit deterministic word from the active simulation PRNG stream.
inline fn sim_rng_next_u64() -> u64 {
    return goose_core::next_u64(g_sim.rng_state);
}

// Fills `dst` with deterministic pseudo-random bytes when simulation entropy is active.
// Returns `false` without mutating `dst` when simulation entropy is disabled.
fn sim_rng_fill(dst: u8[:]) -> bool {
    guard g_sim.rng_active else { return false; }
    let blocks = (dst.len + 7) / 8;
    for blk in blocks {
        let pos = blk * 8;
        let end = min(pos + 8, dst.len);
        guard pos >= 0 && end >= pos && end <= dst.len else { break; }
        var word = goose_core::next_u64(g_sim.rng_state);
        let chunk = dst[pos..end];
        for &b in chunk {
            b = (word & 0xFF) as u8;
            word = word >> 8;
        }
    }
    return true;
}

// Draws a 64-bit entropy seed from the simulation PRNG when active, or `sim_now_ns()`.
inline fn sim_entropy_u64() -> u64 {
    if g_sim.rng_active {
        return goose_core::next_u64(g_sim.rng_state);
    }
    return sim_now_ns() as u64;
}

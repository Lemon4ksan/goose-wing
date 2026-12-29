// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === GCRA Rate Limiter Internal Math, Slots & Arena ===
//
// Module map:
//   math/eval -> clamp_clock_drift / calc_remaining_burst / eval_gcra_config / sample_gcra_jitter_ns
//   slots     -> allocate_client_entry / admit_or_reject_new_rate_limit_slot / find_existing_slot
//   edge/hdr  -> {alloc,release}_edge_arena_slot / edge_lookup_or_insert / set_ratelimit_u64_header
//
// Usage:
//   let tat = security_internal::clamp_clock_drift(tat_old, now_ns, window_ns);
//   let dec = security_internal::eval_gcra_config(cfg, tat, cost, now_ns);

// Internal math, slot management, and header-formatting helpers for GCRA rate limiters.
namespace wing_security_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;

namespace core = wing_core;
namespace http = wing_http;
namespace security = wing_security;

const GCRA_MAX_CLOCK_DRIFT_NS: u64 = 5000000000; // 5.0 seconds
const SLOT_RETRY_AFTER:        u8  = 60;
const GCRA_U64_MAX:            u64 = 0xFFFFFFFFFFFFFFFF;

// Clamps TAT if system clock drifted or jumped backward into the past, preserving explicit penalty floors.
inline fn clamp_clock_drift(tat_old: u64, now_ns: u64, limit_window: u64, floor_tat: u64 = 0) -> u64 {
    let drift_threshold = goose_core::add_sat_u64(limit_window, GCRA_MAX_CLOCK_DRIFT_NS);
    let max_future = goose_core::ct_max_u64(goose_core::add_sat_u64(now_ns, drift_threshold), floor_tat);
    guard tat_old > max_future else { return tat_old; }
    return goose_core::add_sat_u64(now_ns, limit_window);
}

// Calculates remaining burst allowance after admission without underflow or overflow hazards.
inline fn calc_remaining_burst(
    tau_ns:    u64,
    t_ns:      u64,
    max_burst: u64,
    tat_new:   u64,
    now_ns:    u64,
) -> u64 {
    let t_safe = max(t_ns, 1);
    let baseline = goose_core::add_sat_u64(now_ns, t_safe);
    guard tat_new > baseline else { return max_burst; }
    let diff = goose_core::sub_sat_u64(tat_new, baseline);
    guard tau_ns > diff else { return 0; }
    return min((tau_ns - diff) / t_safe, max_burst);
}

fn eval_gcra_config(
    config:      const security::GcraConfig&,
    initial_tat: u64,
    cost:        u64,
    now_ns:      u64,
    floor_tat:   u64 = 0,
) -> security::GcraDecision, u64 {
    let t = config.emission_interval_ns;
    let tau = config.tau_ns;
    let limit_window = config.limit_window_ns;
    let max_cells = goose_core::add_sat_u64(config.max_burst, 1);
    let delta = goose_core::mul_sat_u64(cost, t);

    guard cost > 0 && cost <= max_cells && delta <= limit_window else {
        let over_retry = if cost == 0 { 0 } else { max(goose_core::sub_sat_u64(delta, limit_window), 1) };
        return security::GcraDecision {
            allowed:               false,
            remaining_burst:       0,
            retry_after_ns:        over_retry,
            reset_after_ns:        over_retry,
            tat_ns:                initial_tat,
            insufficient_capacity: cost > max_cells || delta > limit_window,
            ..
        }, initial_tat;
    }

    let tat_old = clamp_clock_drift(initial_tat, now_ns, limit_window, floor_tat);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);
    let tat_new = goose_core::add_sat_u64(tat_base, delta);
    let t_allow = goose_core::sub_sat_u64(tat_new, limit_window);
    let retry_after = goose_core::sub_sat_u64(t_allow, now_ns);

    guard now_ns >= t_allow else {
        let clamped_tat = if tat_old < initial_tat { tat_old } else { initial_tat };
        return security::GcraDecision {
            allowed:         false,
            remaining_burst: 0,
            retry_after_ns:  retry_after,
            reset_after_ns:  retry_after,
            tat_ns:          clamped_tat,
            ..
        }, clamped_tat;
    }

    let rem = calc_remaining_burst(tau, t, config.max_burst, tat_new, now_ns);
    let reset_after = goose_core::sub_sat_u64(tat_new, now_ns);

    return security::GcraDecision {
        allowed:         true,
        remaining_burst: rem,
        retry_after_ns:  0,
        reset_after_ns:  reset_after,
        tat_ns:          tat_new,
        ..
    }, tat_new;
}

// ---- GatewayRateLimiter internal helpers -----------------------------------

fn find_idle_or_oldest_slot(limiter: const security::GatewayRateLimiter&, now_ns: u64) -> i64, bool {
    guard limiter.entries.len > 0 else { return 0, false; }
    var idle_idx: i64 = -1;
    var idle_seen = GCRA_U64_MAX;

    for &entry, i in limiter.entries {
        if !entry.in_use {
            return i, true;
        }
        if entry.cell.tat_ns <= now_ns && entry.last_seen_ns <= idle_seen {
            idle_seen = entry.last_seen_ns;
            idle_idx = i;
        }
    }
    if idle_idx >= 0 {
        return idle_idx, true;
    }
    return 0, false;
}

inline fn populate_entry(
    entry:     security::GatewayClientEntry&,
    client_id: const u8[:],
    now_ns:    u64,
) -> bool {
    guard entry.client_id.try_set(client_id) else { return false; }
    entry.cell.tat_ns = now_ns;
    entry.cell.penalty_until_ns = 0;
    entry.last_seen_ns = now_ns;
    entry.consecutive_rejects = 0;
    entry.in_use = true;
    return true;
}

fn push_new_client_slot(
    limiter:   security::GatewayRateLimiter&,
    client_id: const u8[:],
    now_ns:    u64,
) -> i64, bool {
    guard client_id.len <= 64 else { return 0, false; }
    var new_entry = security::GatewayClientEntry { in_use: false, .. };
    guard populate_entry(new_entry, client_id, now_ns) else { return 0, false; }
    guard limiter.entries.try_push(new_entry) else { return 0, false; }
    return goose_core::sub_sat_i64(limiter.entries.len, 1), true;
}

// Defense(gcra-slot-reuse-reset): Reuses deactivated !in_use slots before growing
// limiter.entries, clears entries on reset, and allocates a slot when penalizing unseen clients.
fn allocate_client_entry(
    limiter:   security::GatewayRateLimiter&,
    client_id: const u8[:],
    now_ns:    u64,
) -> i64, bool {
    guard client_id.len <= 64 else { return 0, false; }
    let existing_idx, found_existing = security::find_client_slot(limiter, client_id);
    if found_existing {
        return existing_idx, true;
    }

    for &entry, i in limiter.entries {
        if !entry.in_use {
            guard populate_entry(entry, client_id, now_ns) else { return 0, false; }
            return i, true;
        }
    }

    if limiter.entries.len < limiter.entries.cap {
        return push_new_client_slot(limiter, client_id, now_ns);
    }

    let slot, found_evict = find_idle_or_oldest_slot(limiter, now_ns);
    guard found_evict && slot >= 0 && slot < limiter.entries.len else { return 0, false; }
    guard populate_entry(limiter.entries[slot], client_id, now_ns) else { return 0, false; }
    return slot, true;
}

inline fn record_client_admission(
    limiter: security::GatewayRateLimiter&,
    slot:    i64,
    dec:     const security::GcraDecision&,
) {
    if dec.allowed {
        limiter.total_allowed = goose_core::add_sat_u64(limiter.total_allowed, 1);
        guard slot >= 0 && slot < limiter.entries.len else { return; }
        limiter.entries[slot].consecutive_rejects = 0;
    } else {
        limiter.total_rejected = goose_core::add_sat_u64(limiter.total_rejected, 1);
        guard slot >= 0 && slot < limiter.entries.len else { return; }
        let entry .= limiter.entries[slot];
        let next_rej = goose_core::add_sat_u64(entry.consecutive_rejects, 1);
        entry.consecutive_rejects = min(next_rej, 0xFFFFFFFF) as u32;
    }
}

inline fn record_fallback_admission(
    limiter: security::GatewayRateLimiter&,
    dec:     const security::GcraDecision&,
) {
    if dec.allowed {
        limiter.total_allowed = goose_core::add_sat_u64(limiter.total_allowed, 1);
    } else {
        limiter.total_rejected = goose_core::add_sat_u64(limiter.total_rejected, 1);
    }
}

inline fn should_evict_client(
    entry:       const security::GatewayClientEntry&,
    max_idle_ns: u64,
    now_ns:      u64,
) -> bool {
    guard entry.in_use else { return false; }
    let idle_time = goose_core::sub_sat_u64(now_ns, entry.last_seen_ns);
    return idle_time > max_idle_ns && entry.cell.tat_ns <= now_ns;
}

inline fn deactivate_client_slot(entry: security::GatewayClientEntry&) {
    entry.in_use = false;
    entry.client_id.clear();
}

inline fn reset_entry_slot(entry: security::GatewayClientEntry&) {
    entry.in_use = false;
    entry.cell.tat_ns = 0;
    entry.cell.penalty_until_ns = 0;
    entry.consecutive_rejects = 0;
    entry.client_id.clear();
}

// ---- Sharded & Probabilistic GCRA internal helpers -------------------------

fn find_existing_slot(
    slots:   const security::KeyedGcraSlot[..16]&,
    key_str: const u8[:],
) -> i64, bool {
    for &slot, idx in slots {
        if slot.active && slot.key[..] == key_str {
            return idx, true;
        }
    }
    return 0, false;
}

// Invariant(gcra-shard-alloc-order): Reuses inactive slots and grows to capacity before evicting
// expired active entries so idle clients are not prematurely displaced.
fn allocate_shard_slot(shard: security::GcraShard&, now_ns: u64) -> i64, bool {
    for &slot, idx in shard.slots {
        if !slot.active {
            return idx, true;
        }
    }
    if shard.slots.try_push(security::KeyedGcraSlot { active: false, .. }) {
        return goose_core::sub_sat_i64(shard.slots.len, 1), true;
    }
    guard shard.slots.len > 0 else { return 0, false; }
    var idle_idx: i64 = -1;
    var idle_tat = GCRA_U64_MAX;
    for &slot, idx in shard.slots {
        if slot.cell.tat_ns <= now_ns && slot.cell.tat_ns <= idle_tat {
            idle_tat = slot.cell.tat_ns;
            idle_idx = idx;
        }
    }
    if idle_idx >= 0 {
        return idle_idx, true;
    }
    return 0, false;
}

fn admit_or_reject_new_rate_limit_slot(
    limiter:   security::ShardedGcraLimiter&,
    shard_idx: i64,
    eff_key:   const u8[:],
    cost_n:    u64,
    now_ns:    u64,
) -> security::RateLimitDecision {
    let t = max(limiter.quota.emission_interval_ns, 1);
    let limit_window = goose_core::add_sat_u64(limiter.quota.delay_tolerance_ns, t);
    let max_cells = goose_core::add_sat_u64(limiter.quota.burst, 1);
    let delta = goose_core::mul_sat_u64(cost_n, t);
    if cost_n == 0 || cost_n > max_cells || delta > limit_window {
        let excess = if cost_n == 0 { 0 } else { max(goose_core::sub_sat_u64(delta, limit_window), 1) };
        return security::RateLimitDecision.Rejected {
            retry_after_ns:        excess,
            current_tat_ns:        0,
            insufficient_capacity: cost_n > max_cells || delta > limit_window,
        };
    }

    guard shard_idx >= 0 && shard_idx < 256 else {
        return security::RateLimitDecision.Rejected { retry_after_ns: t, current_tat_ns: 0 };
    }
    let shard .= limiter.shards[shard_idx];
    let slot_idx, ok_slot = allocate_shard_slot(shard, now_ns);
    if ok_slot && slot_idx >= 0 && slot_idx < shard.slots.len {
        let slot .= shard.slots[slot_idx];
        let _ = slot.key.try_set(eff_key);
        slot.cell.tat_ns = now_ns;
        slot.cell.penalty_until_ns = 0;
        slot.active = true;
        return security::gcra_check_n(limiter.quota, slot.cell, cost_n, now_ns);
    }
    var min_tat = GCRA_U64_MAX;
    for &slot in shard.slots {
        min_tat = min(min_tat, slot.cell.tat_ns);
    }
    let retry_ns = goose_core::sub_sat_u64(min_tat, now_ns);
    return security::RateLimitDecision.Rejected {
        retry_after_ns: if retry_ns > 0 { retry_ns } else { limiter.quota.emission_interval_ns },
        current_tat_ns: min_tat,
    };
}

inline fn advance_probabilistic_sample_slot(pgcra: security::ProbabilisticGcra&, rate: u64) -> bool {
    if !pgcra.initialized || pgcra.rng_state == 0 {
        pgcra.rng_state = core::sim_entropy_u64() ^ 0x853c49e6748fea9b;
        let init_mix = goose_core::splitmix64(pgcra.rng_state);
        pgcra.window_pos = 0;
        pgcra.window_target = goose_core::fast_range_biased_u64(init_mix, rate);
        pgcra.initialized = true;
    } else if pgcra.window_pos >= rate {
        let next_mix = goose_core::splitmix64(pgcra.rng_state);
        pgcra.window_pos = 0;
        pgcra.window_target = goose_core::fast_range_biased_u64(next_mix, rate);
    }
    let sampled = pgcra.window_pos == pgcra.window_target;
    pgcra.window_pos = goose_core::add_sat_u64(pgcra.window_pos, 1);
    return sampled;
}

inline fn ceil_ns_to_sec(ns: u64) -> u64 {
    if ns == 0 { return 0; }
    if ns <= 1000000000 { return 1; }
    return goose_core::add_sat_u64(ns, 999999999) / 1000000000;
}

fn find_header_hash_entry_idx(
    map:   const http::HeaderMap&,
    name:  const u8[:],
    hname: u32,
    wk_id: u8,
) -> i64, bool {
    if wk_id != 0xFF {
        let wk: i64 = wk_id;
        guard wk >= 0 && wk < 64 else { return 0, false; }
        let slot_idx: i64 = map.inline_slots[wk];
        if slot_idx != 0xFF && slot_idx < map.entries.len {
            return slot_idx, true;
        }
        return 0, false;
    }
    for &e, i in map.entries {
        if e.name_hash == hname && map.entry_name(e).eq_ascii_fold(name) {
            return i, true;
        }
    }
    return 0, false;
}

inline fn try_overwrite_ratelimit_entry_same_len(
    map:     http::HeaderMap&,
    idx:     i64,
    val_str: const u8[:],
) -> bool {
    guard idx >= 0 && idx < map.entries.len else { return false; }
    let e .= map.entries[idx];
    guard e.next_idx == 0xFF && e.reserved == http::HEADER_SRC_STACK else { return false; }
    let v_begin: i64 = e.values_begin;
    let v_end:   i64 = e.values_end;
    guard v_begin >= 0 && v_begin <= v_end && v_end <= map.raw_buf.len else { return false; }
    guard goose_core::sub_sat_i64(v_end, v_begin) == val_str.len else { return false; }
    if map.raw_buf[v_begin..v_end] == val_str {
        return true;
    }
    core::ct_copy_bytes(map.raw_buf[v_begin..v_end], val_str);
    return true;
}

fn set_ratelimit_u64_header(
    map:   http::HeaderMap&,
    name:  const u8[:],
    hname: u32,
    wk_id: u8,
    val:   u64,
) {
    let idx, found = find_header_hash_entry_idx(map, name, hname, wk_id);
    let needed = goose_core::add_sat_i64(name.len, 24);
    if !found &&
        map.entries.len < 128 &&
        goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 {
        let n_begin = map.raw_buf.len as u16;
        map.raw_buf.append(name);
        let n_end = map.raw_buf.len as u16;
        val.format_u64_dec(map.raw_buf);
        let v_end = map.raw_buf.len as u16;
        let new_idx = map.entries.len as u8;
        let wk: i64 = wk_id;
        if wk >= 0 && wk < 64 {
            map.inline_slots[wk] = new_idx;
        }
        map.entries.push(http::HeaderEntry {
            name_begin:    n_begin,
            name_end:      n_end,
            values_begin:  n_end,
            values_end:    v_end,
            next_idx:      0xFF,
            flags:         0,
            well_known_id: wk_id,
            reserved:      0,
            name_hash:     hname,
        });
        map.header_contains_comma.push(false);
        map.bloom.add_header(name);
        return;
    }
    var val_str: u8[..24] = [];
    val.format_u64_dec(val_str);
    if found && try_overwrite_ratelimit_entry_same_len(map, idx, val_str[..]) {
        return;
    }
    let _ = map.set_or_replace(name, val_str[..], false);
}

fn sample_gcra_jitter_ns(jitter: const security::GcraJitter&, prng_state: u64&) -> i64 {
    let min_val = max(jitter.min_ns, 0);
    guard jitter.max_ns > min_val else { return min_val; }
    if prng_state == 0 {
        let seeded = core::sim_entropy_u64() ^ 0x853c49e6748fea9b;
        prng_state = if seeded != 0 { seeded } else { 0x853c49e6748fea9b };
    }
    let mixed = goose_core::splitmix64(prng_state);
    let span = (goose_core::sub_sat_i64(jitter.max_ns, min_val)) as u64;
    let rem = goose_core::fast_range_biased_u64(mixed, span);
    let offset = (min(rem, 0x7FFFFFFFFFFFFFFF)) as i64;
    return goose_core::add_sat_i64(min_val, offset);
}

// ---- EdgeRateLimiter thread-local arena & open-addressed hash table --------
// Goose v2026.5 compiles `thread_fn` workers with isolated thread-local globals and
// provides no shared-memory mutex/atomic in stdlib; `thread_tag` + CSPRNG `generation`
// prevent cross-thread handle aliasing if handles cross threads via queues.

const EDGE_BUCKET_EMPTY:      i64 = -1;
const EDGE_BUCKET_TOMBSTONE:  i64 = -2;
const EDGE_CLOCK_SCAN_LIMIT:  i64 = 32;
const EDGE_MIN_BUCKET_CAP:    i64 = 8;
const EDGE_MAX_CLIENTS_LIMIT: i64 = 1048576;

struct EdgeRateSlotMeta {
    entries_offset: i64  = 0,
    entries_len:    i64  = 0,
    entries_cap:    i64  = 0,
    buckets_offset: i64  = 0,
    buckets_cap:    i64  = 0,
    tombstones:     i64  = 0,
    hash_seed:      u64  = 0,
    thread_tag:     u64  = 0,
    busy:           bool = false,
}

// Separate top-level resizable arrays avoid placing a `root struct` global on the worker thread-copy forbid list.
var g_edge_rl_slots:      core::NestSlot<EdgeRateSlotMeta>[>..] = [];
var g_edge_rl_slots_fs:   core::NestFreeState                   = core::NestFreeState { .. };
var g_edge_rl_gen_seeded: bool                                  = false;
var g_edge_rl_entries:    security::GatewayClientEntry[>..]     = [];
var g_edge_rl_buckets:    i64[>..]                              = [];
var g_rl_hash_seed = 0 as u64;
var g_rl_thread_tag = 0 as u64;

inline fn generate_rl_csprng_seed() -> u64 {
    let r, ok = core::csprng_u64();
    var seed = if ok { r } else { core::sim_entropy_u64() ^ core::as_nanos(core::monotonic_now()) };
    seed = goose_core::splitmix64(seed);
    return if seed != 0 { seed } else { 0x9e3779b97f4a7c15 };
}

inline fn get_or_init_rl_process_seed() -> u64 {
    if g_rl_hash_seed == 0 {
        g_rl_hash_seed = generate_rl_csprng_seed();
    }
    return g_rl_hash_seed;
}

inline fn get_or_init_rl_thread_tag() -> u64 {
    if g_rl_thread_tag == 0 {
        g_rl_thread_tag = generate_rl_csprng_seed();
    }
    return g_rl_thread_tag;
}

inline fn keyed_hash_u64(data: const u8[:], seed: u64) -> u64 {
    let eff_seed = if seed != 0 { seed } else { get_or_init_rl_process_seed() };
    return core::wyhash64(data, eff_seed);
}

inline fn ensure_edge_rl_gen_seeded() {
    if !g_edge_rl_gen_seeded {
        g_edge_rl_slots_fs.next_gen = generate_rl_csprng_seed();
        g_edge_rl_gen_seeded = true;
    }
}

fn trim_edge_rl_arenas() -> bool {
    guard g_edge_rl_slots_fs.live_count == 0 else { return false; }
    let trimmed = core::nest_arena_trim(g_edge_rl_slots, g_edge_rl_slots_fs);
    let had_sub = g_edge_rl_entries.len > 0 || g_edge_rl_buckets.len > 0;
    g_edge_rl_entries.clear();
    g_edge_rl_buckets.clear();
    return trimmed > 0 || had_sub;
}

inline fn clamp_edge_max_clients(max_clients: i64) -> i64 {
    return min(max(max_clients, 1), EDGE_MAX_CLIENTS_LIMIT);
}

fn calc_edge_bucket_cap(eff_max: i64) -> i64 {
    let target = min((eff_max * 2) as u64, 0x20000000);
    return max(EDGE_MIN_BUCKET_CAP, goose_core::next_pow2_u64(target) as i64);
}

fn clear_edge_arena_slot(slot_idx: i64) {
    guard slot_idx >= 0 && slot_idx < g_edge_rl_slots.len else { return; }
    let meta .= g_edge_rl_slots[slot_idx].value;
    let e_end = min(meta.entries_offset + meta.entries_len, g_edge_rl_entries.len);
    for e_idx in meta.entries_offset..e_end {
        reset_entry_slot(g_edge_rl_entries[e_idx]);
    }
    let b_end = min(meta.buckets_offset + meta.buckets_cap, g_edge_rl_buckets.len);
    for b_idx in meta.buckets_offset..b_end {
        g_edge_rl_buckets[b_idx] = EDGE_BUCKET_EMPTY;
    }
    meta.entries_len = 0;
    meta.tombstones = 0;
}

fn edge_pop_fitting_free_slot(eff_max: i64, req_buckets: i64) -> i64, i64 {
    let slots_len = g_edge_rl_slots.len;
    var prev:  i64 = -1;
    var cur:   i64 = g_edge_rl_slots_fs.free_head;
    var steps: i64 = 0;
    while cur >= 0 && cur < slots_len && steps < slots_len {
        let slot .= g_edge_rl_slots[cur];
        let nxt = slot.next_idx;
        guard slot.molt.phase == core::MoltPhase.Free else { return -1, -1; }
        if slot.value.entries_cap >= eff_max && slot.value.buckets_cap >= req_buckets {
            return prev, cur;
        }
        prev = cur;
        cur = nxt;
        steps += 1;
    }
    return -1, -1;
}

fn reuse_edge_free_slot(
    prev_idx: i64,
    slot_idx: i64,
    hseed:    u64,
    ttag:     u64,
) -> i64, u64, bool {
    guard slot_idx >= 0 && slot_idx < g_edge_rl_slots.len &&
          g_edge_rl_slots_fs.live_count >= 0 &&
          g_edge_rl_slots_fs.live_count < core::NEST_MAX_SLOTS else {
        return -1, 0, false;
    }
    let nxt = g_edge_rl_slots[slot_idx].next_idx;
    let _, ok = core::molt_arm(g_edge_rl_slots[slot_idx].molt);
    guard ok else { return -1, 0, false; }
    if prev_idx >= 0 && prev_idx < g_edge_rl_slots.len {
        g_edge_rl_slots[prev_idx].next_idx = nxt;
    } else {
        g_edge_rl_slots_fs.free_head = nxt;
    }
    clear_edge_arena_slot(slot_idx);
    let gen = if g_edge_rl_slots_fs.next_gen == 0 { 1 } else { g_edge_rl_slots_fs.next_gen };
    g_edge_rl_slots_fs.next_gen = core::molt_next_gen(gen);
    let slot .= g_edge_rl_slots[slot_idx];
    slot.molt.generation = gen;
    slot.next_idx = core::NEST_INVALID_IDX;
    slot.value.entries_len = 0;
    slot.value.tombstones = 0;
    slot.value.hash_seed = hseed;
    slot.value.thread_tag = ttag;
    slot.value.busy = false;
    g_edge_rl_slots_fs.live_count += 1;
    return slot_idx, gen, true;
}

fn alloc_edge_arena_slot(max_clients: i64) -> i64, u64, u64 {
    let eff_max = clamp_edge_max_clients(max_clients);
    let req_buckets = calc_edge_bucket_cap(eff_max);
    let ttag = get_or_init_rl_thread_tag();
    let hseed = generate_rl_csprng_seed();
    ensure_edge_rl_gen_seeded();

    let prev_idx, fit_idx = edge_pop_fitting_free_slot(eff_max, req_buckets);
    if fit_idx >= 0 {
        let r_idx, r_gen, ok_r = reuse_edge_free_slot(prev_idx, fit_idx, hseed, ttag);
        guard ok_r else { return -1, 0, 0; }
        return r_idx, r_gen, ttag;
    }

    guard g_edge_rl_slots_fs.live_count >= 0 &&
          g_edge_rl_slots_fs.live_count < core::NEST_MAX_SLOTS &&
          g_edge_rl_slots.len < core::NEST_MAX_SLOTS else {
        return -1, 0, 0;
    }
    let entries_off = g_edge_rl_entries.len;
    let buckets_off = g_edge_rl_buckets.len;
    var committed = false;
    defer if !committed {
        g_edge_rl_entries.resize(entries_off);
        g_edge_rl_buckets.resize(buckets_off);
    };
    for _ in eff_max {
        g_edge_rl_entries.push(security::GatewayClientEntry { in_use: false, .. });
    }
    for _ in req_buckets {
        g_edge_rl_buckets.push(EDGE_BUCKET_EMPTY);
    }
    let init_meta = EdgeRateSlotMeta {
        entries_offset: entries_off,
        entries_len:    0,
        entries_cap:    eff_max,
        buckets_offset: buckets_off,
        buckets_cap:    req_buckets,
        tombstones:     0,
        hash_seed:      hseed,
        thread_tag:     ttag,
        busy:           false,
    };
    // Defense(edge-rl-preserve-freelist): Temporarily clear free_head around nest_arena_acquire
    // so pushing a new larger slot never pops and orphans a smaller free slot's sub-arena spans.
    let saved_free_head = g_edge_rl_slots_fs.free_head;
    g_edge_rl_slots_fs.free_head = core::NEST_INVALID_IDX;
    defer g_edge_rl_slots_fs.free_head = saved_free_head;
    let h, ok = core::nest_arena_acquire(g_edge_rl_slots, g_edge_rl_slots_fs, 0, init_meta);
    guard ok else { return -1, 0, 0; }
    committed = true;
    return h.slot_idx, h.generation, ttag;
}

fn lookup_edge_rl_slot(slot_idx: i64, generation: u64, thread_tag: u64) -> i64 {
    guard thread_tag != 0 && thread_tag == get_or_init_rl_thread_tag() else { return -1; }
    let idx = core::nest_lookup(
        g_edge_rl_slots[..],
        core::NestHandle { slot_idx: slot_idx, generation: generation },
    );
    guard idx >= 0 && idx < g_edge_rl_slots.len else { return -1; }
    let meta .= g_edge_rl_slots[idx].value;
    guard !meta.busy && meta.thread_tag == thread_tag else { return -1; }
    return idx;
}

fn release_edge_arena_slot(slot_idx: i64, generation: u64, thread_tag: u64) {
    let idx = lookup_edge_rl_slot(slot_idx, generation, thread_tag);
    guard idx >= 0 && idx < g_edge_rl_slots.len else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: generation };
    g_edge_rl_slots[idx].value.busy = true;
    clear_edge_arena_slot(idx);
    let released = core::nest_release_with(g_edge_rl_slots[..], g_edge_rl_slots_fs, h) { m =>
        m.entries_len = 0;
        m.tombstones = 0;
        m.hash_seed = 0;
        m.thread_tag = 0;
        m.busy = false;
    };
    if !released {
        g_edge_rl_slots[idx].value.busy = false;
        return;
    }
    if g_edge_rl_slots_fs.live_count == 0 {
        let _ = trim_edge_rl_arenas();
    }
}

fn edge_hash_start_pos(client_id: const u8[:], hash_seed: u64, buckets_cap: i64) -> i64 {
    let cap_pos = max(buckets_cap, 1);
    let mask = (goose_core::sub_sat_i64(cap_pos, 1)) as u64;
    let masked = keyed_hash_u64(client_id, hash_seed) & mask;
    return (min(masked, 0x7FFFFFFFFFFFFFFF)) as i64;
}

inline fn edge_bucket_matches(
    meta:      const EdgeRateSlotMeta&,
    b_val:     i64,
    client_id: const u8[:],
) -> bool {
    guard b_val >= 0 && b_val < meta.entries_len else { return false; }
    let e .= g_edge_rl_entries[goose_core::add_sat_i64(meta.entries_offset, b_val)];
    return e.in_use && e.client_id[..] == client_id;
}

fn edge_probe_bucket(slot_idx: i64, client_id: const u8[:]) -> i64, i64, i64, bool {
    let meta .= g_edge_rl_slots[slot_idx].value;
    guard meta.buckets_cap > 0 else { return 0, -1, -1, false; }
    var pos = edge_hash_start_pos(client_id, meta.hash_seed, meta.buckets_cap);
    var first_tomb: i64 = -1;

    for _ in meta.buckets_cap {
        let b_val = g_edge_rl_buckets[meta.buckets_offset + pos];
        if b_val == EDGE_BUCKET_EMPTY { return 0, pos, first_tomb, false; }
        if b_val == EDGE_BUCKET_TOMBSTONE && first_tomb < 0 {
            first_tomb = pos;
        } else if edge_bucket_matches(meta, b_val, client_id) {
            return b_val, pos, first_tomb, true;
        }
        pos += 1;
        if pos >= meta.buckets_cap { pos = 0; }
    }
    return 0, -1, first_tomb, false;
}

fn edge_insert_clean_bucket(slot_idx: i64, client_id: const u8[:], local_idx: i64) {
    let meta .= g_edge_rl_slots[slot_idx].value;
    guard meta.buckets_cap > 0 else { return; }
    var pos = edge_hash_start_pos(client_id, meta.hash_seed, meta.buckets_cap);
    for _ in meta.buckets_cap {
        let abs_b = meta.buckets_offset + pos;
        if g_edge_rl_buckets[abs_b] < 0 {
            g_edge_rl_buckets[abs_b] = local_idx;
            return;
        }
        pos += 1;
        if pos >= meta.buckets_cap { pos = 0; }
    }
}

fn rebuild_edge_slot_buckets(slot_idx: i64) {
    let meta .= g_edge_rl_slots[slot_idx].value;
    for b in meta.buckets_cap {
        g_edge_rl_buckets[meta.buckets_offset + b] = EDGE_BUCKET_EMPTY;
    }
    meta.tombstones = 0;
    for i in meta.entries_len {
        let e .= g_edge_rl_entries[meta.entries_offset + i];
        if e.in_use {
            edge_insert_clean_bucket(slot_idx, e.client_id[..], i);
        }
    }
}

fn edge_remove_bucket_key(slot_idx: i64, client_id: const u8[:]) {
    let _, hit_pos, _, found = edge_probe_bucket(slot_idx, client_id);
    guard found && hit_pos >= 0 else { return; }
    let meta .= g_edge_rl_slots[slot_idx].value;
    g_edge_rl_buckets[meta.buckets_offset + hit_pos] = EDGE_BUCKET_TOMBSTONE;
    meta.tombstones += 1;
}

fn edge_pick_clock_victim(
    slot_idx:     i64,
    start_cursor: i64,
    eff_max:      i64,
    now_ns:       u64,
) -> i64, i64, bool {
    let meta .= g_edge_rl_slots[slot_idx].value;
    let count = min(meta.entries_len, eff_max);
    guard count > 0 else { return 0, 0, false; }
    var idx = if start_cursor >= 0 && start_cursor < count { start_cursor } else { 0 };
    let scan_len = min(EDGE_CLOCK_SCAN_LIMIT, count);
    var idle_idx: i64 = -1;
    var idle_seen = GCRA_U64_MAX;

    for _ in scan_len {
        let e .= g_edge_rl_entries[meta.entries_offset + idx];
        if e.cell.tat_ns <= now_ns && e.last_seen_ns <= idle_seen {
            idle_seen = e.last_seen_ns;
            idle_idx = idx;
        }
        idx += 1;
        if idx >= count { idx = 0; }
    }
    let next_cur = if idle_idx >= 0 {
        if idle_idx + 1 >= count { 0 } else { idle_idx + 1 }
    } else {
        idx
    };
    guard idle_idx >= 0 else { return 0, next_cur, false; }
    return idle_idx, next_cur, true;
}

inline fn edge_write_bucket_slot(slot_idx: i64, bucket_rel: i64, local_idx: i64) {
    let meta .= g_edge_rl_slots[slot_idx].value;
    let abs_b = goose_core::add_sat_i64(meta.buckets_offset, bucket_rel);
    if g_edge_rl_buckets[abs_b] == EDGE_BUCKET_TOMBSTONE {
        meta.tombstones = goose_core::sub_sat_i64(meta.tombstones, 1);
    }
    g_edge_rl_buckets[abs_b] = local_idx;
}

fn edge_evict_and_insert(
    limiter:    security::EdgeRateLimiter&,
    slot_idx:   i64,
    client_id:  const u8[:],
    ins_bucket: i64,
    eff_max:    i64,
    now_ns:     u64,
) -> i64, bool, bool {
    let meta .= g_edge_rl_slots[slot_idx].value;
    let victim_local, next_cur, found_idle = edge_pick_clock_victim(
        slot_idx,
        limiter.next_evict_cursor,
        eff_max,
        now_ns,
    );
    limiter.next_evict_cursor = next_cur;
    guard found_idle else { return 0, false, false; }
    let abs_victim = goose_core::add_sat_i64(meta.entries_offset, victim_local);
    edge_remove_bucket_key(slot_idx, g_edge_rl_entries[abs_victim].client_id[..]);
    guard populate_entry(g_edge_rl_entries[abs_victim], client_id, now_ns) else {
        return 0, false, false;
    }
    if meta.tombstones > (meta.buckets_cap >> 2) {
        rebuild_edge_slot_buckets(slot_idx);
    } else {
        edge_write_bucket_slot(slot_idx, ins_bucket, victim_local);
    }
    return abs_victim, true, true;
}

fn edge_lookup_or_insert(
    limiter:   security::EdgeRateLimiter&,
    client_id: const u8[:],
    now_ns:    u64,
) -> i64, bool, bool {
    let idx = lookup_edge_rl_slot(limiter.arena_slot, limiter.generation, limiter.thread_tag);
    guard idx >= 0 && idx < g_edge_rl_slots.len else {
        return 0, false, false;
    }
    let meta .= g_edge_rl_slots[idx].value;
    meta.busy = true;
    defer meta.busy = false;

    let local_idx, empty_pos, first_tomb, found = edge_probe_bucket(idx, client_id);
    if found {
        return goose_core::add_sat_i64(meta.entries_offset, local_idx), false, true;
    }

    var ins_bucket = if first_tomb >= 0 { first_tomb } else { empty_pos };
    if meta.tombstones > (meta.buckets_cap >> 2) || ins_bucket < 0 {
        rebuild_edge_slot_buckets(idx);
        let _, re_empty, re_tomb, _ = edge_probe_bucket(idx, client_id);
        ins_bucket = if re_tomb >= 0 { re_tomb } else { re_empty };
    }
    guard ins_bucket >= 0 else { return 0, false, false; }

    let eff_max = min(limiter.max_clients, meta.entries_cap);
    if meta.entries_len < eff_max {
        let new_local = meta.entries_len;
        let abs_entry = goose_core::add_sat_i64(meta.entries_offset, new_local);
        guard populate_entry(g_edge_rl_entries[abs_entry], client_id, now_ns) else {
            return 0, false, false;
        }
        edge_write_bucket_slot(idx, ins_bucket, new_local);
        meta.entries_len = goose_core::add_sat_i64(meta.entries_len, 1);
        return abs_entry, false, true;
    }
    return edge_evict_and_insert(limiter, idx, client_id, ins_bucket, eff_max, now_ns);
}

inline fn record_edge_admission(
    limiter:   security::EdgeRateLimiter&,
    abs_entry: i64,
    dec:       const security::GcraDecision&,
) {
    if dec.allowed {
        limiter.total_allowed = goose_core::add_sat_u64(limiter.total_allowed, 1);
        g_edge_rl_entries[abs_entry].consecutive_rejects = 0;
    } else {
        limiter.total_rejected = goose_core::add_sat_u64(limiter.total_rejected, 1);
        let next_rej = goose_core::add_sat_u64(g_edge_rl_entries[abs_entry].consecutive_rejects, 1);
        g_edge_rl_entries[abs_entry].consecutive_rejects = min(next_rej, 0xFFFFFFFF) as u32;
    }
}

inline fn record_edge_fallback_admission(
    limiter: security::EdgeRateLimiter&,
    dec:     const security::GcraDecision&,
) {
    if dec.allowed {
        limiter.total_allowed = goose_core::add_sat_u64(limiter.total_allowed, 1);
    } else {
        limiter.total_rejected = goose_core::add_sat_u64(limiter.total_rejected, 1);
    }
}

fn evict_idle_edge_arena_clients(
    slot_idx:    i64,
    generation:  u64,
    thread_tag:  u64,
    max_idle_ns: u64,
    now_ns:      u64,
) -> i32 {
    let idx = lookup_edge_rl_slot(slot_idx, generation, thread_tag);
    guard idx >= 0 && idx < g_edge_rl_slots.len else { return 0; }
    let meta .= g_edge_rl_slots[idx].value;
    meta.busy = true;
    defer meta.busy = false;

    var i:       i64 = 0;
    var evicted: i64 = 0;
    while i < meta.entries_len {
        let e_idx = meta.entries_offset + i;
        if should_evict_client(g_edge_rl_entries[e_idx], max_idle_ns, now_ns) {
            deactivate_client_slot(g_edge_rl_entries[e_idx]);
            let last_idx = meta.entries_len - 1;
            if i < last_idx {
                let last_abs = meta.entries_offset + last_idx;
                g_edge_rl_entries[e_idx] = g_edge_rl_entries[last_abs];
                reset_entry_slot(g_edge_rl_entries[last_abs]);
            }
            meta.entries_len = last_idx;
            evicted += 1;
        } else {
            i += 1;
        }
    }
    if evicted > 0 {
        rebuild_edge_slot_buckets(idx);
    }
    return evicted as i32;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Sharded & Probabilistic GCRA Rate Limiter ===
//
// Module map:
//   quota/cell -> new_gcra_quota / gcra_check_n / gcra_reserve_n
//   limiters   -> new_sharded_limiter / new_probabilistic_gcra / check_rate_limit
//   headers    -> apply_jitter_to_decision / retain_recent_shards / apply_rate_limit_headers
//
// Usage:
//   let quota = security::new_gcra_quota(100, wing::secs(60), 20);
//   var limiter = security::new_sharded_limiter(quota);
//   let dec = security::check_rate_limit(limiter, "tenant-42", 1, now_ns);

// Generic Cell Rate Algorithm (GCRA) leaky-bucket rate limiter.
namespace wing_security;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import .gcra;
import .rate_limit_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace security_internal = wing_security_internal;

// ---- quota specification & decisions ---------------------------------------

struct GcraQuota {
    emission_interval_ns: u64 = 1000000000, // T = period / limit
    delay_tolerance_ns:   u64 = 0,          // tau = T * burst
    limit:                u64 = 1,
    period_ns:            u64 = 1000000000,
    burst:                u64 = 0,
}

// Outcome of evaluating a GCRA rate-limit check or reservation.
// `is_allowed` returns true for both `Allowed` and `Reserved`, and false only for `Rejected`.
// Only `gcra_reserve_n` can return `Reserved`; `gcra_check_n` and `check_rate_limit` return only
// `Allowed` or `Rejected`.
enum RateLimitDecision {
    // Request may proceed immediately; `cell.tat_ns` was updated to `new_tat_ns`.
    // `reset_after_ns` is nanoseconds until the bucket returns to idle (`tat_new - now_ns`).
    Allowed { remaining_burst: u64, new_tat_ns: u64, reset_after_ns: u64 },
    // Returned only by `gcra_reserve_n`: capacity was reserved ahead of time (`cell.tat_ns` and
    // `penalty_until_ns` updated to `new_tat_ns`). Caller must sleep `wait_ns` before proceeding.
    Reserved { wait_ns: u64, new_tat_ns: u64 },
    // Request was denied without advancing `tat_ns` (clock-drift clamping may still lower it).
    // For admission checks (`gcra_check_n`), `insufficient_capacity` is true when `cost_n` exceeds
    // bucket capacity even when idle; for reservations (`gcra_reserve_n`), it tests whether
    // `delta` exceeds `limit_window + max_wait_ns`.
    Rejected { retry_after_ns: u64, current_tat_ns: u64, insufficient_capacity: bool = false },
}

// Calculates GCRA quota parameters from sustained limit, period, and burst tolerance.
// T = period / limit (emission interval), tau = T * burst (delay tolerance).
fn new_gcra_quota(limit: u64, period_ns: i64, burst: u64 = 0) -> GcraQuota {
    let p_ns = if period_ns > 0 { period_ns as u64 } else { core::SECOND as u64 };
    let l = max(limit, 1);
    let t_ns = max(p_ns / l, 1);
    let tau_ns = goose_core::mul_sat_u64(t_ns, burst);

    return GcraQuota {
        emission_interval_ns: t_ns,
        delay_tolerance_ns:   tau_ns,
        limit:                l,
        period_ns:            p_ns,
        burst:                burst,
    };
}

fn is_allowed(decision: const RateLimitDecision&) -> bool {
    return match decision {
        Allowed _ => true,
        Reserved _ => true,
        Rejected _ => false,
    };
}

// Evaluates rate limit admission for a request consuming `cost_n` tokens at `now_ns`.
// Rejects `cost_n == 0` and requests exceeding burst+1 without advancing `cell.tat_ns`.
// Unlike `gcra_reserve_n`, this never returns `RateLimitDecision.Reserved`.
fn gcra_check_n(quota: const GcraQuota&, cell: GcraCell&, cost_n: u64, now_ns: u64) -> RateLimitDecision {
    guard cost_n > 0 else {
        return RateLimitDecision.Rejected {
            retry_after_ns: 0,
            current_tat_ns: cell.tat_ns,
        };
    }

    let t = max(quota.emission_interval_ns, 1);
    let tau = quota.delay_tolerance_ns;
    let delta = goose_core::mul_sat_u64(cost_n, t);
    let limit_window = goose_core::add_sat_u64(tau, t);
    let max_cells = goose_core::add_sat_u64(quota.burst, 1);
    let tat_old = security_internal::clamp_clock_drift(cell.tat_ns, now_ns, limit_window, cell.penalty_until_ns);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);

    if cost_n > max_cells || delta > limit_window {
        let excess = max(goose_core::sub_sat_u64(delta, limit_window), 1);
        let base_wait = goose_core::sub_sat_u64(tat_base, now_ns);
        if tat_old < cell.tat_ns {
            cell.tat_ns = tat_old;
        }
        return RateLimitDecision.Rejected {
            retry_after_ns:        goose_core::add_sat_u64(base_wait, excess),
            current_tat_ns:        cell.tat_ns,
            insufficient_capacity: true,
        };
    }

    let tat_new = goose_core::add_sat_u64(tat_base, delta);
    let t_allow = goose_core::sub_sat_u64(tat_new, limit_window);
    if now_ns < t_allow {
        if tat_old < cell.tat_ns {
            cell.tat_ns = tat_old;
        }
        return RateLimitDecision.Rejected {
            retry_after_ns: goose_core::sub_sat_u64(t_allow, now_ns),
            current_tat_ns: cell.tat_ns,
        };
    }

    cell.tat_ns = tat_new;
    return RateLimitDecision.Allowed {
        remaining_burst: security_internal::calc_remaining_burst(tau, t, quota.burst, tat_new, now_ns),
        new_tat_ns:      tat_new,
        reset_after_ns:  goose_core::sub_sat_u64(tat_new, now_ns),
    };
}

// Reserves cell capacity in advance up to `max_wait_ns` for multi-cost requests.
// Returns `Allowed` if immediate, `Reserved` (mutating `tat_ns` and `penalty_until_ns`) if wait
// fits within `max_wait_ns`, or `Rejected` if wait exceeds `max_wait_ns` or `cost_n == 0`.
fn gcra_reserve_n(
    quota:       const GcraQuota&,
    cell:        GcraCell&,
    cost_n:      u64,
    now_ns:      u64,
    max_wait_ns: u64,
) -> RateLimitDecision {
    guard cost_n > 0 else {
        return RateLimitDecision.Rejected {
            retry_after_ns: 0,
            current_tat_ns: cell.tat_ns,
        };
    }

    let t = max(quota.emission_interval_ns, 1);
    let tau = quota.delay_tolerance_ns;
    let delta = goose_core::mul_sat_u64(cost_n, t);
    let limit_window = goose_core::add_sat_u64(tau, t);
    let tat_old = security_internal::clamp_clock_drift(cell.tat_ns, now_ns, limit_window, cell.penalty_until_ns);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);

    if delta > goose_core::add_sat_u64(limit_window, max_wait_ns) {
        if tat_old < cell.tat_ns {
            cell.tat_ns = tat_old;
        }
        let excess = goose_core::sub_sat_u64(delta, limit_window);
        let base_wait = goose_core::sub_sat_u64(tat_base, now_ns);
        return RateLimitDecision.Rejected {
            retry_after_ns:        goose_core::add_sat_u64(base_wait, excess),
            current_tat_ns:        cell.tat_ns,
            insufficient_capacity: true,
        };
    }

    let tat_new = goose_core::add_sat_u64(tat_base, delta);
    let t_allow = goose_core::sub_sat_u64(tat_new, limit_window);
    if now_ns >= t_allow {
        cell.tat_ns = tat_new;
        return RateLimitDecision.Allowed {
            remaining_burst: security_internal::calc_remaining_burst(tau, t, quota.burst, tat_new, now_ns),
            new_tat_ns:      tat_new,
            reset_after_ns:  goose_core::sub_sat_u64(tat_new, now_ns),
        };
    }

    let wait_time = goose_core::sub_sat_u64(t_allow, now_ns);
    if wait_time <= max_wait_ns {
        cell.tat_ns = tat_new;
        cell.penalty_until_ns = goose_core::ct_max_u64(cell.penalty_until_ns, tat_new);
        return RateLimitDecision.Reserved {
            wait_ns:    wait_time,
            new_tat_ns: tat_new,
        };
    }

    if tat_old < cell.tat_ns {
        cell.tat_ns = tat_old;
    }
    return RateLimitDecision.Rejected {
        retry_after_ns: wait_time,
        current_tat_ns: cell.tat_ns,
    };
}

// ---- 256-micro-shard keyed table -------------------------------------------

struct KeyedGcraSlot {
    key:    u8[..64] = [],
    cell:   GcraCell = GcraCell { .. },
    active: bool     = false,
}

struct GcraShard {
    slots: KeyedGcraSlot[..16] = [],
}

struct ShardedGcraLimiter {
    quota:     GcraQuota      = GcraQuota { .. },
    hash_seed: u64            = 0,
    shards:    GcraShard[256] = [GcraShard { .. }; 256],
}

fn new_sharded_limiter(quota: GcraQuota) -> ShardedGcraLimiter {
    return ShardedGcraLimiter {
        quota:     quota,
        hash_seed: security_internal::generate_rl_csprng_seed(),
        ..
    };
}

fn format_gcra_key(key_str: const u8[:], hash_seed: u64 = 0) -> u8[..64] {
    var out: u8[..64] = [];
    if out.try_set(key_str) {
        return out;
    }
    let _ = out.try_set(key_str[..48]);
    let h = security_internal::keyed_hash_u64(key_str, hash_seed);
    goose_core::format_u64_hex_fixed(h, 16, out, false);
    return out;
}

// Exact per-key rate-limit check across the 256-shard table (IP, API-Key, or Tenant).
// Keys longer than 64 bytes are truncated to 48 bytes plus a 16-hex-char keyed hash.
// Unlike the `ProbabilisticGcra` overload, this never samples and never returns `Reserved`.
fn check_rate_limit(
    limiter: ShardedGcraLimiter&,
    key_str: const u8[:],
    cost_n:  u64,
    now_ns:  u64,
) -> RateLimitDecision {
    if limiter.hash_seed == 0 {
        limiter.hash_seed = security_internal::generate_rl_csprng_seed();
    }
    let shard_idx = (security_internal::keyed_hash_u64(key_str, limiter.hash_seed) & 0xFF) as i64;
    var formatted: u8[..64] = [];
    let eff_key = if key_str.len <= 64 {
        key_str
    } else {
        formatted = format_gcra_key(key_str, limiter.hash_seed);
        formatted[..]
    };
    let shard .= limiter.shards[shard_idx];
    let existing, found = security_internal::find_existing_slot(shard.slots, eff_key);
    if found && existing >= 0 && existing < shard.slots.len {
        return gcra_check_n(limiter.quota, shard.slots[existing].cell, cost_n, now_ns);
    }
    return security_internal::admit_or_reject_new_rate_limit_slot(
        limiter, shard_idx, eff_key, cost_n, now_ns,
    );
}

// ---- probabilistic sampled gcra -------------------------------------------

struct ProbabilisticGcra {
    quota:         GcraQuota = GcraQuota { .. },
    cell:          GcraCell  = GcraCell { .. },
    sample_rate:   u64       = 20, // 5% sampling
    rng_state:     u64       = 0,
    window_pos:    u64       = 0,
    window_target: u64       = 0,
    initialized:   bool      = false,
}

fn new_probabilistic_gcra(quota: GcraQuota, sample_rate: u64 = 20) -> ProbabilisticGcra {
    let rate = if sample_rate > 0 { sample_rate } else { 20 as u64 };
    var seed = core::sim_entropy_u64() ^ 0x853c49e6748fea9b;
    let first_mix = goose_core::splitmix64(seed);
    return ProbabilisticGcra {
        quota:         quota,
        cell:          GcraCell { .. },
        sample_rate:   rate,
        rng_state:     seed,
        window_pos:    0,
        window_target: goose_core::fast_range_biased_u64(first_mix, rate),
        initialized:   true,
    };
}

// Stratified 1-in-rate sampled check: applies `cost_n * sample_rate` once per random slot in each
// window while still rejecting unsampled bursts against `tat_curr`.
// Invariant(pgcra-single-cost-admit): Checks single-request cost_n against limit_window before
// scaling TAT by sample_rate and enforces tat_curr on unsampled requests.
fn check_rate_limit(pgcra: ProbabilisticGcra&, cost_n: u64, now_ns: u64) -> RateLimitDecision {
    guard cost_n > 0 else {
        return RateLimitDecision.Rejected {
            retry_after_ns: 0,
            current_tat_ns: pgcra.cell.tat_ns,
        };
    }

    let t = max(pgcra.quota.emission_interval_ns, 1);
    let tau = pgcra.quota.delay_tolerance_ns;
    let limit_window = goose_core::add_sat_u64(tau, t);
    let max_cells = goose_core::add_sat_u64(pgcra.quota.burst, 1);
    let delta = goose_core::mul_sat_u64(cost_n, t);
    let tat_curr = security_internal::clamp_clock_drift(
        pgcra.cell.tat_ns, now_ns, limit_window, pgcra.cell.penalty_until_ns,
    );

    if cost_n > max_cells || delta > limit_window {
        if tat_curr < pgcra.cell.tat_ns {
            pgcra.cell.tat_ns = tat_curr;
        }
        let tat_base = goose_core::ct_max_u64(now_ns, tat_curr);
        let excess = max(goose_core::sub_sat_u64(delta, limit_window), 1);
        let base_wait = goose_core::sub_sat_u64(tat_base, now_ns);
        return RateLimitDecision.Rejected {
            retry_after_ns:        goose_core::add_sat_u64(base_wait, excess),
            current_tat_ns:        pgcra.cell.tat_ns,
            insufficient_capacity: true,
        };
    }

    let rate = if pgcra.sample_rate > 0 { pgcra.sample_rate } else { 20 as u64 };
    let sampled = security_internal::advance_probabilistic_sample_slot(pgcra, rate);

    if sampled {
        let dec = gcra_check_n(pgcra.quota, pgcra.cell, cost_n, now_ns);
        guard is_allowed(dec) else { return dec; }
        let extra_delta = goose_core::mul_sat_u64(goose_core::mul_sat_u64(cost_n, goose_core::sub_sat_u64(rate, 1)), t);
        let tat_new = goose_core::add_sat_u64(pgcra.cell.tat_ns, extra_delta);
        pgcra.cell.tat_ns = tat_new;
        pgcra.cell.penalty_until_ns = goose_core::ct_max_u64(pgcra.cell.penalty_until_ns, tat_new);
        return RateLimitDecision.Allowed {
            remaining_burst: security_internal::calc_remaining_burst(tau, t, pgcra.quota.burst, tat_new, now_ns),
            new_tat_ns:      tat_new,
            reset_after_ns:  goose_core::sub_sat_u64(tat_new, now_ns),
        };
    }

    let tat_base = goose_core::ct_max_u64(now_ns, tat_curr);
    let tat_hyp = goose_core::add_sat_u64(tat_base, delta);
    let t_allow = goose_core::sub_sat_u64(tat_hyp, limit_window);
    guard now_ns >= t_allow else {
        if tat_curr < pgcra.cell.tat_ns {
            pgcra.cell.tat_ns = tat_curr;
        }
        return RateLimitDecision.Rejected {
            retry_after_ns: goose_core::sub_sat_u64(t_allow, now_ns),
            current_tat_ns: pgcra.cell.tat_ns,
        };
    }

    return RateLimitDecision.Allowed {
        remaining_burst: security_internal::calc_remaining_burst(tau, t, pgcra.quota.burst, tat_curr, now_ns),
        new_tat_ns:      tat_curr,
        reset_after_ns:  goose_core::sub_sat_u64(tat_curr, now_ns),
    };
}

// ---- ietf ratelimit header formatting --------------------------------------

fn apply_rate_limit_headers<Res>(res: Res&, quota: const GcraQuota&, decision: const RateLimitDecision&) {
    security_internal::set_ratelimit_u64_header(
        res.headers, rfc::HEADER_RATELIMIT_LIMIT, rfc::HASH_HDR_RATELIMIT_LIMIT, 0xFF, quota.limit,
    );

    match decision {
        Allowed a => {
            security_internal::set_ratelimit_u64_header(
                res.headers,
                rfc::HEADER_RATELIMIT_REMAINING,
                rfc::HASH_HDR_RATELIMIT_REMAINING,
                0xFF,
                a.remaining_burst,
            );
            let reset_sec = security_internal::ceil_ns_to_sec(a.reset_after_ns);
            security_internal::set_ratelimit_u64_header(
                res.headers, rfc::HEADER_RATELIMIT_RESET, rfc::HASH_HDR_RATELIMIT_RESET, 0xFF, reset_sec,
            );
        },
        Reserved r => {
            security_internal::set_ratelimit_u64_header(
                res.headers, rfc::HEADER_RATELIMIT_REMAINING, rfc::HASH_HDR_RATELIMIT_REMAINING, 0xFF, 0,
            );
            let reset_sec = security_internal::ceil_ns_to_sec(r.wait_ns);
            security_internal::set_ratelimit_u64_header(
                res.headers, rfc::HEADER_RATELIMIT_RESET, rfc::HASH_HDR_RATELIMIT_RESET, 0xFF, reset_sec,
            );
        },
        Rejected rej => {
            security_internal::set_ratelimit_u64_header(
                res.headers, rfc::HEADER_RATELIMIT_REMAINING, rfc::HASH_HDR_RATELIMIT_REMAINING, 0xFF, 0,
            );
            let retry_sec = max(security_internal::ceil_ns_to_sec(rej.retry_after_ns), 1);
            security_internal::set_ratelimit_u64_header(
                res.headers, rfc::HEADER_RATELIMIT_RESET, rfc::HASH_HDR_RATELIMIT_RESET, 0xFF, retry_sec,
            );
            security_internal::set_ratelimit_u64_header(
                res.headers,
                rfc::HEADER_RETRY_AFTER,
                rfc::HASH_HDR_RETRY_AFTER,
                security_internal::SLOT_RETRY_AFTER,
                retry_sec,
            );
            // RFC 6585 Section 4: 429 Too Many Requests - Responses with the 429 status code MUST NOT be stored by a cache.
            let _ = res.headers.set_or_replace("Cache-Control", "no-store", false);
            res.status_code = rfc::STATUS_TOO_MANY_REQUESTS;
        },
    };
}

// ---- jitter, capacity inspection & shard retention -------------------------

struct GcraJitter {
    min_ns: i64 = 0,
    max_ns: i64 = 0,
}

// Converts a `RateLimitDecision` into a flat `GcraDecision` record.
fn to_gcra_decision(decision: const RateLimitDecision&) -> GcraDecision {
    return match decision {
        Allowed a => GcraDecision {
            allowed:               true,
            remaining_burst:       a.remaining_burst,
            retry_after_ns:        0,
            reset_after_ns:        a.reset_after_ns,
            wait_ns:               0,
            tat_ns:                a.new_tat_ns,
            insufficient_capacity: false,
        },
        Reserved r => GcraDecision {
            allowed:               true,
            remaining_burst:       0,
            retry_after_ns:        r.wait_ns,
            reset_after_ns:        0,
            wait_ns:               (min(r.wait_ns, 0x7FFFFFFFFFFFFFFF)) as i64,
            tat_ns:                r.new_tat_ns,
            insufficient_capacity: false,
        },
        Rejected rej => GcraDecision {
            allowed:               false,
            remaining_burst:       0,
            retry_after_ns:        rej.retry_after_ns,
            reset_after_ns:        0,
            wait_ns:               (min(rej.retry_after_ns, 0x7FFFFFFFFFFFFFFF)) as i64,
            tat_ns:                rej.current_tat_ns,
            insufficient_capacity: rej.insufficient_capacity,
        },
    };
}

// Applies a random jitter offset to `d.wait_ns` and `d.retry_after_ns` when rate-limited or waiting.
fn apply_jitter_to_decision(d: GcraDecision&, jitter: const GcraJitter&, prng_state: u64&) {
    guard !d.allowed || d.wait_ns > 0 else { return; }
    let offset = security_internal::sample_gcra_jitter_ns(jitter, prng_state);
    guard offset > 0 else { return; }
    d.wait_ns = goose_core::add_sat_i64(d.wait_ns, offset);
    d.retry_after_ns = goose_core::add_sat_u64(d.retry_after_ns, offset as u64);
}

// Applies a random jitter offset directly to a `RateLimitDecision` (`Reserved` or `Rejected`).
fn apply_jitter_to_decision(d: RateLimitDecision&, jitter: const GcraJitter&, prng_state: u64&) {
    match d {
        Allowed _ => { return; },
        _ => {},
    };
    let offset = security_internal::sample_gcra_jitter_ns(jitter, prng_state);
    guard offset > 0 else { return; }
    let off_u = offset as u64;
    match d {
        Allowed _ => {},
        Reserved r => {
            d = RateLimitDecision.Reserved {
                wait_ns:    goose_core::add_sat_u64(r.wait_ns, off_u),
                new_tat_ns: r.new_tat_ns,
            };
        },
        Rejected rej => {
            d = RateLimitDecision.Rejected {
                retry_after_ns:        goose_core::add_sat_u64(rej.retry_after_ns, off_u),
                current_tat_ns:        rej.current_tat_ns,
                insufficient_capacity: rej.insufficient_capacity,
            };
        },
    };
}

// Whether a `RateLimitDecision` was rejected specifically due to cost exceeding maximum bucket capacity.
fn is_insufficient_capacity(decision: const RateLimitDecision&) -> bool {
    return match decision {
        Rejected rej => rej.insufficient_capacity,
        _ => false,
    };
}

// Sweeps all 256 shards and reclaims active slots whose TAT is older than or equal to `drop_below_ns`.
// Returns the total number of reclaimed slots.
fn retain_recent_shards(limiter: ShardedGcraLimiter&, drop_below_ns: i64) -> i64 {
    guard drop_below_ns >= 0 else { return 0; }
    let threshold = drop_below_ns as u64;
    var reclaimed: i64 = 0;
    for &shard in limiter.shards {
        for &slot in shard.slots {
            if slot.active && slot.cell.tat_ns <= threshold {
                slot.active = false;
                slot.key.clear();
                slot.cell.tat_ns = 0;
                reclaimed++;
            }
        }
    }
    return reclaimed;
}

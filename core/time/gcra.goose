// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Generic Cell Rate Algorithm (GCRA) ===
//
// State flow (per event of `cost` units at `now_ns`):
//   tat_old = clamp_drift(tat_ns, now_ns, limit_window, floor_tat)
//   tat_new = max(now_ns, tat_old) + cost * emission_ns
//   t_allow = sat_sub(tat_new, limit_window)
//   if now_ns >= t_allow -> ALLOW (tat_ns = tat_new)
//   else                 -> DENY  (retry_after_ns = t_allow - now_ns; heal clamped tat)
//
// Usage:
//   let rule = core::new_gcra_rule(100, 99); // 100/s sustained, 100 instantaneous burst
//   var tat: u64 = 0;
//   let ok = core::gcra_allow(rule, tat, now_ns, 1);
//
// Non-goals: global key tables, heap/data-stack buffers, OS clocks.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

const GCRA_NS_PER_SEC:         u64 = 1000000000;
const GCRA_MAX_CLOCK_DRIFT_NS: u64 = 5000000000; // 5 s backward clock-step clamp bound

// Immutable GCRA quota shared across connections (32 B).
// Invariant(GCRA Burst): max_cells = max_burst + 1, so set max_burst = N - 1 to allow exactly N
//   instantaneous events (e.g. rate = 100, burst = 99 permits 100, then paces 1 per 10 ms).
struct GcraRule {
    emission_ns:     u64 = 1000000, // T: spacing per cell (ns)
    tau_ns:          u64 = 0,       // tau: burst tolerance delay (ns)
    max_burst:       u64 = 0,       // burst headroom beyond the first cell
    limit_window_ns: u64 = 1000000, // tau + T
}

// Result of evaluating one GCRA admission check.
struct GcraDecision {
    allowed:               bool = false,
    remaining_burst:       u64  = 0,
    retry_after_ns:        u64  = 0,
    reset_after_ns:        u64  = 0,
    tat_ns:                u64  = 0,
    insufficient_capacity: bool = false,
}

// Builds an immutable GcraRule from sustained events per second and burst headroom.
abortfree fn new_gcra_rule(rate_per_sec: u64, burst_capacity: u64) -> GcraRule {
    let r = max(rate_per_sec, 1);
    let t_ns = max(GCRA_NS_PER_SEC / r, 1);
    let tau_ns = goose_core::mul_sat_u64(t_ns, burst_capacity);
    let win_ns = goose_core::add_sat_u64(tau_ns, t_ns);
    return GcraRule {
        emission_ns:     t_ns,
        tau_ns:          tau_ns,
        max_burst:       burst_capacity,
        limit_window_ns: win_ns,
    };
}

// Defense(Clock Drift): clamps `tat_old` down if the clock stepped backward past
//   `limit_window + GCRA_MAX_CLOCK_DRIFT_NS`, without dropping below an explicit `floor_tat`.
abortfree fn gcra_clamp_drift(
    tat_old:      u64,
    now_ns:       u64,
    limit_window: u64,
    floor_tat:    u64 = 0,
) -> u64 {
    let drift_threshold = goose_core::add_sat_u64(limit_window, GCRA_MAX_CLOCK_DRIFT_NS);
    let max_future = goose_core::ct_max_u64(goose_core::add_sat_u64(now_ns, drift_threshold), floor_tat);
    guard tat_old > max_future else { return tat_old; }
    // Defense(gcra-floor-clamp): Never drop a penalized peer below floor_tat on backward clock steps.
    return goose_core::ct_max_u64(goose_core::add_sat_u64(now_ns, limit_window), floor_tat);
}

abortfree inline fn gcra_remaining_burst(rule: const GcraRule&, tat_new: u64, now_ns: u64) -> u64 {
    let t_safe = max(rule.emission_ns, 1);
    let baseline = goose_core::add_sat_u64(now_ns, t_safe);
    guard tat_new > baseline else { return rule.max_burst; }
    let diff = goose_core::sub_sat_u64(tat_new, baseline);
    guard rule.tau_ns > diff else { return 0; }
    return min((rule.tau_ns - diff) / t_safe, rule.max_burst);
}

// Defense(Boundary Burst): evaluates one GCRA admission without mutating caller state,
//   returning `(decision, next_tat_ns)`. Unlike tumbling windows, idle expiry cannot permit 2x.
abortfree fn gcra_eval(
    rule:      const GcraRule&,
    tat_ns:    u64,
    cost:      u64,
    now_ns:    u64,
    floor_tat: u64 = 0,
) -> GcraDecision, u64 {
    let max_cells = goose_core::add_sat_u64(rule.max_burst, 1);
    let delta = goose_core::mul_sat_u64(cost, rule.emission_ns);
    guard cost > 0 && cost <= max_cells && delta <= rule.limit_window_ns else {
        let over_retry = if cost == 0 {
            0
        } else {
            max(goose_core::sub_sat_u64(delta, rule.limit_window_ns), 1)
        };
        let dec = GcraDecision {
            allowed:               false,
            remaining_burst:       0,
            retry_after_ns:        over_retry,
            reset_after_ns:        over_retry,
            tat_ns:                tat_ns,
            insufficient_capacity: cost > max_cells || delta > rule.limit_window_ns,
        };
        return dec, tat_ns;
    }
    let tat_old = gcra_clamp_drift(tat_ns, now_ns, rule.limit_window_ns, floor_tat);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);
    // Defense(gcra-sat-bypass): compare owed <= headroom instead of sub_sat(add_sat(tat_base, delta), win)
    // so saturating tat_new or limit_window_ns at U64_MAX cannot collapse t_allow to 0 and fail open.
    let owed = goose_core::sub_sat_u64(tat_base, now_ns);
    let headroom = goose_core::sub_sat_u64(rule.limit_window_ns, delta);
    guard owed <= headroom else {
        let retry_after = goose_core::sub_sat_u64(owed, headroom);
        let clamped_tat = if tat_old < tat_ns { tat_old } else { tat_ns };
        let dec = GcraDecision {
            allowed:               false,
            remaining_burst:       0,
            retry_after_ns:        retry_after,
            reset_after_ns:        retry_after,
            tat_ns:                clamped_tat,
            insufficient_capacity: false,
        };
        return dec, clamped_tat;
    }
    let tat_new = goose_core::add_sat_u64(tat_base, delta);
    let rem = gcra_remaining_burst(rule, tat_new, now_ns);
    let reset_after = goose_core::sub_sat_u64(tat_new, now_ns);
    let dec = GcraDecision {
        allowed:               true,
        remaining_burst:       rem,
        retry_after_ns:        0,
        reset_after_ns:        reset_after,
        tat_ns:                tat_new,
        insufficient_capacity: false,
    };
    return dec, tat_new;
}

// Consumes `cost` cells if admissible at `now_ns`; heals `tat_ns` downward on clock drift.
abortfree fn gcra_allow(
    rule:   const GcraRule&,
    tat_ns: u64&,
    now_ns: u64,
    cost:   u64 = 1,
) -> bool {
    let dec, next_tat = gcra_eval(rule, tat_ns, cost, now_ns, 0);
    if dec.allowed || next_tat < tat_ns { tat_ns = next_tat; }
    return dec.allowed;
}

// Evaluates admission without modifying `tat_ns`.
abortfree fn gcra_peek(
    rule:      const GcraRule&,
    tat_ns:    u64,
    cost:      u64,
    now_ns:    u64,
    floor_tat: u64 = 0,
) -> GcraDecision {
    let dec, _ = gcra_eval(rule, tat_ns, cost, now_ns, floor_tat);
    return dec;
}

// Advances `tat_ns` and `floor_tat` by `penalty_ns` so abusive peers stay throttled across drifts.
abortfree fn gcra_penalize(
    rule:       const GcraRule&,
    tat_ns:     u64&,
    penalty_ns: u64,
    now_ns:     u64,
    floor_tat:  u64&,
) {
    guard penalty_ns > 0 else { return; }
    let tat_old = gcra_clamp_drift(tat_ns, now_ns, rule.limit_window_ns, floor_tat);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);
    let new_tat = goose_core::add_sat_u64(tat_base, penalty_ns);
    tat_ns = new_tat;
    floor_tat = goose_core::ct_max_u64(floor_tat, new_tat);
}

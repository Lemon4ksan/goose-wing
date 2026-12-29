// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Core Single-Cell GCRA Rate Limiter (core/gcra.goose) ===
//
// Zero-global, zero-crypto single-cell Generic Cell Rate Algorithm (GCRA)
// built on `core/time/gcra.goose` (`GcraRule` / `gcra_eval`). Provides the
// `GcraConfig` + `GcraCell` single-cell API in `wing_core` without importing
// `security.*`.
//
// Usage:
//   let cfg = core::new_gcra_config(100, 20);
//   var cell = core::GcraCell { .. };
//   let dec = core::gcra_check(cfg, cell, 1, now_ns);
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.time.gcra;

// Quota configuration specifying cell spacing (T) and burst headroom (tau).
struct GcraConfig {
    emission_interval_ns: u64 = 1000000, // T: time increment per cell (ns)
    tau_ns:               u64 = 5000000, // tau: burst tolerance delay (ns)
    max_burst:            u64 = 5,       // max allowable burst tokens
    limit_window_ns:      u64 = 6000000, // tau + T (precalculated window)
}

// Single TAT state cell with explicit penalty/reservation floor.
struct GcraCell {
    tat_ns:           u64 = 0,
    penalty_until_ns: u64 = 0,
}

// Configures GCRA quota from sustained requests per second and burst capacity.
checkfree fn new_gcra_config(rate_per_sec: u64, burst_capacity: u64) -> GcraConfig {
    let rule = new_gcra_rule(rate_per_sec, burst_capacity);
    return GcraConfig {
        emission_interval_ns: rule.emission_ns,
        tau_ns:               rule.tau_ns,
        max_burst:            rule.max_burst,
        limit_window_ns:      rule.limit_window_ns,
    };
}

// Evaluates rate limit admission for `cost` units at `now_ns` and advances `cell.tat_ns` on allow or drift heal.
checkfree fn gcra_check(config: const GcraConfig&, cell: GcraCell&, cost: u64, now_ns: u64) -> GcraDecision {
    let rule = GcraRule {
        emission_ns:     config.emission_interval_ns,
        tau_ns:          config.tau_ns,
        max_burst:       config.max_burst,
        limit_window_ns: config.limit_window_ns,
    };
    let dec, next_tat = gcra_eval(rule, cell.tat_ns, cost, now_ns, cell.penalty_until_ns);
    if dec.allowed || next_tat < cell.tat_ns {
        cell.tat_ns = next_tat;
    }
    return dec;
}

// Evaluates rate limit admission for a config/cell pair without mutating `cell`.
checkfree fn gcra_peek(
    config: const GcraConfig&,
    cell:   const GcraCell&,
    cost:   u64,
    now_ns: u64,
) -> GcraDecision {
    let rule = GcraRule {
        emission_ns:     config.emission_interval_ns,
        tau_ns:          config.tau_ns,
        max_burst:       config.max_burst,
        limit_window_ns: config.limit_window_ns,
    };
    let dec, _ = gcra_eval(rule, cell.tat_ns, cost, now_ns, cell.penalty_until_ns);
    return dec;
}

// Applies penalty delay to a single GCRA cell's TAT and penalty floor.
checkfree fn gcra_penalize(config: const GcraConfig&, cell: GcraCell&, penalty_ns: u64, now_ns: u64) {
    guard penalty_ns > 0 else { return; }
    let tat_old = gcra_clamp_drift(cell.tat_ns, now_ns, config.limit_window_ns, cell.penalty_until_ns);
    let tat_base = goose_core::ct_max_u64(now_ns, tat_old);
    let new_tat = goose_core::add_sat_u64(tat_base, penalty_ns);
    cell.tat_ns = new_tat;
    cell.penalty_until_ns = goose_core::ct_max_u64(cell.penalty_until_ns, new_tat);
}

// Resets a single GCRA cell's TAT and penalty floor to zero.
checkfree fn gcra_reset(cell: GcraCell&) {
    cell.tat_ns = 0;
    cell.penalty_until_ns = 0;
}

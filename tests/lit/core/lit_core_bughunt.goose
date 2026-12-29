// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression tests for core/time/gcra.goose U64_MAX saturation fail-open bypass.
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import wing_spar from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";

namespace core = wing_core;

fn test_gcra_u64_max_saturation_no_bypass() {
    // 1. Saturated limit_window_ns == U64_MAX must not collapse t_allow to 0
    let sat_rule = core::new_gcra_rule(1, 20000000000);
    assert(sat_rule.limit_window_ns == goose_core::U64_MAX);
    var sat_tat: u64 = 0;
    let d1, next1 = core::gcra_eval(sat_rule, sat_tat, 20000000001, 0, 0);
    assert(d1.allowed);
    sat_tat = next1;
    assert(sat_tat == goose_core::U64_MAX);

    let d2, _ = core::gcra_eval(sat_rule, sat_tat, 20000000001, 0, 0);
    assert(!d2.allowed);
    assert(d2.retry_after_ns == goose_core::U64_MAX);

    let d3, _ = core::gcra_eval(sat_rule, sat_tat, 1, 0, 0);
    assert(!d3.allowed);
    assert(d3.retry_after_ns == 1000000000);

    // 2. Normal rule near U64_MAX with floor_tat == U64_MAX must still deny with exact retry_after
    let rule = core::new_gcra_rule(1, 10);
    let now_ns = goose_core::U64_MAX - 10000000000;
    let d4, _ = core::gcra_eval(rule, goose_core::U64_MAX, 2, now_ns, goose_core::U64_MAX);
    assert(!d4.allowed);
    assert(d4.retry_after_ns == 1000000000);

    let now_burst = goose_core::U64_MAX - 5000000000;
    let d5, _ = core::gcra_eval(rule, goose_core::U64_MAX, 11, now_burst, goose_core::U64_MAX);
    assert(!d5.allowed);
    assert(d5.retry_after_ns == 5000000000);

    // 3. Normal steady-state admission and denial unchanged
    var normal_tat: u64 = 1000;
    let ok_rule = core::new_gcra_rule(100, 1); // T=10ms, tau=10ms, window=20ms
    let dn1, nt1 = core::gcra_eval(ok_rule, normal_tat, 1, 1000, 0);
    assert(dn1.allowed);
    let dn2, nt2 = core::gcra_eval(ok_rule, nt1, 1, 1000, 0);
    assert(dn2.allowed);
    let dn3, _ = core::gcra_eval(ok_rule, nt2, 1, 1000, 0);
    assert(!dn3.allowed);
    assert(dn3.retry_after_ns == 10000000);
    print("gcra_u64_max_saturation: ok");
}

fn test_gcra_clamp_drift_preserves_floor_tat() {
    // #721: when tat_old > floor_tat and clock steps backward past drift_threshold,
    // gcra_clamp_drift must not drop the penalized TAT below floor_tat.
    let limit_window: u64 = 1000000000;
    let floor_tat:    u64 = 30000000000;
    let tat_old:      u64 = 31000000000;
    let now_ns:       u64 = 1000000000;
    let clamped = core::gcra_clamp_drift(tat_old, now_ns, limit_window, floor_tat);
    assert(clamped == floor_tat);
    // When now_ns + limit_window >= floor_tat, returns now_ns + limit_window.
    let clamped_hi = core::gcra_clamp_drift(50000000000, 35000000000, limit_window, floor_tat);
    assert(clamped_hi == 36000000000);
    print("gcra_clamp_drift_floor: ok");
}

fn main() {
    test_gcra_u64_max_saturation_no_bypass();
    test_gcra_clamp_drift_preserves_floor_tat();
}

// CHECK: gcra_u64_max_saturation: ok
// CHECK-NEXT: gcra_clamp_drift_floor: ok

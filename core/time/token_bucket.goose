// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-heap millisecond token bucket rate limiter with saturating refill math.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.math;

struct TokenBucket {
    tokens:         u64 = 1000,
    burst:          u64 = 1000,
    rate_per_sec:   u64 = 33,
    last_refill_ms: u64 = 0,
}

// Refills `tb` up to `tb.burst` based on elapsed milliseconds since `last_refill_ms`.
fn token_bucket_refill(tb: TokenBucket&, now_ms: u64) {
    guard now_ms > tb.last_refill_ms && tb.rate_per_sec > 0 else { return; }
    let elapsed_ms = goose_core::sub_sat_u64(now_ms, tb.last_refill_ms);
    let prod_lo, prod_hi = goose_core::mul_wide_u64(elapsed_ms, tb.rate_per_sec);
    if prod_hi >= 1000 {
        tb.tokens = tb.burst;
        tb.last_refill_ms = now_ms;
        return;
    }
    // Exact 128-bit division by 1000 for 0 <= prod_hi < 1000:
    // 2^64 = 18446744073709551 * 1000 + 616, so quotient fits in u64 without overflow.
    let q_lo, r_lo = goose_core::div_rem_u64(prod_lo, 1000);
    let carry_num = goose_core::add_sat_u64(goose_core::mul_sat_u64(prod_hi, 616), r_lo);
    let carry_q, rem_1000 = goose_core::div_rem_u64(carry_num, 1000);
    let hi_q = goose_core::mul_sat_u64(prod_hi, 18446744073709551);
    let added = goose_core::add_sat_u64(goose_core::add_sat_u64(hi_q, q_lo), carry_q);
    if added > 0 {
        let next_tokens = goose_core::add_sat_u64(tb.tokens, added);
        if next_tokens >= tb.burst {
            tb.tokens = tb.burst;
            tb.last_refill_ms = now_ms;
        } else {
            tb.tokens = next_tokens;
            let leftover_ms, _ = goose_core::div_rem_u64(rem_1000, tb.rate_per_sec);
            let step_ms = goose_core::sub_sat_u64(elapsed_ms, leftover_ms);
            tb.last_refill_ms = min(now_ms, goose_core::add_sat_u64(tb.last_refill_ms, step_ms));
        }
    }
}

// Consumes `count` tokens from `tb` after refilling at `now_ms`. Returns false if insufficient.
//
// Example:
//   tb = TokenBucket { tokens: 5, burst: 5, rate_per_sec: 1, .. }, consume(tb, 0, 1) -> true (4 left)
fn token_bucket_consume(tb: TokenBucket&, now_ms: u64, count: u64 = 1) -> bool {
    var next = tb;
    token_bucket_refill(next, now_ms);
    guard next.tokens >= count else { return false; }
    next.tokens = goose_core::sub_sat_u64(next.tokens, count);
    tb = next;
    return true;
}

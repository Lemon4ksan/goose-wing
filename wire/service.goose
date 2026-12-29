// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Zero-Allocation Resilience Service Combinators ===
//
// Monomorphized middleware wrappers for retry budgets, rate limits, and circuit breakers.
//
// Layering:
//   LayeredService<Outer, Inner> -> outer.exchange -> inner.exchange (on Continue)
//   RetryService<Inner>          -> token-bucket retry budget + backoff
//   RateLimitService<Inner, Lim> -> limiter gate before inner exchange
//   CircuitBreakerService<Inner> -> Closed -> Open (cooldown) -> HalfOpen -> Closed
//
// Usage:
//   let retried = wire::new_retry_service(inner, 3);
//   let svc = wire::new_circuit_breaker_service(retried, 5, 5000);
namespace wing_wire;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.time.duration;
import core.time.sim;
import core.time.clock;
import core.ufcs_base;
import .pipeline;
import rfc.http;

namespace core = wing_core;
namespace rfc = wing_rfc;

// Default error code returned when a retry loop terminates without a valid attempt.
const SERVICE_ERR_EXCHANGE_ABORTED: i32 = -1;

// ---- 1. Service Call & Layer Stacking Combinators ---------------------------

// Compile-time zero-allocation middleware wrapper pairing an outer service stage with an inner service.
struct LayeredService<Outer, Inner> {
    outer: Outer,
    inner: Inner,
}

// Composes `outer` and `inner` into a monomorphized `LayeredService<Outer, Inner>` without heap allocation.
inline fn stack_service<Outer, Inner>(outer: Outer, inner: Inner) -> LayeredService<Outer, Inner> {
    return LayeredService<Outer, Inner> {
        outer: outer,
        inner: inner,
    };
}

// Executes `svc.outer.exchange(req, res)` first and forwards to `svc.inner.exchange(req, res)` on `Continue`.
fn exchange<Outer, Inner, Req, Res>(
    svc: LayeredService<Outer, Inner>&,
    req: const Req&,
    res: Res&,
) -> StageVerdict {
    let outer_verdict = svc.outer.exchange(req, res);
    guard outer_verdict == StageVerdict.Continue else { return outer_verdict; }
    return svc.inner.exchange(req, res);
}

// ---- 2. Protocol-Agnostic Retry Middleware ----------------------------------

// Token-bucket retry policy parameters bounding per-request attempts and aggregate retry amplification.
struct RetryConfig {
    max_attempts:    i32 = 3,
    budget_tokens:   i32 = 100,
    budget_max:      i32 = 100,
    token_cost:      i32 = 10,
    reward_tokens:   i32 = 1,
    base_backoff_ms: u64 = 0,
    max_backoff_ms:  u64 = 5000,
    jitter_seed:     u64 = 0,
    last_backoff_ms: u64 = 0,
}

// Monomorphized retry middleware wrapping any `<Inner>` service over `<Req, Res>`.
struct RetryService<Inner> {
    inner:                  Inner,
    config:                 RetryConfig = RetryConfig { .. },
    retries_executed:       u64         = 0,
    budget_exhausted_count: u64         = 0,
}

// Constructs a `RetryService<Inner>` configured with `max_attempts` (clamped to `>= 1`).
fn new_retry_service<Inner>(inner: Inner, max_attempts: i32 = 3) -> RetryService<Inner> {
    return RetryService<Inner> {
        inner:  inner,
        config: RetryConfig { max_attempts: max(max_attempts, 1), .. },
        ..
    };
}

// Returns true when a pipeline verdict indicates a transient failure eligible for retry.
inline fn is_transient_service_verdict(verdict: StageVerdict) -> bool {
    return match verdict {
        RetryAuth => true,
        Abort _ => true,
        _ => false,
    };
}

// Returns true when the retry token bucket holds enough tokens to fund a retry attempt.
inline fn can_afford_retry(cfg: const RetryConfig&) -> bool {
    return cfg.budget_tokens >= cfg.token_cost;
}

// Replenishes the retry token budget upon a `Continue` verdict, clamped to `budget_max`.
inline fn replenish_retry_budget(cfg: RetryConfig&) {
    let replenished = goose_core::add_sat_i64(cfg.budget_tokens, cfg.reward_tokens);
    let ceiling = max(cfg.budget_max, 0) as i64;
    cfg.budget_tokens = min(max(replenished, 0), ceiling) as i32;
}

// Deducts `token_cost` from the retry budget when capacity permits, or increments `budget_exhausted_count`.
inline fn consume_retry_budget<Inner>(svc: RetryService<Inner>&) -> bool {
    guard svc.config.can_afford_retry() else {
        svc.budget_exhausted_count = goose_core::add_sat_u64(svc.budget_exhausted_count, 1);
        return false;
    }
    let remaining = goose_core::sub_sat_i64(svc.config.budget_tokens, svc.config.token_cost);
    svc.config.budget_tokens = max(remaining, 0) as i32;
    svc.retries_executed = goose_core::add_sat_u64(svc.retries_executed, 1);
    return true;
}

// Resets retry budget, retry counters, and last recorded backoff delay back to defaults.
fn reset_retry_service<Inner>(svc: RetryService<Inner>&) {
    svc.config.budget_tokens = svc.config.budget_max;
    svc.config.last_backoff_ms = 0;
    svc.retries_executed = 0;
    svc.budget_exhausted_count = 0;
}

inline fn calc_retry_backoff_ms(cfg: const RetryConfig&, attempt: i64) -> u64 {
    guard cfg.base_backoff_ms > 0 else { return 0; }
    let shift = min(max(attempt, 0), 20) as u32;
    let raw = goose_core::mul_sat_u64(cfg.base_backoff_ms, goose_core::shl_sat_u64(1, shift));
    let ceil = max(cfg.base_backoff_ms, cfg.max_backoff_ms);
    let capped = min(raw, ceil);
    let span = max(1, capped >> 2);
    let entropy = if cfg.jitter_seed != 0 {
        goose_core::add_sat_u64(cfg.jitter_seed, (attempt + 1) as u64)
    } else {
        core::as_nanos(core::monotonic_now())
    };
    let jitter = entropy % span;
    return min(goose_core::add_sat_u64(capped, jitter), ceil);
}

// Executes `svc.inner.exchange(req, res)` in a bounded loop up to `svc.config.max_attempts`.
// Retries on `RetryAuth` or `Abort` when `req.is_retryable_request()` and the token budget allows.
fn exchange<Inner, Req, Res>(svc: RetryService<Inner>&, req: const Req&, res: Res&) -> StageVerdict {
    let max_tries = max(svc.config.max_attempts, 1) as i64;
    var last_verdict: StageVerdict = StageVerdict.Abort { err_code: SERVICE_ERR_EXCHANGE_ABORTED };
    for attempt in max_tries {
        if attempt > 0 {
            res = Res { .. };
        }
        last_verdict = svc.inner.exchange(req, res);
        if last_verdict == StageVerdict.Continue {
            replenish_retry_budget(svc.config);
            return last_verdict;
        }
        guard attempt + 1 < max_tries else { return last_verdict; }
        guard is_transient_service_verdict(last_verdict) && req.is_retryable_request() else {
            return last_verdict;
        }
        guard consume_retry_budget(svc) else { return last_verdict; }
        let delay_ms = calc_retry_backoff_ms(svc.config, attempt);
        svc.config.last_backoff_ms = delay_ms;
        if delay_ms > 0 {
            core::sleep(core::millis(delay_ms as i64));
        }
    }
    return last_verdict;
}

// ---- 3. Protocol-Agnostic Rate-Limit Middleware -----------------------------

// Monomorphized rate-limiting middleware evaluating `req.service_key()` against `<Limiter>`.
struct RateLimitService<Inner, Limiter> {
    inner:          Inner,
    limiter:        Limiter,
    now_ns:         u64 = 0,
    rejected_count: u64 = 0,
}

// Constructs a `RateLimitService<Inner, Limiter>` initialized at `now_ns`.
fn new_rate_limit_service<Inner, Limiter>(
    inner:   Inner,
    limiter: Limiter,
    now_ns:  u64 = 0,
) -> RateLimitService<Inner, Limiter> {
    return RateLimitService<Inner, Limiter> {
        inner:          inner,
        limiter:        limiter,
        now_ns:         now_ns,
        rejected_count: 0,
    };
}

// Evaluates `svc.limiter.allow_service_key(req.service_key(), svc.now_ns)` before forwarding to `svc.inner`.
fn exchange<Inner, Limiter, Req, Res>(
    svc: RateLimitService<Inner, Limiter>&,
    req: const Req&,
    res: Res&,
) -> StageVerdict {
    let key = req.service_key();
    let eff_now = if svc.now_ns > 0 { svc.now_ns } else { core::sim_now_ns() as u64 };
    if !svc.limiter.allow_service_key(key, eff_now) {
        svc.rejected_count = goose_core::add_sat_u64(svc.rejected_count, 1);
        return StageVerdict.ShortCircuit { status_code: rfc::STATUS_TOO_MANY_REQUESTS as u16 };
    }
    return svc.inner.exchange(req, res);
}

// ---- 4. Protocol-Agnostic Circuit Breaker Middleware ------------------------

// Operational state of a `CircuitBreakerService` finite state machine.
// Default state is Closed. Trips Open after failure_threshold consecutive Abort verdicts
// (or any single Abort while HalfOpen); returns to Closed on any Continue verdict.
enum BreakerState {
    // Normal operation: requests pass through to inner and failures increment consecutive_failures.
    Closed,
    // Tripped: requests before open_until_ms short-circuit with HTTP 503; after cooldown,
    // the next exchange or advance_breaker_clock moves to HalfOpen.
    Open,
    // Recovery probe: forwards to inner; Continue resets to Closed, Abort re-opens for cooldown_ms.
    HalfOpen,
}

// Monomorphized circuit breaker middleware isolating failing backends with a timed cooldown window.
struct CircuitBreakerService<Inner> {
    inner:                Inner,
    state:                BreakerState = BreakerState.Closed,
    failure_threshold:    u32          = 5,
    consecutive_failures: u32          = 0,
    open_until_ms:        u64          = 0,
    cooldown_ms:          u64          = 5000,
    now_ms:               u64          = 0,
    manual_clock:         bool         = false,
}

// Constructs a `CircuitBreakerService<Inner>` with `failure_threshold` and `cooldown_ms`.
fn new_circuit_breaker_service<Inner>(
    inner:             Inner,
    failure_threshold: u32 = 5,
    cooldown_ms:       u64 = 5000,
) -> CircuitBreakerService<Inner> {
    return CircuitBreakerService<Inner> {
        inner:             inner,
        state:             BreakerState.Closed,
        failure_threshold: max(failure_threshold, 1),
        cooldown_ms:       cooldown_ms,
        ..
    };
}

inline fn current_breaker_ms<Inner>(svc: const CircuitBreakerService<Inner>&) -> u64 {
    if svc.manual_clock {
        return svc.now_ms;
    }
    return core::as_nanos(core::monotonic_now()) / 1000000;
}

// Returns true when the circuit breaker is actively open inside its cooldown window.
inline fn is_breaker_open<Inner>(svc: const CircuitBreakerService<Inner>&) -> bool {
    let cur_ms = current_breaker_ms(svc);
    return svc.state == BreakerState.Open && cur_ms < svc.open_until_ms;
}

// Resets the circuit breaker state machine and failure counters back to `Closed`.
fn reset_breaker<Inner>(svc: CircuitBreakerService<Inner>&) {
    svc.state = BreakerState.Closed;
    svc.consecutive_failures = 0;
    svc.open_until_ms = 0;
}

// Advances the circuit breaker manual clock to `now_ms` and transitions `Open` to `HalfOpen` after cooldown.
fn advance_breaker_clock<Inner>(svc: CircuitBreakerService<Inner>&, now_ms: u64) {
    svc.manual_clock = true;
    svc.now_ms = now_ms;
    if svc.state == BreakerState.Open && svc.now_ms >= svc.open_until_ms {
        svc.state = BreakerState.HalfOpen;
    }
}

// Updates circuit breaker state and failure counters following an inner service `verdict`.
inline fn record_breaker_outcome<Inner>(svc: CircuitBreakerService<Inner>&, verdict: StageVerdict) {
    let cur_ms = current_breaker_ms(svc);
    svc.now_ms = cur_ms;
    match verdict {
        Abort _ => {
            let fails = goose_core::add_sat_u32(svc.consecutive_failures, 1);
            svc.consecutive_failures = fails;
            if fails >= svc.failure_threshold || svc.state == BreakerState.HalfOpen {
                svc.state = BreakerState.Open;
                svc.open_until_ms = goose_core::add_sat_u64(cur_ms, svc.cooldown_ms);
            }
        },
        Continue => {
            svc.consecutive_failures = 0;
            svc.state = BreakerState.Closed;
        },
        _ => {},
    };
}

// Short-circuits with 503 when `Open` before `open_until_ms`, probes in `HalfOpen`, and trips on `Abort`.
fn exchange<Inner, Req, Res>(svc: CircuitBreakerService<Inner>&, req: const Req&, res: Res&) -> StageVerdict {
    svc.now_ms = current_breaker_ms(svc);
    if svc.is_breaker_open() {
        return StageVerdict.ShortCircuit { status_code: rfc::STATUS_SERVICE_UNAVAILABLE as u16 };
    }
    if svc.state == BreakerState.Open {
        svc.state = BreakerState.HalfOpen;
    }
    let verdict = svc.inner.exchange(req, res);
    record_breaker_outcome(svc, verdict);
    return verdict;
}

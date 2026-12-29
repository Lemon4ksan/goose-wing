// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Two-tier resilience retry architecture: Tier 1 zero-delay stale socket recovery
// with one-shot stream guards and QUIC protocol fallback; Tier 2 exponential backoff
// with Full/Equal/Decorrelated Jitter, RFC 9110 Retry-After parser, and Google SRE retry budgets.
// ============================================================================
// Retry Policy, Backoff & Circuit Breaker (net/retry.goose)
// ----------------------------------------------------------------------------
//   Tier 1: stale keep-alive recovery + QUIC fallback
//   Tier 2: jittered backoff + Retry-After + HostCircuitBreaker + retry budget
//
// Usage:
//   let cfg = net::new_backoff_config(100, 10000, net::JitterStrategy.FullJitter);
//   let wait_ms = net::compute_backoff_jitter_ms(cfg, 1, prev, seed);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .internal;
import .pool_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;

// ---- Tier 1: Zero-Delay Stale Socket Recovery & QUIC Fallback -----------

const ERR_QUIC_PROTOCOL_ERROR: i32 = -356; // Chromium net error code parity

// Checks if request carries a valid non-empty Idempotency-Key header.
fn has_idempotency_key<Req>(req: const Req&) -> bool {
    return req.header("Idempotency-Key").len > 0;
}

// Verifies all 4 mandatory invariants for Tier 1 zero-delay retry (net/http parity):
// 1. Connection was reused from Keep-Alive pool (reused == true).
// 2. Failure occurred before response headers arrived (!headers_received).
// 3. Method is idempotent OR request has an Idempotency-Key.
// 4. Request has no body OR body is rewindable with GetBody (prevents one-shot stream bug).
// Defense(retry-rewindable): Blocks stale-socket replay when request.rewindable is false.
fn should_retry_tier1_stale_socket<Req>(
    reused_connection: bool,
    req:               const Req&,
    headers_received:  bool = false,
) -> bool {
    // Invariant 1: Only reused connections are retried at Tier 1; fresh dials fail fast
    guard reused_connection else { return false; }

    // Invariant 2: Failure must happen before response headers are received
    guard !headers_received else { return false; }

    // Invariant 3: Method must be idempotent OR provide Idempotency-Key
    let idempotent = rfc::is_idempotent_method(req.method[..]) || has_idempotency_key(req);
    guard idempotent else { return false; }

    // Invariant 4: Prevent form-data one-shot-stream retry bug:
    // Body must either be empty OR rewindable
    if req.body.len > 0 && (!req.rewindable || req.body_consumed) {
        return false;
    }

    return true;
}

struct Tier1Decision {
    retry_immediately:            bool = false,
    disable_alternative_services: bool = false, // Disables QUIC/Alt-Svc on retry
}

// Evaluates Tier 1 retry eligibility and QUIC/Alt-Svc fallback.
// Unlike should_retry_tier1_stale_socket (which always requires
// reused_connection == true), ERR_QUIC_PROTOCOL_ERROR before headers triggers
// an immediate retry with disable_alternative_services = true even on a fresh
// connection, provided the method/Idempotency-Key and body-rewind checks pass.
fn evaluate_tier1_retry<Req>(
    err_code:          i32,
    reused_connection: bool,
    req:               const Req&,
    headers_received:  bool = false,
) -> Tier1Decision {
    // Chromium QUIC protocol fallback: automatically retry over TCP/TLS before headers
    // strictly requiring idempotent method or idempotency key, and rewindable/unconsumed body.
    if err_code == ERR_QUIC_PROTOCOL_ERROR && !headers_received {
        let idempotent = rfc::is_idempotent_method(req.method[..]) || has_idempotency_key(req);
        let rewindable_ok = req.body.len == 0 || (req.rewindable && !req.body_consumed);
        if idempotent && rewindable_ok {
            return Tier1Decision {
                retry_immediately:            true,
                disable_alternative_services: true,
            };
        }
    }

    let retry_ok = should_retry_tier1_stale_socket(reused_connection, req, headers_received);
    return Tier1Decision {
        retry_immediately:            retry_ok,
        disable_alternative_services: false,
    };
}

// ---- Tier 2: Exponential Backoff & 3 Jitter Strategies ------------------

// Randomization algorithm for Tier 2 exponential backoff delays in
// compute_backoff_jitter_ms (AWS Architecture backoff patterns).
// Target bound for each attempt is t = min(cap_ms, base_ms * 2^min(attempt, 60)).
// Default value on BackoffConfig.strategy is FullJitter.
enum JitterStrategy {
    // Deterministic backoff returning t directly without RNG or updating
    // prev_sleep_ms.
    None,
    // Uniform sample in [0, t]. Updates prev_sleep_ms; lowest retry spike
    // under synchronized failures.
    FullJitter,
    // Half target plus uniform sample in [0, t/2], keeping a floor of t/2.
    // Updates prev_sleep_ms.
    EqualJitter,
    // Random walk: min(cap_ms, U(base_ms, prev_sleep_ms * 3)), seeding prev
    // with base_ms when prev_sleep_ms <= 0. Updates prev_sleep_ms.
    DecorrelatedJitter,
}

struct BackoffConfig {
    base_ms:  i64            = 100,
    cap_ms:   i64            = 10000,
    strategy: JitterStrategy = JitterStrategy.FullJitter,
}

fn new_backoff_config(
    base:  i64            = 100,
    cap:   i64            = 10000,
    strat: JitterStrategy = JitterStrategy.FullJitter,
) -> BackoffConfig {
    return BackoffConfig {
        base_ms:  base,
        cap_ms:   cap,
        strategy: strat,
    };
}

// Pseudo-random uniform integer in range [min_val, max_val] using WyRand and Lemire fast-range.
// Defense(retry-signed-range): Maps i64 bounds to order-preserving u64 via sign-bit XOR so
// signed-crossing ranges (min_val < 0 <= max_val) and wide spans stay inside [min_val, max_val].
inline fn uniform_random(seed: u64&, min_val: i64, max_val: i64) -> i64 {
    guard max_val > min_val else { return min_val; }
    seed += goose_core::WYP0_V42;
    let rnd = goose_core::wymum(seed ^ goose_core::WYP1_V42, seed);
    let sign_bit: u64 = 0x8000000000000000;
    let u_min = (min_val as! u64) ^ sign_bit;
    let u_max = (max_val as! u64) ^ sign_bit;
    let diff = goose_core::sub_sat_u64(u_max, u_min);
    let range = goose_core::add_sat_u64(diff, 1);
    let offset = goose_core::fast_range_biased_u64(rnd, range);
    return (goose_core::add_sat_u64(u_min, offset) ^ sign_bit) as! i64;
}

// Computes backoff duration using specified Jitter algorithm (AWS Architecture parity).
fn compute_backoff_jitter_ms(
    cfg:           const BackoffConfig&,
    attempt:       i64,
    prev_sleep_ms: i64&,
    rng_seed:      u64&,
) -> i64 {
    // Compute capped deterministic exponential target t = min(c, b * 2^a)
    let safe_attempt = min(max(0, attempt), 60);
    let safe_base = max(0, cfg.base_ms);
    let safe_cap = max(0, cfg.cap_ms);
    let exp_bound = goose_core::shl_sat_u64(safe_base as u64, safe_attempt as u32);
    let target_t = goose_core::ct_min_u64(safe_cap as u64, exp_bound) as! i64;

    return match cfg.strategy {
        None => target_t,

        // Full Jitter: U(0, min(c, b * 2^a))
        FullJitter => {
            let sleep_ms = uniform_random(rng_seed, 0, target_t);
            prev_sleep_ms = sleep_ms;
            sleep_ms
        },

        // Equal Jitter: t/2 + U(0, t/2)
        EqualJitter => {
            let half = target_t >> 1;
            let sleep_ms = goose_core::add_sat_i64(half, uniform_random(rng_seed, 0, half));
            prev_sleep_ms = sleep_ms;
            sleep_ms
        },

        // Decorrelated Jitter: min(c, U(b, prev_sleep * 3))
        DecorrelatedJitter => {
            let prev = if prev_sleep_ms > 0 { prev_sleep_ms } else { safe_base };
            let upper = goose_core::ct_min_u64(goose_core::mul_sat_u64(prev as u64, 3), 9223372036854775807) as! i64;
            let rnd_sleep = uniform_random(rng_seed, safe_base, upper);
            let sleep_ms = goose_core::ct_min_i64(rnd_sleep, safe_cap);
            prev_sleep_ms = sleep_ms;
            sleep_ms
        },
    };
}

// ---- RFC 9110 Retry-After parser & Circuit Breaker ----------------------

// Strict parser for RFC 9110 Retry-After header:
// Supports delay-seconds (1*DIGIT without signs/decimals/units) and IMF-fixdate with exact UTC round-trip check.
//
// Example:
//   header_raw = "120", now_unix_ms = 1000
//   returns: 120000, true
fn parse_retry_after_ms(
    header_raw:  const u8[:],
    now_unix_ms: i64,
) -> i64, bool {
    // RFC 9110 Section 10.2.3: Retry-After - trim OWS (SP / HTAB) and reject ASCII CTLs
    let clean = header_raw.trim_lws();
    let has_no_ctl = goose_core::swar_find_ctl(clean) == clean.len && !clean.contains_byte(0x7F);
    guard clean.len > 0 && has_no_ctl else { return 0, false; }

    let sec_ms, ok_sec = net_internal::try_parse_retry_after_seconds(clean);
    if ok_sec {
        return sec_ms, true;
    }

    return net_internal::try_parse_retry_after_http_date(clean, now_unix_ms);
}

// Local Host Circuit Breaker registry entry for excessive Retry-After windows
struct HostCircuitBreakerEntry {
    host:                  u8[..256] = [],
    blocked_until_mono_ns: i64       = 0,
    is_blocked:            bool      = false,
}

struct HostCircuitBreaker {
    hosts:              HostCircuitBreakerEntry[..16] = [],
    max_retry_after_ms: i64                           = 60000, // 60s interactive agent ceiling (or 24h for crawler)
}

fn new_host_circuit_breaker(max_wait_ms: i64 = 60000) -> HostCircuitBreaker {
    return HostCircuitBreaker {
        max_retry_after_ms: max(max_wait_ms, 0),
        ..
    };
}

// Records or trips circuit breaker when Retry-After exceeds max allowable wait.
// Defense(retry-after-no-shorten): Extends blocked_until_mono_ns monotonically via max();
// overwriting it lets a shorter Retry-After response reopen a circuit-broken host early (RFC 9110
// Section 10.2.3).
fn trip_circuit_breaker_if_exceeded(
    breaker:        HostCircuitBreaker&,
    host_str:       const u8[:],
    retry_after_ms: i64,
    now_mono_ns:    i64,
) -> bool {
    let eff_max_wait = max(breaker.max_retry_after_ms, 0);
    guard retry_after_ms > eff_max_wait else { return false; }
    guard host_str.len > 0 && host_str.len <= 256 else { return false; }

    let block_dur_u64 = goose_core::mul_sat_u64(min(retry_after_ms, 9223372036854) as u64, 1000000);
    let block_dur_ns = min(block_dur_u64, 0x7FFFFFFFFFFFFFFF) as i64;
    let unblock_at = goose_core::add_sat_i64(now_mono_ns, block_dur_ns);

    for &h in breaker.hosts {
        if h.host[..].eq_ascii_fold(host_str) {
            h.blocked_until_mono_ns = max(h.blocked_until_mono_ns, unblock_at);
            h.is_blocked = true;
            return true;
        }
    }

    var entry = HostCircuitBreakerEntry {
        blocked_until_mono_ns: unblock_at,
        is_blocked:            true,
        ..
    };
    let _ = entry.host.try_set(host_str);
    if breaker.hosts.try_push(entry) {
        return true;
    }

    guard breaker.hosts.len > 0 else { return false; }
    var reclaim_idx: i64 = 0;
    for i in breaker.hosts.len {
        guard i >= 0 && i < breaker.hosts.len &&
              reclaim_idx >= 0 && reclaim_idx < breaker.hosts.len else { break; }
        if !breaker.hosts[i].is_blocked || now_mono_ns >= breaker.hosts[i].blocked_until_mono_ns {
            reclaim_idx = i;
            break;
        }
        if breaker.hosts[i].blocked_until_mono_ns < breaker.hosts[reclaim_idx].blocked_until_mono_ns {
            reclaim_idx = i;
        }
    }
    guard reclaim_idx >= 0 && reclaim_idx < breaker.hosts.len else { return false; }
    let _ = breaker.hosts[reclaim_idx].host.try_set(host_str);
    breaker.hosts[reclaim_idx].blocked_until_mono_ns = unblock_at;
    breaker.hosts[reclaim_idx].is_blocked = true;
    return true;
}

// Checks whether requests to host are currently blocked by circuit breaker.
fn is_host_circuit_broken(
    breaker:     HostCircuitBreaker&,
    host_str:    const u8[:],
    now_mono_ns: i64,
) -> bool {
    for &h in breaker.hosts {
        guard h.host[..].eq_ascii_fold(host_str) else { continue; }
        guard h.is_blocked else { return false; }
        if now_mono_ns >= h.blocked_until_mono_ns {
            h.is_blocked = false;
            return false;
        }
        return true;
    }
    return false;
}

// ---- Adaptive Retry Budget (Google SRE) ---------------------------------

// Rate-limiting container capping retry traffic as a fixed percentage of total requests.
struct AdaptiveRetryBudget {
    window_start_mono_ns: i64 = 0,
    window_duration_ns:   i64 = 10000000000, // 10s sliding window
    total_requests:       i64 = 0,
    retried_requests:     i64 = 0,
    max_retry_ratio_pct:  i64 = 20,        // Max 20% retry ratio
    min_retries_per_sec:  i64 = 2,         // 2 retries/sec minimum floor for low-traffic clients
}

fn new_adaptive_retry_budget(
    ratio_pct:      i64 = 20,
    min_per_sec:    i64 = 2,
    window_dur_sec: i64 = 10,
) -> AdaptiveRetryBudget {
    let win_u64 = goose_core::mul_sat_u64(max(window_dur_sec, 0) as u64, 1000000000);
    let win_ns = min(win_u64, 0x7FFFFFFFFFFFFFFF) as i64;
    return AdaptiveRetryBudget {
        window_duration_ns:  win_ns,
        max_retry_ratio_pct: ratio_pct,
        min_retries_per_sec: min_per_sec,
        ..
    };
}

// Records a primary request initiation.
fn record_primary_request(budget: AdaptiveRetryBudget&, now_mono_ns: i64) {
    if goose_core::sub_sat_i64(now_mono_ns, budget.window_start_mono_ns) >= budget.window_duration_ns {
        budget.window_start_mono_ns = now_mono_ns;
        budget.total_requests = 0;
        budget.retried_requests = 0;
    }
    budget.total_requests = goose_core::add_sat_i64(budget.total_requests, 1);
}

// Checks if retry budget permits another retry attempt, recording it if approved.
fn allow_retry_budget(budget: AdaptiveRetryBudget&, now_mono_ns: i64) -> bool {
    if goose_core::sub_sat_i64(now_mono_ns, budget.window_start_mono_ns) >= budget.window_duration_ns {
        budget.window_start_mono_ns = now_mono_ns;
        budget.total_requests = 0;
        budget.retried_requests = 0;
    }

    let window_secs = (max(budget.window_duration_ns, 0) as u64) / 1000000000;
    let allowed_by_ratio_u64 = goose_core::mul_sat_u64(
        max(budget.total_requests, 0) as u64,
        max(budget.max_retry_ratio_pct, 0) as u64,
    ) / 100;
    let allowed_by_floor_u64 = goose_core::mul_sat_u64(max(budget.min_retries_per_sec, 0) as u64, window_secs);
    let total_allowed = goose_core::ct_max_u64(allowed_by_ratio_u64, allowed_by_floor_u64);

    if (max(budget.retried_requests, 0) as u64) < total_allowed {
        budget.retried_requests = goose_core::add_sat_i64(budget.retried_requests, 1);
        return true;
    }

    return false;
}

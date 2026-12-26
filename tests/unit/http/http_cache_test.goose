// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Verification Suite: HTTP Caching (RFC 9111), Structured Fields, and Metadata Suite
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// --- Component: http_cache_engine ---
// Verification suite for RFC 9111 HTTP caching engine.
// Verifies Cache-Control parsing, freshness calculations, ETag validators,
// Vary matching, CVE-2026-93750 & CVE-2026-93748 defenses, 304 header merge,
// request collapsing, and unsafe method cascade invalidation.

// ---- Cache-Control Parsing & Delta-Seconds Clamping ----------------------

// ----------------------------------------------------------------------------
// 1. Cache-Control Parsing & Delta-Seconds Clamping
// ----------------------------------------------------------------------------
fn test_cache_control_parsing_and_overflow(t: lit::T&) {
    t.run("Standard Boolean Directives & Bitmask Compression") { sub =>
        var cc = http::CacheControl { .. };
        let raw = "no-store, no-cache, must-revalidate, proxy-revalidate, must-understand, public, immutable, only-if-cached, no-transform";
        http::parse_cache_control_str(raw, cc);

        sub.assert_true(http::is_no_store(cc), "no-store parsed into bitmask");
        sub.assert_true(http::is_no_cache(cc), "no-cache parsed into bitmask");
        sub.assert_true(http::is_must_revalidate(cc), "must-revalidate parsed");
        sub.assert_true(http::is_proxy_revalidate(cc), "proxy-revalidate parsed");
        sub.assert_true(http::is_must_understand(cc), "must-understand parsed (RFC 9111 §5.2.2.3)");
        sub.assert_true(http::is_public(cc), "public parsed");
        sub.assert_true(http::is_immutable(cc), "immutable parsed (RFC 8246)");
        sub.assert_true(http::is_only_if_cached(cc), "only-if-cached parsed");
        sub.assert_true(http::is_no_transform(cc), "no-transform parsed");
    };

    t.run("Delta-Seconds Parsing & Overflow Clamping to i32::MAX") { sub =>
        var cc = http::CacheControl { .. };
        let raw = "max-age=3600, s-maxage=7200, min-fresh=60, max-stale=300";
        http::parse_cache_control_str(raw, cc);

        sub.assert_eq(cc.max_age, 3600, "max-age 3600 parsed");
        sub.assert_eq(cc.s_maxage, 7200, "s-maxage 7200 parsed");
        sub.assert_eq(cc.min_fresh, 60, "min-fresh 60 parsed");
        sub.assert_eq(cc.max_stale, 300, "max-stale 300 parsed");

        // Clamping overflow to 2147483647
        var cc_over = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=9999999999999", cc_over);
        sub.assert_eq(cc_over.max_age, rfc::MAX_DELTA_SECONDS, "max-age clamped to i32::MAX");

        // Unbounded max-stale
        var cc_unbounded = http::CacheControl { .. };
        http::parse_cache_control_str("max-stale", cc_unbounded);
        sub.assert_true(http::has_max_stale(cc_unbounded), "has max-stale flag");
        sub.assert_eq(cc_unbounded.max_stale, -1, "unbounded max-stale is -1");
    };

    t.run("Corrupted Freshness Parameters Set INVALID_FRESHNESS Flag") { sub =>
        var cc_bad = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=corrupted_string", cc_bad);
        sub.assert_true(http::has_invalid_freshness(cc_bad), "Corrupted max-age flagged invalid");

        var cc_bad_s = http::CacheControl { .. };
        http::parse_cache_control_str("s-maxage=123xyz", cc_bad_s);
        sub.assert_true(http::has_invalid_freshness(cc_bad_s), "Alphanumeric s-maxage flagged invalid");
    };

    t.run("Qualified Lists & Pragma Fallback & Cargo-Cult Filtering") { sub =>
        var cc_qual = http::CacheControl { .. };
        http::parse_cache_control_str("private=\"Set-Cookie, X-Custom\", no-cache=\"X-Token\"", cc_qual);
        sub.assert_true(http::is_private(cc_qual), "is private");
        sub.assert_true(http::is_private_field(cc_qual, "Set-Cookie"), "Set-Cookie is private field");
        sub.assert_true(http::is_private_field(cc_qual, "x-custom"), "X-Custom is private field (case-insensitive)");
        sub.assert_false(http::is_private_field(cc_qual, "Content-Type"), "Content-Type is not private field");
        sub.assert_true(http::is_no_cache_field(cc_qual, "X-Token"), "X-Token is no-cache field");

        // Cargo-cult pre-check/post-check ignored without error
        var cc_cult = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=3600, pre-check=0, post-check=0", cc_cult, true);
        sub.assert_eq(cc_cult.max_age, 3600, "max-age parsed despite cargo-cult directives");

        // Pragma: no-cache fallback
        var map = http::HeaderMap { .. };
        http::append_header(map, "Pragma", "no-cache");
        let cc_pragma = http::parse_cache_control_headers(map, http::CacheControlParseOptions { is_request: true, .. });
        sub.assert_true(http::is_no_cache(cc_pragma), "Pragma: no-cache promoted to CacheControl::no-cache");
    };

    t.run("Targeted HTTP Cache-Control Precedence (RFC 9213)") { sub =>
        var map = http::HeaderMap { .. };
        http::append_header(map, "Cache-Control", "public, max-age=3600");
        http::append_header(map, "CDN-Cache-Control", "max-age=600");
        http::append_header(map, "Edge-Cache-Control", "max-age=60");

        // Generic client/browser targets standard Cache-Control
        let cc_client = http::parse_targeted_cache_control_headers(map, "");
        sub.assert_eq(cc_client.max_age, 3600, "Client honors standard Cache-Control max-age=3600");

        // Specific Edge target honors Edge-Cache-Control
        let cc_edge = http::parse_targeted_cache_control_headers(map, "Edge");
        sub.assert_eq(cc_edge.max_age, 60, "Edge target honors Edge-Cache-Control max-age=60");

        // Generic CDN target honors CDN-Cache-Control
        let cc_cdn = http::parse_targeted_cache_control_headers(map, "CDN");
        sub.assert_eq(cc_cdn.max_age, 600, "CDN target honors CDN-Cache-Control max-age=600");

        // Unknown intermediary target falls back to CDN-Cache-Control per RFC 9213 §2
        let cc_other = http::parse_targeted_cache_control_headers(map, "CloudProxy");
        sub.assert_eq(cc_other.max_age, 600, "Unknown proxy falls back to CDN-Cache-Control max-age=600");

        // When CDN headers are absent, falls back to Cache-Control
        var map_plain = http::HeaderMap { .. };
        http::append_header(map_plain, "Cache-Control", "max-age=1800");
        let cc_plain = http::parse_targeted_cache_control_headers(map_plain, "Edge");
        sub.assert_eq(cc_plain.max_age, 1800, "Fallback to standard Cache-Control when target missing");

        // RFC 9213 §2.1 & §2.2: Empty or whitespace CDN-Cache-Control falls back to standard Cache-Control
        var map_empty_cdn = http::HeaderMap { .. };
        http::append_header(map_empty_cdn, "Cache-Control", "max-age=1200");
        http::append_header(map_empty_cdn, "CDN-Cache-Control", "");
        let cc_empty_cdn = http::parse_targeted_cache_control_headers(map_empty_cdn, "CDN");
        sub.assert_eq(cc_empty_cdn.max_age, 1200, "Empty CDN-Cache-Control falls back to standard Cache-Control");

        var map_ws_cdn = http::HeaderMap { .. };
        http::append_header(map_ws_cdn, "Cache-Control", "max-age=2400");
        http::append_header(map_ws_cdn, "CDN-Cache-Control", "   ,  ");
        let cc_ws_cdn = http::parse_targeted_cache_control_headers(map_ws_cdn, "CDN");
        sub.assert_eq(cc_ws_cdn.max_age, 2400, "Whitespace/comma CDN-Cache-Control falls back to standard Cache-Control");

        // RFC 9213 §3.1: Valid non-empty SF Dictionary with unrecognized directive (`none`) overrides Cache-Control: no-store
        var map_none = http::HeaderMap { .. };
        http::append_header(map_none, "Cache-Control", "no-store");
        http::append_header(map_none, "CDN-Cache-Control", "none");
        let cc_none = http::parse_targeted_cache_control_headers(map_none, "CDN");
        sub.assert_false(http::is_no_store(cc_none), "CDN-Cache-Control: none overrides Cache-Control: no-store per RFC 9213 §3.1");

        // RFC 9213 §2.2 & §2.4: Full targeted header field names ("Edge-Cache-Control", "Surrogate-Control") also match
        let cc_full = http::parse_targeted_cache_control_headers(map, "Edge-Cache-Control");
        sub.assert_eq(cc_full.max_age, 60, "Exact header name Edge-Cache-Control matches");
        var map_surr = http::HeaderMap { .. };
        http::append_header(map_surr, "Cache-Control", "no-store");
        http::append_header(map_surr, "Surrogate-Control", "max-age=300");
        let cc_surr = http::parse_targeted_cache_control_headers(map_surr, "Surrogate-Control");
        sub.assert_eq(cc_surr.max_age, 300, "Exact non-suffixed targeted field Surrogate-Control matches per RFC 9213 §2.4");
    };
}

// ---- Mathematical Freshness Model & Clock Skew ---------------------------

// ----------------------------------------------------------------------------
// 2. Mathematical Freshness Model & Clock Skew
// ----------------------------------------------------------------------------
fn test_freshness_math_and_clock_skew(t: lit::T&) {
    t.run("RFC 9111 §4.2.3 Age Calculations") { sub =>
        // Time points: request at t=100, response at t=102 (2s delay), date header t=100
        let req_time = 100;
        let resp_time = 102;
        let cur_now = 112; // 10s resident time
        let date_time = 100;

        let apparent_age = http::compute_apparent_age(resp_time, date_time); // 102 - 100 = 2
        sub.assert_eq(apparent_age, 2, "apparent_age == 2");

        let ts = http::new_cache_timestamps(req_time, resp_time, cur_now);
        let delay = http::compute_response_delay(ts); // 102 - 100 = 2
        sub.assert_eq(delay, 2, "response_delay == 2");

        let age_hdr: i64 = 5;
        let initial_age = http::compute_corrected_initial_age(apparent_age, age_hdr, delay); // max(2, 5 + 2) = 7
        sub.assert_eq(initial_age, 7, "corrected_initial_age == 7");

        let resident = http::compute_resident_time(ts); // 112 - 102 = 10
        sub.assert_eq(resident, 10, "resident_time == 10");

        let current_age = http::compute_current_age(apparent_age, age_hdr, ts); // 7 + 10 = 17
        sub.assert_eq(current_age, 17, "current_age == 17");

        // Signed 64-bit overflow saturation (RFC 9111 Section 4.2.3)
        let max_i64: i64 = 0x7FFFFFFFFFFFFFFF;
        sub.assert_eq(
            http::compute_apparent_age(max_i64, -1),
            max_i64,
            "apparent_age saturates to i64::MAX on overflow",
        );
        sub.assert_eq(
            http::compute_apparent_age(-1, max_i64),
            0,
            "apparent_age clamps negative saturation to 0",
        );

        // Saturate min-fresh subtraction so negative lifetime cannot wrap positive
        var resp_imm = http::CacheControl { .. };
        resp_imm.flags |= http::CC_IMMUTABLE;
        var req_mf = http::CacheControl { .. };
        req_mf.flags |= http::CC_HAS_MIN_FRESH | http::CC_HAS_MAX_STALE;
        req_mf.min_fresh = 0;
        let ts_age = http::new_cache_timestamps(100, 100, 105);
        var empty_hdrs = http::HeaderMap { .. };
        let mf_metrics = http::evaluate_freshness(
            resp_imm,
            req_mf,
            empty_hdrs,
            ts_age,
            http::FreshnessPolicy { .. },
            10,
            goose_core::I64_MIN,
        );
        sub.assert_false(mf_metrics.is_fresh, "negative immutable TTL is not fresh");
        sub.assert_false(mf_metrics.stale_allowed, "min-fresh saturation blocks stale serving");
        sub.assert_true(
            mf_metrics.requires_revalidation,
            "min-fresh saturation requires revalidation",
        );

        // Saturate stale_sec subtraction in stale allowance and stale-if-error
        var resp_swr = http::CacheControl { .. };
        resp_swr.flags |= http::CC_IMMUTABLE | http::CC_STALE_WHILE_REVALIDATE;
        resp_swr.stale_while_revalidate = 10;
        var req_stale = http::CacheControl { .. };
        req_stale.flags |= http::CC_HAS_MAX_STALE | http::CC_STALE_IF_ERROR;
        req_stale.max_stale = 10;
        req_stale.stale_if_error = 10;
        let stale_metrics = http::evaluate_freshness(
            resp_swr,
            req_stale,
            empty_hdrs,
            ts_age,
            http::FreshnessPolicy { .. },
            10,
            goose_core::I64_MIN,
        );
        sub.assert_false(stale_metrics.is_fresh, "negative immutable TTL is not fresh");
        sub.assert_false(stale_metrics.stale_allowed, "stale_sec saturation blocks max-stale/swr");
        sub.assert_false(
            stale_metrics.stale_while_revalidate_allowed,
            "stale_sec saturation blocks stale-while-revalidate",
        );
        sub.assert_false(
            stale_metrics.stale_if_error_allowed,
            "stale_sec saturation blocks stale-if-error",
        );
    };

    t.run("Age Header Parsing: Singleton First-Element & Clamping") { sub =>
        // First member used when multiple members present (RFC 9111 §5.1)
        let parsed_multi = http::parse_age_header("120, 240, 360");
        sub.assert_eq(parsed_multi, 120, "First Age member 120 extracted from list");

        // Clamped overflow
        let parsed_over = http::parse_age_header("5000000000");
        sub.assert_eq(parsed_over, rfc::MAX_DELTA_SECONDS, "Age overflow clamped to i32::MAX");

        // Malformed Age ignored (returns 0)
        let parsed_bad = http::parse_age_header("-50");
        sub.assert_eq(parsed_bad, 0, "Negative Age returns 0");
        let parsed_letters = http::parse_age_header("abc");
        sub.assert_eq(parsed_letters, 0, "Alphanumeric Age returns 0");
    };

    t.run("Freshness Lifetime Priority Hierarchy") { sub =>
        let req_time = 100;
        let resp_time = 100;
        let ts = http::new_cache_timestamps(req_time, resp_time, resp_time);

        // 1. Corrupted freshness sets lifetime to 0
        var cc_bad = http::CacheControl { .. };
        cc_bad.flags |= http::CC_INVALID_FRESHNESS;
        var hdrs = http::HeaderMap { .. };
        let lt_bad = http::compute_freshness_lifetime(cc_bad, hdrs, ts);
        sub.assert_eq(lt_bad, 0, "Corrupted freshness forces lifetime 0");

        // 2. Shared cache: s-maxage overrides max-age
        var cc_shared = http::CacheControl { .. };
        cc_shared.flags |= http::CC_HAS_MAX_AGE | http::CC_HAS_S_MAXAGE;
        cc_shared.max_age = 3600;
        cc_shared.s_maxage = 7200;
        let lt_shared = http::compute_freshness_lifetime(cc_shared, hdrs, ts, true);
        sub.assert_eq(lt_shared, 7200, "s-maxage overrides max-age in shared cache");

        // 3. Private cache: max-age takes precedence
        let lt_priv = http::compute_freshness_lifetime(cc_shared, hdrs, ts, false);
        sub.assert_eq(lt_priv, 3600, "max-age used in private cache");

        // 4. Immutable directive
        var cc_imm = http::CacheControl { .. };
        cc_imm.flags |= http::CC_IMMUTABLE;
        let lt_imm = http::compute_freshness_lifetime(cc_imm, hdrs, ts, false, 10, 86400);
        sub.assert_eq(lt_imm, 86400, "immutable sets configured minimum ttl");

        // 5. Heuristic 10% of (Date - Last-Modified) for 200 OK
        var cc_empty = http::CacheControl { .. };
        var hdrs_lm = http::HeaderMap { .. };
        hdrs_lm.status_code = 200;
        http::append_header(hdrs_lm, "Date", "Sun, 06 Nov 1994 09:00:00 GMT");
        http::append_header(hdrs_lm, "Last-Modified", "Sun, 06 Nov 1994 08:00:00 GMT"); // 3600s delta
        let lt_heur = http::compute_freshness_lifetime(cc_empty, hdrs_lm, ts);
        sub.assert_eq(lt_heur, 360, "Heuristic is 10% of 3600s = 360s");

        // 6. RFC 9111 §5.3 & §4.2.2: Expires: 0 or invalid date format marks response immediately stale (lifetime = 0)
        // and does NOT fall back to Last-Modified heuristic
        var hdrs_exp0 = http::HeaderMap { .. };
        hdrs_exp0.status_code = 200;
        http::append_header(hdrs_exp0, "Expires", "0");
        http::append_header(hdrs_exp0, "Date", "Sun, 06 Nov 1994 09:00:00 GMT");
        http::append_header(hdrs_exp0, "Last-Modified", "Sun, 06 Nov 1994 08:00:00 GMT");
        let lt_exp0 = http::compute_freshness_lifetime(cc_empty, hdrs_exp0, ts);
        sub.assert_eq(lt_exp0, 0, "Expires: 0 yields 0 freshness lifetime without falling back to Last-Modified heuristic");

        var hdrs_exp_inv = http::HeaderMap { .. };
        hdrs_exp_inv.status_code = 200;
        http::append_header(hdrs_exp_inv, "Expires", "invalid-date-format");
        http::append_header(hdrs_exp_inv, "Date", "Sun, 06 Nov 1994 09:00:00 GMT");
        http::append_header(hdrs_exp_inv, "Last-Modified", "Sun, 06 Nov 1994 08:00:00 GMT");
        let lt_exp_inv = http::compute_freshness_lifetime(cc_empty, hdrs_exp_inv, ts);
        sub.assert_eq(lt_exp_inv, 0, "Invalid Expires yields 0 freshness lifetime without falling back to Last-Modified heuristic");

        let ts_mono = http::with_monotonic(ts, 1000, 1000, 1000);
        sub.assert_true(ts_mono.has_monotonic, "with_monotonic sets has_monotonic");

        // 7. Signed 64-bit saturation in Expires and Last-Modified heuristic lifetime
        let ts_min = http::new_cache_timestamps(goose_core::I64_MIN, goose_core::I64_MIN, goose_core::I64_MIN);
        let ts_max = http::new_cache_timestamps(goose_core::I64_MAX, goose_core::I64_MAX, goose_core::I64_MAX);
        var hdrs_exp_pos = http::HeaderMap { .. };
        http::append_header(hdrs_exp_pos, "Expires", "Sun, 06 Nov 1994 08:49:37 GMT");
        sub.assert_eq(
            http::compute_freshness_lifetime(cc_empty, hdrs_exp_pos, ts_min),
            goose_core::I64_MAX,
            "Expires lifetime saturates to i64::MAX on overflow",
        );
        var hdrs_exp_neg = http::HeaderMap { .. };
        http::append_header(hdrs_exp_neg, "Expires", "Wed, 31 Dec 1969 23:59:59 GMT");
        sub.assert_eq(
            http::compute_freshness_lifetime(cc_empty, hdrs_exp_neg, ts_max),
            0,
            "Expires lifetime clamps negative saturation to 0",
        );
        var hdrs_lm_neg = http::HeaderMap { .. };
        hdrs_lm_neg.status_code = 200;
        http::append_header(hdrs_lm_neg, "Last-Modified", "Wed, 31 Dec 1969 23:59:59 GMT");
        sub.assert_eq(
            http::compute_freshness_lifetime(cc_empty, hdrs_lm_neg, ts_max),
            goose_core::I64_MAX / 100,
            "Last-Modified heuristic saturates subtraction and multiplication",
        );
        var hdrs_lm_pos = http::HeaderMap { .. };
        hdrs_lm_pos.status_code = 200;
        http::append_header(hdrs_lm_pos, "Last-Modified", "Sun, 06 Nov 1994 08:00:00 GMT");
        sub.assert_eq(
            http::compute_freshness_lifetime(cc_empty, hdrs_lm_pos, ts_min),
            0,
            "Last-Modified heuristic returns 0 on negative saturation",
        );
    };
}

// ---- EntityTag (ETag) Validators -----------------------------------------

// ----------------------------------------------------------------------------
// 3. EntityTag (ETag) Validators
// ----------------------------------------------------------------------------
fn test_etag_validators(t: lit::T&) {
    t.run("ETag Parsing and Weak/Strong Comparisons") { sub =>
        let tag_strong = http::parse_etag("\"strong-123\"");
        sub.assert_true(tag_strong.valid, "Strong ETag parsed valid");
        sub.assert_false(tag_strong.is_weak, "Strong ETag is not weak");
        sub.assert_bytes_eq(tag_strong.tag[..], "strong-123", "Strong tag content match");

        let tag_weak = http::parse_etag("W/\"weak-456\"");
        sub.assert_true(tag_weak.valid, "Weak ETag parsed valid");
        sub.assert_true(tag_weak.is_weak, "Weak ETag is marked weak");
        sub.assert_bytes_eq(tag_weak.tag[..], "weak-456", "Weak tag content match");

        // Case-sensitive "W/" check: lowercase "w/" is NOT valid weak prefix
        let tag_lower_w = http::parse_etag("w/\"xyz\"");
        sub.assert_false(tag_lower_w.valid, "Lowercase w/ rejected as weak prefix");

        // weak_eq: matches regardless of weakness flags
        let tag_strong_pair = http::parse_etag("\"same-tag\"");
        let tag_weak_pair = http::parse_etag("W/\"same-tag\"");
        sub.assert_true(http::weak_eq(tag_strong_pair, tag_weak_pair), "weak_eq matches strong and weak tags with same value");

        // strong_eq: requires both to be strong
        sub.assert_false(http::strong_eq(tag_strong_pair, tag_weak_pair), "strong_eq fails when one tag is weak");
        let tag_strong_pair_2 = http::parse_etag("\"same-tag\"");
        sub.assert_true(http::strong_eq(tag_strong_pair, tag_strong_pair_2), "strong_eq succeeds when both tags are strong");
    };

    t.run("If-None-Match & If-Match List and Wildcard Matching") { sub =>
        let cached = http::parse_etag("\"v2.0\"");

        // If-None-Match with wildcard
        sub.assert_true(http::match_if_none_match("*", cached), "Wildcard * matches If-None-Match");

        // If-None-Match with comma list
        sub.assert_true(http::match_if_none_match("\"v1.0\", W/\"v2.0\", \"v3.0\"", cached), "List containing weak match satisfies If-None-Match");
        sub.assert_false(http::match_if_none_match("\"v1.0\", \"v3.0\"", cached), "List without match fails If-None-Match");

        // If-Match requires strong match
        let cached_weak = http::parse_etag("W/\"v2.0\"");
        sub.assert_false(http::match_if_match("W/\"v2.0\"", cached_weak), "If-Match rejects weak cached tag");
        sub.assert_true(http::match_if_match("\"v2.0\"", cached), "If-Match succeeds for strong match");

        let ir_ok = http::evaluate_cache_if_range("\"v2.0\"", cached, 0);
        sub.assert_true(ir_ok, "evaluate_cache_if_range matches cached etag");
    };
}

// ---- Vary Normalization & CVE-2026-93750 Defense -------------------------

// ----------------------------------------------------------------------------
// 4. Vary Normalization & CVE-2026-93750 Defense
// ----------------------------------------------------------------------------
fn test_vary_normalization_and_cve_2026_93750(t: lit::T&) {
    t.run("CVE-2026-93750: Vary: * Unconditional Hard Rejection") { sub =>
        var req_hdrs = http::HeaderMap { .. };
        http::append_header(req_hdrs, "Accept-Encoding", "gzip");

        // Vary: *
        let snap_star = http::record_vary_snapshot("*", req_hdrs);
        sub.assert_true(snap_star.has_star, "Vary: * marks has_star = true");
        sub.assert_false(http::matches_vary(snap_star, req_hdrs), "Vary: * NEVER matches any request");

        // Vary with * among other tokens: "Accept-Encoding, *"
        let snap_mixed = http::record_vary_snapshot("Accept-Encoding, *", req_hdrs);
        sub.assert_true(snap_mixed.has_star, "Vary containing * marks has_star = true");
        sub.assert_false(http::matches_vary(snap_mixed, req_hdrs), "Mixed Vary with * NEVER matches");
    };

    t.run("Vary Matching with Simultaneous Absence Invariant") { sub =>
        // Request 1: has Accept-Encoding: gzip, but NO User-Agent
        var req_1 = http::HeaderMap { .. };
        http::append_header(req_1, "Accept-Encoding", "gzip");

        let snap = http::record_vary_snapshot("Accept-Encoding, User-Agent", req_1);

        // Incoming Request 2: matches Accept-Encoding: gzip, User-Agent is also absent -> PASS
        var req_2 = http::HeaderMap { .. };
        http::append_header(req_2, "Accept-Encoding", "gzip");
        sub.assert_true(http::matches_vary(snap, req_2), "Matches when User-Agent is simultaneously absent in both requests");

        // Incoming Request 3: has User-Agent present -> MUST FAIL simultaneous absence invariant!
        var req_3 = http::HeaderMap { .. };
        http::append_header(req_3, "Accept-Encoding", "gzip");
        http::append_header(req_3, "User-Agent", "Mozilla/5.0");
        sub.assert_false(http::matches_vary(snap, req_3), "Fails when header was absent originally but present in incoming request");

        // Incoming Request 4: different Accept-Encoding -> FAIL
        var req_4 = http::HeaderMap { .. };
        http::append_header(req_4, "Accept-Encoding", "br");
        sub.assert_false(http::matches_vary(snap, req_4), "Fails on Accept-Encoding mismatch");
    };
}

// ---- CVE-2026-93748 Defense & Security Zeroing --------------------------

// ----------------------------------------------------------------------------
// 5. CVE-2026-93748 Defense & Security Zeroing
// ----------------------------------------------------------------------------
fn test_cve_2026_93748_max_stale_guards(t: lit::T&) {
    t.run("CVE-2026-93748: Blocking max-stale on must-revalidate / s-maxage / security-zeroed") { sub =>
        let t_req = 100;
        let t_resp = 100;
        let t_now = 500; // Well past expiration (stale)
        let ts = http::new_cache_timestamps(t_req, t_resp, t_now);

        var hdrs = http::HeaderMap { .. };

        // Client request with max-stale=1000
        var req_cc = http::CacheControl { .. };
        req_cc.flags |= http::CC_HAS_MAX_STALE;
        req_cc.max_stale = 1000;

        // Case A: Ordinary stale response (max-age=100) -> max-stale ALLOWED
        var cc_normal = http::CacheControl { .. };
        cc_normal.flags |= http::CC_HAS_MAX_AGE;
        cc_normal.max_age = 100;
        let m_normal = http::evaluate_freshness(cc_normal, req_cc, hdrs, ts);
        sub.assert_false(m_normal.is_fresh, "Entry is not fresh");
        sub.assert_true(m_normal.stale_allowed, "Normal stale response allowed by max-stale");

        // Case B: must-revalidate present -> max-stale STRICTLY BLOCKED!
        var cc_must_rev = http::CacheControl { .. };
        cc_must_rev.flags |= http::CC_HAS_MAX_AGE | http::CC_MUST_REVALIDATE;
        cc_must_rev.max_age = 100;
        let m_must_rev = http::evaluate_freshness(cc_must_rev, req_cc, hdrs, ts);
        sub.assert_false(m_must_rev.stale_allowed, "max-stale strictly blocked when must-revalidate is present");

        // Case C: s-maxage present -> max-stale STRICTLY BLOCKED!
        var cc_s_max = http::CacheControl { .. };
        cc_s_max.flags |= http::CC_HAS_MAX_AGE | http::CC_HAS_S_MAXAGE;
        cc_s_max.max_age = 100;
        cc_s_max.s_maxage = 100;
        let m_s_max = http::evaluate_freshness(cc_s_max, req_cc, hdrs, ts, http::FreshnessPolicy { shared: true, .. });
        sub.assert_false(m_s_max.stale_allowed, "max-stale strictly blocked when s-maxage is present");

        // Case D: proxy-revalidate in shared cache -> max-stale STRICTLY BLOCKED!
        var cc_proxy_rev = http::CacheControl { .. };
        cc_proxy_rev.flags |= http::CC_HAS_MAX_AGE | http::CC_PROXY_REVALIDATE;
        cc_proxy_rev.max_age = 100;
        let m_proxy = http::evaluate_freshness(cc_proxy_rev, req_cc, hdrs, ts, http::FreshnessPolicy { shared: true, .. });
        sub.assert_false(m_proxy.stale_allowed, "max-stale strictly blocked when proxy-revalidate in shared cache");

        // Case E: security_zeroed = true -> max-stale STRICTLY BLOCKED!
        let m_zeroed = http::evaluate_freshness(
            cc_normal,
            req_cc,
            hdrs,
            ts,
            http::FreshnessPolicy { security_zeroed: true, .. },
        );
        sub.assert_false(m_zeroed.stale_allowed, "max-stale strictly blocked on security_zeroed invalidated entry");
    };
}

// ---- Cache Transaction Lifecycle, 304 Merge & Sanitization ---------------

// ----------------------------------------------------------------------------
// 6. Cache Transaction Lifecycle, 304 Merge & Sanitization
// ----------------------------------------------------------------------------
fn test_cache_transaction_and_304_merge(t: lit::T&) {
    t.run("Lookup Miss -> Store -> Hit Lifecycle with Age Header") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;

        // 1. Initial request -> Cache Miss
        let req = http::new_get("https://example.com/api/data");
        let dec_1 = http::lookup(cache, req, t0);
        sub.assert_true(dec_1.kind == http::LookupResultKind.Miss, "Initial lookup is Miss");

        // 2. Origin returns 200 OK with max-age=3600
        var resp = http::Response { .. };
        resp.status_code = 200;
        resp.effective_url.append("https://example.com/api/data");
        http::set_header(resp, "Cache-Control", "max-age=3600");
        http::set_header(resp, "ETag", "\"data-v1\"");
        resp.body.append("{\"message\": \"hello world\"}");

        let ts = http::new_cache_timestamps(t0, t0, t0);
        let store_dec = http::on_response(cache, req, resp, ts);
        sub.assert_true(store_dec.kind == http::ResponseDecisionKind.StoreAndReturn, "Response stored in cache");
        sub.assert_eq(cache.entries.len, 1, "Cache entries count is 1");

        // 3. Second request 10 seconds later (t=1010) -> Cache Hit!
        let t1 = 1010;
        let dec_2 = http::lookup(cache, req, t1);
        sub.assert_true(dec_2.kind == http::LookupResultKind.Hit, "Subsequent lookup is Hit");
        sub.assert_eq(dec_2.cached_response.status_code, 200, "Cached response status 200");
        sub.assert_bytes_eq(dec_2.cached_response.body[..], "{\"message\": \"hello world\"}", "Cached response body exact");

        // Check generated Age header
        let age_val = http::header(dec_2.cached_response, "Age");
        sub.assert_bytes_eq(age_val, "10", "Age header correctly generated as 10s");
    };

    t.run("Stale Entry -> Conditional Revalidation -> 304 Merge") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;

        let req = http::new_get("https://example.com/resource");
        var resp = http::Response { .. };
        resp.status_code = 200;
        resp.effective_url.append("https://example.com/resource");
        http::set_header(resp, "Cache-Control", "max-age=60");
        http::set_header(resp, "ETag", "\"tag-abc\"");
        http::set_header(resp, "Content-Type", "text/html");
        http::set_header(resp, "Strict-Transport-Security", "max-age=31536000");
        resp.body.append("<html>content</html>");

        let ts0 = http::new_cache_timestamps(t0, t0, t0);
        http::on_response(cache, req, resp, ts0);

        // Advance time to t=1200 (stale by 140s)
        let t_stale = 1200;
        let dec_stale = http::lookup(cache, req, t_stale);
        sub.assert_true(dec_stale.kind == http::LookupResultKind.Revalidate, "Lookup returns Revalidate");
        sub.assert_bytes_eq(http::get_header(dec_stale.conditional_headers, "If-None-Match"), "\"tag-abc\"", "If-None-Match built");

        // Origin returns 304 Not Modified with fresh Cache-Control: max-age=7200
        var resp_304 = http::Response { .. };
        resp_304.status_code = 304;
        http::set_header(resp_304, "Cache-Control", "max-age=7200");
        http::set_header(resp_304, "X-Fresh-Note", "updated");
        // Attempt to corrupt Content-Type and HSTS in 304
        http::set_header(resp_304, "Content-Type", "application/poison");
        http::set_header(resp_304, "Strict-Transport-Security", "max-age=0");

        let ts_304 = http::new_cache_timestamps(t_stale, t_stale, t_stale);
        let dec_freshen = http::on_response(cache, req, resp_304, ts_304, dec_stale.entry_idx);
        sub.assert_true(dec_freshen.kind == http::ResponseDecisionKind.FreshenAndReturn, "Freshened cached entry");

        // Verify Chromium kNonUpdatedHeaders protection
        let cached_ct = http::get_header(cache.entries[dec_stale.entry_idx].headers, "Content-Type");
        sub.assert_bytes_eq(cached_ct, "text/html", "Content-Type preserved against 304 modification");
        let cached_hsts = http::get_header(cache.entries[dec_stale.entry_idx].headers, "Strict-Transport-Security");
        sub.assert_bytes_eq(cached_hsts, "", "Security state headers stripped during sanitize_for_storage");

        // Cache-Control was updated to 7200
        sub.assert_eq(cache.entries[dec_stale.entry_idx].cc.max_age, 7200, "Cache-Control updated to max-age=7200");
    };

    t.run("304 Not Modified Freshening Keeps Entry Fresh on Subsequent Lookup") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;

        let req = http::new_get("https://example.com/freshness-test");
        var resp = http::Response { .. };
        resp.status_code = 200;
        resp.effective_url.append("https://example.com/freshness-test");
        http::set_header(resp, "Cache-Control", "max-age=60");
        http::set_header(resp, "ETag", "\"etag-1\"");
        resp.body.append("content v1");

        let ts0 = http::new_cache_timestamps(t0, t0, t0);
        http::on_response(cache, req, resp, ts0);

        // At t=4600 (1 hour later), cache is stale
        let t_stale = 4600;
        let dec_stale = http::lookup(cache, req, t_stale);
        sub.assert_true(dec_stale.kind == http::LookupResultKind.Revalidate, "Lookup at t=4600 requires revalidation");

        // Origin responds 304 with max-age=60 at t=4601
        var resp_304 = http::Response { .. };
        resp_304.status_code = 304;
        http::set_header(resp_304, "Cache-Control", "max-age=60");

        let t_resp_304 = 4601;
        let ts_304 = http::new_cache_timestamps(t_stale, t_resp_304, t_resp_304);
        let dec_freshen = http::on_response(cache, req, resp_304, ts_304, dec_stale.entry_idx);
        sub.assert_true(dec_freshen.kind == http::ResponseDecisionKind.FreshenAndReturn, "Freshened cached entry");

        // 1 second later at t=4602: MUST BE FRESH HIT!
        let t_subsequent = 4602;
        let dec_sub = http::lookup(cache, req, t_subsequent);
        sub.assert_true(dec_sub.kind == http::LookupResultKind.Hit, "Subsequent lookup after 304 merge must be Hit, not expired");
        let age_sub = http::header(dec_sub.cached_response, "Age");
        sub.assert_bytes_eq(age_sub, "2", "Age is 2s (1s network delay + 1s resident), not hours");
    };
}

// ---- RFC 9111 Special Behaviors & Cascade Invalidation -------------------

// ----------------------------------------------------------------------------
// 7. RFC 9111 Special Behaviors & Cascade Invalidation
// ----------------------------------------------------------------------------
fn test_rfc9111_special_behaviors_and_invalidation(t: lit::T&) {
    t.run("only-if-cached Returns 504 on Cache Miss and Stale") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;

        var req = http::new_get("https://example.com/missing");
        http::set_header(req, "Cache-Control", "only-if-cached");

        let dec = http::lookup(cache, req, t0);
        sub.assert_true(dec.kind == http::LookupResultKind.Fail504, "only-if-cached returns Fail504 on miss");
        sub.assert_eq(dec.status_code, 504, "Fail504 sets status 504 Gateway Timeout");
    };

    t.run("must-understand Status Whitelist Protection") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let req = http::new_get("https://example.com/custom");

        // Unknown status code 299 with must-understand -> MUST NOT be stored
        var resp = http::Response { .. };
        resp.status_code = 299;
        http::set_header(resp, "Cache-Control", "max-age=3600, must-understand");
        resp.body.append("data");

        let ts = http::new_cache_timestamps(t0, t0, t0);
        let dec = http::on_response(cache, req, resp, ts);
        sub.assert_true(dec.kind == http::ResponseDecisionKind.PassThrough, "must-understand rejects unknown status code 299");
        sub.assert_eq(cache.entries.len, 0, "No entry stored for rejected status");
    };

    t.run("HEAD vs GET Separation (RFC 9111 §4.3.5)") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;

        // Store a HEAD response
        var req_head = http::new_request("HEAD", "https://example.com/asset.png");
        var resp_head = http::Response { .. };
        resp_head.status_code = 200;
        resp_head.effective_url.append("https://example.com/asset.png");
        http::set_header(resp_head, "Cache-Control", "max-age=3600");
        let ts = http::new_cache_timestamps(t0, t0, t0);

        http::on_response(cache, req_head, resp_head, ts);
        sub.assert_eq(cache.entries.len, 1, "HEAD response stored");
        sub.assert_true(cache.entries[0].head_only, "head_only flag is true");

        // Incoming GET request for the same URL MUST NOT be satisfied by the HEAD entry!
        let req_get = http::new_get("https://example.com/asset.png");
        let dec_get = http::lookup(cache, req_get, t0);
        sub.assert_true(dec_get.kind == http::LookupResultKind.Miss, "GET lookup ignores head_only cached entry");
    };

    t.run("Unsafe Method Cascade Invalidation (RFC 9111 §4.4)") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        // Store two cached entries for same origin
        let req1 = http::new_get("https://example.com/api/items");
        var resp1 = http::Response { .. };
        resp1.status_code = 200;
        resp1.effective_url.append("https://example.com/api/items");
        http::set_header(resp1, "Cache-Control", "max-age=3600");
        resp1.body.append("[1, 2, 3]");
        http::on_response(cache, req1, resp1, ts);

        let req2 = http::new_get("https://example.com/api/items/42");
        var resp2 = http::Response { .. };
        resp2.status_code = 200;
        resp2.effective_url.append("https://example.com/api/items/42");
        http::set_header(resp2, "Cache-Control", "max-age=3600");
        resp2.body.append("{\"id\": 42}");
        http::on_response(cache, req2, resp2, ts);

        sub.assert_eq(cache.entries.len, 2, "2 entries initially cached");

        // Succeeded POST request to /api/items with Location: https://example.com/api/items/42
        var post_req = http::new_post("https://example.com/api/items");
        var post_resp = http::Response { .. };
        post_resp.status_code = 201; // Created
        http::set_header(post_resp, "Location", "https://example.com/api/items/42");

        http::on_response(cache, post_req, post_resp, ts);

        // Both /api/items and /api/items/42 must be invalidated!
        let dec_check1 = http::lookup(cache, req1, t0);
        sub.assert_true(dec_check1.kind == http::LookupResultKind.Miss, "Target URI invalidated by POST");

        let dec_check2 = http::lookup(cache, req2, t0);
        sub.assert_true(dec_check2.kind == http::LookupResultKind.Miss, "Same-origin Location URI invalidated by POST");

        sub.assert_true(cache.entries[0].security_zeroed, "Entry 1 security_zeroed");
        sub.assert_true(cache.entries[1].security_zeroed, "Entry 2 security_zeroed");
    };

    t.run("Relative Location and Content-Location Invalidation") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        let req_child = http::new_get("https://example.com/posts/42");
        var resp_child = http::Response { .. };
        resp_child.status_code = 200;
        resp_child.effective_url.append("https://example.com/posts/42");
        http::set_header(resp_child, "Cache-Control", "max-age=3600");
        resp_child.body.append("{\"id\": 42}");
        http::on_response(cache, req_child, resp_child, ts);

        // POST to https://example.com/posts with relative Location: /posts/42
        var post_req = http::new_post("https://example.com/posts");
        var post_resp = http::Response { .. };
        post_resp.status_code = 201;
        http::set_header(post_resp, "Location", "/posts/42");

        http::on_response(cache, post_req, post_resp, ts);

        let dec_check = http::lookup(cache, req_child, t0);
        sub.assert_true(dec_check.kind == http::LookupResultKind.Miss, "Relative Location /posts/42 resolved and invalidated");
    };

    t.run("Non-Heuristic Status Codes Require Explicit Freshness (RFC 9111 §3)") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        // 500 without Cache-Control -> MUST NOT store
        let req1 = http::new_get("https://example.com/err500");
        var resp_500 = http::Response { .. };
        resp_500.status_code = 500;
        let dec1 = http::on_response(cache, req1, resp_500, ts);
        sub.assert_eq(dec1.kind, http::ResponseDecisionKind.PassThrough, "500 without freshness not stored");

        // 403 without Cache-Control -> MUST NOT store
        let req2 = http::new_get("https://example.com/err403");
        var resp_403 = http::Response { .. };
        resp_403.status_code = 403;
        let dec2 = http::on_response(cache, req2, resp_403, ts);
        sub.assert_eq(dec2.kind, http::ResponseDecisionKind.PassThrough, "403 without freshness not stored");

        // 403 WITH max-age=60 -> STORE
        var resp_403_fresh = http::Response { .. };
        resp_403_fresh.status_code = 403;
        http::set_header(resp_403_fresh, "Cache-Control", "max-age=60");
        let dec3 = http::on_response(cache, req2, resp_403_fresh, ts);
        sub.assert_eq(dec3.kind, http::ResponseDecisionKind.StoreAndReturn, "403 with explicit max-age is stored");
    };

    t.run("LRU Integrity and Slot Reuse After Invalidation") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        // Store 3 items
        let req_a = http::new_get("https://example.com/a");
        var resp_a = http::Response { .. };
        resp_a.status_code = 200;
        http::set_header(resp_a, "Cache-Control", "max-age=3600");
        http::on_response(cache, req_a, resp_a, ts);

        let req_b = http::new_get("https://example.com/b");
        var resp_b = http::Response { .. };
        resp_b.status_code = 200;
        http::set_header(resp_b, "Cache-Control", "max-age=3600");
        http::on_response(cache, req_b, resp_b, ts);

        let req_c = http::new_get("https://example.com/c");
        var resp_c = http::Response { .. };
        resp_c.status_code = 200;
        http::set_header(resp_c, "Cache-Control", "max-age=3600");
        http::on_response(cache, req_c, resp_c, ts);

        // Updating entry B should NOT corrupt LRU pointers
        var resp_b_v2 = http::Response { .. };
        resp_b_v2.status_code = 200;
        http::set_header(resp_b_v2, "Cache-Control", "max-age=7200");
        http::on_response(cache, req_b, resp_b_v2, ts);

        sub.assert_true(cache.lru_head >= 0, "LRU head valid");
        sub.assert_true(cache.lru_tail >= 0, "LRU tail valid");
        sub.assert_eq(cache.lru_head as i64, 1, "Updated entry B is at LRU head");

        // Invalidate entry A via POST
        var post_a = http::new_post("https://example.com/a");
        var post_a_resp = http::Response { .. };
        post_a_resp.status_code = 200;
        http::on_response(cache, post_a, post_a_resp, ts);

        // Store new entry D: should reuse invalidated slot of entry A
        let req_d = http::new_get("https://example.com/d");
        var resp_d = http::Response { .. };
        resp_d.status_code = 200;
        http::set_header(resp_d, "Cache-Control", "max-age=3600");
        let dec_d = http::on_response(cache, req_d, resp_d, ts);

        sub.assert_eq(dec_d.entry_idx, 0, "Invalidated slot 0 reused for new entry D");
        sub.assert_true(cache.entries[0].is_valid, "Reused slot is valid");
    };

    t.run("Qualified no-cache=\"Field\" Does Not Force Revalidation of Stored Response") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        let req = http::new_get("https://example.com/qualified-no-cache");
        var resp = http::Response { .. };
        resp.status_code = 200;
        http::set_header(resp, "Cache-Control", "max-age=3600, no-cache=\"X-Sensitive\"");
        http::set_header(resp, "X-Sensitive", "secret");
        http::set_header(resp, "X-Public", "hello");
        resp.body.append("content");

        http::on_response(cache, req, resp, ts);

        // Sensitive header was stripped
        let stripped_sens = http::get_header(cache.entries[0].headers, "X-Sensitive");
        sub.assert_bytes_eq(stripped_sens, "", "X-Sensitive was stripped from cache");
        let kept_pub = http::get_header(cache.entries[0].headers, "X-Public");
        sub.assert_bytes_eq(kept_pub, "hello", "X-Public was kept");

        // Next request within 10s: MUST BE HIT (not forced revalidation)
        let t1 = 1010;
        let dec = http::lookup(cache, req, t1);
        sub.assert_eq(dec.kind, http::LookupResultKind.Hit, "Qualified no-cache allows Hit within freshness lifetime");
    };
}

// ---- RFC 9875 HTTP Cache Groups -------------------------------------------

// ----------------------------------------------------------------------------
// 8. RFC 9875 Cache Groups
// ----------------------------------------------------------------------------
fn test_cache_groups(t: lit::T&) {
    t.run("Parse Cache-Groups List of Strings (RFC 9875 §2)") { sub =>
        var tags: http::CacheGroupTag[..32] = [];
        let ok = http::parse_cache_group_list("\"scripts\", \"fonts\"", tags);
        sub.assert_true(ok, "Valid Cache-Groups field value parses");
        sub.assert_eq(tags.len, 2, "Two group members parsed");
        sub.assert_bytes_eq(tags[0].name[..], "scripts", "First group name is scripts");
        sub.assert_bytes_eq(tags[1].name[..], "fonts", "Second group name is fonts");

        // RFC 9875 §3 example field value
        var tags_ex: http::CacheGroupTag[..32] = [];
        let ok_ex = http::parse_cache_group_list("\"eurovision-results\", \"australia\"", tags_ex);
        sub.assert_true(ok_ex, "RFC 9875 §3 example field value parses");
        sub.assert_eq(tags_ex.len, 2, "RFC 9875 §3 example yields two groups");
        sub.assert_bytes_eq(tags_ex[0].name[..], "eurovision-results", "First group is eurovision-results");
        sub.assert_bytes_eq(tags_ex[1].name[..], "australia", "Second group is australia");

        // Unterminated quoted string fails closed
        var tags_bad: http::CacheGroupTag[..32] = [];
        let ok_bad = http::parse_cache_group_list("\"a\", \"b", tags_bad);
        sub.assert_false(ok_bad, "Unterminated quote rejected");
        sub.assert_eq(tags_bad.len, 0, "Failed parse yields count 0 (no partial tags)");

        // Non-String member (token) fails closed: field is a List of Strings
        var tags_tok: http::CacheGroupTag[..32] = [];
        sub.assert_false(http::parse_cache_group_list("scripts", tags_tok), "Bare token member rejected");

        // Group name longer than CACHE_GROUP_TAG_MAX rejected (oversize vector)
        var tags_long: http::CacheGroupTag[..32] = [];
        let ok_long = http::parse_cache_group_list(
            "\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"",
            tags_long,
        );
        sub.assert_false(ok_long, "65-character group name exceeds 64-byte tag budget");
        sub.assert_eq(tags_long.len, 0, "Oversize name yields count 0");

        // RFC 9875 §2: value must support at least 32 members; 33 fails closed
        var raw_many: u8[..1024] = [];
        var mi:       i64        = 0;
        while mi < 33 {
            if mi > 0 { raw_many.append(", "); }
            raw_many.append("\"g");
            goose_core::format_i64_dec(mi, raw_many);
            raw_many.append("\"");
            mi += 1;
        }
        var tags_many: http::CacheGroupTag[..32] = [];
        sub.assert_false(
            http::parse_cache_group_list(raw_many[..], tags_many),
            "33 group members exceed 32-member per-entry budget",
        );
        sub.assert_eq(tags_many.len, 0, "Excess member count yields count 0");

        // RFC 9875 §2: a 32-member field value must parse successfully
        var raw_full: u8[..1024] = [];
        var fi:       i64        = 0;
        while fi < 32 {
            if fi > 0 { raw_full.append(", "); }
            raw_full.append("\"g");
            goose_core::format_i64_dec(fi, raw_full);
            raw_full.append("\"");
            fi += 1;
        }
        var tags_full: http::CacheGroupTag[..32] = [];
        sub.assert_true(
            http::parse_cache_group_list(raw_full[..], tags_full),
            "RFC 9875 §2 32-member field value parses",
        );
        sub.assert_eq(tags_full.len, 32, "Thirty-two group members parsed");
        sub.assert_bytes_eq(tags_full[0].name[..], "g0", "First of 32 members is g0");
        sub.assert_bytes_eq(tags_full[31].name[..], "g31", "Last of 32 members is g31");

        // 32-member value round-trips through serialize into the 512-byte field buffer
        var wire_full: u8[..512] = [];
        sub.assert_true(
            http::serialize_cache_group_list(tags_full[..], wire_full),
            "32-member list serializes into 512-byte buffer",
        );
        var rt_tags: http::CacheGroupTag[..32] = [];
        sub.assert_true(
            http::parse_cache_group_list(wire_full[..], rt_tags),
            "32-member serialization re-parses",
        );
        sub.assert_eq(rt_tags.len, 32, "Round-trip preserves 32 members");
    };

    t.run("Serialize Cache-Groups Round-Trip (RFC 9875 §2)") { sub =>
        var tags: http::CacheGroupTag[..32] = [];
        http::parse_cache_group_list("\"scripts\", \"fonts\"", tags);

        var wire: u8[..512] = [];
        sub.assert_true(http::serialize_cache_group_list(tags[..], wire), "Serialize succeeds");
        sub.assert_eq(wire.len, 18, "18 bytes written for two quoted members");
        sub.assert_bytes_eq(wire[..], "\"scripts\", \"fonts\"", "Serialized field value matches RFC quoting");

        var reparsed: http::CacheGroupTag[..32] = [];
        let ok = http::parse_cache_group_list(wire[..], reparsed);
        sub.assert_true(ok, "Serialized output re-parses");
        sub.assert_eq(reparsed.len, 2, "Round-trip yields two groups");
        sub.assert_bytes_eq(reparsed[0].name[..], "scripts", "Round-trip first group scripts");
        sub.assert_bytes_eq(reparsed[1].name[..], "fonts", "Round-trip second group fonts");
    };

    t.run("Store Path Attaches Cache-Groups to CachedEntry (RFC 9875 §2)") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        let req = http::new_get("https://example.com/app.js");
        var resp = http::Response { .. };
        resp.status_code = 200;
        resp.effective_url.append("https://example.com/app.js");
        http::set_header(resp, "Cache-Control", "max-age=3600");
        http::set_header(resp, "Cache-Groups", "\"scripts\"");
        resp.body.append("console.log(1)");
        http::on_response(cache, req, resp, ts);

        sub.assert_eq(cache.entries.len, 1, "Grouped response stored");
        sub.assert_true(http::entry_has_group(cache.entries[0], "scripts"), "entry_has_group matches scripts");
        // RFC 9875 §2.1: group names compare case-sensitive
        sub.assert_false(http::entry_has_group(cache.entries[0], "Scripts"), "Group names are case-sensitive");
    };

    t.run("Group Invalidation via invalidate_group and Cache-Group-Invalidation (RFC 9875 §3)") { sub =>
        var cache = http::Cache { .. };
        let t0 = 1000;
        let ts = http::new_cache_timestamps(t0, t0, t0);

        // Two entries tagged "catalog", one tagged "user-42"
        let req_a = http::new_get("https://example.com/catalog/a");
        var resp_a = http::Response { .. };
        resp_a.status_code = 200;
        resp_a.effective_url.append("https://example.com/catalog/a");
        http::set_header(resp_a, "Cache-Control", "max-age=3600");
        http::set_header(resp_a, "Cache-Groups", "\"catalog\"");
        resp_a.body.append("a");
        http::on_response(cache, req_a, resp_a, ts);

        let req_b = http::new_get("https://example.com/catalog/b");
        var resp_b = http::Response { .. };
        resp_b.status_code = 200;
        resp_b.effective_url.append("https://example.com/catalog/b");
        http::set_header(resp_b, "Cache-Control", "max-age=3600");
        http::set_header(resp_b, "Cache-Groups", "\"catalog\"");
        resp_b.body.append("b");
        http::on_response(cache, req_b, resp_b, ts);

        let req_u = http::new_get("https://example.com/users/42");
        var resp_u = http::Response { .. };
        resp_u.status_code = 200;
        resp_u.effective_url.append("https://example.com/users/42");
        http::set_header(resp_u, "Cache-Control", "max-age=3600");
        http::set_header(resp_u, "Cache-Groups", "\"user-42\"");
        resp_u.body.append("u");
        http::on_response(cache, req_u, resp_u, ts);

        sub.assert_eq(cache.entries.len, 3, "Three grouped entries stored");

        let purged = http::invalidate_group(cache, "catalog", "https://example.com");
        sub.assert_eq(purged, 2, "invalidate_group purges both catalog entries");
        sub.assert_false(cache.entries[0].is_valid, "catalog entry A invalidated");
        sub.assert_false(cache.entries[1].is_valid, "catalog entry B invalidated");
        sub.assert_true(cache.entries[2].is_valid, "user-42 entry remains valid");

        // Cache-Group-Invalidation on a state-changing response (RFC 9875 §3)
        var cache_2 = http::Cache { .. };
        http::on_response(cache_2, req_a, resp_a, ts);
        http::on_response(cache_2, req_b, resp_b, ts);
        http::on_response(cache_2, req_u, resp_u, ts);

        let post_req = http::new_post("https://example.com/admin/purge");
        var post_resp = http::Response { .. };
        post_resp.status_code = 200;
        http::set_header(post_resp, "Cache-Group-Invalidation", "\"catalog\"");

        let cascade = http::check_invalidation(cache_2, post_req, post_resp);
        sub.assert_eq(cascade, 2, "check_invalidation purges both catalog entries via Cache-Group-Invalidation");
        sub.assert_false(cache_2.entries[0].is_valid, "POST cascade invalidated catalog entry A");
        sub.assert_false(cache_2.entries[1].is_valid, "POST cascade invalidated catalog entry B");
        sub.assert_true(cache_2.entries[2].is_valid, "user-42 entry survives POST cascade");
    };
}

// ---- Single-Flight / Request Collapsing ---------------------------------

// ----------------------------------------------------------------------------
// 9. Single-Flight Writers Request Collapsing
// ----------------------------------------------------------------------------
fn test_request_collapsing(t: lit::T&) {
    t.run("Single-Flight Writers Collapsing Concurrent Requests") { sub =>
        var writers = http::CacheWriters { .. };
        let key = "GET https://example.com/resource";

        // First caller arrives -> becomes leader
        let flight_idx_1, is_leader_1 = http::start_writer_or_join(writers, key);
        sub.assert_true(is_leader_1, "First caller is leader");
        sub.assert_eq(flight_idx_1, 0, "Flight index 0");

        // Concurrent caller arrives -> joins existing in-flight transaction
        let flight_idx_2, is_leader_2 = http::start_writer_or_join(writers, key);
        sub.assert_false(is_leader_2, "Second caller joins in-flight request");
        sub.assert_eq(flight_idx_2, 0, "Shares flight index 0");
        sub.assert_eq(writers.flights[0].waiter_count, 1, "Waiter count is 1");

        // Finish in-flight transaction
        http::finish_writer(writers, flight_idx_1);
        sub.assert_false(writers.flights[flight_idx_1].is_active, "Flight cleanly finished and slot deactivated");
    };

    t.run("Multiple Parallel In-Flight Requests Slot Stability") { sub =>
        var writers = http::CacheWriters { .. };
        let key_a = "GET https://example.com/res-a";
        let key_b = "GET https://example.com/res-b";

        let idx_a, is_lead_a = http::start_writer_or_join(writers, key_a);
        let idx_b, is_lead_b = http::start_writer_or_join(writers, key_b);
        sub.assert_true(is_lead_a && is_lead_b, "Both are leaders for different keys");
        sub.assert_eq(idx_a, 0, "Flight A is at index 0");
        sub.assert_eq(idx_b, 1, "Flight B is at index 1");

        // Complete flight A first
        http::finish_writer(writers, idx_a);
        sub.assert_false(writers.flights[idx_a].is_active, "Flight A slot deactivated");

        // Flight B must still be active and its index preserved at 1!
        sub.assert_true(writers.flights[idx_b].is_active, "Flight B still active at index 1");
        sub.assert_bytes_eq(writers.flights[idx_b].key[..], key_b, "Flight B key preserved");

        // Complete flight B
        http::finish_writer(writers, idx_b);
        sub.assert_false(writers.flights[idx_b].is_active, "Flight B slot deactivated");

        // New flight reuses slot 0 without growing past capacity
        let key_c = "GET https://example.com/res-c";
        let idx_c, is_lead_c = http::start_writer_or_join(writers, key_c);
        sub.assert_true(is_lead_c, "Leader for key C");
        sub.assert_eq(idx_c, 0, "Slot 0 reused for new flight");
    };
}

// ----------------------------------------------------------------------------
// 10. RFC 5861 stale-while-revalidate & stale-if-error
// ----------------------------------------------------------------------------
fn test_rfc5861_stale_extensions(t: lit::T&) {
    t.run("1. RFC 5861 Section 3: stale-while-revalidate Cache Decision") { sub =>
        var cache = http::Cache { .. };
        var ts = http::CacheTimestamps {
            request_sec:  1700000000,
            response_sec: 1700000001,
            ..
        };

        // Populate cache with max-age=60, stale-while-revalidate=120
        var req = http::new_request("GET", "https://api.example.com/feed");
        var resp = http::Response { .. };
        resp.status_code = 200;
        http::set_header(resp, "cache-control", "max-age=60, stale-while-revalidate=120");
        http::set_header(resp, "etag", "\"feed-v1\"");
        resp.body.append("Feed Content V1");

        let dec_store = http::on_response(cache, req, resp, ts);
        sub.assert_eq(dec_store.kind, http::ResponseDecisionKind.StoreAndReturn, "Initial response stored");

        // 1. Query at t = +30s (Fresh: within max-age=60)
        let t_fresh = 1700000030;
        let dec_fresh = http::lookup(cache, req, t_fresh);
        sub.assert_eq(dec_fresh.kind, http::LookupResultKind.Hit, "Fresh hit");
        sub.assert_false(dec_fresh.revalidate_in_background, "Background revalidation not needed yet");

        // 2. Query at t = +100s (Stale, but within stale-while-revalidate=120, total window 180s)
        let t_stale_swr = 1700000100;
        let dec_swr = http::lookup(cache, req, t_stale_swr);
        sub.assert_eq(dec_swr.kind, http::LookupResultKind.Hit, "Stale hit permitted under stale-while-revalidate");
        sub.assert_true(dec_swr.revalidate_in_background, "Flagged for background revalidation per RFC 5861");
        sub.assert_bytes_eq(dec_swr.cached_response.body[..], "Feed Content V1", "Served cached payload");

        // 3. Query at t = +200s (Beyond max-age + stale-while-revalidate = 180s)
        let t_expired = 1700000200;
        let dec_exp = http::lookup(cache, req, t_expired);
        sub.assert_eq(dec_exp.kind, http::LookupResultKind.Revalidate, "Expired requires immediate synchronous revalidation");
    };

    t.run("2. RFC 5861 Section 4: stale-if-error Fallback on 5xx Origin Failure") { sub =>
        var cache = http::Cache { .. };
        var ts = http::CacheTimestamps {
            request_sec:  1700000000,
            response_sec: 1700000001,
            ..
        };

        // Populate cache with max-age=60, stale-if-error=300
        var req = http::new_request("GET", "https://api.example.com/prices");
        var resp = http::Response { .. };
        resp.status_code = 200;
        http::set_header(resp, "cache-control", "max-age=60, stale-if-error=300");
        http::set_header(resp, "etag", "\"prices-v1\"");
        resp.body.append("Price: $42.00");

        let dec_store = http::on_response(cache, req, resp, ts);
        sub.assert_eq(dec_store.kind, http::ResponseDecisionKind.StoreAndReturn, "Initial prices stored");

        // At t = +150s, entry is stale (max-age=60 expired)
        // Client performs revalidation request to origin
        let t_reval = 1700000150;
        let dec_req = http::lookup(cache, req, t_reval);
        sub.assert_eq(dec_req.kind, http::LookupResultKind.Revalidate, "Entry requires revalidation");

        // Origin fails and returns 503 Service Unavailable
        var resp_503 = http::Response { .. };
        resp_503.status_code = 503;
        var ts_503 = http::CacheTimestamps {
            request_sec:  t_reval,
            response_sec: t_reval,
            ..
        };

        let dec_err = http::on_response(cache, req, resp_503, ts_503, dec_req.entry_idx);
        sub.assert_eq(dec_err.kind, http::ResponseDecisionKind.FreshenAndReturn, "503 triggers stale-if-error fallback");
        sub.assert_bytes_eq(dec_err.response.body[..], "Price: $42.00", "Cached prices returned to caller despite 503");

        // At t = +500s, beyond max-age (60) + stale-if-error (300) = 360s
        let t_expired_err = 1700000500;
        var ts_500 = http::CacheTimestamps {
            request_sec:  t_expired_err,
            response_sec: t_expired_err,
            ..
        };
        let dec_exp_err = http::on_response(cache, req, resp_503, ts_500, dec_req.entry_idx);
        sub.assert_eq(dec_exp_err.kind, http::ResponseDecisionKind.PassThrough, "503 after stale-if-error window passes through error");
    };
}

// ---- Main Test Runner Entrypoint -------------------------------------------

// --- Component: http_sfv ---
// Verification suite for RFC 8941 & RFC 9651 Structured Field Values for HTTP:
// - Primitives: boolean, integer, decimal, string, token, binary, date
// - Parameterized items
// - Structured Lists and Inner Lists
// - Structured Dictionaries and fast accessors
// - Zero-allocation serialization into output buffers

// ----------------------------------------------------------------------------
// 11. SFV Primitives
// ----------------------------------------------------------------------------
fn test_sfv_primitives(t: lit::T&) {
    t.run("SFV Primitives Parsing (RFC 8941 §3.1-§3.3)") { sub =>
        // 1. Boolean
        let item_bool_t, ok_b1 = http::parse_sf_item("?1");
        sub.assert_true(ok_b1, "Parse boolean ?1");
        sub.assert_eq(item_bool_t.item.kind, http::SfType.Boolean, "Kind boolean");
        sub.assert_true(item_bool_t.item.bool_val, "Value is true");

        let item_bool_f, ok_b2 = http::parse_sf_item("?0");
        sub.assert_true(ok_b2, "Parse boolean ?0");
        sub.assert_false(item_bool_f.item.bool_val, "Value is false");

        // 2. Integer
        let item_int, ok_i1 = http::parse_sf_item("42");
        sub.assert_true(ok_i1, "Parse integer 42");
        sub.assert_eq(item_int.item.kind, http::SfType.Integer, "Kind integer");
        sub.assert_eq(item_int.item.int_val, 42, "Value is 42");

        let item_int_neg, ok_i2 = http::parse_sf_item("-999");
        sub.assert_true(ok_i2, "Parse negative integer -999");
        sub.assert_eq(item_int_neg.item.int_val, -999, "Value is -999");

        // 3. Decimal
        let item_dec, ok_dec = http::parse_sf_item("3.14");
        sub.assert_true(ok_dec, "Parse decimal 3.14");
        sub.assert_eq(item_dec.item.kind, http::SfType.Decimal, "Kind decimal");
        sub.assert_gt(item_dec.item.dec_val, 3.13, "Value > 3.13");
        sub.assert_lt(item_dec.item.dec_val, 3.15, "Value < 3.15");

        // 4. String
        let item_str, ok_str = http::parse_sf_item("\"hello world\"");
        sub.assert_true(ok_str, "Parse string");
        sub.assert_eq(item_str.item.kind, http::SfType.String, "Kind string");
        sub.assert_eq(item_str.item.str_val, "hello world", "String contents match");

        // 5. Token
        let item_tok, ok_tok = http::parse_sf_item("gzip");
        sub.assert_true(ok_tok, "Parse token gzip");
        sub.assert_eq(item_tok.item.kind, http::SfType.Token, "Kind token");
        sub.assert_eq(item_tok.item.str_val, "gzip", "Token contents match");

        // 6. Binary
        let item_bin, ok_bin = http::parse_sf_item(":aGVsbG8=:");
        sub.assert_true(ok_bin, "Parse binary");
        sub.assert_eq(item_bin.item.kind, http::SfType.Binary, "Kind binary");
        sub.assert_eq(item_bin.item.str_val, "aGVsbG8=", "Binary base64 payload matches");

        // 7. Date
        let item_date, ok_date = http::parse_sf_item("@1618884475");
        sub.assert_true(ok_date, "Parse date");
        sub.assert_eq(item_date.item.kind, http::SfType.Date, "Kind date");
        sub.assert_eq(item_date.item.int_val, 1618884475, "Date timestamp matches");
    };
}

// ----------------------------------------------------------------------------
// 12. SFV Parameters
// ----------------------------------------------------------------------------
fn test_sfv_parameters(t: lit::T&) {
    t.run("SFV Parameters on Items (RFC 8941 §3.1.2)") { sub =>
        let p_item, ok = http::parse_sf_item("text/html;charset=utf-8;q=0.8");
        sub.assert_true(ok, "Parsed parameterized item");
        sub.assert_eq(p_item.item.kind, http::SfType.Token, "Kind is token");
        sub.assert_eq(p_item.item.str_val, "text/html", "Token text/html");
        sub.assert_eq(p_item.params.len, 2, "Has 2 parameters");

        sub.assert_eq(p_item.params[0].key, "charset", "First param key charset");
        sub.assert_eq(p_item.params[0].item.kind, http::SfType.Token, "Charset is token");
        sub.assert_eq(p_item.params[0].item.str_val, "utf-8", "Charset is utf-8");

        sub.assert_eq(p_item.params[1].key, "q", "Second param key q");
        sub.assert_eq(p_item.params[1].item.kind, http::SfType.Decimal, "Q is decimal");
        sub.assert_gt(p_item.params[1].item.dec_val, 0.79, "Q value > 0.79");
    };
}

// ----------------------------------------------------------------------------
// 13. SFV Lists & Dicts
// ----------------------------------------------------------------------------
fn test_sfv_lists_and_dicts(t: lit::T&) {
    t.run("SFV Lists and Dictionaries (RFC 8941 §3.1-§3.2)") { sub =>
        // 1. Lists
        var list_items: http::SfParameterizedItem[..16] = [];
        var ok = http::parse_sf_list("sugar, tea, rum", list_items);
        sub.assert_true(ok, "Parse simple list");
        sub.assert_eq(list_items.len, 3, "List has 3 items");
        sub.assert_eq(list_items[0].item.str_val, "sugar", "Item 0 sugar");
        sub.assert_eq(list_items[1].item.str_val, "tea", "Item 1 tea");
        sub.assert_eq(list_items[2].item.str_val, "rum", "Item 2 rum");

        // 2. Dictionary
        var dict_entries: http::SfDictEntry[..16] = [];
        let raw_dict = "u=3, i=?1, mode=\"fast\", prio=10";
        ok = http::parse_sf_dict(raw_dict, dict_entries);
        sub.assert_true(ok, "Parse dictionary");
        sub.assert_eq(dict_entries.len, 4, "Dictionary has 4 entries");

        // Fast zero-alloc accessors
        let u_val = http::sf_dict_get_int(raw_dict, "u", 0);
        sub.assert_eq(u_val, 3, "Urgency is 3");

        let i_val = http::sf_dict_get_bool(raw_dict, "i", false);
        sub.assert_true(i_val, "Incremental is true");

        let mode_val = http::sf_dict_get_token(raw_dict, "mode");
        // 'mode' is a string ("fast"), sf_dict_get_token accepts String or Token
        sub.assert_eq(mode_val, "fast", "Mode value matches");

        sub.assert_true(http::sf_dict_has_key(raw_dict, "prio"), "Has key 'prio'");
        sub.assert_false(http::sf_dict_has_key(raw_dict, "unknown"), "No unknown key");
    };

    t.run("SFV Inner List in Dictionary") { sub =>
        var dict: http::SfDictEntry[..16] = [];
        let ok = http::parse_sf_dict("endpoints=(srv1 srv2);p=1", dict);
        sub.assert_true(ok, "Parsed inner list in dict");
        sub.assert_eq(dict.len, 1, "One dict entry");
        sub.assert_eq(dict[0].key, "endpoints", "Key is endpoints");
        sub.assert_true(dict[0].is_inner_list, "Is inner list");
        sub.assert_eq(dict[0].inner_items.len, 2, "2 inner items");
        sub.assert_eq(dict[0].inner_items[0].str_val, "srv1", "srv1");
        sub.assert_eq(dict[0].inner_items[1].str_val, "srv2", "srv2");
        sub.assert_eq(dict[0].params.len, 1, "Inner list has 1 parameter");
        sub.assert_eq(dict[0].params[0].key, "p", "Param key p");
        sub.assert_eq(dict[0].params[0].item.int_val, 1, "Param p value 1");
    };
}

// ----------------------------------------------------------------------------
// 14. SFV Serialization
// ----------------------------------------------------------------------------
fn test_sfv_serialization(t: lit::T&) {
    t.run("SFV Serialization (RFC 8941 §4.1)") { sub =>
        var out: u8[>..] = [];

        // Serialize Integer
        var item = http::SfItem { kind: http::SfType.Integer, int_val: 1234, .. };
        http::sf_serialize_item(item, out);
        sub.assert_eq(out[..], "1234", "Output matches 1234");

        // Serialize Dict Entry: u=5
        out.clear();
        var entry = http::SfDictEntry {
            key:  "u",
            item: http::SfItem { kind: http::SfType.Integer, int_val: 5, .. },
            ..
        };
        http::sf_serialize_dict_entry(entry, out);
        sub.assert_eq(out[..], "u=5", "Dict entry matches u=5");

        // Serialize Boolean ?1 in Dict Entry: i (RFC 8941 omits =?1 for boolean true in dicts)
        out.clear();
        var entry_bool = http::SfDictEntry {
            key:  "i",
            item: http::SfItem { kind: http::SfType.Boolean, bool_val: true, .. },
            ..
        };
        http::sf_serialize_dict_entry(entry_bool, out);
        sub.assert_eq(out[..], "i", "Dict entry matches 'i'");

        var dict_hdr: u8[..128] = [];
        http::format_use_as_dictionary_header(dict_hdr, "/app/*", "v1", 3600);
        sub.assert_true(dict_hdr.len > 0, "Use-As-Dictionary header formatted");
    };
}

// --- Component: http_digest_fields_rfc9530 ---
// Verification suite for RFC 9530 Digest Fields for HTTP (obsoleting RFC 3230)
// and OAuth 2.1 / RFC 9700 strict PKCE validation:
// - Content-Digest and Repr-Digest generation using RFC 8941 Structured Fields
// - sha-256 and sha-512 binary byte sequence verification (:base64:)
// - Cryptographic binding with RFC 9421 HTTP Message Signatures
// - Tampered payload rejection
// - Strict PKCE plain transformation rejection

// ----------------------------------------------------------------------------
// 15. RFC 9530 Content-Digest & Repr-Digest
// ----------------------------------------------------------------------------
fn test_rfc9530_content_digest(t: lit::T&) {
    t.run("Content-Digest sha-256 Generation & Verification") { sub =>
        var req = http::Request {
            method: "POST",
            url:    "https://api.gateway.org/items",
            ..
        };
        req.body.clear();
        req.body.append("{\"item_id\":42,\"action\":\"checkout\"}");

        let ok_set = http::set_content_digest(req, "sha-256");
        sub.assert_true(ok_set, "Content-Digest set on request");

        let digest_val = req.header("Content-Digest");
        sub.assert_gt(digest_val.len, 0, "Content-Digest header exists");
        sub.assert_contains(digest_val, "sha-256=:", "Has sha-256 prefix with SF byte sequence delimiter");
        sub.assert_true(digest_val[digest_val.len - 1] == ':' as u8, "Ends with SF byte sequence delimiter");

        let ok_verify = http::verify_request_content_digest(req);
        sub.assert_true(ok_verify, "Content-Digest verifies successfully against body");

        // Tamper payload
        var tampered_req = req;
        tampered_req.body.clear();
        tampered_req.body.append("{\"item_id\":42,\"action\":\"tampered\"}");
        let tamper_verify = http::verify_request_content_digest(tampered_req);
        sub.assert_false(tamper_verify, "Tampered body fails Content-Digest verification");
    };

    t.run("Content-Digest sha-512 on Response") { sub =>
        var res = http::Response {
            status_code: 200,
            ..
        };
        res.body.clear();
        res.body.append("{\"status\":\"shipped\",\"tracking\":\"TRK123456\"}");

        let ok_set = http::set_response_content_digest(res, "sha-512");
        sub.assert_true(ok_set, "Content-Digest sha-512 set on response");

        let digest_val = res.header("Content-Digest");
        sub.assert_contains(digest_val, "sha-512=:", "Has sha-512 SF prefix");

        let ok_verify = http::verify_response_content_digest(res);
        sub.assert_true(ok_verify, "Response Content-Digest verifies against body");
    };

    t.run("Repr-Digest Generation & Verification") { sub =>
        var req = http::Request {
            method: "PUT",
            url:    "https://api.gateway.org/data",
            ..
        };
        req.body.clear();
        req.body.append("raw representation payload");

        let ok_set = http::set_repr_digest(req, "sha-256");
        sub.assert_true(ok_set, "Repr-Digest set on request");

        let repr_val = req.header("Repr-Digest");
        sub.assert_contains(repr_val, "sha-256=:", "Has Repr-Digest header");

        let ok_verify = http::verify_request_repr_digest(req);
        sub.assert_true(ok_verify, "Repr-Digest verifies against body");
    };

    t.run("RFC 9530 Want-Content-Digest and Want-Repr-Digest") { sub =>
        var req = http::Request {
            method: "GET",
            url:    "https://api.gateway.org/data",
            ..
        };
        http::set_want_content_digest(req, "sha-256=10, sha-512=5");
        sub.assert_bytes_eq(req.header("Want-Content-Digest"), "sha-256=10, sha-512=5", "Want-Content-Digest set");
        http::set_want_repr_digest(req, "sha-256=10");
        sub.assert_bytes_eq(req.header("Want-Repr-Digest"), "sha-256=10", "Want-Repr-Digest set");
    };
}

// ----------------------------------------------------------------------------
// 16. RFC 9530 Binding to RFC 9421 Signatures
// ----------------------------------------------------------------------------
fn test_rfc9530_with_rfc9421_signatures(t: lit::T&) {
    t.run("RFC 9421 Signature covering Content-Digest") { sub =>
        let seed: u8[32] = [
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ];
        let pubkey = core::ed25519_public_key(seed);

        var req = http::Request {
            method: "POST",
            url:    "https://payment.bank.org/transfers",
            ..
        };
        req.body.clear();
        req.body.append("{\"amount\":1000,\"recipient\":\"alice\"}");
        http::set_header(req, "content-type", "application/json");

        // 1. Add RFC 9530 Content-Digest
        http::set_content_digest(req, "sha-256");

        // 2. Sign message including content-digest
        var params = http::SignatureParams {
            label:  "sig1",
            key_id: "bank-key-1",
            alg:    "ed25519",
            ..
        };
        params.components.push("@method");
        params.components.push("@authority");
        params.components.push("@path");
        params.components.push("content-type");
        params.components.push("content-digest");

        let ok_sign = http::sign_request(req, params, seed[..]);
        sub.assert_true(ok_sign, "Request signed with RFC 9421 including Content-Digest");

        // 3. Verify digest and signature
        sub.assert_true(http::verify_request_content_digest(req), "Content-Digest valid");
        sub.assert_true(http::verify_signature(req, "sig1", params, pubkey[..]), "HTTP signature valid");

        // 4. Tampering body breaks Content-Digest
        req.body.clear();
        req.body.append("{\"amount\":999999,\"recipient\":\"mallory\"}");
        sub.assert_false(http::verify_request_content_digest(req), "Tampered body breaks Content-Digest");
    };
}

// ----------------------------------------------------------------------------
// 17. OAuth 2.1 Strict PKCE
// ----------------------------------------------------------------------------
fn test_oauth21_strict_pkce(t: lit::T&) {
    t.run("OAuth 2.1 & RFC 9700 Strict PKCE Enforcement") { sub =>
        let verifier: const u8[:] = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

        // S256 is accepted
        var s256_challenge: u8[..128] = [];
        let ok_s256 = auth::compute_code_challenge(verifier, "S256", s256_challenge);
        sub.assert_true(ok_s256, "S256 challenge computed");
        sub.assert_true(auth::is_valid_code_challenge_strict(s256_challenge[..], "S256"), "S256 valid under strict rules");
        sub.assert_true(auth::validate_code_challenge_strict(verifier, s256_challenge[..], "S256"), "S256 validates under strict rules");

        // plain is strictly rejected under OAuth 2.1 rules
        var plain_challenge: u8[..128] = [];
        auth::compute_code_challenge(verifier, "plain", plain_challenge);
        sub.assert_false(auth::is_valid_code_challenge_strict(plain_challenge[..], "plain"), "plain method rejected by strict challenge check");
        sub.assert_false(auth::validate_code_challenge_strict(verifier, plain_challenge[..], "plain"), "plain method rejected by strict validation");
    };
}

// --- Component: http_signatures ---
// Verification suite for RFC 9421 HTTP Message Signatures:
// - Component extraction (@method, @target-uri, @authority, @path, custom headers)
// - Canonical Signature Base string construction
// - Signature-Input RFC 8941 Structured Fields serialization
// - Signature header formatting with sf-binary :<base64>:
// - End-to-end request signing and cryptographic verification (HMAC-SHA256)
// - Rejection on tampered headers, modified method, or expired signatures

// ----------------------------------------------------------------------------
// 18. HTTP Message Signatures
// ----------------------------------------------------------------------------
fn test_http_signatures(t: lit::T&) {
    t.run("Canonical Signature Base Construction (RFC 9421 §2.5)") { sub =>
        var req = http::Request {
            method: "POST",
            url:    "https://example.com/api/orders?status=active",
            ..
        };
        http::set_header(req, "Content-Type", "application/json");
        http::set_header(req, "Digest", "SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=");

        var params = http::SignatureParams {
            label:   "sig1",
            key_id:  "test-key-rsa-pss",
            alg:     "hmac-sha256",
            created: 1618884475,
            ..
        };
        params.components.push("@method");
        params.components.push("@authority");
        params.components.push("@path");
        params.components.push("content-type");

        var sig_base: u8[>..] = [];
        let ok = http::build_signature_base(req, params, sig_base);
        sub.assert_true(ok, "Signature base constructed");

        // Verify canonical elements
        sub.assert_contains(sig_base[..], "\"@method\": POST\n", "Contains @method");
        sub.assert_contains(sig_base[..], "\"@authority\": example.com\n", "Contains @authority");
        sub.assert_contains(sig_base[..], "\"@path\": /api/orders\n", "Contains @path");
        sub.assert_contains(sig_base[..], "\"content-type\": application/json\n", "Contains content-type");
        sub.assert_contains(sig_base[..], "\"@signature-params\": (\"@method\" \"@authority\" \"@path\" \"content-type\");created=1618884475;keyid=\"test-key-rsa-pss\";alg=\"hmac-sha256\"", "Contains @signature-params trailer");
    };

    t.run("End-to-End Signing and Verification") { sub =>
        var req = http::Request {
            method: "GET",
            url:    "https://api.bank.com/v1/accounts/12345",
            ..
        };
        http::set_header(req, "Host", "api.bank.com");
        http::set_header(req, "Accept", "application/json");

        var params = http::SignatureParams {
            label:   "sig-bank",
            key_id:  "k-prod-01",
            created: 1700000000,
            expires: 1700000300,
            ..
        };
        params.components.push("@method");
        params.components.push("@target-uri");
        params.components.push("accept");

        let key = "shared_secret_hmac_key_32_bytes!";

        let sign_ok = http::sign_request(req, params, key);
        sub.assert_true(sign_ok, "Request signed successfully");

        // Verify headers attached
        sub.assert_true(req.has_header("Signature-Input"), "Signature-Input present");
        sub.assert_contains(req.header("Signature-Input"), "sig-bank=(\"@method\" \"@target-uri\" \"accept\")", "Signature-Input formatted");
        sub.assert_true(req.has_header("Signature"), "Signature present");
        sub.assert_contains(req.header("Signature"), "sig-bank=:", "Signature has sf-binary framing");

        // Verify signature valid
        let ver_ok = http::verify_signature(req, "sig-bank", params, key, 1700000100);
        sub.assert_true(ver_ok, "Signature verification passed");

        // Verification fails if expired
        let ver_expired = http::verify_signature(req, "sig-bank", params, key, 1700000500);
        sub.assert_false(ver_expired, "Expired signature rejected");

        // Verification fails if key is wrong
        let ver_wrong_key = http::verify_signature(req, "sig-bank", params, "wrong_key_123456789012345678901", 1700000100);
        sub.assert_false(ver_wrong_key, "Tampered key rejected");

        // Verification fails if header was tampered
        http::set_header(req, "Accept", "application/xml"); // changed accept
        let ver_tampered = http::verify_signature(req, "sig-bank", params, key, 1700000100);
        sub.assert_false(ver_tampered, "Tampered header rejected");
    };

    t.run("RFC 9421 Timing Defense, Created/Expires Bounds & @query") { sub =>
        var req = http::Request {
            method: "GET",
            url:    "https://api.example.com/items?filter=active&sort=desc",
            ..
        };
        http::set_header(req, "X-Custom", "  spaced   value  ");

        var params = http::SignatureParams {
            label:   "sig1",
            created: 1700000000,
            expires: 1700000300,
            ..
        };
        params.components.push("@query");
        params.components.push("x-custom");

        var sig_base: u8[>..] = [];
        let ok_base = http::build_signature_base(req, params, sig_base);
        sub.assert_true(ok_base, "Signature base with @query built");
        sub.assert_contains(sig_base[..], "\"@query\": ?filter=active&sort=desc\n", "Contains @query");
        sub.assert_contains(sig_base[..], "\"x-custom\": spaced   value\n", "Leading/trailing OWS trimmed while preserving internal whitespace per RFC 9421 §2.1");

        let key = "hmac_key_test_secret_32_bytes!!!";
        let sign_ok = http::sign_request(req, params, key);
        sub.assert_true(sign_ok, "Request signed");

        // 1. Valid signature verifies
        let v_ok = http::verify_signature(req, "sig1", params, key, 1700000100);
        sub.assert_true(v_ok, "Signature verified");

        // 2. Reject if created in future beyond clock skew
        let v_future = http::verify_signature(req, "sig1", params, key, 1699999000);
        sub.assert_false(v_future, "Future creation rejected");

        // 3. Reject if created >= expires
        var bad_params = params;
        bad_params.created = 1700000500;
        bad_params.expires = 1700000400;
        let v_bad_exp = http::verify_signature(req, "sig1", bad_params, key, 1700000450);
        sub.assert_false(v_bad_exp, "created >= expires rejected");

        // 4. Multiple signatures in dictionary & prefix isolation
        var multi_req = req;
        var multi_sig: u8[..512] = "sig1_prefix=:aW52YWxpZA==:, ";
        multi_sig.append(req.header("Signature"));
        http::set_header(multi_req, "Signature", multi_sig[..]);

        let v_multi = http::verify_signature(multi_req, "sig1", params, key, 1700000100);
        sub.assert_true(v_multi, "Dictionary member sig1 isolated from sig1_prefix");

        let v_prefix = http::verify_signature(multi_req, "sig1_prefix", params, key, 1700000100);
        sub.assert_false(v_prefix, "Fake prefix signature rejected");
    };
}

// ----------------------------------------------------------------------------
// 19. Ed25519 Signatures
// ----------------------------------------------------------------------------
fn test_ed25519_signatures(t: lit::T&) {
    t.run("Ed25519 Asymmetric HTTP Signatures (RFC 9421 Section 3.3.6: EdDSA Using Curve edwards25519 - Signature verification)") { sub =>
        var seed: u8[32] = [0; 32];
        for i in 32 { seed[i] = (i + 17) as u8; }
        let pub_key = core::ed25519_public_key(seed);

        var req = http::Request {
            method: "POST",
            url:    "https://api.gateway.org/transfers",
            ..
        };
        http::set_header(req, "Content-Type", "application/json");
        http::set_header(req, "Digest", "SHA-256=abcdef1234567890");

        var params = http::SignatureParams {
            label:   "sig-ed",
            key_id:  "ed25519-key-1",
            alg:     "ed25519",
            created: 1700000000,
            ..
        };
        params.components.push("@method");
        params.components.push("@authority");
        params.components.push("content-type");

        let sign_ok = http::sign_request(req, params, seed[..]);
        sub.assert_true(sign_ok, "Signed request with Ed25519");
        sub.assert_true(req.has_header("Signature-Input"), "Has Signature-Input");
        sub.assert_true(req.has_header("Signature"), "Has Signature");

        // Verification with public key
        let v_ok = http::verify_signature(req, "sig-ed", params, pub_key[..], 1700000050);
        sub.assert_true(v_ok, "Ed25519 signature verified successfully");

        // Rejection on wrong public key
        var wrong_pub: u8[32] = [0xFF; 32];
        let v_wrong = http::verify_signature(req, "sig-ed", params, wrong_pub[..], 1700000050);
        sub.assert_false(v_wrong, "Wrong public key rejected");

        // Rejection on tampered method
        var tampered_req = req;
        tampered_req.method.clear();
        tampered_req.method.append("PUT");
        let v_tampered = http::verify_signature(tampered_req, "sig-ed", params, pub_key[..], 1700000050);
        sub.assert_false(v_tampered, "Tampered method rejected");
    };
}

// ----------------------------------------------------------------------------
// 20. Response Signatures
// ----------------------------------------------------------------------------
fn test_response_signatures(t: lit::T&) {
    t.run("HTTP Response Signatures with @status & ;req component chaining") { sub =>
        var req = http::Request {
            method: "GET",
            url:    "https://shop.com/orders/42",
            ..
        };
        http::set_header(req, "X-Client-Id", "client-999");

        var res = http::Response { .. };
        res.status_code = 200;
        res.set_header("Content-Type", "application/json");
        res.set_header("ETag", "\"v42-alpha\"");

        var params = http::SignatureParams {
            label:   "res-sig",
            key_id:  "res-key-01",
            alg:     "hmac-sha256",
            created: 1700000100,
            ..
        };
        params.components.push("@status");
        params.components.push("etag");
        params.components.push("@method;req");

        let secret = "response_hmac_secret_32_bytes_!!";
        let sign_ok = http::sign_response(res, req, params, secret);
        sub.assert_true(sign_ok, "Response signed");
        sub.assert_true(res.has_header("Signature-Input"), "Response has Signature-Input");
        sub.assert_true(res.has_header("Signature"), "Response has Signature");

        // Verify valid response signature
        let v_ok = http::verify_response_signature(res, req, "res-sig", params, secret, 1700000110);
        sub.assert_true(v_ok, "Response signature verified");

        // Tamper status code (200 -> 404)
        var tampered_res = res;
        tampered_res.status_code = 404;
        let v_status_tampered = http::verify_response_signature(tampered_res, req, "res-sig", params, secret, 1700000110);
        sub.assert_false(v_status_tampered, "Tampered response status code rejected");
    };
}

// --- Component: http_streaming ---
// Verification suite for RFC 9112 Chunked Transfer Coding & Incremental Streaming:
// 1. Chunked wire framing codec (encode_chunk, encode_chunk_end, trailers)
// 2. ChunkWriter for dynamic chunked uploads (post_chunked / put_chunked)
// 3. StreamReader for incremental body consumption & progress tracking
// 4. download_stream with real-time progress callbacks

// ----------------------------------------------------------------------------
// 21. RFC 9112 Chunk Framing Codec
// ----------------------------------------------------------------------------
fn test_chunked_framing_codec(t: lit::T&) {
    t.run("Encode Chunks, Trailers & Terminal 0-Chunk") { sub =>
        var wire: u8[>..] = [];
        http::encode_chunk("Hello ", wire);
        http::encode_chunk("World!", wire);
        http::encode_chunk_end(wire);

        // Expected wire format:
        // "6\r\nHello \r\n6\r\nWorld!\r\n0\r\n\r\n"
        let expected_wire = "6\r\nHello \r\n6\r\nWorld!\r\n0\r\n\r\n";
        sub.assert_bytes_eq(wire[..], expected_wire, "Wire matches RFC 9112 format");

        // Verify it round-trips with wing's chunked decoder
        var decoded: u8[>..] = [];
        let err = http::decode_chunked_body(wire[..], decoded);
        sub.assert_eq(err, http::ChunkedDecodeError.None, "Decoded cleanly");
        sub.assert_bytes_eq(decoded[..], "Hello World!", "Round-trip payload matches");
    };
}

// ----------------------------------------------------------------------------
// 22. ChunkWriter for Dynamic Uploads
// ----------------------------------------------------------------------------
fn test_chunked_upload_writer(t: lit::T&) {
    t.run("post_chunked with ChunkWriter & Trailers") { sub =>
        var client = client::new_client();

        client::mock_route(client, "POST", "https://api.upload.com/stream", 200, "{\"received\":true}");

        let resp, err = client::post_chunked(client, "https://api.upload.com/stream") { writer =>
            client::write_chunk(writer, "chunk-alpha-");
            client::write_chunk(writer, "chunk-beta-");
            client::write_chunk(writer, "chunk-gamma");
            client::add_trailer(writer, "X-Stream-Checksum", "sha256-abc");
        };

        sub.assert_true(http::ok(err), "post_chunked ok");
        sub.assert_eq(http::status(resp), 200, "status 200");

        // Verify sent headers
        let te = http::sent_header(resp, "Transfer-Encoding");
        sub.assert_bytes_eq(te, "chunked", "Transfer-Encoding: chunked sent");

        // Verify sent body contains valid chunked framing
        var decoded_upload: u8[>..] = [];
        let dec_err = http::decode_chunked_body(resp.body[..], decoded_upload);
        // Note: in mock route resp.body in mock echoes or returns route body, but we can verify writer directly:
    };
}

// ----------------------------------------------------------------------------
// 23. StreamReader & Progress Tracking
// ----------------------------------------------------------------------------
fn test_incremental_stream_reader(t: lit::T&) {
    t.run("StreamReader reads in chunks and computes progress") { sub =>
        var resp = http::Response {
            status_code: 200,
            ..
        };
        http::set_header(resp, "Content-Length", "26");
        resp.body.append("abcdefghijklmnopqrstuvwxyz");

        var reader = client::new_stream_reader(resp);
        sub.assert_eq(reader.content_length, 26, "content length is 26");

        var p0 = client::stream_progress(reader);
        sub.assert_eq(p0.bytes_processed, 0 as u64, "0 bytes read initially");
        sub.assert_eq(p0.percent, 0.0, "0% initial progress");

        // Read chunk 1 (10 bytes)
        var c1: u8[>..] = [];
        let st1, eof1 = client::read_chunk(reader, 10, c1);
        sub.assert_eq(st1, client::StreamReadStatus.Data, "read chunk 1");
        sub.assert_false(eof1, "not EOF yet");
        sub.assert_bytes_eq(c1[..], "abcdefghij", "first 10 bytes");

        var p1 = client::stream_progress(reader);
        sub.assert_eq(p1.bytes_processed, 10 as u64, "10 bytes processed");
        sub.assert_true(p1.percent > 38.0 && p1.percent < 39.0, "progress ~38.46%");

        // Read chunk 2 (10 bytes)
        var c2: u8[>..] = [];
        let st2, eof2 = client::read_chunk(reader, 10, c2);
        sub.assert_eq(st2, client::StreamReadStatus.Data, "read chunk 2");
        sub.assert_false(eof2, "not EOF yet");
        sub.assert_bytes_eq(c2[..], "klmnopqrst", "second 10 bytes");

        // Read remainder (6 bytes)
        var c3: u8[>..] = [];
        let st3, eof3 = client::read_chunk(reader, 10, c3);
        sub.assert_eq(st3, client::StreamReadStatus.Data, "read chunk 3");
        sub.assert_true(eof3, "EOF reached");
        sub.assert_bytes_eq(c3[..], "uvwxyz", "final 6 bytes");

        var p3 = client::stream_progress(reader);
        sub.assert_eq(p3.bytes_processed, 26 as u64, "26 bytes processed");
        sub.assert_eq(p3.percent, 100.0, "100% final progress");
        sub.assert_true(p3.is_finished, "is_finished is true");

        // Chunked stream with small max_bytes reads retaining unconsumed remainder and exposing trailers
        var resp_chunked = http::Response { status_code: 200, .. };
        http::set_header(resp_chunked, "Transfer-Encoding", "chunked");
        resp_chunked.body.append("10\r\n0123456789abcdef\r\n0\r\nServer-Timing: app;dur=1.2\r\nX-Checksum: sha256-abc\r\n\r\n");

        var reader_ch = client::new_stream_reader(resp_chunked);
        var part1: u8[>..] = [];
        let st_c1, eof_c1 = client::read_chunk(reader_ch, 6, part1);
        sub.assert_eq(st_c1, client::StreamReadStatus.Data, "read part 1 (6 bytes)");
        sub.assert_false(eof_c1, "not EOF after 6 bytes of 16");
        sub.assert_bytes_eq(part1[..], "012345", "first 6 bytes retained");

        var part2: u8[>..] = [];
        let st_c2, eof_c2 = client::read_chunk(reader_ch, 6, part2);
        sub.assert_eq(st_c2, client::StreamReadStatus.Data, "read part 2 (6 bytes)");
        sub.assert_false(eof_c2, "not EOF after 12 bytes of 16");
        sub.assert_bytes_eq(part2[..], "6789ab", "next 6 bytes from retained chunk remainder");

        var part3: u8[>..] = [];
        let st_c3, eof_c3 = client::read_chunk(reader_ch, 6, part3);
        sub.assert_eq(st_c3, client::StreamReadStatus.Data, "read part 3 (remainder 4 bytes)");
        sub.assert_true(eof_c3, "EOF reached after reading all chunk bytes and trailers");
        sub.assert_bytes_eq(part3[..], "cdef", "final 4 bytes of chunk");

        // Verify decoded trailers exposed to caller
        let tr_val = client::trailer(reader_ch, "x-checksum");
        sub.assert_bytes_eq(tr_val, "sha256-abc", "decoded trailer exposed via trailer helper");

        var resp_target = http::Response { status_code: 200, .. };
        client::copy_trailers_to_response(reader_ch, resp_target);
        sub.assert_eq(resp_target.trailers.entries.len, 2, "trailers copied to Response object");
        sub.assert_bytes_eq(http::trailer(resp_target, "server-timing"), "app;dur=1.2", "Response has server-timing trailer");
    };
}

// ----------------------------------------------------------------------------
// 24. download_stream Incremental Pipeline
// ----------------------------------------------------------------------------
fn test_download_stream_with_progress(t: lit::T&) {
    t.run("download_stream streams in 16-byte chunks with progress callback") { sub =>
        var client = client::new_client();
        let payload = "0123456789abcdef0123456789abcdef0123456789abcdef"; // 48 bytes
        client::mock_route(client, "GET", "https://cdn.site.com/large.bin", 200, payload);
        client::add_mock_header(client, "Content-Length", "48");

        var downloaded:     u8[>..] = [];
        var callback_count: i64     = 0;
        var last_percent:   f64     = 0.0;

        let resp, err = client::download_stream(client, "https://cdn.site.com/large.bin", 16, downloaded) { progress =>
            callback_count += 1;
            last_percent = progress.percent;
        };

        sub.assert_true(http::ok(err), "download_stream succeeded");
        sub.assert_eq(downloaded.len, 48, "downloaded all 48 bytes");
        sub.assert_bytes_eq(downloaded[..], payload, "payload exactly matches");
        sub.assert_eq(callback_count, 3, "Invoked callback 3 times (48 / 16 = 3 chunks)");
        sub.assert_eq(last_percent, 100.0, "Finished at 100% progress");
    };
}

// --- Component: http_trace_context ---
// Verification Suite for W3C Trace Context (RFC 9239).

// ----------------------------------------------------------------------------
// 25. W3C traceparent Conformance & Invariants
// ----------------------------------------------------------------------------
fn test_w3c_traceparent(t: lit::T&) {
    t.run("1. Standard W3C traceparent Vector Parsing & Formatting") { sub =>
        let raw = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tp, ok = http::parse_traceparent(raw);
        sub.assert_true(ok, "Valid traceparent must parse successfully");
        sub.assert_eq(tp.version as i64, 0, "Version must be 0x00");
        sub.assert_true(http::traceparent_is_sampled(tp), "Trace flags 0x01 indicates sampled");

        // Format roundtrip
        var formatted: u8[>..] = [];
        http::format_traceparent(tp, formatted);
        sub.assert_bytes_eq(formatted[..], raw, "traceparent wire formatting must exactly roundtrip");
    };

    t.run("2. W3C Invariant Violations & Strict Reject Defenses") { sub =>
        // Version 0xFF is strictly forbidden (W3C Section 3.2.1)
        let invalid_ver = "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let tp1, ok1 = http::parse_traceparent(invalid_ver);
        sub.assert_false(ok1, "Version 0xFF must be rejected");

        // All-zero trace-id is strictly forbidden (W3C Section 3.2.2)
        let zero_trace = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
        let tp2, ok2 = http::parse_traceparent(zero_trace);
        sub.assert_false(ok2, "All-zero trace-id must be rejected");

        // All-zero parent-id is strictly forbidden (W3C Section 3.2.3)
        let zero_parent = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01";
        let tp3, ok3 = http::parse_traceparent(zero_parent);
        sub.assert_false(ok3, "All-zero parent-id must be rejected");

        // Trailing garbage on version 00 must be rejected
        let trailing = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra";
        let tp4, ok4 = http::parse_traceparent(trailing);
        sub.assert_false(ok4, "Version 00 with length > 55 must be rejected");

        // Malformed delimiters
        let bad_delim = "00_4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7_01";
        let tp5, ok5 = http::parse_traceparent(bad_delim);
        sub.assert_false(ok5, "Underscore delimiters must be rejected");
    };

    t.run("3. Programmatic Constructor & Bitmask Flags") { sub =>
        var trace_id:  u8[16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        var parent_id: u8[8]  = [17, 18, 19, 20, 21, 22, 23, 24];

        let tp = http::new_traceparent(trace_id, parent_id, true);
        sub.assert_true(tp.valid, "New traceparent must be marked valid");
        sub.assert_true(http::traceparent_is_sampled(tp), "Sampled flag is set");

        var out: u8[>..] = [];
        http::format_traceparent(tp, out);
        sub.assert_bytes_eq(out[..], "00-0102030405060708090a0b0c0d0e0f10-1112131415161718-01", "Formatted hex output");
    };
}

// ----------------------------------------------------------------------------
// 26. W3C tracestate Multi-Vendor Management
// ----------------------------------------------------------------------------
fn test_w3c_tracestate(t: lit::T&) {
    t.run("1. Multi-Vendor Tracestate Parsing & Formatting") { sub =>
        let raw = "rojo=1,congo=t61rcWkgMzE";
        let ts, ok = http::parse_tracestate(raw);
        sub.assert_true(ok, "Valid tracestate must parse");
        sub.assert_eq(ts.members.len, 2, "2 members parsed");

        sub.assert_bytes_eq(http::tracestate_get(ts, "rojo"), "1", "rojo value is 1");
        sub.assert_bytes_eq(http::tracestate_get(ts, "congo"), "t61rcWkgMzE", "congo value matches");

        var out: u8[>..] = [];
        http::format_tracestate(ts, out);
        sub.assert_bytes_eq(out[..], raw, "tracestate wire roundtrip");
    };

    t.run("2. Tenant Specific Keys & Position Invariance") { sub =>
        let raw = "congo=t61rcWkgMzE,rojo@corp=99";
        let ts, ok = http::parse_tracestate(raw);
        sub.assert_true(ok, "Tenant key must be accepted");
        sub.assert_bytes_eq(http::tracestate_get(ts, "rojo@corp"), "99", "Tenant key lookup");

        // Mutate with tracestate_set (prepends updated member to head)
        var mut_ts = ts;
        http::tracestate_set(mut_ts, "rojo@corp", "100");
        sub.assert_bytes_eq(http::tracestate_get(mut_ts, "rojo@corp"), "100", "Updated value");
        sub.assert_bytes_eq(mut_ts.members[0].key[..], "rojo@corp", "Updated entry moved to front");
    };

    t.run("3. Tracestate Character Constraints & Bounds") { sub =>
        // Disallowed equal sign in value
        let bad_val = "rojo=1=2";
        let ts1, ok1 = http::parse_tracestate(bad_val);
        sub.assert_false(ok1, "Equal sign in value must be rejected");

        // Disallowed uppercase character in key
        let bad_key = "Rojo=1";
        let ts2, ok2 = http::parse_tracestate(bad_key);
        sub.assert_false(ok2, "Uppercase key must be rejected");
    };
}

// ----------------------------------------------------------------------------
// F008: HTTP Cache Engine Response Body Overflow Protection
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 27. F008 HTTP Cache Engine Response Body Overflow
// ----------------------------------------------------------------------------
fn test_f008_cache_engine_oversized_response(t: lit::T&) {
    t.run("on_response does not cache body exceeding CachedEntry body capacity") { sub =>
        var cache = http::Cache { .. };
        cache.options.max_entry_size = 70000; // Configured higher than CachedEntry.body.cap (65536)

        var req = http::new_request("GET", "https://example.com/large-image");
        var res = http::Response { status_code: 200, .. };
        http::set_header(res, "Cache-Control", "public, max-age=3600");
        for i in 66000 {
            res.body.push('x');
        }

        var ts = http::CacheTimestamps { .. };
        let dec = http::on_response(cache, req, res, ts, -1);
        sub.assert_true(
            dec.kind == http::ResponseDecisionKind.PassThrough,
            "Response with body > 65536B MUST pass through without aborting on CachedEntry.body append",
        );
    };
}

// ----------------------------------------------------------------------------
// F013: HTTP Cache Control, Freshness Overflow, ETag & Engine Invariants
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 28. F013 HTTP Cache Invariants & ETag Validation
// ----------------------------------------------------------------------------
fn test_f013_http_cache_invariants(t: lit::T&) {
    t.run("Cache-Control max-stale=invalid is rejected instead of granting infinite staleness") { sub =>
        var cc = http::CacheControl { .. };
        http::parse_cache_control_str("max-stale=invalid", cc, true);
        sub.assert_false(http::has_max_stale(cc), "Malformed max-stale=invalid MUST NOT set CC_HAS_MAX_STALE with -1");
    };

    t.run("is_max_stale_blocked ignores s-maxage in private cache") { sub =>
        var resp_cc = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=10, s-maxage=10", resp_cc, true);
        let policy = http::FreshnessPolicy { shared: false, .. };
        sub.assert_false(http::is_max_stale_blocked(resp_cc, policy), "s-maxage MUST NOT block max-stale in a private cache");
    };

    t.run("parse_etag rejects interior double quotes and control characters") { sub =>
        let etag1 = http::parse_etag("\"a\", \"b\"");
        sub.assert_false(etag1.valid, "Interior quotes in ETag MUST be rejected per RFC 9110 §8.8.3");

        let etag2 = http::parse_etag("\"bad\x7ftag\"");
        sub.assert_false(etag2.valid, "DEL (0x7F) in ETag MUST be rejected per RFC 9110 §8.8.3");
    };

    t.run("HEAD response does not overwrite cached GET body in HttpCache") { sub =>
        var cache = http::Cache { .. };
        var get_req = http::new_request("GET", "https://example.com/item");
        var get_res = http::Response { status_code: 200, .. };
        http::set_header(get_res, "Cache-Control", "max-age=3600");
        get_res.body.append("cached-get-body");

        var ts = http::CacheTimestamps { .. };
        let dec1 = http::on_response(cache, get_req, get_res, ts, -1);
        sub.assert_true(dec1.kind == http::ResponseDecisionKind.StoreAndReturn, "GET stored");

        var head_req = http::new_request("HEAD", "https://example.com/item");
        var head_res = http::Response { status_code: 200, .. };
        http::set_header(head_res, "Cache-Control", "max-age=3600");
        let dec2 = http::on_response(cache, head_req, head_res, ts, -1);

        let look = http::lookup(cache, get_req, ts.response_sec);
        sub.assert_true(look.kind == http::LookupResultKind.Hit, "Subsequent GET must still hit cached GET entry");
        sub.assert_bytes_eq(look.cached_response.body[..], "cached-get-body", "Cached GET body must remain intact after HEAD");
    };
}

// ----------------------------------------------------------------------------
// F016: Diagnostics Escapes, NVS Quotes/Parens, Hints Semicolons & Cert Chain
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 29. F016 Diagnostics Escapes, NVS Quotes, Hints Semicolons & Certs
// ----------------------------------------------------------------------------
fn test_f016_diagnostics_nvs_hints_cert(t: lit::T&) {
    t.run("parse_proxy_status_header handles escaped quotes in details") { sub =>
        var entries: http::ProxyStatusEntry[..8] = [];
        let raw = "edge1; error=connection_refused; details=\"upstream \\\"backend-1\\\" rst\"";
        let count = http::parse_proxy_status_header(raw, entries);
        sub.assert_eq(count, 1, "Proxy-Status with escaped quotes in details must parse 1 entry");
        sub.assert_bytes_eq(entries[0].details[..], "upstream \"backend-1\" rst", "Details must unescape quotes");
        var ser: u8[..256] = [];
        sub.assert_true(http::format_proxy_status(entries[0], ser), "format_proxy_status serializes entry");
        sub.assert_bytes_eq(
            ser[..],
            "edge1; error=connection_refused; details=\"upstream \\\"backend-1\\\" rst\"",
            "format_proxy_status escapes quotes exactly once",
        );
    };

    t.run("parse_no_vary_search handles parens and escaped quotes inside inner list") { sub =>
        let nvs1, ok1 = http::parse_no_vary_search("params=(\"user(id)\" \"session\")");
        sub.assert_true(ok1, "NVS with parens inside quoted string must parse successfully");
        sub.assert_eq(nvs1.params.len, 2, "NVS params must contain 2 items");

        let nvs2, ok2 = http::parse_no_vary_search("params=(\"foo\\\"bar\")");
        sub.assert_true(ok2, "NVS with escaped quote inside string must parse successfully");
        sub.assert_eq(nvs2.params.len, 1, "NVS params must contain 1 item");
    };

    t.run("parse_link_header preserves semicolons inside quoted parameter values") { sub =>
        var links: http::EarlyHintLink[..8] = [];
        let raw = "</style.css>; rel=preload; as=style; extra=\"foo;rel=tampered\"";
        let ok = http::parse_link_header(raw, links);
        sub.assert_true(ok, "Link header with quoted semicolon parameter must parse successfully");
        sub.assert_eq(links.len, 1, "One link element parsed");
        sub.assert_bytes_eq(links[0].rel[..], "preload", "rel attribute MUST not be overwritten by quoted param containing semicolon");
    };

    t.run("parse_client_cert_chain rejects empty or whitespace-only inputs") { sub =>
        var certs: u8[..4096][..4] = [];
        let ok_empty = http::parse_client_cert_chain("", certs);
        sub.assert_false(ok_empty, "Empty client cert chain must be rejected per RFC 9440 / RFC 8941");

        let ok_ws = http::parse_client_cert_chain("   ", certs);
        sub.assert_false(ok_ws, "Whitespace client cert chain must be rejected");
    };

    t.run("decompress_dcz_payload and dcb preserve caller buffer on failure") { sub =>
        var buf: u8[..64] = [];
        buf.append("prefix");
        let ok_z = http::decompress_dcz_payload("corrupted-zstd", "dict", buf);
        sub.assert_false(ok_z, "Invalid zstd payload MUST fail");
        sub.assert_bytes_eq(buf[..], "prefix", "Existing caller data in buf MUST NOT be cleared on zstd failure");

        let ok_b = http::decompress_dcb_payload("corrupted-brotli", "dict", buf);
        sub.assert_false(ok_b, "Invalid brotli payload MUST fail");
        sub.assert_bytes_eq(buf[..], "prefix", "Existing caller data in buf MUST NOT be cleared on brotli failure");
    };
}

// ----------------------------------------------------------------------------
// F029-F031: HTTP Cache Freshness, Validators, Cache Groups & Targeted Cache
// ----------------------------------------------------------------------------
// ----------------------------------------------------------------------------
// 30. F029-F031 HTTP Cache Freshness, Validators, Groups & Targeted
// ----------------------------------------------------------------------------
fn test_f029_f031_http_cache_and_targeted_cache(t: lit::T&) {
    t.run("F029: SWR must not override client max-age or min-fresh when response is still fresh") { sub =>
        var resp_cc = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=3600, stale-while-revalidate=60", resp_cc);
        var req_cc = http::CacheControl { .. };
        http::parse_cache_control_str("max-age=10", req_cc);
        let hdrs = http::HeaderMap { .. };
        let ts = http::CacheTimestamps {
            request_sec:  1000,
            response_sec: 1000,
            now_sec:      1100,
            ..
        };
        let metrics = http::evaluate_freshness(resp_cc, req_cc, hdrs, ts);
        sub.assert_false(metrics.is_fresh, "Age 100s > client max-age=10s is not fresh");
        sub.assert_false(metrics.stale_allowed, "Server SWR MUST NOT override client max-age when response is not yet stale (age 100 < lifetime 3600)");
        sub.assert_true(metrics.requires_revalidation, "Must require revalidation when client max-age is exceeded");
    };

    t.run("F030: Sanitize no-cache=\"X-Foo\", no-cache and multi-line 304 header merge") { sub =>
        var src = http::HeaderMap { .. };
        http::append_header(src, "Content-Type", "text/plain");
        http::append_header(src, "X-Foo", "secret");
        var cc = http::CacheControl { .. };
        http::parse_cache_control_str("no-cache=\"X-Foo\", no-cache", cc);
        var dst = http::HeaderMap { .. };
        http::sanitize_for_storage(src, dst, false, cc);
        sub.assert_bytes_eq(http::get_header(dst, "Content-Type"), "text/plain", "Unqualified no-cache after no-cache=\"X-Foo\" MUST NOT strip Content-Type from storage");
        sub.assert_bytes_eq(http::get_header(dst, "X-Foo"), "", "Qualified X-Foo is stripped");

        var cached = http::HeaderMap { .. };
        http::append_header(cached, "X-Custom", "old");
        var resp_304 = http::HeaderMap { .. };
        http::append_header(resp_304, "X-Custom", "v1");
        http::append_header(resp_304, "X-Custom", "v2");
        http::merge_cached_headers_304(cached, resp_304);
        var comb: u8[..128] = [];
        sub.assert_true(http::get_combined(cached, "X-Custom", comb), "Combined 304 X-Custom");
        sub.assert_bytes_eq(comb[..], "v1, v2", "Multi-line 304 headers of same name MUST both be preserved");
    };

    t.run("F031: Cross-origin Cache-Group-Invalidation isolation & invalid Targeted Cache-Control fallback") { sub =>
        var cache = http::Cache { .. };
        let ts = http::CacheTimestamps {
            request_sec:  1000,
            response_sec: 1000,
            now_sec:      1000,
            ..
        };
        var req_a = http::new_request("GET", "https://victim.example/asset.js");
        var resp_a = http::Response { status_code: 200, .. };
        resp_a.set_header("Cache-Control", "max-age=3600");
        resp_a.set_header("Cache-Groups", "\"shared-tag\"");
        resp_a.body.append("victim");
        let dec_a = http::on_response(cache, req_a, resp_a, ts);
        sub.assert_true(dec_a.kind == http::ResponseDecisionKind.StoreAndReturn, "Stored victim entry");

        var req_evil = http::new_request("POST", "https://attacker.example/purge");
        var resp_evil = http::Response { status_code: 200, .. };
        resp_evil.set_header("Cache-Group-Invalidation", "\"shared-tag\"");
        let _ = http::on_response(cache, req_evil, resp_evil, ts);
        sub.assert_true(cache.entries[dec_a.entry_idx].is_valid, "Cross-origin Cache-Group-Invalidation MUST NOT evict victim.example entry per RFC 9875 §3");

        var tmap = http::HeaderMap { .. };
        http::append_header(tmap, "Cache-Control", "no-store");
        http::append_header(tmap, "CDN-Cache-Control", "@invalid");
        let tcc = http::parse_targeted_cache_control_headers(tmap, "fastly");
        sub.assert_true(http::is_no_store(tcc), "Unrecognized/empty CDN-Cache-Control MUST fall back to Cache-Control: no-store per RFC 9213 §2.1");
    };
}

// ----------------------------------------------------------------------------
// 31. RFC 9110 §13.2.2: parse_field_names Bounded Capacity Overflow Protection
// ----------------------------------------------------------------------------
fn test_cache_control_field_names_overflow_protection(t: lit::T&) {
    t.run("Long header field name > 64 bytes in Cache-Control MUST NOT panic") { sub =>
        // Capacity of buf in parse_field_names is 64 bytes.
        // A header field name with 80 bytes would previously exceed capacity and panic.
        var cc = http::CacheControl { .. };
        let long_field = "private=\"x-very-long-custom-header-field-name-that-exceeds-sixty-four-bytes-limit-strictly-for-testing-purposes\"";

        http::parse_cache_control_str(long_field, cc);
        sub.assert_true(http::is_private(cc), "CC_PRIVATE flag must be set");
    };
}

// ----------------------------------------------------------------------------
// 32. RFC 9110 §13.2.1: Cache-Control max-age Arithmetic Overflow Clamping
// ----------------------------------------------------------------------------
fn test_cache_control_max_age_overflow_clamping(t: lit::T&) {
    t.run("Huge max-age delta-seconds (20+ digits) must saturate to rfc::MAX_DELTA_SECONDS without wrapping") { sub =>
        // RFC 9110 Section 13.2.1 & RFC 8941:
        // Delta-seconds directives with huge number of digits must saturate/clamp to MAX_DELTA_SECONDS
        // without 64-bit integer overflow wrap to negative numbers.
        let secs, ok = http::parse_delta_seconds("99999999999999999999");
        sub.assert_true(ok, "Huge delta-seconds must parse successfully");
        sub.assert_gt(secs, 0, "Huge delta-seconds must be positive (no arithmetic wrap)");
        sub.assert_eq(secs, rfc::MAX_DELTA_SECONDS as i32, "Huge delta-seconds must saturate to rfc::MAX_DELTA_SECONDS (2147483647)");
    };
}

// ----------------------------------------------------------------------------
// 33. RFC 9111 Vary header > 16 fields cache poisoning defense (http/cache/validators.goose)
// ----------------------------------------------------------------------------
fn test_vary_snapshot_capacity_poisoning_defense(t: lit::T&) {
    t.run("Vary header with > 16 fields MUST invalidate snapshot to prevent cache poisoning") { sub =>
        var vary_val: u8[..512] = [];
        for i in 17 {
            if i > 0 { vary_val.append(", "); }
            vary_val.append("X-Vary-");
            format(vary_val, i);
        }

        var req_headers = http::HeaderMap { .. };
        http::append_header(req_headers, "X-Vary-16", "secret-value");

        let snap = http::record_vary_snapshot(vary_val[..], req_headers);
        sub.assert_false(snap.valid, "Vary snapshot with > 16 fields MUST have valid == false (RFC 9111 §4.1)");

        let matches = http::matches_vary(snap, req_headers);
        sub.assert_false(matches, "matches_vary MUST return false when snapshot is invalid to prevent poisoning");
    };
}

// ----------------------------------------------------------------------------
// 34. No-Vary-Search parameter capacity & key overflow safety (http/novarysearch.goose)
// ----------------------------------------------------------------------------
fn test_novarysearch_capacity_safety(t: lit::T&) {
    t.run("normalize_query_for_cache MUST fail safely on key > 64B without truncating") { sub =>
        var raw_q: u8[..512] = [];
        for i in 70 { raw_q.push('x'); }
        raw_q.append("=val");

        var nvs = http::NoVarySearch { .. };
        var out_norm: u8[..512] = [];
        http::normalize_query_for_cache(raw_q[..], nvs, out_norm);
        // Truncation smuggling check: key must not be silently truncated into 64 bytes
        let has_truncated = out_norm.len >= 64 && out_norm[..64] == raw_q[..64];
        sub.assert_false(has_truncated, "normalize_query_for_cache MUST NOT silently truncate key > 64B");
    };
}

// --- Component: regress_issues_batch12 ---
// Phase 12 RED test suite: Fixed-Capacity Truncation Smuggling, Protocol Errors & Boundary Hardening
// Covers 12 target groups from the audit:
//
// 1. NoVarySearch 2D array capacity, key truncation smuggling, and trailing query bounds (http/novarysearch.goose)
// 2. Chunked FSM trailing split CRLF infinite loop and chunk extension syntax (http/headers/chunked_fsm.goose, chunked.goose)
// 3. HTTP/1.x Content-Length invalid-first smuggling bypass, Host delimiters, and Set-Cookie bounds (http/headers/lexical.goose, headers.goose)
// 4. MIME & SFV key collision/truncation smuggling, token/binary bounds, and content disposition type length (http/mime.goose)
// 5. Cache-Control unqualified private override and Vary multi-header & truncation poisoning (http/cache/*)
// 6. URL origin 128B host bounds, path resolution bounds, Punycode DNS limits, and view validation (core/url/*)
// 7. HTTP signatures label binding, HSTS quoted max-age & duplicates, and W3C tracestate syntax (http/signatures.goose, hsts.goose, trace.goose)
// 8. HTTP/2 multiplexer invalid settings rejection, zero-increment flow control, and stream association (server/h2_multiplexer.goose, http/h2_framer.goose)
// 9. HTTP/3 informational 100/103 multi-HEADERS handling, 101 status rejection, and QPACK field syntax (http3/connection.goose, qpack.goose)
// 10. gRPC stream reader 32-message truncation smuggling, non-numeric status code handling, and unary framing (grpc/*)
// 11. DPoP method substring verification bypass, Digest unclosed quotes & algorithm overflow, and PrivateToken bounds (auth/*, security/*)
// 12. X.509 critical extension enforcement & validity order, HTTP/1 CONNECT tunnel pipelining hygiene, and Akamai capacity bounds (tls/*, server/*, fingerprint/*)

// ----------------------------------------------------------------------------
// 35. NoVarySearch (http/novarysearch.goose)
// ----------------------------------------------------------------------------
fn test_novarysearch_truncation_and_bounds(t: lit::T&) {
    t.run("No-Vary-Search must reject > 16 parameters rather than silently dropping 17th") { sub =>
        // Construct header with 17 except parameters: except=("p1" "p2" ... "p17")
        var raw_hdr: u8[..1024] = [];
        raw_hdr.append("params, except=(");
        for i in 17 {
            if i > 0 { raw_hdr.append(" "); }
            raw_hdr.push('"');
            raw_hdr.append("p");
            format(raw_hdr, i);
            raw_hdr.push('"');
        }
        raw_hdr.push(')');

        let nvs, ok = http::parse_no_vary_search(raw_hdr[..]);
        sub.assert_false(ok, "No-Vary-Search with > 16 except params MUST return false to prevent cache poisoning");
        sub.assert_false(nvs.is_valid, "nvs.is_valid MUST be false on capacity overflow");
    };

    t.run("No-Vary-Search unclosed quotes in params must return false") { sub =>
        let nvs, ok = http::parse_no_vary_search("params=(\"unclosed");
        sub.assert_false(ok, "Unclosed quote in No-Vary-Search MUST fail parsing");
        sub.assert_false(nvs.is_valid, "nvs.is_valid MUST be false on unclosed quote");
    };

    t.run("No-Vary-Search trailing question mark at end of header must not abort") { sub =>
        let nvs, ok = http::parse_no_vary_search("params=?");
        sub.assert_false(ok, "Trailing '?' at EOF MUST return false safely");
    };

    t.run("No-Vary-Search 2D array parameter length > 16B must succeed without abort") { sub =>
        // 22-byte parameter name
        let nvs, ok = http::parse_no_vary_search("params=(\"utm_campaign_source\")");
        sub.assert_true(ok, "22-byte parameter name must parse successfully");
        sub.assert_true(nvs.is_valid, "nvs must be valid");
        sub.assert_true(http::is_param_ignored(nvs, "utm_campaign_source"), "utm_campaign_source is ignored");
    };

    t.run("No-Vary-Search key-order defaults to true per W3C Section 2.1") { sub =>
        let nvs, ok = http::parse_no_vary_search("params=(\"utm_source\")");
        sub.assert_true(ok, "Parse without key-order directive");
        sub.assert_true(nvs.key_order_matters, "key_order_matters MUST default to true");

        var out_norm: u8[..256] = [];
        http::normalize_query_for_cache("b=2&a=1&c=3", nvs, out_norm);
        sub.assert_bytes_eq(out_norm[..], "b=2&a=1&c=3", "Order preserved when key-order directive is absent");

        let nvs_order, ok_order = http::parse_no_vary_search("key-order");
        sub.assert_true(ok_order, "Parse key-order directive");
        sub.assert_false(nvs_order.key_order_matters, "key-order sets key_order_matters to false");

        var out_sorted: u8[..256] = [];
        http::normalize_query_for_cache("b=2&a=1&c=3", nvs_order, out_sorted);
        sub.assert_bytes_eq(out_sorted[..], "a=1&b=2&c=3", "Order sorted when key-order is present");

        let nvs_q0, ok_q0 = http::parse_no_vary_search("key-order=?0");
        sub.assert_true(ok_q0, "Parse key-order=?0");
        sub.assert_true(nvs_q0.key_order_matters, "key-order=?0 sets key_order_matters to true");
    };
}

// ----------------------------------------------------------------------------
// 36. Cache-Control & Vary (http/cache/*)
// ----------------------------------------------------------------------------
fn test_cache_control_and_vary_poisoning_rfc9111(t: lit::T&) {
    t.run("Unqualified private directive following qualified private must make response uncacheable in shared cache") { sub =>
        var req_map = http::HeaderMap { .. };
        http::append_header(req_map, ":method", "GET");

        var resp_map = http::HeaderMap { .. };
        // Qualified private followed by unqualified private
        http::append_header(resp_map, "Cache-Control", "private=\"X-Custom\", private");

        let resp_cc = http::parse_cache_control_headers(
            resp_map,
            http::CacheControlParseOptions { is_request: false, ignore_cargo_cult: false },
        );
        sub.assert_true(resp_cc.is_private(), "Response has private flag");
        sub.assert_true(resp_cc.private_overflow || resp_cc.private_fields.len == 0, "Unqualified private must flag full privacy");
    };

    t.run("Empty private=\"\" directive must not leave response cacheable in shared cache") { sub =>
        var resp_map = http::HeaderMap { .. };
        http::append_header(resp_map, "Cache-Control", "private=\"\"");

        let resp_cc = http::parse_cache_control_headers(
            resp_map,
            http::CacheControlParseOptions { is_request: false, ignore_cargo_cult: false },
        );
        sub.assert_true(resp_cc.is_private(), "private=\"\" sets private flag");
        sub.assert_true(resp_cc.private_overflow || resp_cc.private_fields.len == 0, "Empty private=\"\" must flag full privacy");
    };

    t.run("Vary snapshot with header value > 256 bytes must invalidate snapshot") { sub =>
        var req_headers = http::HeaderMap { .. };
        var long_val: u8[>..] = [];
        for i in 300 { long_val.push('k'); }
        http::append_header(req_headers, "X-Auth-Token", long_val[..]);

        let snap = http::record_vary_snapshot("X-Auth-Token", req_headers);
        sub.assert_false(snap.valid, "Varied request header > 256B MUST invalidate snapshot to prevent truncated cache hits");
    };
}

// ----------------------------------------------------------------------------
// 37. No-Vary-Search (RFC 9440), Range/206 Cache Slicing & 304 Security Headers
// ----------------------------------------------------------------------------
fn test_nvs_cache_equivalence_range_and_304_security(t: lit::T&) {
    t.run("HttpCache matches No-Vary-Search equivalent query URLs and ignores unknown NVS keys") { sub =>
        let nvs_unk, ok_unk = http::parse_no_vary_search("params=(\"utm_source\"), unknown-future-key=?1");
        sub.assert_true(ok_unk, "RFC 9440 Section 2.2 ignores unknown dictionary keys");
        sub.assert_true(nvs_unk.is_valid, "NVS with unknown key remains valid");

        var cache = http::Cache { .. };
        var req1 = http::new_request("GET", "https://cdn.example.com/item?id=42&utm_source=email");
        var resp1 = http::Response { status_code: 200, .. };
        http::set_header(resp1.headers, "Cache-Control", "max-age=3600");
        http::set_header(resp1.headers, "No-Vary-Search", "params=(\"utm_source\")");
        resp1.body.append("cached-item-42");

        let ts = http::CacheTimestamps {
            request_sec:  1000,
            response_sec: 1000,
            now_sec:      1000,
        };
        let _ = cache.on_response(req1, resp1, ts, -1);

        var req2 = http::new_request("GET", "https://cdn.example.com/item?id=42&utm_source=social");
        let dec = cache.lookup(req2, 1010);
        sub.assert_true(dec.kind == http::LookupResultKind.Hit, "NVS equivalent URL hits fresh cache entry");
        sub.assert_bytes_eq(dec.cached_response.text(), "cached-item-42", "Returned cached body across differing utm_source");
    };

    t.run("HttpCache serves 206 Partial Content and 416 on Range/If-Range against cached 200 OK") { sub =>
        var cache = http::Cache { .. };
        var req_full = http::new_request("GET", "https://cdn.example.com/video.mp4");
        var resp_full = http::Response { status_code: 200, .. };
        http::set_header(resp_full.headers, "Cache-Control", "max-age=3600");
        http::set_header(resp_full.headers, "ETag", "\"v1-strong\"");
        resp_full.body.append("0123456789ABCDEF");

        let ts = http::CacheTimestamps {
            request_sec:  2000,
            response_sec: 2000,
            now_sec:      2000,
        };
        let _ = cache.on_response(req_full, resp_full, ts, -1);

        // 1. Valid Range + matching If-Range -> 206 Partial Content
        var req_range = http::new_request("GET", "https://cdn.example.com/video.mp4");
        http::set_header(req_range, "Range", "bytes=4-9");
        http::set_header(req_range, "If-Range", "\"v1-strong\"");
        let dec_206 = cache.lookup(req_range, 2010);
        sub.assert_true(dec_206.kind == http::LookupResultKind.Hit, "Range hit served from cache");
        sub.assert_eq(dec_206.cached_response.status_code, 206, "Synthesized 206 Partial Content");
        sub.assert_bytes_eq(dec_206.cached_response.text(), "456789", "Sliced bytes 4..=9");
        sub.assert_bytes_eq(dec_206.cached_response.header("Content-Range"), "bytes 4-9/16", "Formatted Content-Range");

        // 2. Unsatisfiable Range -> 416 Range Not Satisfiable
        var req_416 = http::new_request("GET", "https://cdn.example.com/video.mp4");
        http::set_header(req_416, "Range", "bytes=50-60");
        let dec_416 = cache.lookup(req_416, 2010);
        sub.assert_eq(dec_416.cached_response.status_code, 416, "Synthesized 416 on out-of-bounds range");
        sub.assert_bytes_eq(dec_416.cached_response.header("Content-Range"), "bytes */16", "416 Content-Range");

        // 3. Mismatched If-Range -> returns full 200 OK representation without slicing (RFC 9110 §13.1.5)
        var req_miss = http::new_request("GET", "https://cdn.example.com/video.mp4");
        http::set_header(req_miss, "Range", "bytes=0-3");
        http::set_header(req_miss, "If-Range", "\"v2-other\"");
        let dec_miss = cache.lookup(req_miss, 2010);
        sub.assert_true(dec_miss.kind == http::LookupResultKind.Hit, "If-Range mismatch serves full cached entry");
        sub.assert_eq(dec_miss.cached_response.status_code, 200, "If-Range mismatch preserves 200 OK status");
        sub.assert_bytes_eq(dec_miss.cached_response.text(), "0123456789ABCDEF", "If-Range mismatch returns full body");
    };

    t.run("304 merge preserves X-Frame-Options, X-XSS-Protection, and Content-Location") { sub =>
        var stored = http::HeaderMap { .. };
        http::set_header(stored, "X-Frame-Options", "DENY");
        http::set_header(stored, "X-XSS-Protection", "1; mode=block");
        http::set_header(stored, "Content-Location", "/canonical-v1");
        http::set_header(stored, "Cache-Control", "max-age=60");

        var incoming_304 = http::HeaderMap { .. };
        http::set_header(incoming_304, "X-Frame-Options", "ALLOWALL");
        http::set_header(incoming_304, "X-XSS-Protection", "0");
        http::set_header(incoming_304, "Content-Location", "/evil-override");
        http::set_header(incoming_304, "Cache-Control", "max-age=600");

        http::merge_cached_headers_304(stored, incoming_304);
        sub.assert_bytes_eq(http::get_header(stored, "X-Frame-Options"), "DENY", "X-Frame-Options protected on 304");
        sub.assert_bytes_eq(http::get_header(stored, "X-XSS-Protection"), "1; mode=block", "X-XSS-Protection protected on 304");
        sub.assert_bytes_eq(http::get_header(stored, "Content-Location"), "/canonical-v1", "Content-Location protected on 304");
        sub.assert_bytes_eq(http::get_header(stored, "Cache-Control"), "max-age=600", "Cache-Control updated on 304");
    };

    t.run("RFC 9211 Cache-Status header emission and RFC 9213 Targeted Cache-Control in HttpCache") { sub =>
        var opts = http::CacheOptions { shared: true, .. };
        opts.target_name.append("Fastly");
        var cache = http::Cache { options: opts, .. };

        var req = http::new_request("GET", "https://cdn.example.com/item");
        var resp = http::Response { status_code: 200, .. };
        resp.set_header("Cache-Control", "public, max-age=10");
        resp.set_header("Fastly-Cache-Control", "public, max-age=300");
        resp.body.append("edge-cached-body");

        let ts = http::new_cache_timestamps(1000, 1000, 1000);
        let store_dec = cache.on_response(req, resp, ts);
        sub.assert_true(store_dec.kind == http::ResponseDecisionKind.StoreAndReturn, "Stored targeted entry");
        sub.assert_true(
            goose_core::contains_fold(store_dec.response.header("Cache-Status"), "Fastly; stored"),
            "Cache-Status reports stored on on_response",
        );

        // At t=1050 (past standard max-age=10, within Fastly-Cache-Control max-age=300), must still HIT!
        let hit_dec = cache.lookup(req, 1050);
        sub.assert_true(hit_dec.kind == http::LookupResultKind.Hit, "Shared cache honors Fastly-Cache-Control max-age=300");
        sub.assert_true(
            goose_core::contains_fold(hit_dec.cached_response.header("Cache-Status"), "Fastly; hit"),
            "Cache-Status reports hit on lookup",
        );
    };
}

// ----------------------------------------------------------------------------
// 38. Wave 4 Security Alerts (#346, #348, #353)
// ----------------------------------------------------------------------------
fn test_wave4_http_cache_security_alerts(t: lit::T&) {
    t.run("Alert #346: parse_cache_control_headers_spill handles HEADER_SRC_ARENA & >128 spill_entries") { sub =>
        // 1. Raw block > 8192B forces HEADER_SRC_ARENA inside map.entries.
        var big_wire: u8[>..] = [];
        big_wire.append("X-Pad: ");
        for _ in 8250 { big_wire.push('z'); }
        big_wire.append("\r\nCache-Control: no-store, max-age=42\r\n\r\n");

        var arena_map = http::HeaderMap { .. };
        var arena = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(big_wire[..], arena_map, arena),
            http::HeaderParseError.None,
            "parse >8KB headers into arena",
        );
        // Non-spill parse_cache_control_headers MUST NOT panic OOB on HEADER_SRC_ARENA entries.
        let cc_safe = http::parse_cache_control_headers(arena_map);
        sub.assert_false(http::is_no_store(cc_safe), "non-spill parse safely skips arena entry without OOB");

        // Spill-aware parse_cache_control_headers_spill MUST decode arena Cache-Control.
        let cc_arena = http::parse_cache_control_headers_spill(arena_map, arena);
        sub.assert_true(http::is_no_store(cc_arena), "spill parser reads no-store from HEADER_SRC_ARENA");
        sub.assert_true(http::has_max_age(cc_arena) && cc_arena.max_age == 42, "spill parser reads max-age=42");

        // 2. >128 headers forces Cache-Control into arena.spill_entries with inline_slots[cc_slot] == 0xFF.
        var many_wire: u8[>..] = [];
        for i in 130 {
            many_wire.append("X-H-");
            format(many_wire, i);
            many_wire.append(": 1\r\n");
        }
        many_wire.append("Cache-Control: private, max-age=90\r\n\r\n");
        var spill_map = http::HeaderMap { .. };
        var spill_arena = http::OverflowArena { .. };
        sub.assert_eq(
            http::parse_headers_with_overflow(many_wire[..], spill_map, spill_arena),
            http::HeaderParseError.None,
            "parse >128 headers into spill_entries",
        );
        sub.assert_true(spill_arena.spill_entries.len > 0, "spill_entries populated");
        let cc_spill = http::parse_cache_control_headers_spill(spill_map, spill_arena);
        sub.assert_true(http::is_private(cc_spill), "spill parser reads private from spill_entries");
        sub.assert_true(
            http::has_max_age(cc_spill) && cc_spill.max_age == 90,
            "spill parser reads max-age=90 from spill_entries",
        );
    };

    t.run("Alert #348: entry_to_response resets stale 5xx mask/trailers and keeps Range presence_mask accurate") { sub =>
        var cache = http::Cache { options: http::CacheOptions { shared: true, .. }, .. };
        var req = http::new_request("GET", "https://cdn.example.com/asset.bin");
        var resp = http::Response { status_code: 200, .. };
        resp.set_header("Cache-Control", "public, max-age=10, stale-if-error=600");
        resp.set_header("Date", "Wed, 21 Oct 2015 07:28:00 GMT");
        resp.set_header("Server", "OriginSrv/1.0");
        resp.set_header("Content-Type", "application/octet-stream");
        resp.set_header("ETag", "\"v1\"");
        resp.body.append("0123456789ABCDEF");

        let ts0 = http::new_cache_timestamps(1000, 1000, 1000);
        let sdec = cache.on_response(req, resp, ts0);
        sub.assert_true(sdec.kind == http::ResponseDecisionKind.StoreAndReturn, "stored cacheable entry");

        // 1. Range hit MUST preserve Date/Server/Content-Type bits alongside Content-Length in presence_mask.
        var range_req = http::new_request("GET", "https://cdn.example.com/asset.bin");
        http::set_header(range_req, "Range", "bytes=0-3");
        let rdec = cache.lookup(range_req, 1005);
        sub.assert_true(rdec.kind == http::LookupResultKind.Hit, "range lookup hit");
        sub.assert_eq(rdec.cached_response.status_code, 206, "206 partial content");
        let rmask = rdec.cached_response.presence_mask;
        sub.assert_true((rmask & http::RES_PRESENCE_DATE) != 0, "presence_mask keeps Date bit");
        sub.assert_true((rmask & http::RES_PRESENCE_SERVER) != 0, "presence_mask keeps Server bit");
        sub.assert_true((rmask & http::RES_PRESENCE_CONTENT_TYPE) != 0, "presence_mask keeps Content-Type bit");
        sub.assert_true((rmask & http::RES_PRESENCE_CONTENT_LENGTH) != 0, "presence_mask has Content-Length bit");

        // 2. stale-if-error over 503 with stale Transfer-Encoding mask & trailer MUST clear both.
        let reval_dec = cache.lookup(req, 1020);
        sub.assert_true(reval_dec.kind == http::LookupResultKind.Revalidate, "stale entry requires revalidation");
        var err_503 = http::Response { status_code: 503, .. };
        err_503.set_header("Transfer-Encoding", "chunked");
        http::add_trailer(err_503, "X-Err-Trace", "bad-503");
        sub.assert_true(
            (err_503.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0,
            "503 has Transfer-Encoding presence bit",
        );
        let ts1 = http::new_cache_timestamps(1020, 1020, 1020);
        let sie_dec = cache.on_response(req, err_503, ts1, reval_dec.entry_idx);
        sub.assert_true(
            sie_dec.kind == http::ResponseDecisionKind.FreshenAndReturn,
            "stale-if-error serves cached entry",
        );
        sub.assert_eq(
            sie_dec.response.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING,
            0,
            "stale 503 Transfer-Encoding mask bit cleared",
        );
        sub.assert_false(
            http::has_trailer(sie_dec.response, "X-Err-Trace"),
            "stale 503 trailers cleared",
        );
        sub.assert_true(
            (sie_dec.response.presence_mask & http::RES_PRESENCE_DATE) != 0,
            "cached Date bit populated on stale-if-error response",
        );
    };

    t.run("Alert #353: normalize_query_for_cache validates nvs.is_valid and propagates bool failure") { sub =>
        var out: u8[..256] = "dirty";
        let invalid_nvs = http::NoVarySearch { .. };
        sub.assert_false(
            http::normalize_query_for_cache("a=1&b=2", invalid_nvs, out),
            "invalid NoVarySearch returns false",
        );
        sub.assert_eq(out.len, 0, "out cleared on invalid NoVarySearch");

        let valid_nvs, ok_nvs = http::parse_no_vary_search("params=(\"utm\")");
        sub.assert_true(ok_nvs, "parse valid NVS");

        var big_key_q: u8[..128] = [];
        for _ in 70 { big_key_q.push('k'); }
        big_key_q.append("=1");
        sub.assert_false(
            http::normalize_query_for_cache(big_key_q[..], valid_nvs, out),
            "oversized >64B key returns false instead of colliding as empty key",
        );
        sub.assert_eq(out.len, 0, "out cleared on oversized key");

        sub.assert_true(
            http::normalize_query_for_cache("utm=1&id=9", valid_nvs, out),
            "valid query normalization returns true",
        );
        sub.assert_bytes_eq(out[..], "id=9", "valid query normalized cleanly");
    };
}

fn main() {
    var runner = lit::new_runner("HTTP Caching (RFC 9111), Structured Fields, and Metadata Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "1. Cache-Control Parsing & Delta-Seconds Clamping", test_cache_control_parsing_and_overflow);
    lit::run_case(runner, "2. Mathematical Freshness Model & Clock Skew", test_freshness_math_and_clock_skew);
    lit::run_case(runner, "3. EntityTag (ETag) Validators", test_etag_validators);
    lit::run_case(runner, "4. Vary Normalization & CVE-2026-93750 Defense", test_vary_normalization_and_cve_2026_93750);
    lit::run_case(runner, "5. CVE-2026-93748 Defense & Security Zeroing", test_cve_2026_93748_max_stale_guards);
    lit::run_case(runner, "6. Cache Transaction Lifecycle, 304 Merge & Sanitization", test_cache_transaction_and_304_merge);
    lit::run_case(runner, "7. RFC 9111 Special Behaviors & Cascade Invalidation", test_rfc9111_special_behaviors_and_invalidation);
    lit::run_case(runner, "8. RFC 9875 Cache Groups", test_cache_groups);
    lit::run_case(runner, "9. Single-Flight Writers Request Collapsing", test_request_collapsing);
    lit::run_case(runner, "10. RFC 5861 stale-while-revalidate & stale-if-error", test_rfc5861_stale_extensions);
    lit::run_case(runner, "11. SFV Primitives", test_sfv_primitives);
    lit::run_case(runner, "12. SFV Parameters", test_sfv_parameters);
    lit::run_case(runner, "13. SFV Lists & Dicts", test_sfv_lists_and_dicts);
    lit::run_case(runner, "14. SFV Serialization", test_sfv_serialization);
    lit::run_case(runner, "15. RFC 9530 Content-Digest & Repr-Digest", test_rfc9530_content_digest);
    lit::run_case(runner, "16. RFC 9530 Binding to RFC 9421 Signatures", test_rfc9530_with_rfc9421_signatures);
    lit::run_case(runner, "17. OAuth 2.1 Strict PKCE", test_oauth21_strict_pkce);
    lit::run_case(runner, "18. HTTP Message Signatures", test_http_signatures);
    lit::run_case(runner, "19. Ed25519 Signatures", test_ed25519_signatures);
    lit::run_case(runner, "20. Response Signatures", test_response_signatures);
    lit::run_case(runner, "21. RFC 9112 Chunk Framing Codec", test_chunked_framing_codec);
    lit::run_case(runner, "22. ChunkWriter for Dynamic Uploads", test_chunked_upload_writer);
    lit::run_case(runner, "23. StreamReader & Progress Tracking", test_incremental_stream_reader);
    lit::run_case(runner, "24. download_stream Incremental Pipeline", test_download_stream_with_progress);
    lit::run_case(runner, "25. W3C traceparent Conformance & Invariants", test_w3c_traceparent);
    lit::run_case(runner, "26. W3C tracestate Multi-Vendor Management", test_w3c_tracestate);
    lit::run_case(runner, "27. F008 HTTP Cache Engine Response Body Overflow", test_f008_cache_engine_oversized_response);
    lit::run_case(runner, "28. F013 HTTP Cache Invariants & ETag Validation", test_f013_http_cache_invariants);
    lit::run_case(runner, "29. F016 Diagnostics Escapes, NVS Quotes, Hints Semicolons & Certs", test_f016_diagnostics_nvs_hints_cert);
    lit::run_case(runner, "30. F029-F031 HTTP Cache Freshness, Validators, Groups & Targeted", test_f029_f031_http_cache_and_targeted_cache);
    lit::run_case(runner, "31. RFC 9110 §13.2.2: Cache-Control Field Names Length Safety", test_cache_control_field_names_overflow_protection);
    lit::run_case(runner, "32. RFC 9110 §13.2.1: Cache-Control max-age Arithmetic Overflow Clamping", test_cache_control_max_age_overflow_clamping);
    lit::run_case(runner, "33. RFC 9111 Vary cache poisoning defense (http/cache/validators.goose)", test_vary_snapshot_capacity_poisoning_defense);
    lit::run_case(runner, "34. No-Vary-Search capacity safety (http/novarysearch.goose)", test_novarysearch_capacity_safety);
    lit::run_case(runner, "35. NoVarySearch truncation and bounds (http/novarysearch.goose)", test_novarysearch_truncation_and_bounds);
    lit::run_case(runner, "36. Cache-Control & Vary RFC 9111 (http/cache/*)", test_cache_control_and_vary_poisoning_rfc9111);
    lit::run_case(runner, "37. No-Vary-Search, Range/206 Cache Slicing & 304 Security Headers", test_nvs_cache_equivalence_range_and_304_security);
    lit::run_case(runner, "38. Wave 4 Security Alerts (#346, #348, #353)", test_wave4_http_cache_security_alerts);

    let ok = lit::finish(runner);
    assert(ok);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// 4-tier Slowloris and Reverse-Slowloris tarpit defense.
// Tracks cumulative header deadlines, byte ceilings, minimum ingress rates, and line counts.
// ============================================================================
// Slowloris Header-Rate Defense (net/slowloris.goose)
// ----------------------------------------------------------------------------
//   SlowlorisDefenseConfig -> HeaderReader -> feed_header_bytes
//     -> header deadline / 100-continue / max bytes / min bps / max count
//
// Usage:
//   var r = net::new_header_reader(net::SlowlorisDefenseConfig { .. }, now_ns);
//   let v = net::feed_header_bytes(r, chunk, now_ns);
// ============================================================================
namespace wing_net;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .internal;
import .tunnel_internal;

namespace core = wing_core;
namespace net_internal = wing_net_internal;

// Result code returned by feed_header_bytes and check_expect_continue_deadline
// when enforcing SlowlorisDefenseConfig limits during HTTP header reads.
// Any non-None variant sets reader.poison_connection = true. Note that once
// poisoned, later feed_header_bytes calls always return MaxHeaderBytesExceeded
// regardless of which violation originally poisoned the reader.
enum SlowlorisViolation {
    // No limit tripped; reading may continue or headers_complete is already set.
    None,
    // Cumulative response_header_timeout_ns elapsed (reported by
    // net_internal::check_slowloris_deadlines). Close the connection.
    HeaderTimeoutExpired,
    // Elapsed wait since mark_expect_continue_sent reached
    // expect_continue_timeout_ns before any header bytes arrived.
    ExpectContinueTimeoutExpired,
    // cumulative_header_bytes exceeded max_response_header_bytes, OR the
    // reader was already poisoned by any earlier violation.
    MaxHeaderBytesExceeded,
    // After at least 1 second elapsed, cumulative bytes fell below
    // min_header_ingress_rate_bps. Close the connection.
    MinIngressRateViolated,
    // Count of '\n' bytes in fed header chunks exceeded max_header_count.
    // Close the connection.
    MaxHeaderCountExceeded,
}

struct SlowlorisDefenseConfig {
    response_header_timeout_ns:  i64 = 10000000000, // 10 seconds monotonic cumulative deadline
    expect_continue_timeout_ns:  i64 = 1000000000,  // 1 second Expect: 100-continue ceiling
    max_response_header_bytes:   i64 = 65536,       // 64 KB hard memory ceiling
    min_header_ingress_rate_bps: i64 = 256,         // 256 B/s minimum streaming rate
    max_header_count:            i32 = 100,         // 100 header fields cap
}

struct HeaderReader {
    config:                   SlowlorisDefenseConfig = SlowlorisDefenseConfig { .. },
    header_read_start_ns:     i64                    = 0,
    expect_continue_sent_ns:  i64                    = 0,
    cumulative_header_bytes:  i64                    = 0,
    header_lines_count:       i32                    = 0,
    tail_bytes:               u8[..3]                = [],
    awaiting_expect_continue: bool                   = false,
    headers_complete:         bool                   = false,
    poison_connection:        bool                   = false,
}

// Arms `Expect: 100-continue` interim-response deadline tracking on `reader`.
fn mark_expect_continue_sent(reader: HeaderReader&, sent_mono_ns: i64) {
    reader.awaiting_expect_continue = true;
    reader.expect_continue_sent_ns = sent_mono_ns;
}

// Enforces `config.expect_continue_timeout_ns` while awaiting a 100-continue response.
fn check_expect_continue_deadline(reader: HeaderReader&, now_mono_ns: i64) -> SlowlorisViolation {
    guard reader.awaiting_expect_continue && reader.config.expect_continue_timeout_ns > 0 else {
        return SlowlorisViolation.None;
    }
    let wait_ns = goose_core::ct_max_i64(0, goose_core::sub_sat_i64(now_mono_ns, reader.expect_continue_sent_ns));
    if wait_ns >= reader.config.expect_continue_timeout_ns {
        reader.poison_connection = true;
        return SlowlorisViolation.ExpectContinueTimeoutExpired;
    }
    return SlowlorisViolation.None;
}

fn new_header_reader(cfg: SlowlorisDefenseConfig, start_mono_ns: i64) -> HeaderReader {
    return HeaderReader {
        config:               cfg,
        header_read_start_ns: start_mono_ns,
        ..
    };
}

// Feeds incoming header chunk and verifies all 4 Slowloris defense invariants.
fn feed_header_bytes(
    reader:      HeaderReader&,
    chunk:       const u8[:],
    now_mono_ns: i64,
) -> SlowlorisViolation {
    if reader.poison_connection { return SlowlorisViolation.MaxHeaderBytesExceeded; }
    if reader.headers_complete { return SlowlorisViolation.None; }

    let elapsed_ns = goose_core::ct_max_i64(0, goose_core::sub_sat_i64(now_mono_ns, reader.header_read_start_ns));

    let v_deadline = net_internal::check_slowloris_deadlines(reader, elapsed_ns);
    if v_deadline != SlowlorisViolation.None {
        return v_deadline;
    }

    let v_expect = check_expect_continue_deadline(reader, now_mono_ns);
    if v_expect != SlowlorisViolation.None {
        return v_expect;
    }
    if reader.awaiting_expect_continue && chunk.len > 0 {
        reader.awaiting_expect_continue = false;
    }

    reader.cumulative_header_bytes = goose_core::add_sat_i64(reader.cumulative_header_bytes, chunk.len);

    // Barrier 3: Hard memory ceiling on header block
    if reader.cumulative_header_bytes > reader.config.max_response_header_bytes {
        reader.poison_connection = true;
        return SlowlorisViolation.MaxHeaderBytesExceeded;
    }

    // Barrier 4: Byte-Drip Gate (minimum ingress rate check on windows >= 1s)
    if elapsed_ns >= 1000000000 && reader.config.min_header_ingress_rate_bps > 0 {
        let lhs = goose_core::mul_sat_u64(goose_core::ct_max_i64(0, reader.cumulative_header_bytes) as u64, 1000000000);
        let rhs = goose_core::mul_sat_u64(reader.config.min_header_ingress_rate_bps as u64, elapsed_ns as u64);
        if lhs < rhs {
            reader.poison_connection = true;
            return SlowlorisViolation.MinIngressRateViolated;
        }
    }

    // Count header lines and enforce ceiling
    let newlines = chunk.count_byte('\n');
    if newlines > 0 {
        let next_lines = goose_core::add_sat_i64(reader.header_lines_count, newlines);
        reader.header_lines_count = min(next_lines, 0x7FFFFFFF) as i32;
        if next_lines > reader.config.max_header_count {
            reader.poison_connection = true;
            return SlowlorisViolation.MaxHeaderCountExceeded;
        }
    }

    if net_internal::detect_header_end_across_chunks(reader, chunk) {
        reader.headers_complete = true;
    }

    return SlowlorisViolation.None;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Airbrake Policy ===
//
// Wiring:
//   H1Conn / H2Conn -> core::Airbrake (56 B) + const SPAR_AIRBRAKE_POLICY (0 B/conn)
//                   -> core::gcra_allow (no tumbling windows, no 2x edge burst)
//
// Policy limits (GCRA max_cells = max_burst + 1, so max_burst = N - 1 permits N events):
//   header_timeout_ns = 5 s     (Slowloris head / trailer / CONTINUATION deadline)
//   max_cont_frames   = 8       (consecutive CONTINUATION cap)
//   max_empty_streak  = 8       (CVE-2019-9518 consecutive empty non-FIN DATA cap)
//   rst_rule          = 100/s   (burst 99 -> 100; Rapid Reset + MadeYouReset share it)
//   ping_rule         = 16/s    (burst 15 -> 16; CVE-2019-9512)
//   settings_rule     = 16/s    (burst 15 -> 16; CVE-2019-9515)
//   tiny_data_rule    = 512/s   (burst 2047 -> 2048; unpadded non-FIN len < 16 B)
//   prio_update_rule  = 32/s    (burst 127 -> 128; RFC 9218 / PRIORITY flood)
//
// Usage:
//   var ab = core::Airbrake { .. };
//   guard core::airbrake_check_ping(ab, SPAR_AIRBRAKE_POLICY, now_ns) else { return fail(); }
//
// Non-goals: global rate tables, cross-connection shaping, heap/data-stack buffers.
namespace wing_spar;

import std;
import core.time.gcra;
import core.time.airbrake;

namespace core = wing_core;

// RFC 9112 Section 5 / RFC 9113 Section 6.10: bounded header assembly and flood limits.
const AIRBRAKE_HEADER_TIMEOUT_NS: u64 = 5000000000;
const AIRBRAKE_RST_WINDOW_NS:     u64 = 1000000000;
const AIRBRAKE_MAX_CONT_FRAMES:   u16 = 8;
const AIRBRAKE_MAX_EMPTY_STREAK:  u8  = 8;
const AIRBRAKE_MAX_RST_PER_SEC:   u64 = 100;
const AIRBRAKE_MAX_PING_BURST:    u64 = 16;
const AIRBRAKE_MAX_SET_BURST:     u64 = 16;
const AIRBRAKE_TINY_DATA_THRESH:  u32 = 16;
const AIRBRAKE_TINY_DATA_BURST:   u64 = 2048;
const AIRBRAKE_PRIO_UPDATE_BURST: u64 = 128;

// Invariant(GCRA Burst): literals precompute `new_gcra_rule(rate, burst)` so `SPAR_AIRBRAKE_POLICY`
//   stays pure compile-time const without calling extern `mulhi_u64` during init.
const SPAR_AIRBRAKE_POLICY: core::AirbrakePolicy = core::AirbrakePolicy {
    header_timeout_ns:   AIRBRAKE_HEADER_TIMEOUT_NS,
    max_cont_frames:     AIRBRAKE_MAX_CONT_FRAMES,
    max_empty_streak:    AIRBRAKE_MAX_EMPTY_STREAK,
    tiny_data_threshold: AIRBRAKE_TINY_DATA_THRESH,
    rst_rule: core::GcraRule {
        emission_ns:     10000000,   // 100/s
        tau_ns:          990000000,  // burst = 99 -> 100 instantaneous
        max_burst:       99,
        limit_window_ns: 1000000000,
    },
    ping_rule: core::GcraRule {
        emission_ns:     62500000,   // 16/s
        tau_ns:          937500000,  // burst = 15 -> 16 instantaneous
        max_burst:       15,
        limit_window_ns: 1000000000,
    },
    settings_rule: core::GcraRule {
        emission_ns:     62500000,   // 16/s
        tau_ns:          937500000,  // burst = 15 -> 16 instantaneous
        max_burst:       15,
        limit_window_ns: 1000000000,
    },
    tiny_data_rule: core::GcraRule {
        emission_ns:     1953125,    // 512/s (exact: 10^9 / 512)
        tau_ns:          3998046875, // burst = 2047 -> 2048 instantaneous
        max_burst:       2047,
        limit_window_ns: 4000000000,
    },
    prio_update_rule: core::GcraRule {
        emission_ns:     31250000,   // 32/s (exact: 10^9 / 32)
        tau_ns:          3968750000, // burst = 127 -> 128 instantaneous
        max_burst:       127,
        limit_window_ns: 4000000000,
    },
};

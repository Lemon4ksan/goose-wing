// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Wing Spar Airbrake Limiter (spar/airbrake.goose) ===
//
// Module map:
//   H1Conn / H2Conn -> Airbrake -> {Slowloris timer, CONTINUATION cap, Rapid Reset window}
//
// Lifecycle:
//   header block: Idle --(arm)--> Armed --(disarm)--> Idle
//                                   `--(now_ns >= deadline)--> Expired (Timeout)
//   RST_STREAM:   window [start, start + 1s) counts resets up to AIRBRAKE_MAX_RST_PER_SEC
//
// Non-goals: global rate tables, cross-connection shaping, heap/data-stack buffers.
namespace wing_spar;

import std;
import core.math.arithmetic;

namespace core = wing_core;

// RFC 9112 Section 5 / RFC 9113 Section 6.10: bounded header assembly and flood limits.
const AIRBRAKE_HEADER_TIMEOUT_NS: u64 = 5000000000; // 5 s Slowloris head/trailer deadline
const AIRBRAKE_RST_WINDOW_NS:     u64 = 1000000000; // 1 s Rapid Reset sliding window
const AIRBRAKE_MAX_CONT_FRAMES:   u8  = 8;          // Consecutive CONTINUATION cap
const AIRBRAKE_MAX_RST_PER_SEC:   u16 = 100;        // Max inbound RST_STREAM frames per 1 s
const AIRBRAKE_MAX_RST_COUNTER:   u16 = 65535;      // Saturating ceiling for rst_count

// Per-connection Slowloris, CONTINUATION flood, and CVE-2023-44487 Rapid Reset state (24 B).
struct Airbrake {
    header_deadline_ns:  u64 = 0,
    rst_window_start_ns: u64 = 0,
    rst_count:           u16 = 0,
    cont_count:          u8  = 0,
}

// Clears all active deadlines and flood counters for connection reuse.
checkfree fn airbrake_reset(ab: Airbrake&) {
    ab.header_deadline_ns = 0;
    ab.rst_window_start_ns = 0;
    ab.rst_count = 0;
    ab.cont_count = 0;
}

// Arms the header/trailer deadline at `now_ns + timeout_ns` (saturating) and resets `cont_count`.
checkfree fn airbrake_arm_header(ab: Airbrake&, now_ns: u64, timeout_ns: u64) -> u64 {
    let deadline = core::add_sat_u64(now_ns, timeout_ns);
    ab.header_deadline_ns = deadline;
    ab.cont_count = 0;
    return deadline;
}

// Clears an active header/trailer deadline and its CONTINUATION frame counter.
checkfree inline fn airbrake_disarm_header(ab: Airbrake&) {
    ab.header_deadline_ns = 0;
    ab.cont_count = 0;
}

// Defense(Slowloris): returns true when an armed header/trailer deadline has elapsed.
checkfree inline fn airbrake_header_expired(ab: const Airbrake&, now_ns: u64) -> bool {
    return ab.header_deadline_ns != 0 && now_ns >= ab.header_deadline_ns;
}

// Defense(CONTINUATION Flood): increments `cont_count`; returns false once cap is reached.
checkfree fn airbrake_note_cont(ab: Airbrake&) -> bool {
    guard ab.cont_count < AIRBRAKE_MAX_CONT_FRAMES else { return false; }
    ab.cont_count += 1;
    return true;
}

// Rolls the 1 s Rapid Reset window forward when `now_ns` passes the active window edge.
checkfree fn airbrake_advance_rst_window(ab: Airbrake&, now_ns: u64) {
    if ab.rst_window_start_ns != 0 && now_ns >= ab.rst_window_start_ns &&
       core::sub_sat_u64(now_ns, ab.rst_window_start_ns) >= AIRBRAKE_RST_WINDOW_NS {
        ab.rst_window_start_ns = now_ns;
        ab.rst_count = 0;
    }
}

// Defense(CVE-2023-44487 Rapid Reset): counts one inbound RST_STREAM in the 1 s window;
// returns false once the burst exceeds AIRBRAKE_MAX_RST_PER_SEC.
checkfree fn airbrake_check_reset(ab: Airbrake&, now_ns: u64) -> bool {
    if ab.rst_window_start_ns == 0 || now_ns < ab.rst_window_start_ns {
        ab.rst_window_start_ns = now_ns;
        ab.rst_count = 0;
    } else {
        airbrake_advance_rst_window(ab, now_ns);
    }
    if ab.rst_count < AIRBRAKE_MAX_RST_COUNTER { ab.rst_count += 1; }
    return ab.rst_count <= AIRBRAKE_MAX_RST_PER_SEC;
}

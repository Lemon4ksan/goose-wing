// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Airbrake Per-Connection Flood & Slowloris Limiter ===
//
// Layout (shared const AirbrakePolicy -> 0 B/conn; Airbrake -> 56 B/conn, fits 64 B cacheline):
//   +---------------------+------------------------------------------------------------------+
//   | header_deadline_ns  | Slowloris head / trailer / CONTINUATION assembly timer           |
//   | rst_tat_ns          | GCRA TAT: CVE-2023-44487 Rapid Reset + CVE-2025-8671 MadeYouReset|
//   | ping_tat_ns         | GCRA TAT: CVE-2019-9512 PING flood                               |
//   | settings_tat_ns     | GCRA TAT: CVE-2019-9515 SETTINGS flood                           |
//   | tiny_data_tat_ns    | GCRA TAT: non-FIN DATA smaller than tiny_data_threshold          |
//   | prio_tat_ns         | GCRA TAT: PRIORITY / PRIORITY_UPDATE flood                       |
//   | cont_count          | Consecutive CONTINUATION frames in the active header block       |
//   | empty_streak        | Consecutive empty non-FIN DATA frames (CVE-2019-9518)            |
//   +---------------------+------------------------------------------------------------------+
//
// Usage:
//   var ab = core::Airbrake { .. };
//   let dl = core::airbrake_arm_header(ab, now_ns, pol.header_timeout_ns);
//   guard core::airbrake_check_rst(ab, pol, now_ns) else { return close_enhance_your_calm(); }
//
// Non-goals: global rate tables, heap/data-stack buffers, socket I/O, OS clocks.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.time.gcra;

// Shared immutable flood-control policy referenced by `const AirbrakePolicy&` (0 B per conn).
struct AirbrakePolicy {
    header_timeout_ns:   u64      = 5000000000,
    max_cont_frames:     u16      = 8,
    max_empty_streak:    u8       = 8,
    tiny_data_threshold: u32      = 16,
    rst_rule:            GcraRule = GcraRule { .. },
    ping_rule:           GcraRule = GcraRule { .. },
    settings_rule:       GcraRule = GcraRule { .. },
    tiny_data_rule:      GcraRule = GcraRule { .. },
    prio_update_rule:    GcraRule = GcraRule { .. },
}

// Per-connection Slowloris deadline, frame streak counters, and GCRA TAT cells (56 B).
// Invariant(No Window Edge): All flood checks use continuous GCRA TATs rather than tumbling
//   counters, preventing 2x burst spikes across second boundaries.
struct Airbrake {
    header_deadline_ns: u64 = 0,
    rst_tat_ns:         u64 = 0,
    ping_tat_ns:        u64 = 0,
    settings_tat_ns:    u64 = 0,
    tiny_data_tat_ns:   u64 = 0,
    prio_tat_ns:        u64 = 0,
    cont_count:         u16 = 0,
    empty_streak:       u8  = 0,
}

// Clears all active deadlines, TAT cells, and streak counters for connection reuse.
checkfree fn airbrake_reset(ab: Airbrake&) {
    ab.header_deadline_ns = 0;
    ab.rst_tat_ns = 0;
    ab.ping_tat_ns = 0;
    ab.settings_tat_ns = 0;
    ab.tiny_data_tat_ns = 0;
    ab.prio_tat_ns = 0;
    ab.cont_count = 0;
    ab.empty_streak = 0;
}

// Arms the header/trailer deadline at `now_ns + timeout_ns` (saturating) and resets `cont_count`.
checkfree fn airbrake_arm_header(ab: Airbrake&, now_ns: u64, timeout_ns: u64) -> u64 {
    let deadline = goose_core::add_sat_u64(now_ns, timeout_ns);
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

// Defense(CONTINUATION Flood): increments `cont_count`; returns false once `max_cont` is reached.
checkfree fn airbrake_note_cont(ab: Airbrake&, max_cont: u16) -> bool {
    guard ab.cont_count < max_cont else { return false; }
    ab.cont_count += 1;
    return true;
}

// Defense(CVE-2019-9518 Empty Frames): caps consecutive empty non-FIN DATA frames;
//   resets the streak on any non-empty frame.
checkfree fn airbrake_note_empty(ab: Airbrake&, is_empty: bool, max_streak: u8) -> bool {
    if !is_empty {
        ab.empty_streak = 0;
        return true;
    }
    guard ab.empty_streak < max_streak else { return false; }
    ab.empty_streak += 1;
    return true;
}

// Defense(CVE-2023-44487 Rapid Reset / CVE-2025-8671 MadeYouReset): charges both inbound
//   RST_STREAM frames and server-initiated stream rejects against one shared GCRA budget.
checkfree fn airbrake_check_rst(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool {
    return gcra_allow(pol.rst_rule, ab.rst_tat_ns, now_ns, 1);
}

// Defense(CVE-2019-9512 Ping Flood): charges one inbound non-ACK PING against `pol.ping_rule`.
checkfree fn airbrake_check_ping(ab: Airbrake&, pol: const AirbrakePolicy&, now_ns: u64) -> bool {
    return gcra_allow(pol.ping_rule, ab.ping_tat_ns, now_ns, 1);
}

// Defense(CVE-2019-9515 Settings Flood): charges one inbound non-ACK SETTINGS against
//   `pol.settings_rule`. Avoids monotonic pending-control counters that lock out long connections.
checkfree fn airbrake_check_settings(
    ab:     Airbrake&,
    pol:    const AirbrakePolicy&,
    now_ns: u64,
) -> bool {
    return gcra_allow(pol.settings_rule, ab.settings_tat_ns, now_ns, 1);
}

// Defense(Tiny-DATA Flood): charges non-FIN DATA payloads smaller than `pol.tiny_data_threshold`.
checkfree fn airbrake_check_tiny_data(
    ab:          Airbrake&,
    pol:         const AirbrakePolicy&,
    payload_len: u32,
    end_stream:  bool,
    now_ns:      u64,
) -> bool {
    if end_stream || payload_len >= pol.tiny_data_threshold {
        return true;
    }
    return gcra_allow(pol.tiny_data_rule, ab.tiny_data_tat_ns, now_ns, 1);
}

// Defense(PRIORITY Flood): charges one inbound PRIORITY or PRIORITY_UPDATE frame.
checkfree fn airbrake_check_prio_update(
    ab:     Airbrake&,
    pol:    const AirbrakePolicy&,
    now_ns: u64,
) -> bool {
    return gcra_allow(pol.prio_update_rule, ab.prio_tat_ns, now_ns, 1);
}

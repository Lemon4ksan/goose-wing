// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Datagram Packetization Layer PMTU Discovery (DPLPMTUD, RFC 8899) Engine for QUIC.
// Implements zero-allocation state machine (Search, Base, SearchComplete, Error),
// padded probe frame generation, probe acknowledgement tracking, and search interval timers.
// ============================================================================
// DPLPMTUD Probe Engine (quic/dplpmtud.goose, RFC 8899)
// ----------------------------------------------------------------------------
//   Base -> Search (calc_dplpmtud_probe_payload_size / generate_*_probe)
//     -> on_probe_acked (step up) / on_probe_lost (fallback / Error)
//     -> SearchComplete <-> on_search_timer
//
// Usage:
//   let size = quic::calc_dplpmtud_probe_payload_size(target_mtu, overhead);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .packet;
import .frames;
import .internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;

// ---- PMTU Constants & Discovery State Enum (RFC 8899 Section 5.1) -------

// DplpmtudState tracks Datagram Packetization Layer PMTU Discovery (RFC 8899 Section 5.1).
// Distinct from QuicEpDplpmtudState in endpoint.goose, which only tracks whether the
// endpoint has a probe pending or in flight. Dplpmtud defaults to Base.
// RFC 8899 Section 5.1: State Machine - DPLPMTUD state machine states
enum DplpmtudState {
    // Probing candidate MTU sizes above current_pmtu until max candidates or max_probes losses.
    Search,
    // Starting state at PMTU_BASE (also restored if SearchComplete loses max_probes probes).
    Base,
    // Finished searching (exhausted candidates or hit max_probes); waits for pmtu_raise_timer_ms.
    SearchComplete,
    // Entered when max_probes consecutive probes fail in Base; subsequent ACKs do not leave Error.
    Error,
}

// RFC 9000 Section 14.1: Minimum Datagram Size - Baseline PMTU
// IPv4 (20) + UDP (8) + QUIC 1-RTT Short Header (~5) + AEAD Tag (16) ~= 49 bytes.
// IPv6 (40) + UDP (8) + QUIC 1-RTT Short Header (~5) + AEAD Tag (16) ~= 69 bytes.
const DPLPMTUD_OVERHEAD_IPV4: u32 = 49;
const DPLPMTUD_OVERHEAD_IPV6: u32 = 69;

// Calculates maximum probe payload bytes given target link MTU and header encapsulation overhead.
inline fn calc_dplpmtud_probe_payload_size(target_mtu: u32, overhead_bytes: u32) -> u32 {
    if target_mtu > overhead_bytes {
        return target_mtu - overhead_bytes;
    }
    return 0;
}

// ---- Probe Frame Generators (RFC 8899 Section 3) ------------------------

// RFC 8899 Section 3: Probe Packets - Generates padded PING probe frame
//
// Example:
//   target_size = 1200
//   out: appends 1 byte PING (0x01) followed by 1199 bytes PADDING (0x00)
fn generate_ping_probe<B>(target_size: u32, out: B&) -> bool {
    guard target_size >= 1 else { return false; }
    guard out.cap - out.len >= (target_size as i64) else { return false; }
    guard encode_ping_frame(out) else { return false; }
    let pad_count = (target_size - 1) as u64;
    return encode_padding_frame(out, pad_count);
}

// RFC 8899 Section 3: Probe Packets - Generates padded PATH_CHALLENGE probe frame
//
// Example:
//   data = [1, 2, 3, 4, 5, 6, 7, 8], target_size = 1200
//   out: appends 9 bytes PATH_CHALLENGE followed by 1191 bytes PADDING
fn generate_path_challenge_probe<B>(data: const u8[8]&, target_size: u32, out: B&) -> bool {
    guard target_size >= 9 else { return false; }
    guard out.cap - out.len >= (target_size as i64) else { return false; }
    guard encode_path_challenge_frame(data, out) else { return false; }
    let pad_count = (target_size - 9) as u64;
    return encode_padding_frame(out, pad_count);
}

// ---- DPLPMTUD Controller & State Machine (RFC 8899 Section 5) -----------

// RFC 8899 Section 5.2: Timers and Counters - DPLPMTUD discovery controller
struct Dplpmtud {
    state: DplpmtudState = DplpmtudState.Base,
    // RFC 8899 Section 5.1: State Machine - Confirmed PMTU for current path
    current_pmtu: u32 = rfc::PMTU_BASE,
    // RFC 8899 Section 5.1: State Machine - Target size for next probe packet
    probed_size:         u32 = rfc::PMTU_BASE,
    probe_idx:           u32 = 0,
    probe_count:         u32 = 0,
    max_probes:          u32 = 3,
    max_pmtu:            u32 = rfc::PMTU_ETHERNET,
    search_timer_ms:     u64 = 0,
    search_interval_ms:  u64 = 60000,
    pmtu_raise_timer_ms: u64 = 600000,
}

// RFC 8899 Section 5.1.2: The Searching State - Handles acknowledgement of probe
fn on_probe_acked(d: Dplpmtud&, acked_size: u32, now_ms: u64 = 0) -> bool {
    guard acked_size == d.probed_size else { return false; }
    d.current_pmtu = max(d.current_pmtu, acked_size);
    d.probe_count = 0;

    if d.state == DplpmtudState.Base {
        d.state = DplpmtudState.Search;
        d.probe_idx = 1;
        d.probed_size = quic_internal::get_candidate_pmtu(1);
        return true;
    }

    if d.state == DplpmtudState.Search {
        d.probe_idx += 1;
        if d.probe_idx < quic_internal::CANDIDATE_PMTU_COUNT {
            d.probed_size = quic_internal::get_candidate_pmtu(d.probe_idx);
        } else {
            d.state = DplpmtudState.SearchComplete;
            d.search_timer_ms = goose_core::add_sat_u64(now_ms, d.pmtu_raise_timer_ms);
        }
        return true;
    }

    return true;
}

// RFC 8899 Section 5.1.4: The Error State - Handles loss / timeout of probe packet
// Returns false both when lost_size does not match the tracked probe AND when probe_count
// reaches max_probes (transitioning Base->Error, Search->SearchComplete, or SearchComplete->Base).
// Inspect `d.state` after a false return to tell ignored notifications apart from transitions.
fn on_probe_lost(d: Dplpmtud&, lost_size: u32, now_ms: u64 = 0) -> bool {
    guard lost_size == d.probed_size
        || (d.state == DplpmtudState.SearchComplete && lost_size == d.current_pmtu) else {
        return false;
    }
    d.probe_count += 1;

    if d.probe_count >= d.max_probes {
        if d.state == DplpmtudState.Base {
            d.state = DplpmtudState.Error;
            d.probe_count = 0;
            return false;
        }
        if d.state == DplpmtudState.Search {
            d.state = DplpmtudState.SearchComplete;
            d.probe_count = 0;
            d.probed_size = d.current_pmtu;
            d.search_timer_ms = goose_core::add_sat_u64(now_ms, d.pmtu_raise_timer_ms);
            return false;
        }
        if d.state == DplpmtudState.SearchComplete {
            d.state = DplpmtudState.Base;
            d.current_pmtu = rfc::PMTU_BASE;
            d.probed_size = rfc::PMTU_BASE;
            d.probe_count = 0;
            d.probe_idx = 0;
            d.search_timer_ms = goose_core::add_sat_u64(now_ms, d.pmtu_raise_timer_ms);
            return false;
        }
    }
    return true;
}

// RFC 8899 Section 5.2: Timers and Counters - Periodic search timer expiry
fn on_search_timer(d: Dplpmtud&, now_ms: u64) {
    guard d.state == DplpmtudState.SearchComplete else { return; }
    if now_ms >= d.search_timer_ms {
        d.search_timer_ms = goose_core::add_sat_u64(now_ms, d.pmtu_raise_timer_ms);
        guard d.current_pmtu < d.max_pmtu else { return; }
        var next_idx: u32 = 1;
        if d.current_pmtu >= rfc::PMTU_INTERMEDIATE {
            next_idx = 3;
        } else if d.current_pmtu >= rfc::PMTU_IPV6_MIN {
            next_idx = 2;
        }
        d.state = DplpmtudState.Search;
        d.probe_idx = next_idx;
        d.probe_count = 0;
        d.probed_size = quic_internal::get_candidate_pmtu(next_idx);
    }
}

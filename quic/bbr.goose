// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC Congestion Control: BBRv2/v3, CUBIC & User-Space Leaky Bucket Pacer.
// Implements 7-state BBR FSM (draft-ietf-ccwg-bbr-06), dual-envelope [inflight_lo, inflight_hi],
// 2% loss threshold, DCTCP/L4S ECN, 5s ProbeRTT, RFC 9438 CUBIC with app-limited freeze,
// and picoquic-style user-space leaky-bucket pacing.
// ============================================================================
// Congestion Control & Pacer (quic/bbr.goose, BBRv3, RFC 9438 CUBIC)
// ----------------------------------------------------------------------------
//   BbrState: Startup -> Drain -> ProbeBw{Down,Cruise,Refill,Up} <-> ProbeRtt
//     -> record_bw_sample / step_bbr_on_ack / on_congestion_signal / advance_cycle
//   CubicState: on_ack / on_loss (app-limited epoch freeze)
//   Pacer: new_pacer -> can_send(now_us, packet_bytes)
//
// Usage:
//   var pacer = quic::new_pacer(10000000);
//   let wait_us, ok = pacer.can_send(now_us, 1200);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.h3_quic;
import .internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;

// ---- user-space leaky bucket pacer (picoquic model) ----------------------

struct Pacer {
    pacing_rate_bps:     u64 = 10000000, // 10 Mbps initial default
    bucket_balance_us:   i64 = 0,
    last_pacing_time_us: u64 = 0,
    burst_allowance_us:  i64 = 20000,    // 20 ms max burst allowance
}

fn new_pacer(initial_rate_bps: u64 = 10000000) -> Pacer {
    return Pacer {
        pacing_rate_bps: if initial_rate_bps > 0 { initial_rate_bps } else { 10000000 },
        ..
    };
}

// Queries whether the leaky-bucket pacer permits sending packet_bytes at now_us.
// Returns (delay_us, allowed) and debits the bucket when allowed. Distinct from the
// anti-amplification can_send overloads on PathState, QuicPath, and QuicConnection.
fn can_send(pacer: Pacer&, now_us: u64, packet_bytes: u64) -> u64, bool {
    let rate = max(pacer.pacing_rate_bps, 64000);
    pacer.pacing_rate_bps = rate;
    let dur_u64 = min(goose_core::mul_sat_u64(packet_bytes, 8000000) / rate, 1000000000);
    let dur_us = dur_u64 as i64;
    if pacer.last_pacing_time_us == 0 {
        pacer.last_pacing_time_us = now_us;
        pacer.bucket_balance_us = -dur_us;
        return 0, true;
    }

    var elapsed: i64 = 0;
    if now_us > pacer.last_pacing_time_us {
        elapsed = min(now_us - pacer.last_pacing_time_us, 1000000000) as i64;
        pacer.last_pacing_time_us = now_us;
    }
    pacer.bucket_balance_us = min(goose_core::add_sat_i64(pacer.bucket_balance_us, elapsed), pacer.burst_allowance_us);

    if pacer.bucket_balance_us >= 0 {
        pacer.bucket_balance_us = goose_core::sub_sat_i64(pacer.bucket_balance_us, dur_us);
        return 0, true;
    }

    let delay_us = (-pacer.bucket_balance_us) as u64;
    return delay_us, false;
}

// ---- bbrv2 / bbrv3 state machine (draft-ietf-ccwg-bbr-06) ----------------

// QuicCcAlgorithm selects the active congestion controller on a QuicConnection.
// QuicConnection defaults to Bbr; set_congestion_control switches algorithms and syncs cwnd.
enum QuicCcAlgorithm {
    // BBRv2/v3-style rate- and RTT-probing controller backed by BbrState.
    Bbr,
    // RFC 9438 CUBIC window-based controller backed by CubicState.
    Cubic,
}

// BbrMode represents the state of the BBR state machine in this file
// (modeled on draft-ietf-ccwg-bbr-06). BbrState defaults to Startup.
// Note: unlike the full 4-phase gain cycling of draft BBR, this implementation
// steps linearly ProbeBwDown -> ProbeBwCruise -> ProbeBwRefill -> ProbeBwUp -> ProbeBwDown.
enum BbrMode {
    // Initial exponential probing phase (2.885x pacing gain) until bandwidth plateaus for 3 rounds.
    Startup,
    // Queue-draining phase (1 / 2.885 pacing gain) exited when bytes_in_flight <= BDP.
    Drain,
    // Slow-down phase (0.75x pacing gain) entered on > 2% loss or after ProbeBwUp.
    ProbeBwDown,
    // Steady-state cruise phase (1.0x pacing gain) sending near estimated bandwidth.
    ProbeBwCruise,
    // Refill phase (1.0x pacing gain) rebuilding the pipe before probing higher bandwidth.
    ProbeBwRefill,
    // Upward probe phase (1.25x pacing gain); grows inflight_hi_bytes by acked bytes.
    ProbeBwUp,
    // Periodic 200 ms RTT probe (triggered every 5 s without a new min_rtt) at 0.5x BDP cwnd floor.
    ProbeRtt,
}

const BBR_MIN_CWND_BYTES: u64 = 4 * (rfc::PMTU_BASE as u64); // 4 * MSS

struct BbrState {
    mode:                    BbrMode = BbrMode.Startup,
    pacer:                   Pacer   = Pacer {},
    cwnd_bytes:              u64     = 10 * (rfc::PMTU_BASE as u64), // Initial cwnd (RFC 9002 Sec 7.2)
    bw_hi_bps:               u64     = 0,
    bw_lo_bps:               u64     = 0,
    inflight_hi_bytes:       u64     = 0xFFFFFFFFFFFFFFFF,
    inflight_lo_bytes:       u64     = 0xFFFFFFFFFFFFFFFF,
    min_rtt_us:              u64     = 0xFFFFFFFFFFFFFFFF,
    min_rtt_stamp_us:        u64     = 0,
    probe_rtt_done_stamp_us: u64     = 0,
    probe_rtt_round_done:    bool    = false,
    cycle_index:             u8      = 0,
    ecn_alpha_scaled:        u64     = 0, // EWMA scaled by 1024
    app_limited:             bool    = false,
    round_count:             u64     = 0,
    bw_window_samples:       u64[10] = [0; 10], // 10-round windowed max-BW filter
    bw_window_idx:           u8      = 0,
    full_bw_bps:             u64     = 0,
    full_bw_count:           u32     = 0,
    full_bw_reached:         bool    = false,
    strict_draft:            bool    = false,
    round_start_pn:          u64     = 0,
    has_round_start_pn:      bool    = false,
}

// Computes Bandwidth-Delay Product (BDP) in bytes.
fn bbr_bdp(bw_bps: u64, min_rtt_us: u64) -> u64 {
    guard min_rtt_us > 0 && min_rtt_us != 0xFFFFFFFFFFFFFFFF else { return 10 * 1200; }
    let bytes_per_sec = bw_bps >> 3;
    return goose_core::mul_sat_u64(bytes_per_sec, min_rtt_us) / 1000000;
}

// Updates min_rtt tracking and triggers 5-second ProbeRTT transition.
fn check_probe_rtt(bbr: BbrState&, now_us: u64, rtt_sample_us: u64) {
    if rtt_sample_us < bbr.min_rtt_us {
        bbr.min_rtt_us = rtt_sample_us;
        bbr.min_rtt_stamp_us = now_us;
    }

    if bbr.mode == BbrMode.ProbeRtt {
        if bbr.probe_rtt_done_stamp_us != 0 && now_us >= bbr.probe_rtt_done_stamp_us {
            bbr.min_rtt_stamp_us = now_us;
            bbr.mode = BbrMode.ProbeBwCruise;
            update_pacing_and_cwnd(bbr);
        }
        return;
    }

    // 5-second ProbeRTT filter expiration check
    if bbr.min_rtt_stamp_us != 0 && now_us >= bbr.min_rtt_stamp_us && (now_us - bbr.min_rtt_stamp_us) >= 5000000 {
        bbr.mode = BbrMode.ProbeRtt;
        bbr.probe_rtt_done_stamp_us = goose_core::add_sat_u64(now_us, 200000); // Hold ProbeRTT for 200 ms
        let bdp = bbr_bdp(bbr.bw_hi_bps, bbr.min_rtt_us);
        let probe_target = (bdp * 50) / 100; // 0.5 BDP floor
        bbr.cwnd_bytes = max(probe_target, BBR_MIN_CWND_BYTES);
    }
}

// Updates pacing rate and cwnd for the active BBR mode.
// `acked_bytes` caps per-call cwnd growth; omitting it leaves the default max u64 (uncapped
// relative to acknowledged bytes, though still clamped by inflight_hi_bytes and BBR_MIN_CWND_BYTES).
fn update_pacing_and_cwnd(bbr: BbrState&, acked_bytes: u64 = 0xFFFFFFFFFFFFFFFF) {
    let eff_bw = if bbr.bw_hi_bps > 0 { bbr.bw_hi_bps } else { 10000000 };
    let gain_num: u64 = match bbr.mode {
        Startup => 2885,
        ProbeBwDown => 750,
        ProbeBwUp => 1250,
        _ => 1000,
    };
    let gain_denom: u64 = if bbr.mode == BbrMode.Drain { 2885 } else { 1000 };

    let pacing_bps = goose_core::mul_sat_u64(eff_bw, gain_num) / gain_denom;
    quic_internal::pacer_set_rate(bbr.pacer, pacing_bps);

    if bbr.mode != BbrMode.ProbeRtt {
        let bdp = bbr_bdp(eff_bw, bbr.min_rtt_us);
        let target_cwnd = goose_core::mul_sat_u64(bdp, 2); // 2 * BDP headroom
        var cwnd = max(target_cwnd, BBR_MIN_CWND_BYTES);
        if bbr.inflight_hi_bytes > 0 && cwnd > bbr.inflight_hi_bytes {
            cwnd = max(bbr.inflight_hi_bytes, BBR_MIN_CWND_BYTES);
        }
        let max_cwnd = goose_core::add_sat_u64(bbr.cwnd_bytes, acked_bytes);
        if cwnd > max_cwnd {
            cwnd = max(max_cwnd, BBR_MIN_CWND_BYTES);
        }
        bbr.cwnd_bytes = cwnd;
    }
}

// Handles packet loss (> 2%) and DCTCP/L4S ECN congestion signals.
// Defense(bbr-ecn-alpha-bounds): Clamps ecn_ce_count to new_acked_packets, uses mul_sat_u64, and
// caps ecn_alpha_scaled at 1024 to prevent u64 wrap and invalid ECN cuts.
fn on_congestion_signal(
    bbr:               BbrState&,
    bytes_in_flight:   u64,
    loss_bytes:        u64,
    total_acked_bytes: u64,
    ecn_ce_count:      u64,
    new_acked_packets: u64,
) {
    var has_loss_signal = false;
    if goose_core::mul_sat_u64(loss_bytes, 100) > goose_core::mul_sat_u64(total_acked_bytes, 2) {
        has_loss_signal = true; // Loss rate exceeded 2% threshold (including zero-ACK loss)
    }

    var has_ecn_signal = false;
    if new_acked_packets > 0 && ecn_ce_count > 0 {
        has_ecn_signal = true;
        // DCTCP/L4S EWMA: alpha = (15 * alpha + (ce_packets * 1024 / acked)) / 16
        let ce_clamped = min(ecn_ce_count, new_acked_packets);
        let frac = goose_core::mul_sat_u64(ce_clamped, 1024) / new_acked_packets;
        bbr.ecn_alpha_scaled = min((bbr.ecn_alpha_scaled * 15 + frac) / 16, 1024);
        let ecn_cut = (bbr.ecn_alpha_scaled / 2); // alpha / 2
        let mult = if ecn_cut < 1024 { 1024 - ecn_cut } else { 512 };
        let new_cwnd = goose_core::mul_sat_u64(bbr.cwnd_bytes, mult) / 1024;
        bbr.cwnd_bytes = max(new_cwnd, BBR_MIN_CWND_BYTES);
    }

    if has_loss_signal {
        let scaled_hi = goose_core::mul_sat_u64(bytes_in_flight, quic_internal::BBR_BETA_NUM)
            / quic_internal::BBR_BETA_DENOM;
        bbr.inflight_hi_bytes = max(scaled_hi, BBR_MIN_CWND_BYTES);
        bbr.bw_lo_bps = goose_core::mul_sat_u64(bbr.bw_hi_bps, quic_internal::BBR_BETA_NUM)
            / quic_internal::BBR_BETA_DENOM;
        if bbr.mode == BbrMode.ProbeBwCruise || bbr.mode == BbrMode.ProbeBwUp {
            bbr.mode = BbrMode.ProbeBwDown;
        }
    }
}

// Records a delivery-rate sample into the 10-round windowed max-BW filter.
fn record_bw_sample(bbr: BbrState&, bw_bps: u64, advance_round: bool = false) {
    if advance_round {
        bbr.round_count = goose_core::add_sat_u64(bbr.round_count, 1);
        bbr.bw_window_idx = (bbr.bw_window_idx + 1) % 10;
        let idx = bbr.bw_window_idx as i64;
        if idx >= 0 && idx < bbr.bw_window_samples.len {
            bbr.bw_window_samples[idx] = 0;
        }
    }
    let cur_idx = bbr.bw_window_idx as i64;
    if cur_idx >= 0 && cur_idx < bbr.bw_window_samples.len && bw_bps > bbr.bw_window_samples[cur_idx] {
        bbr.bw_window_samples[cur_idx] = bw_bps;
    }
    var max_bw = 0 as u64;
    for s in bbr.bw_window_samples {
        if s > max_bw {
            max_bw = s;
        }
    }
    if max_bw > 0 {
        bbr.bw_hi_bps = max_bw;
    }
}

// Checks whether Startup bandwidth plateaued (< 25% growth) for 3 full RTT rounds.
fn check_startup_full_bandwidth(bbr: BbrState&, round_done: bool) {
    guard round_done && bbr.mode == BbrMode.Startup && !bbr.full_bw_reached && bbr.bw_hi_bps > 0 else {
        return;
    }
    let target_bw = goose_core::mul_sat_u64(bbr.full_bw_bps, 5) / 4;
    if bbr.bw_hi_bps >= target_bw && bbr.bw_hi_bps > 0 {
        bbr.full_bw_bps = bbr.bw_hi_bps;
        bbr.full_bw_count = 0;
        return;
    }
    bbr.full_bw_count = goose_core::add_sat_u32(bbr.full_bw_count, 1);
    if bbr.full_bw_count >= 3 {
        bbr.full_bw_reached = true;
        bbr.mode = BbrMode.Drain;
    }
}

// Advances BBR state transitions on ACK with Startup plateau, Drain BDP exit, and ProbeBwUp ceiling growth.
fn step_bbr_on_ack(
    bbr:             BbrState&,
    round_done:      bool,
    acked_bytes:     u64,
    bytes_in_flight: u64,
) {
    let eff_bw = if bbr.bw_hi_bps > 0 { bbr.bw_hi_bps } else { 10000000 };
    let bdp = bbr_bdp(eff_bw, bbr.min_rtt_us);
    if bbr.mode == BbrMode.ProbeBwUp && acked_bytes > 0 && bbr.inflight_hi_bytes < 0xFFFFFFFFFFFFFFFF {
        bbr.inflight_hi_bytes = goose_core::add_sat_u64(bbr.inflight_hi_bytes, acked_bytes);
    }
    if bbr.mode == BbrMode.Startup {
        check_startup_full_bandwidth(bbr, round_done);
        update_pacing_and_cwnd(bbr, acked_bytes);
        return;
    }
    if bbr.mode == BbrMode.Drain {
        if bytes_in_flight <= bdp {
            bbr.mode = BbrMode.ProbeBwCruise;
        }
        update_pacing_and_cwnd(bbr, acked_bytes);
        return;
    }
    if round_done {
        advance_cycle(bbr, true, acked_bytes);
        return;
    }
    update_pacing_and_cwnd(bbr, acked_bytes);
}

// Advances BBR cycle phase transitions.
fn advance_cycle(bbr: BbrState&, round_done: bool, acked_bytes: u64 = 0xFFFFFFFFFFFFFFFF) {
    guard round_done else { return; }
    bbr.mode = match bbr.mode {
        Startup => BbrMode.Drain,
        Drain => BbrMode.ProbeBwCruise,
        ProbeBwDown => BbrMode.ProbeBwCruise,
        ProbeBwCruise => BbrMode.ProbeBwRefill,
        ProbeBwRefill => BbrMode.ProbeBwUp,
        ProbeBwUp => BbrMode.ProbeBwDown,
        _ => bbr.mode,
    };
    update_pacing_and_cwnd(bbr, acked_bytes);
}

// ---- cubic congestion control (rfc 9438) & app-limited freeze -------------

struct CubicState {
    cwnd_segments:     u64  = 10,
    w_max_segments:    u64  = 10,
    epoch_start_us:    u64  = 0,
    k_ms:              u64  = 0,
    app_limited:       bool = false,
    last_update_us:    u64  = 0,
    recovery_start_us: u64  = 0,
    ack_credit_bytes:  u64  = 0,
}

// Updates CUBIC window with app-limited freeze and byte-bounded ACK growth.
// Use this for CubicState; BBR uses step_bbr_on_ack instead. Passing the default
// `acked_bytes` skips the byte-credit cap on cwnd growth. Returns cwnd in bytes.
fn on_ack(
    cubic:           CubicState&,
    now_us:          u64,
    rtt_us:          u64,
    bytes_in_flight: u64,
    mss_bytes:       u64 = 1200,
    acked_bytes:     u64 = 0xFFFFFFFFFFFFFFFF,
) -> u64 {
    let cur_cwnd_bytes = goose_core::mul_sat_u64(cubic.cwnd_segments, mss_bytes);
    // App-limited check: pipe utilization < 75%
    if bytes_in_flight < goose_core::mul_sat_u64(cur_cwnd_bytes, 3) / 4 {
        cubic.app_limited = true;
        if cubic.epoch_start_us != 0 && cubic.last_update_us != 0 && now_us > cubic.last_update_us {
            let elapsed_idle = now_us - cubic.last_update_us;
            cubic.epoch_start_us = goose_core::add_sat_u64(cubic.epoch_start_us, elapsed_idle); // Freeze growth epoch
        }
        cubic.last_update_us = max(cubic.last_update_us, now_us);
        return cur_cwnd_bytes;
    }
    cubic.app_limited = false;

    if cubic.epoch_start_us == 0 {
        cubic.epoch_start_us = max(now_us, 1);
        cubic.k_ms = quic_internal::cubic_compute_k(cubic.w_max_segments);
    }

    let t_ms = if now_us > cubic.epoch_start_us { (now_us - cubic.epoch_start_us) / 1000 } else { 0 };
    let diff_ms = if t_ms < cubic.k_ms { cubic.k_ms - t_ms } else { t_ms - cubic.k_ms };
    let delta: u64 = if diff_ms <= 1664000 {
        (4 * diff_ms * diff_ms * diff_ms) / 10000000000
    } else {
        let diff_sec = min(diff_ms / 1000, 1664000);
        let d2 = goose_core::mul_sat_u64(diff_sec, diff_sec);
        goose_core::mul_sat_u64(4, goose_core::mul_sat_u64(d2, diff_sec)) / 10
    };
    let w_cubic = if t_ms < cubic.k_ms {
        max(goose_core::sub_sat_u64(cubic.w_max_segments, delta), 1)
    } else {
        goose_core::add_sat_u64(cubic.w_max_segments, delta)
    };

    // Reno-friendly region calculation: W_est(t) = W_max * 0.7 + (9/17) * (t / RTT)
    let rtt_ms = max(rtt_us / 1000, 1);
    let reno_num = goose_core::mul_sat_u64(9, t_ms);
    let reno_den = max(goose_core::mul_sat_u64(17, rtt_ms), 1);
    let reno_inc = reno_num / reno_den;
    let w_est = goose_core::add_sat_u64(goose_core::mul_sat_u64(cubic.w_max_segments, 7) / 10, reno_inc);

    let target_segments = max(w_cubic, w_est);
    var next_segments = max(target_segments, 2);
    if next_segments > cubic.cwnd_segments && acked_bytes < 0xFFFFFFFFFFFFFFFF {
        let total_credit = goose_core::add_sat_u64(cubic.ack_credit_bytes, acked_bytes);
        let safe_mss = max(mss_bytes, 1);
        let max_inc_segs = total_credit / safe_mss;
        let max_segs = goose_core::add_sat_u64(cubic.cwnd_segments, max_inc_segs);
        if next_segments > max_segs {
            next_segments = max_segs;
        }
        let used_segs = goose_core::sub_sat_u64(next_segments, cubic.cwnd_segments);
        cubic.ack_credit_bytes = goose_core::sub_sat_u64(total_credit, goose_core::mul_sat_u64(used_segs, safe_mss));
    } else if next_segments <= cubic.cwnd_segments {
        cubic.ack_credit_bytes = 0;
    }
    cubic.cwnd_segments = next_segments;
    cubic.last_update_us = now_us;
    return goose_core::mul_sat_u64(cubic.cwnd_segments, mss_bytes);
}

// RFC 9002 Section 7.3.2: Recovery - Enter congestion recovery at most once per round trip.
// RFC 9438 Section 4.6: Multiplicative Decrease - Multiplicative decrease upon congestion signal.
fn on_loss(cubic: CubicState&, now_us: u64, pkt_sent_us: u64 = 0) {
    if cubic.recovery_start_us > 0 {
        let sent_in_prior_epoch = if pkt_sent_us > 0 {
            pkt_sent_us <= cubic.recovery_start_us
        } else {
            now_us <= cubic.recovery_start_us
        };
        guard !sent_in_prior_epoch else { return; }
    }
    cubic.recovery_start_us = max(now_us, 1);
    cubic.w_max_segments = cubic.cwnd_segments;
    cubic.cwnd_segments = max(goose_core::mul_sat_u64(cubic.cwnd_segments, 7) / 10, 2); // beta = 0.7
    cubic.epoch_start_us = now_us;
    cubic.k_ms = quic_internal::cubic_compute_k(cubic.w_max_segments);
    cubic.last_update_us = now_us;
}

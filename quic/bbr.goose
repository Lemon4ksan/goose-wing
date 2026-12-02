// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC Congestion Control: BBRv2/v3, CUBIC & User-Space Leaky Bucket Pacer.
// Implements 7-state BBR FSM (draft-ietf-ccwg-bbr-06), dual-envelope [inflight_lo, inflight_hi],
// 2% loss threshold, DCTCP/L4S ECN, 5s ProbeRTT, RFC 9438 CUBIC with app-limited freeze,
// and picoquic-style user-space leaky-bucket pacing.
namespace wing_quic;

import std;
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

// Queries whether pacer permits transmitting packet_bytes at now_us, updating token bucket.
// Returns `(delay_us, allowed)`.
fn can_send(pacer: Pacer&, now_us: u64, packet_bytes: u64) -> u64, bool {
    let rate = max(pacer.pacing_rate_bps, 64000);
    pacer.pacing_rate_bps = rate;
    let dur_u64 = min(core::mul_sat_u64(packet_bytes, 8000000) / rate, 1000000000);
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
    pacer.bucket_balance_us = min(core::add_sat_i64(pacer.bucket_balance_us, elapsed), pacer.burst_allowance_us);

    if pacer.bucket_balance_us >= 0 {
        pacer.bucket_balance_us = core::sub_sat_i64(pacer.bucket_balance_us, dur_us);
        return 0, true;
    }

    let delay_us = (-pacer.bucket_balance_us) as u64;
    return delay_us, false;
}

// ---- bbrv2 / bbrv3 state machine (draft-ietf-ccwg-bbr-06) ----------------

enum BbrMode {
    Startup,
    Drain,
    ProbeBwDown,
    ProbeBwCruise,
    ProbeBwRefill,
    ProbeBwUp,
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
}

// Computes Bandwidth-Delay Product (BDP) in bytes.
fn bbr_bdp(bw_bps: u64, min_rtt_us: u64) -> u64 {
    guard min_rtt_us > 0 && min_rtt_us != 0xFFFFFFFFFFFFFFFF else { return 10 * 1200; }
    let bytes_per_sec = bw_bps >> 3;
    return core::mul_sat_u64(bytes_per_sec, min_rtt_us) / 1000000;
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
        bbr.probe_rtt_done_stamp_us = now_us + 200000; // Hold ProbeRTT for 200 ms
        let bdp = bbr_bdp(bbr.bw_hi_bps, bbr.min_rtt_us);
        let probe_target = (bdp * 50) / 100; // 0.5 BDP floor
        bbr.cwnd_bytes = max(probe_target, BBR_MIN_CWND_BYTES);
    }
}

// Updates pacing rate and cwnd according to active BBR state, bounding growth by acknowledged bytes.
fn update_pacing_and_cwnd(bbr: BbrState&, acked_bytes: u64 = 0xFFFFFFFFFFFFFFFF) {
    let eff_bw = if bbr.bw_hi_bps > 0 { bbr.bw_hi_bps } else { 10000000 };
    var gain_num:   u64 = 1000;
    var gain_denom: u64 = 1000;

    match bbr.mode {
        Startup => {
            gain_num = 2885; // 2.885
            gain_denom = 1000;
        },
        Drain => {
            gain_num = 1000;
            gain_denom = 2885;
        },
        ProbeBwDown => {
            gain_num = 750;  // 0.75
            gain_denom = 1000;
        },
        ProbeBwCruise => {
            gain_num = 1000; // 1.00
            gain_denom = 1000;
        },
        ProbeBwRefill => {
            gain_num = 1000; // 1.00
            gain_denom = 1000;
        },
        ProbeBwUp => {
            gain_num = 1250; // 1.25
            gain_denom = 1000;
        },
        ProbeRtt => {
            gain_num = 1000;
            gain_denom = 1000;
        },
        _ => {},
    }

    let pacing_bps = core::mul_sat_u64(eff_bw, gain_num) / gain_denom;
    quic_internal::pacer_set_rate(bbr.pacer, pacing_bps);

    if bbr.mode != BbrMode.ProbeRtt {
        let bdp = bbr_bdp(eff_bw, bbr.min_rtt_us);
        let target_cwnd = core::mul_sat_u64(bdp, 2); // 2 * BDP headroom
        var cwnd = max(target_cwnd, BBR_MIN_CWND_BYTES);
        if bbr.inflight_hi_bytes > 0 && cwnd > bbr.inflight_hi_bytes {
            cwnd = max(bbr.inflight_hi_bytes, BBR_MIN_CWND_BYTES);
        }
        let max_cwnd = core::add_sat_u64(bbr.cwnd_bytes, acked_bytes);
        if cwnd > max_cwnd {
            cwnd = max(max_cwnd, BBR_MIN_CWND_BYTES);
        }
        bbr.cwnd_bytes = cwnd;
    }
}

// Handles packet loss (> 2%) and DCTCP/L4S ECN congestion signals.
fn on_congestion_signal(
    bbr:               BbrState&,
    bytes_in_flight:   u64,
    loss_bytes:        u64,
    total_acked_bytes: u64,
    ecn_ce_count:      u64,
    new_acked_packets: u64,
) {
    var has_loss_signal = false;
    if total_acked_bytes > 0 && core::mul_sat_u64(loss_bytes, 100) > core::mul_sat_u64(total_acked_bytes, 2) {
        has_loss_signal = true; // Loss rate exceeded 2% threshold
    }

    var has_ecn_signal = false;
    if new_acked_packets > 0 && ecn_ce_count > 0 {
        has_ecn_signal = true;
        // DCTCP/L4S EWMA: alpha = (15 * alpha + (ce_packets * 1024 / acked)) / 16
        let ce_clamped = min(ecn_ce_count, new_acked_packets);
        let frac = core::mul_sat_u64(ce_clamped, 1024) / new_acked_packets;
        bbr.ecn_alpha_scaled = min((bbr.ecn_alpha_scaled * 15 + frac) / 16, 1024);
        let ecn_cut = (bbr.ecn_alpha_scaled / 2); // alpha / 2
        let mult = if ecn_cut < 1024 { 1024 - ecn_cut } else { 512 };
        let new_cwnd = core::mul_sat_u64(bbr.cwnd_bytes, mult) / 1024;
        bbr.cwnd_bytes = max(new_cwnd, BBR_MIN_CWND_BYTES);
    }

    if has_loss_signal {
        bbr.inflight_hi_bytes = core::mul_sat_u64(bytes_in_flight, quic_internal::BBR_BETA_NUM)
            / quic_internal::BBR_BETA_DENOM;
        bbr.bw_lo_bps = core::mul_sat_u64(bbr.bw_hi_bps, quic_internal::BBR_BETA_NUM)
            / quic_internal::BBR_BETA_DENOM;
        if bbr.mode == BbrMode.ProbeBwCruise || bbr.mode == BbrMode.ProbeBwUp {
            bbr.mode = BbrMode.ProbeBwDown;
        }
    }
}

// Advances BBR cycle phase transitions.
fn advance_cycle(bbr: BbrState&, round_done: bool, acked_bytes: u64 = 0xFFFFFFFFFFFFFFFF) {
    guard round_done else { return; }
    match bbr.mode {
        Startup => {
            bbr.mode = BbrMode.Drain;
        },
        Drain => {
            bbr.mode = BbrMode.ProbeBwCruise;
        },
        ProbeBwDown => {
            bbr.mode = BbrMode.ProbeBwCruise;
        },
        ProbeBwCruise => {
            bbr.mode = BbrMode.ProbeBwRefill;
        },
        ProbeBwRefill => {
            bbr.mode = BbrMode.ProbeBwUp;
        },
        ProbeBwUp => {
            bbr.mode = BbrMode.ProbeBwDown;
        },
        _ => {},
    }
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
fn on_ack(
    cubic:           CubicState&,
    now_us:          u64,
    rtt_us:          u64,
    bytes_in_flight: u64,
    mss_bytes:       u64 = 1200,
    acked_bytes:     u64 = 0xFFFFFFFFFFFFFFFF,
) -> u64 {
    let cur_cwnd_bytes = core::mul_sat_u64(cubic.cwnd_segments, mss_bytes);
    // App-limited check: pipe utilization < 75%
    if bytes_in_flight < core::mul_sat_u64(cur_cwnd_bytes, 3) / 4 {
        cubic.app_limited = true;
        if cubic.epoch_start_us != 0 && cubic.last_update_us != 0 && now_us > cubic.last_update_us {
            let elapsed_idle = now_us - cubic.last_update_us;
            cubic.epoch_start_us = core::add_sat_u64(cubic.epoch_start_us, elapsed_idle); // Freeze growth epoch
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
    var w_cubic: u64 = cubic.w_max_segments;

    let diff_ms = if t_ms < cubic.k_ms { cubic.k_ms - t_ms } else { t_ms - cubic.k_ms };
    var delta: u64 = 0;
    if diff_ms <= 1664000 {
        let d3 = diff_ms * diff_ms * diff_ms;
        delta = (4 * d3) / 10000000000;
    } else {
        let diff_sec = min(diff_ms / 1000, 1664000);
        let d2 = core::mul_sat_u64(diff_sec, diff_sec);
        let d3 = core::mul_sat_u64(d2, diff_sec);
        delta = core::mul_sat_u64(4, d3) / 10;
    }

    if t_ms < cubic.k_ms {
        if cubic.w_max_segments > delta {
            w_cubic = cubic.w_max_segments - delta;
        } else {
            w_cubic = 1;
        }
    } else {
        w_cubic = core::add_sat_u64(cubic.w_max_segments, delta);
    }

    // Reno-friendly region calculation: W_est(t) = W_max * 0.7 + (9/17) * (t / RTT)
    let rtt_ms = max(rtt_us / 1000, 1);
    let reno_num = core::mul_sat_u64(9, t_ms);
    let reno_den = max(core::mul_sat_u64(17, rtt_ms), 1);
    let reno_inc = reno_num / reno_den;
    let w_est = core::add_sat_u64(core::mul_sat_u64(cubic.w_max_segments, 7) / 10, reno_inc);

    let target_segments = max(w_cubic, w_est);
    var next_segments = max(target_segments, 2);
    if next_segments > cubic.cwnd_segments && acked_bytes < 0xFFFFFFFFFFFFFFFF {
        let total_credit = core::add_sat_u64(cubic.ack_credit_bytes, acked_bytes);
        let safe_mss = max(mss_bytes, 1);
        let max_inc_segs = total_credit / safe_mss;
        let max_segs = core::add_sat_u64(cubic.cwnd_segments, max_inc_segs);
        if next_segments > max_segs {
            next_segments = max_segs;
        }
        let used_segs = core::sub_sat_u64(next_segments, cubic.cwnd_segments);
        cubic.ack_credit_bytes = core::sub_sat_u64(total_credit, core::mul_sat_u64(used_segs, safe_mss));
    } else if next_segments <= cubic.cwnd_segments {
        cubic.ack_credit_bytes = 0;
    }
    cubic.cwnd_segments = next_segments;
    cubic.last_update_us = now_us;
    return core::mul_sat_u64(cubic.cwnd_segments, mss_bytes);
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
    cubic.cwnd_segments = max(core::mul_sat_u64(cubic.cwnd_segments, 7) / 10, 2); // beta = 0.7
    cubic.epoch_start_us = now_us;
    cubic.k_ms = quic_internal::cubic_compute_k(cubic.w_max_segments);
    cubic.last_update_us = now_us;
}

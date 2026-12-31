// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// QUIC ACK Framing, Optimistic ACK Defense, RTT Estimation & PTO Engine (RFC 9000, RFC 9002).
// Implements ACK/ACK_ECN codec, OACK validation (ANRW 2025), RTT estimators,
// packet/time threshold loss detection, and 5-priority PTO state machine.
// ============================================================================
// ACK, Loss Recovery & PTO (quic/AckFrame.goose, RFC 9000 §19.3, RFC 9002)
// ----------------------------------------------------------------------------
//   PnSpaceState: install_keys{,_with_secret} / record_skipped_pn (OACK guard)
//   ACK codec: build_ack_frame -> encode_ack_frame / decode_ack_frame
//     -> parse_and_validate_ack{,_bounds} -> record_tracked_received_pn
//   Recovery: update_rtt / validate_ecn / detect_lost_packets / evaluate_pto_timer
//
// Usage:
//   let ack, ok = quic::build_ack_frame(ranges, 0, false);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .packet;
import .internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;

// ---- packet number spaces and data types (rfc 9002 section 6.2.1) -------

// PnSpaceId identifies one of the three independent QUIC packet number spaces
// (RFC 9002 Section 6.2.1). Unlike QuicHeaderType, this groups 0-RTT and 1-RTT
// together under ApplicationData and excludes Retry and VersionNegotiation,
// which carry no packet numbers. Default value in PnSpaceState is Initial.
enum PnSpaceId {
    // Initial packet space (RFC 9001 Section 5.2); uses derived Initial keys.
    Initial,
    // Handshake packet space; carries TLS handshake CRYPTO and ACKs until confirmed.
    Handshake,
    // 1-RTT (and 0-RTT for ACK/loss accounting) application data packet space.
    ApplicationData,
}

// QuicEcnState tracks ECN path validation for a single packet number space
// (RFC 9000 Section 13.4.2.1, Appendix A.4). PnSpaceState defaults to Testing.
enum QuicEcnState {
    // Initial state: ECT(0)-marked packets are being sent to probe the path.
    Testing,
    // Defined for RFC 9000 Appendix A.4 symmetry; not currently assigned by validate_ecn.
    Unknown,
    // Peer echoed valid increasing ECT(0) (plus optional CE) counts matching sent packets.
    Capable,
    // Terminal failure after missing, decreasing, or impossible ECN counts; disables ECN.
    Failed,
}

// ACK Range interval [smallest, largest], inclusive
struct AckInterval {
    smallest: u64 = 0,
    largest:  u64 = 0,
}

struct AckRange {
    gap:       u64 = 0,
    ack_range: u64 = 0,
}

// ACK / ACK_ECN Frame structure (RFC 9000 Section 19.3)
struct AckFrame {
    is_ecn:          bool           = false,
    largest_acked:   u64            = 0,
    ack_delay:       u64            = 0,
    first_ack_range: u64            = 0,
    ranges:          AckRange[..64] = [],
    ect0_count:      u64            = 0,
    ect1_count:      u64            = 0,
    ecn_ce_count:    u64            = 0,
}

struct SentPacketMeta {
    pn:            u64  = 0,
    time_sent_us:  u64  = 0,
    size_bytes:    u64  = 0,
    ack_eliciting: bool = false,
    in_flight:     bool = false,
    ecn_marked:    bool = false,
}

struct QuicZeroRttKeys {
    hp_key:         u8[..32] = [],
    aead_key:       u8[..32] = [],
    aead_iv:        u8[..12] = [],
    cipher_suite:   u16      = 0x1301,
    keys_installed: bool     = false,
}

struct PnSpaceState {
    space_id:                      PnSpaceId             = PnSpaceId.Initial,
    largest_sent_pn:               u64                   = 0,
    has_sent_packets:              bool                  = false,
    largest_acked_pn:              u64                   = 0,
    largest_acked_ect0:            u64                   = 0,
    largest_acked_ect1:            u64                   = 0,
    largest_acked_ce:              u64                   = 0,
    tx_ect0_sent:                  u64                   = 0,
    skipped_pns:                   u64[..16]             = [],
    ecn_state:                     QuicEcnState          = QuicEcnState.Testing,
    has_acked_packets:             bool                  = false,
    largest_recv_pn:               u64                   = 0,
    has_recv_packets:              bool                  = false,
    time_of_last_ack_eliciting_us: u64                   = 0,
    loss_time_us:                  u64                   = 0,
    sent_packets:                  SentPacketMeta[..128] = [],
    recv_ranges:                   AckInterval[..64]     = [],
    hp_key:                        u8[..32]              = [],
    aead_key:                      u8[..32]              = [],
    aead_iv:                       u8[..12]              = [],
    cipher_suite:                  u16                   = 0x1301,
    keys_installed:                bool                  = false,
    key_phase:                     bool                  = false,
    has_app_secret:                bool                  = false,
    traffic_secret:                u8[..48]              = [],
    prev_aead_key:                 u8[..32]              = [],
    prev_aead_iv:                  u8[..12]              = [],
    has_prev_keys:                 bool                  = false,
    largest_recv_time_us:          u64                   = 0,
    phase_highest_pn:              u64                   = 0,
    phase_lowest_pn:               u64                   = 0,
    has_phase_lowest_pn:           bool                  = false,
    phase_ack_confirmed:           bool                  = false,
    bounds_key_gen:                u64                   = 0,
    prev_keys_discard_us:          u64                   = 0,
    key_update_count:              u64                   = 0,
    aead_encrypted_packets:        u64                   = 0,
    min_tracked_pn:                u64                   = 0,
    has_min_tracked_pn:            bool                  = false,
    has_next_keys:                 bool                  = false,
    next_traffic_secret:           u8[..48]              = [],
    next_aead_key:                 u8[..32]              = [],
    next_aead_iv:                  u8[..12]              = [],
    use_system_crypto:             bool                  = false,
}

// Installs cryptographic keys for a QUIC packet number space (RFC 9001 §5).
// Resets key-update state and clears any cached traffic_secret, prev, or next keys.
// Use install_keys_with_secret for 1-RTT spaces that must support RFC 9001 Section 6 Key Updates.
//
// Example:
//   space = PnSpaceState { .. }, hp_key = [1; 16], aead_key = [2; 32], aead_iv = [3; 12]
//   returns: true, space.keys_installed = true
fn install_keys(
    space:        PnSpaceState&,
    hp_key:       const u8[:],
    aead_key:     const u8[:],
    aead_iv:      const u8[:],
    cipher_suite: u16 = 0x1301,
) -> bool {
    guard hp_key.len <= space.hp_key.cap
        && aead_key.len <= space.aead_key.cap
        && aead_iv.len <= space.aead_iv.cap else {
        return false;
    }
    guard space.hp_key.try_set(hp_key)
        && space.aead_key.try_set(aead_key)
        && space.aead_iv.try_set(aead_iv) else {
        return false;
    }
    space.cipher_suite = cipher_suite;
    space.keys_installed = true;
    space.key_phase = false;
    space.has_app_secret = false;
    core::secure_zeroize_slice(space.traffic_secret[..]);
    space.traffic_secret.clear();
    quic_internal::zeroize_clear_buf(space.prev_aead_key);
    quic_internal::zeroize_clear_buf(space.prev_aead_iv);
    space.has_prev_keys = false;
    quic_internal::zeroize_clear_buf(space.next_traffic_secret);
    quic_internal::zeroize_clear_buf(space.next_aead_key);
    quic_internal::zeroize_clear_buf(space.next_aead_iv);
    space.has_next_keys = false;
    space.min_tracked_pn = 0;
    space.has_min_tracked_pn = false;
    space.phase_highest_pn = 0;
    space.phase_lowest_pn = 0;
    space.has_phase_lowest_pn = false;
    space.bounds_key_gen = 0;
    space.prev_keys_discard_us = 0;
    space.key_update_count = 0;
    space.aead_encrypted_packets = 0;
    return true;
}

// Installs 1-RTT packet protection keys together with the application traffic secret
// so RFC 9001 Section 6 Key Updates ("quic ku" / "quicv2 ku") can ratchet keys safely.
fn install_keys_with_secret(
    space:          PnSpaceState&,
    hp_key:         const u8[:],
    aead_key:       const u8[:],
    aead_iv:        const u8[:],
    traffic_secret: const u8[:],
    cipher_suite:   u16 = 0x1301,
) -> bool {
    let expected_hash_len: i64 = if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 { 48 } else { 32 };
    guard traffic_secret.len == expected_hash_len else { return false; }
    guard install_keys(space, hp_key, aead_key, aead_iv, cipher_suite) else { return false; }
    guard space.traffic_secret.try_set(traffic_secret) else { return false; }
    space.has_app_secret = true;
    return true;
}

struct RttState {
    latest_rtt_us:        u64 = 0,
    min_rtt_us:           u64 = 0,
    smoothed_rtt_us:      u64 = 333000, // kInitialRtt = 333 ms (RFC 9002 Sec 6.2.2)
    rttvar_us:            u64 = 166500, // kInitialRtt / 2
    max_ack_delay_us:     u64 = 25000,  // 25 ms default (RFC 9000 Sec 18.2)
    first_sample_time_us: u64 = 0,
}

// ---- ack frame encoder & decoder (rfc 9000 section 19.3) -----------------

// Encodes an ACK or ACK_ECN frame body (without frame type) into wire VarInt format.
// Use this inside PATH_ACK / PATH_ACK_ECN encoders that write their own frame type and path_id;
// use encode_ack_frame for standalone RFC 9000 ACK (0x02) / ACK_ECN (0x03) frames.
fn encode_ack_body<B>(ack: const AckFrame&, out: B&) -> bool {
    guard ack.largest_acked >= ack.first_ack_range else { return false; }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };

    guard rfc::encode_varint(ack.largest_acked, out)
        && rfc::encode_varint(ack.ack_delay, out)
        && rfc::encode_varint(ack.ranges.len as u64, out)
        && rfc::encode_varint(ack.first_ack_range, out) else {
        return false;
    }

    // RFC 9000 Section 19.3.1: ACK Ranges - Validate monotonically descending non-overlapping ACK ranges.
    var cur_smallest = goose_core::sub_sat_u64(ack.largest_acked, ack.first_ack_range);
    let ranges = ack.ranges[..];
    for i in ranges.len {
        let r = ranges[i];
        let iv, ok_iv = quic_internal::step_descending_ack_range(cur_smallest, r.gap, r.ack_range);
        guard ok_iv else { return false; }
        cur_smallest = iv.smallest;
        guard rfc::encode_varint(r.gap, out) && rfc::encode_varint(r.ack_range, out) else {
            return false;
        }
    }

    if ack.is_ecn {
        guard rfc::encode_varint(ack.ect0_count, out)
            && rfc::encode_varint(ack.ect1_count, out)
            && rfc::encode_varint(ack.ecn_ce_count, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Encodes an ACK or ACK_ECN frame into wire VarInt format.
fn encode_ack_frame<B>(ack: const AckFrame&, out: B&) -> bool {
    guard ack.largest_acked >= ack.first_ack_range else { return false; }
    let orig_len = out.len;
    var committed = false;
    defer if !committed { out.resize(orig_len, 0); };

    let ftype = if ack.is_ecn { rfc::QUIC_FRAME_ACK_ECN } else { rfc::QUIC_FRAME_ACK };
    guard rfc::encode_varint(ftype, out) && encode_ack_body(ack, out) else {
        return false;
    }
    committed = true;
    return true;
}

// Decodes an ACK or ACK_ECN frame body (without leading type) starting at `offset`.
// Caller supplies `is_ecn` from the already-consumed frame type. Use decode_ack_frame when
// `offset` points at the leading 0x02/0x03 frame type VarInt.
//
// Example:
//   src = [0x05, 0x00, 0x00, 0x00], offset = 0, is_ecn = false
//   returns: AckFrame { largest_acked: 5 }, next_offset = 4, ok = true
fn decode_ack_body(src: const u8[:], offset: u64, is_ecn: bool) -> AckFrame, u64, bool {
    guard offset <= (src.len as u64) else { return AckFrame {}, offset, false; }
    var idx = offset as i64;
    let largest_acked, ok1 = rfc::decode_varint_cursor(src, idx);
    guard ok1 else { return AckFrame {}, offset, false; }
    let ack_delay, ok2 = rfc::decode_varint_cursor(src, idx);
    guard ok2 else { return AckFrame {}, offset, false; }
    let range_cnt, ok3 = rfc::decode_varint_cursor(src, idx);
    guard ok3 && range_cnt <= rfc::QUIC_VARINT_MAX else { return AckFrame {}, offset, false; }
    let first_range, ok4 = rfc::decode_varint_cursor(src, idx);
    guard ok4 && largest_acked >= first_range else { return AckFrame {}, offset, false; }

    var ack = AckFrame {
        is_ecn:          is_ecn,
        largest_acked:   largest_acked,
        ack_delay:       ack_delay,
        first_ack_range: first_range,
        ..
    };

    var cur = idx as u64;
    guard quic_internal::decode_ack_frame_ranges(src, cur, range_cnt, largest_acked, first_range, ack) else {
        return AckFrame {}, offset, false;
    }

    if ack.is_ecn {
        var eidx = cur as i64;
        let e0, oke0 = rfc::decode_varint_cursor(src, eidx);
        guard oke0 else { return AckFrame {}, offset, false; }
        let e1, oke1 = rfc::decode_varint_cursor(src, eidx);
        guard oke1 else { return AckFrame {}, offset, false; }
        let ce, okce = rfc::decode_varint_cursor(src, eidx);
        guard okce else { return AckFrame {}, offset, false; }
        ack.ect0_count = e0;
        ack.ect1_count = e1;
        ack.ecn_ce_count = ce;
        cur = eidx as u64;
    }
    return ack, cur, true;
}

// Decodes an ACK or ACK_ECN frame from wire buffer, returning the frame, next offset, and success status.
//
// Example:
//   src = [0x02, 0x05, 0x00, 0x00, 0x00], offset = 0
//   returns: AckFrame { largest_acked: 5 }, next_offset = 5, ok = true
fn decode_ack_frame(src: const u8[:], offset: u64) -> AckFrame, u64, bool {
    let ftype, next_cur0, ok0 = rfc::decode_varint(src, offset);
    guard ok0 && (ftype == rfc::QUIC_FRAME_ACK || ftype == rfc::QUIC_FRAME_ACK_ECN) else {
        return AckFrame {}, offset, false;
    }
    let ack, next_off, ok_body = decode_ack_body(src, next_cur0, ftype == rfc::QUIC_FRAME_ACK_ECN);
    guard ok_body else { return AckFrame {}, offset, false; }
    return ack, next_off, true;
}

// Converts a list of received packet intervals into an AckFrame representation.
//
// Example:
//   ranges = [AckInterval { smallest: 5, largest: 10 }], ack_delay = 0
//   returns: AckFrame { largest_acked: 10, first_ack_range: 5 }, ok = true
fn build_ack_frame(ranges: const AckInterval[..64]&, ack_delay: u64, is_ecn: bool = false) -> AckFrame, bool {
    guard ranges.len > 0 else { return AckFrame {}, false; }
    let largest = ranges[0].largest;
    guard largest >= ranges[0].smallest else { return AckFrame {}, false; }

    var ack = AckFrame {
        is_ecn:          is_ecn,
        largest_acked:   largest,
        ack_delay:       ack_delay,
        first_ack_range: goose_core::sub_sat_u64(largest, ranges[0].smallest),
        ..
    };

    var prev_smallest = ranges[0].smallest;
    for i in 1..ranges.len {
        let cur_range = ranges[i];
        guard prev_smallest >= 2 && (prev_smallest - 2) >= cur_range.largest else {
            return AckFrame {}, false;
        }
        let gap = (prev_smallest - 2) - cur_range.largest;
        guard cur_range.largest >= cur_range.smallest else { return AckFrame {}, false; }
        let rlen = cur_range.largest - cur_range.smallest;
        guard ack.ranges.try_push(AckRange { gap: gap, ack_range: rlen }) else { return AckFrame {}, false; }
        prev_smallest = cur_range.smallest;
    }
    return ack, true;
}

// ---- optimistic ack (oack) validation & interval extraction ---------------

// Validates ACK against sent state to defeat Optimistic ACK attacks (ANRW 2025).
// Checks for forward-dated packet numbers, underflow, and descending consistency.
//
// Example:
//   space.largest_sent_pn = 10, ack = AckFrame { largest_acked: 10, first_ack_range: 2 }
//   returns: ok = true, out = [AckInterval { smallest: 8, largest: 10 }]
// Records a skipped packet number in a bounded 16-entry FIFO ring for optimistic ACK detection.
fn record_skipped_pn(space: PnSpaceState&, pn: u64) {
    if space.skipped_pns.len >= 16 {
        for i in 15 {
            space.skipped_pns[i] = space.skipped_pns[i + 1];
        }
        space.skipped_pns.resize(15);
    }
    guard space.skipped_pns.try_push(pn) else { return; }
}

// Returns true when `iv` overlaps any recently skipped packet number.
fn interval_hits_skipped_pns(skipped_pns: const u64[..16]&, iv: AckInterval) -> bool {
    for i in skipped_pns.len {
        let spn = skipped_pns[i];
        if spn >= iv.smallest && spn <= iv.largest {
            return true;
        }
    }
    return false;
}

// Parses and validates an ACK frame against sent bounds and skipped PNs (RFC 9000 Section 13.1).
// Takes raw sent-packet bounds so callers without a full PnSpaceState (such as multipath
// per-path slots) can share the same check. Clears `out` once the initial bounds guards pass
// and on subsequent failures; returning false for `has_sent == false`, `largest_acked > largest_sent_pn`,
// or `largest_acked < first_ack_range` preserves `out`'s previous contents. Use parse_and_validate_ack
// when a PnSpaceState is available.
//
// Example:
//   has_sent = true, largest_sent_pn = 5, ack = { largest_acked: 5, first_ack_range: 1 }
//   returns: out = [{4, 5}], ok = true
fn parse_and_validate_ack_bounds<B>(
    has_sent:        bool,
    largest_sent_pn: u64,
    skipped_pns:     const u64[..16]&,
    ack:             const AckFrame&,
    out:             B&,
) -> bool {
    guard has_sent else { return false; }
    guard ack.largest_acked <= largest_sent_pn else { return false; } // OACK forward attack!
    guard ack.largest_acked >= ack.first_ack_range else { return false; }   // Underflow!

    out.clear();
    let first_smallest = goose_core::sub_sat_u64(ack.largest_acked, ack.first_ack_range);
    let first_iv = AckInterval { smallest: first_smallest, largest: ack.largest_acked };
    guard !interval_hits_skipped_pns(skipped_pns, first_iv) else {
        out.clear();
        return false;
    }
    guard out.try_push(first_iv) else {
        out.clear();
        return false;
    }

    var cur_smallest = first_smallest;
    for i in ack.ranges.len {
        let r = ack.ranges[i];
        let iv, ok_iv = quic_internal::step_descending_ack_range(cur_smallest, r.gap, r.ack_range);
        guard ok_iv && !interval_hits_skipped_pns(skipped_pns, iv) && out.try_push(iv) else {
            out.clear();
            return false;
        }
        cur_smallest = iv.smallest;
    }
    return true;
}

// Parses and validates an ACK frame against sent packet bounds and skipped PNs (RFC 9000 Section 13.1).
//
// Example:
//   ack = { largest_acked: 5, first_ack_range: 1 }, space.largest_sent_pn = 5
//   returns: out = [{4, 5}], ok = true
fn parse_and_validate_ack<B>(
    space: const PnSpaceState&,
    ack:   const AckFrame&,
    out:   B&,
) -> bool {
    return parse_and_validate_ack_bounds(
        space.has_sent_packets,
        space.largest_sent_pn,
        space.skipped_pns,
        ack,
        out,
    );
}

// Records received packet number into descending non-overlapping interval set.
// Returns false on duplicates, pn > QUIC_MAX_PN, or when all 64 intervals are full and the
// new PN is disjoint and lower than every existing interval. When 64 intervals are full and a
// disjoint higher PN is inserted, it returns true and evicts the oldest tail interval. Callers
// needing evicted-tail tracking for anti-replay/duplicate floors should use
// record_tracked_received_pn instead.
fn record_received_pn(ranges: AckInterval[..64]&, pn: u64) -> bool {
    guard pn <= rfc::QUIC_MAX_PN else { return false; }
    var out: AckInterval[..64] = [];
    var lo = pn;
    var hi = pn;
    var placed = false;
    for &r in ranges {
        if !placed && pn >= r.smallest && pn <= r.largest {
            return false;
        }
        if placed || r.smallest > hi + 1 {
            let _ = out.try_push(r);
        } else if r.largest + 1 < lo {
            let _ = out.try_push(AckInterval { smallest: lo, largest: hi });
            let _ = out.try_push(r);
            placed = true;
        } else {
            lo = min(lo, r.smallest);
            hi = max(hi, r.largest);
        }
    }
    if !placed {
        guard out.try_push(AckInterval { smallest: lo, largest: hi }) else { return false; }
    }
    ranges = out;
    return true;
}

// Inserts `pn` into bounded `ranges`, raising `min_tracked_pn` when the oldest interval is evicted.
fn record_tracked_received_pn(
    ranges:         AckInterval[..64]&,
    has_min_pn:     bool&,
    min_tracked_pn: u64&,
    pn:             u64,
) {
    let full_before = ranges.len >= ranges.cap && ranges.len > 0;
    let old_tail_largest = if ranges.len >= ranges.cap && ranges.len > 0 {
        ranges[ranges.len - 1].largest
    } else {
        0
    };
    guard record_received_pn(ranges, pn) && full_before else { return; }
    let last_i = ranges.len - 1;
    guard last_i >= 0 && last_i < ranges.len else { return; }
    let new_tail_smallest = ranges[last_i].smallest;
    guard new_tail_smallest > old_tail_largest else { return; }
    if !has_min_pn || old_tail_largest > min_tracked_pn {
        min_tracked_pn = old_tail_largest;
        has_min_pn = true;
    }
}

// ---- rtt estimation (rfc 9002 section 5.3) --------------------------------

// Updates smoothed_rtt, rttvar, and min_rtt upon receiving an ACK with ack-eliciting sample.
fn update_rtt(
    rtt:                 RttState&,
    latest_rtt:          u64,
    ack_delay:           u64,
    handshake_confirmed: bool,
    now_us:              u64,
) {
    rtt.latest_rtt_us = latest_rtt;

    if rtt.first_sample_time_us == 0 {
        rtt.min_rtt_us = latest_rtt;
        rtt.smoothed_rtt_us = latest_rtt;
        rtt.rttvar_us = latest_rtt >> 1;
        rtt.first_sample_time_us = max(now_us, 1);
        return;
    }

    rtt.min_rtt_us = min(rtt.min_rtt_us, latest_rtt);

    let eff_delay: u64 = if handshake_confirmed { min(ack_delay, rtt.max_ack_delay_us) } else { 0 };

    var adjusted_rtt = latest_rtt;
    if latest_rtt >= goose_core::add_sat_u64(rtt.min_rtt_us, eff_delay) {
        adjusted_rtt = goose_core::sub_sat_u64(latest_rtt, eff_delay);
    }

    let diff = quic_internal::rtt_abs_diff(rtt.smoothed_rtt_us, adjusted_rtt);
    rtt.rttvar_us = goose_core::add_sat_u64(goose_core::mul_sat_u64(rtt.rttvar_us, 3), diff) >> 2;
    rtt.smoothed_rtt_us = goose_core::add_sat_u64(goose_core::mul_sat_u64(rtt.smoothed_rtt_us, 7), adjusted_rtt) >> 3;
}

// ---- packet & time threshold loss detection (rfc 9002 section 6.1) -------

// Validates ECN counts on an incoming ACK/ACK_ECN frame per RFC 9000 §13.4.2.1 and Appendix A.4.
// Returns `(newly_acked_ce_count, ecn_ok)`. Transitions `space.ecn_state` to `Failed` on mangling/bleaching.
fn validate_ecn(
    space:          PnSpaceState&,
    ack:            const AckFrame&,
    ecn_acked_pkts: u64,
) -> u64, bool {
    if space.ecn_state == QuicEcnState.Failed {
        return 0, false;
    }
    if !ack.is_ecn {
        if ecn_acked_pkts > 0 {
            space.ecn_state = QuicEcnState.Failed;
            return 0, false;
        }
        return 0, true;
    }
    if ack.ect0_count < space.largest_acked_ect0
        || ack.ect1_count < space.largest_acked_ect1
        || ack.ecn_ce_count < space.largest_acked_ce {
        space.ecn_state = QuicEcnState.Failed;
        return 0, false;
    }
    let ect0_delta = goose_core::sub_sat_u64(ack.ect0_count, space.largest_acked_ect0);
    let ce_delta = goose_core::sub_sat_u64(ack.ecn_ce_count, space.largest_acked_ce);
    let total_delta = goose_core::add_sat_u64(ect0_delta, ce_delta);
    if total_delta < ecn_acked_pkts || ack.ect1_count > space.largest_acked_ect1 {
        space.ecn_state = QuicEcnState.Failed;
        return 0, false;
    }
    // RFC 9000 Section 13.4.2.1: Validating ECN Counts - Total ECT(0) + CE cannot exceed ECT(0) packets sent.
    let total_ecn_reported = goose_core::add_sat_u64(ack.ect0_count, ack.ecn_ce_count);
    if total_ecn_reported > space.tx_ect0_sent {
        space.ecn_state = QuicEcnState.Failed;
        return 0, false;
    }
    if space.ecn_state != QuicEcnState.Capable && ecn_acked_pkts > 0 && ect0_delta == 0 {
        space.ecn_state = QuicEcnState.Failed;
        return 0, false;
    }
    space.largest_acked_ect0 = ack.ect0_count;
    space.largest_acked_ect1 = ack.ect1_count;
    space.largest_acked_ce = ack.ecn_ce_count;
    if ecn_acked_pkts > 0 && ect0_delta > 0 && space.ecn_state != QuicEcnState.Capable {
        space.ecn_state = QuicEcnState.Capable;
    }
    return ce_delta, true;
}

// Detects and removes lost packets in pn_space using packet and time thresholds in a single pass.
fn detect_lost_packets<B>(
    space:  PnSpaceState&,
    rtt:    const RttState&,
    now_us: u64,
    out:    B&,
) -> bool {
    guard space.has_acked_packets else { return true; }
    space.loss_time_us = 0;

    let loss_delay = quic_internal::calc_space_loss_delay(rtt);
    let lost_send_time = goose_core::sub_sat_u64(now_us, loss_delay);

    var write_idx: i64 = 0;
    let n = space.sent_packets.len;
    for i in n {
        guard i < space.sent_packets.len else { break; }
        let pkt = space.sent_packets[i];
        if quic_internal::is_sent_packet_lost(pkt, space.largest_acked_pn, lost_send_time) {
            if !out.try_push(pkt) {
                quic_internal::compact_remaining_sent_packets(space, i, write_idx);
                return false;
            }
        } else {
            quic_internal::update_space_next_loss_time(space, pkt, loss_delay);
            if write_idx != i {
                guard write_idx >= 0 && write_idx < space.sent_packets.len else { return false; }
                space.sent_packets[write_idx] = pkt;
            }
            write_idx += 1;
        }
    }
    space.sent_packets.resize(write_idx, SentPacketMeta { .. });
    return true;
}

// ---- 5-priority probe timeout (pto) state machine (rfc 9002 a.8/a.9) -----

// PtoTimerMode names the highest-priority recovery timer selected by evaluate_pto_timer
// (RFC 9002 Section 6.2 and Appendix A.8). Default value in PtoTimerDecision is None.
// Note: endpoint.goose and server_endpoint.goose only act directly on LossTime,
// AntiDeadlock, and StandardPto; AntiAmplification signals callers to wait for more RX bytes.
enum PtoTimerMode {
    // No loss timer or PTO should be armed (idle after validation or no active spaces).
    None,
    // Earliest time-threshold loss deadline (priority 1); run detect_lost_packets at target_time_us.
    LossTime,
    // Server is blocked by the 3x anti-amplification limit (priority 2); target_time_us is 0.
    AntiAmplification,
    // Client has no ack-eliciting packets in flight before address validation (priority 3).
    AntiDeadlock,
    // Standard exponential-backoff PTO over active packet spaces (priority 5).
    StandardPto,
}

struct PtoTimerDecision {
    mode:           PtoTimerMode = PtoTimerMode.None,
    target_time_us: u64          = 0,
    space_id:       PnSpaceId    = PnSpaceId.Initial,
}

struct PtoContext {
    is_server:                      bool = false,
    is_amplification_limited:       bool = false,
    peer_completed_addr_validation: bool = false,
    handshake_confirmed:            bool = false,
}

// Computes probe timeout duration with exponential backoff (RFC 9002 Sec 6.2.1).
fn compute_pto_duration(rtt: const RttState&, pto_count: u32, is_app_data: bool) -> u64 {
    let var4 = max(goose_core::mul_sat_u64(rtt.rttvar_us, 4), rfc::QUIC_TIMER_GRANULARITY_US);
    var dur = goose_core::add_sat_u64(rtt.smoothed_rtt_us, var4);
    if is_app_data {
        dur = goose_core::add_sat_u64(dur, rtt.max_ack_delay_us);
    }
    let shift = min(pto_count, 16);
    return goose_core::shl_sat_u64(dur, shift);
}

// Evaluates 5-tier PTO scheduling priority (RFC 9002 Section 6.2 & Appendix A.8).
fn evaluate_pto_timer(
    spaces:    const PnSpaceState[3]&,
    rtt:       const RttState&,
    pto_count: u32,
    now_us:    u64,
    ctx:       PtoContext,
) -> PtoTimerDecision {
    // Priority 1: Time threshold loss detection
    let loss_t, loss_sp = quic_internal::get_earliest_loss_time(spaces);
    if loss_t != 0 {
        return PtoTimerDecision {
            mode:           PtoTimerMode.LossTime,
            target_time_us: loss_t,
            space_id:       loss_sp,
        };
    }

    // Priority 2: Server anti-amplification limit
    if ctx.is_server && ctx.is_amplification_limited {
        return PtoTimerDecision { mode: PtoTimerMode.AntiAmplification, .. };
    }

    // Check ack-eliciting packets in flight across spaces
    let in_flight_count = quic_internal::count_in_flight_eliciting(spaces, ctx.handshake_confirmed);

    // Priority 3: Client Anti-deadlock PTO
    if !ctx.is_server && in_flight_count == 0 && !ctx.peer_completed_addr_validation {
        let dur = compute_pto_duration(rtt, pto_count, false);
        let sp = if spaces[1].has_sent_packets { PnSpaceId.Handshake } else { PnSpaceId.Initial };
        return PtoTimerDecision {
            mode:           PtoTimerMode.AntiDeadlock,
            target_time_us: goose_core::add_sat_u64(now_us, dur),
            space_id:       sp,
        };
    }

    // Priority 4: Idle connection with completed address validation
    if in_flight_count == 0 && ctx.peer_completed_addr_validation {
        return PtoTimerDecision { mode: PtoTimerMode.None, .. };
    }

    // Priority 5: Standard PTO across active spaces
    let earliest_pto, target_sp = quic_internal::find_earliest_standard_pto(
        spaces,
        rtt,
        pto_count,
        ctx.handshake_confirmed,
    );
    if earliest_pto != 0 {
        return PtoTimerDecision {
            mode:           PtoTimerMode.StandardPto,
            target_time_us: earliest_pto,
            space_id:       target_sp,
        };
    }

    return PtoTimerDecision { mode: PtoTimerMode.None, .. };
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal QUIC connection recovery, ACK space tracking, and inbound frame dispatchers.
// ============================================================================
// Connection Recovery & Dispatch (quic/conn_internal.goose, RFC 9000/9002)
// ----------------------------------------------------------------------------
//   Amplification: calc_amplification_limit / is_within_amplification_budget
//   ACK/TX: record_space_sent_packet / calc_encoded_ack_delay / process_space_ack
//   Dispatch: dispatch_packet_type -> dispatch_inbound_{frame,ack_frame,path_ack}
//     -> CID rotation / peer reset tokens / header_type_to_space_id
//
// Usage:
//   let limit = quic_internal::calc_amplification_limit(rx_bytes);
// ============================================================================
namespace wing_quic_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .packet;
import .packet_internal;
import .AckFrame;
import .bbr;
import .frames;
import .stream;
import .flow_control;
import .migration;
import .multipath;
import .connection;
import tls.record;

namespace core = wing_core;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

inline fn quic_conn_is_closing_or_closed(state: quic::QuicConnState) -> bool {
    return state == quic::QuicConnState.Closing
        || state == quic::QuicConnState.Draining
        || state == quic::QuicConnState.Closed;
}

inline fn calc_amplification_limit(rx: u64) -> u64 {
    if rx > (0xFFFFFFFFFFFFFFFF / 3) {
        return 0xFFFFFFFFFFFFFFFF;
    }
    return rx * 3;
}

inline fn is_within_amplification_budget(sent: u64, extra: u64, limit: u64) -> bool {
    guard 0xFFFFFFFFFFFFFFFF - sent >= extra else { return false; }
    return (sent + extra) <= limit;
}

fn record_space_sent_packet(space: quic::PnSpaceState&, meta: const quic::SentPacketMeta&) {
    let first_sent = !space.has_sent_packets;
    space.has_sent_packets = true;
    if meta.pn > space.largest_sent_pn || first_sent {
        space.largest_sent_pn = meta.pn;
    }
    if meta.ack_eliciting {
        space.time_of_last_ack_eliciting_us = meta.time_sent_us;
    }
    if meta.ecn_marked {
        space.tx_ect0_sent = goose_core::add_sat_u64(space.tx_ect0_sent, 1);
    }
    let _ = space.sent_packets.try_push(meta);
}

fn record_space_recv_packet(space: quic::PnSpaceState&, pn: u64, now_us: u64 = 0) {
    space.has_recv_packets = true;
    if pn > space.largest_recv_pn || space.recv_ranges.len == 0 {
        space.largest_recv_pn = pn;
        if now_us > 0 {
            space.largest_recv_time_us = now_us;
        }
    }
    quic::record_tracked_received_pn(
        space.recv_ranges, space.has_min_tracked_pn, space.min_tracked_pn, pn,
    );
}

fn calc_encoded_ack_delay(largest_recv_time_us: u64, now_us: u64, ack_delay_exp: u64) -> u64 {
    guard now_us > 0 && largest_recv_time_us > 0 && now_us >= largest_recv_time_us else {
        return 0;
    }
    let exp = if ack_delay_exp <= 20 { ack_delay_exp } else { 3 };
    return (now_us - largest_recv_time_us) >> exp;
}

fn generate_space_ack(
    space:         quic::PnSpaceState&,
    now_us:        u64 = 0,
    ack_delay_exp: u64 = 3,
) -> quic::AckFrame, bool {
    guard space.recv_ranges.len > 0 else { return quic::AckFrame { .. }, false; }
    let delay = calc_encoded_ack_delay(space.largest_recv_time_us, now_us, ack_delay_exp);
    return quic::build_ack_frame(space.recv_ranges, delay);
}

inline fn advance_ack_range_cursor(
    ranges: const quic::AckInterval[..65]&,
    r_idx:  i64&,
    pn:     u64,
) {
    for _ in ranges.len {
        let ri = r_idx;
        guard ri >= 0 && ri < ranges.len && ranges[ri].largest < pn else { break; }
        r_idx -= 1;
    }
}

inline fn record_acked_packet_stats(
    pkt:            const quic::SentPacketMeta&,
    largest_target: u64,
    is_new_largest: bool,
    now_us:         u64,
    acked_bytes:    u64&,
    largest_rtt_us: u64&,
    new_acked_pkts: u64&,
    ecn_acked_pkts: u64&,
    any_ack_el:     bool&,
) {
    new_acked_pkts = goose_core::add_sat_u64(new_acked_pkts, 1);
    if pkt.ecn_marked { ecn_acked_pkts = goose_core::add_sat_u64(ecn_acked_pkts, 1); }
    if pkt.in_flight { acked_bytes = goose_core::add_sat_u64(acked_bytes, pkt.size_bytes); }
    if pkt.ack_eliciting { any_ack_el = true; }
    if pkt.pn == largest_target && is_new_largest {
        largest_rtt_us = goose_core::sub_sat_u64(now_us, pkt.time_sent_us);
    }
}

// Marks packets matching `ranges` as acknowledged using a monotone two-pointer sweep,
// compacting `sent_packets` in-place and returning
// `(acked_bytes, latest_rtt_us, in_flight_bytes, new_acked_pkts, ecn_acked_pkts)`.
fn mark_acked_packets_in_space(
    space:  quic::PnSpaceState&,
    ranges: const quic::AckInterval[..65]&,
    now_us: u64,
) -> u64, u64, u64, u64, u64 {
    guard ranges.len > 0 else { return 0, 0, 0, 0, 0; }
    var acked_bytes = 0 as u64;
    var largest_rtt_us = 0 as u64;
    var in_flight_bytes = 0 as u64;
    var new_acked_pkts = 0 as u64;
    var ecn_acked_pkts = 0 as u64;
    var any_ack_el = false;

    let largest_target = ranges[0].largest;
    let is_new_largest = !space.has_acked_packets || largest_target >= space.largest_acked_pn;
    if is_new_largest {
        space.largest_acked_pn = largest_target;
        space.has_acked_packets = true;
    }

    var r_idx:     i64 = ranges.len - 1;
    var write_idx: i64 = 0;
    for i in space.sent_packets.len {
        let pkt = space.sent_packets[i];
        advance_ack_range_cursor(ranges, r_idx, pkt.pn);
        if r_idx >= 0 && r_idx < ranges.len && pkt.pn >= ranges[r_idx].smallest {
            record_acked_packet_stats(
                pkt,
                largest_target,
                is_new_largest,
                now_us,
                acked_bytes,
                largest_rtt_us,
                new_acked_pkts,
                ecn_acked_pkts,
                any_ack_el,
            );
        } else {
            let inc = if pkt.in_flight { pkt.size_bytes } else { 0 };
            let cap_rem = 0xFFFFFFFFFFFFFFFF - in_flight_bytes;
            in_flight_bytes = if inc > cap_rem { 0xFFFFFFFFFFFFFFFF } else { in_flight_bytes + inc };
            if write_idx != i && write_idx < space.sent_packets.len {
                space.sent_packets[write_idx] = pkt;
            }
            write_idx += 1;
        }
    }
    space.sent_packets.resize(write_idx, quic::SentPacketMeta { .. });
    let latest_rtt_us = if any_ack_el { largest_rtt_us } else { 0 };
    return acked_bytes, latest_rtt_us, in_flight_bytes, new_acked_pkts, ecn_acked_pkts;
}

fn calc_lost_bytes_and_newest_sent(lost_pkts: const quic::SentPacketMeta[..128]&) -> u64, u64 {
    var lost_bytes = 0 as u64;
    var newest_sent_us = 0 as u64;
    for &p in lost_pkts {
        if p.in_flight {
            let rem_cap = goose_core::U64_MAX - lost_bytes;
            lost_bytes = if p.size_bytes > rem_cap { goose_core::U64_MAX } else { lost_bytes + p.size_bytes };
            if p.time_sent_us > newest_sent_us {
                newest_sent_us = p.time_sent_us;
            }
        }
    }
    return lost_bytes, newest_sent_us;
}

inline fn update_bbr_sample_bw(
    bbr:         quic::BbrState&,
    acked_bytes: u64,
    eff_rtt:     u64,
    round_done:  bool = false,
) {
    if acked_bytes > 0 && eff_rtt > 0 {
        let sample_bw = goose_core::mul_sat_u64(acked_bytes, 8000000) / eff_rtt;
        quic::record_bw_sample(bbr, sample_bw, round_done);
    } else if round_done {
        quic::record_bw_sample(bbr, 0, true);
    }
}

inline fn update_bbr_on_ack(
    conn:                quic::QuicConnection&,
    in_flight_bytes:     u64,
    lost_bytes:          u64,
    acked_bytes:         u64,
    ecn_ce_count:        u64,
    new_acked_pkts:      u64,
    round_done:          bool,
    now_us:              u64 = 0,
    eff_rtt_us:          u64 = 0,
    newest_lost_sent_us: u64 = 0,
) {
    if conn.cc_algo == quic::QuicCcAlgorithm.Cubic {
        if lost_bytes > 0 || ecn_ce_count > 0 {
            let sig_sent_us = if newest_lost_sent_us > 0 { newest_lost_sent_us } else { now_us };
            quic::on_loss(conn.cubic, now_us, sig_sent_us);
        } else if acked_bytes > 0 {
            let _ = quic::on_ack(
                conn.cubic, now_us, max(eff_rtt_us, 1000), in_flight_bytes, rfc::PMTU_BASE, acked_bytes,
            );
        }
        let cwnd = goose_core::mul_sat_u64(conn.cubic.cwnd_segments, rfc::PMTU_BASE);
        conn.bbr.cwnd_bytes = max(cwnd, goose_core::mul_sat_u64(2, rfc::PMTU_BASE));
        let pacing_bps = goose_core::mul_sat_u64(conn.bbr.cwnd_bytes, 8000000) / max(eff_rtt_us, 1000);
        pacer_set_rate(conn.pacer, pacing_bps);
        return;
    }
    if lost_bytes > 0 || ecn_ce_count > 0 {
        quic::on_congestion_signal(
            conn.bbr,
            in_flight_bytes,
            lost_bytes,
            acked_bytes,
            ecn_ce_count,
            new_acked_pkts,
        );
        quic::update_pacing_and_cwnd(conn.bbr, 0);
    } else if acked_bytes > 0 {
        if conn.bbr.strict_draft {
            quic::step_bbr_on_ack(conn.bbr, round_done, acked_bytes, in_flight_bytes);
        } else if round_done {
            quic::advance_cycle(conn.bbr, true, acked_bytes);
        } else {
            quic::update_pacing_and_cwnd(conn.bbr, acked_bytes);
        }
    }
    pacer_set_rate(conn.pacer, conn.bbr.pacer.pacing_rate_bps);
}

// Processes a validated ACK frame in `space`, updating RTT, loss detection, and BBRv3 congestion control.
// Defense(quic-rtt-sample-sat): Samples RTT when largest_acked is newly acked and any packet was
// ack-eliciting, saturating ack_delay shift and min_rtt + eff_delay against u64 wrap.
fn process_space_ack(
    conn:      quic::QuicConnection&,
    space:     quic::PnSpaceState&,
    ack_frame: const quic::AckFrame&,
    now_us:    u64,
    is_app:    bool,
) -> bool {
    var acked_ranges: quic::AckInterval[..65] = [];
    let ok = quic::parse_and_validate_ack(space, ack_frame, acked_ranges);
    guard ok else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }

    let acked_bytes, latest_rtt_us, in_flight_bytes, new_acked_pkts, ecn_acked_pkts =
        mark_acked_packets_in_space(space, acked_ranges, now_us);

    if new_acked_pkts > 0 && latest_rtt_us > 0 {
        let exp = (if conn.peer_ack_delay_exponent <= 20 { conn.peer_ack_delay_exponent } else { 3 }) as u32;
        let ack_delay_us = goose_core::shl_sat_u64(ack_frame.ack_delay, exp);
        let confirmed = is_app
            && (conn.state == quic::QuicConnState.Established || conn.state == quic::QuicConnState.Handshake);
        quic::update_rtt(conn.rtt, latest_rtt_us, ack_delay_us, confirmed, now_us);
    }

    var round_done = false;
    if is_app && space.has_acked_packets {
        if conn.tx_app_space.has_phase_lowest_pn && space.largest_acked_pn >= conn.tx_app_space.phase_lowest_pn {
            conn.tx_phase_confirmed = true;
            conn.tx_app_space.phase_ack_confirmed = true;
        }
        if !conn.bbr.has_round_start_pn {
            conn.bbr.round_start_pn = space.largest_sent_pn;
            conn.bbr.has_round_start_pn = true;
        }
        round_done = space.largest_acked_pn >= conn.bbr.round_start_pn;
        if round_done {
            conn.bbr.round_start_pn = goose_core::add_sat_u64(space.largest_sent_pn, 1);
        }
    } else {
        round_done = space.largest_acked_pn >= space.largest_sent_pn;
    }
    let eff_rtt = if latest_rtt_us > 0 { latest_rtt_us } else { conn.rtt.smoothed_rtt_us };
    let app_lim = in_flight_bytes == 0 && acked_bytes < rfc::PMTU_BASE;
    conn.bbr.app_limited = app_lim;
    if acked_bytes >= rfc::PMTU_BASE && eff_rtt > 0 {
        update_bbr_sample_bw(conn.bbr, acked_bytes, eff_rtt, round_done);
    }

    var lost_pkts: quic::SentPacketMeta[..128] = [];
    let _ = quic::detect_lost_packets(space, conn.rtt, now_us, lost_pkts);
    let lost_bytes, newest_lost_sent_us = calc_lost_bytes_and_newest_sent(lost_pkts);

    let new_ecn_ce, ecn_ok = quic::validate_ecn(space, ack_frame, ecn_acked_pkts);
    let eff_ecn_ce = if ecn_ok { new_ecn_ce } else { 0 };

    quic::check_probe_rtt(conn.bbr, now_us, eff_rtt);
    update_bbr_on_ack(
        conn,
        in_flight_bytes,
        lost_bytes,
        acked_bytes,
        eff_ecn_ce,
        new_acked_pkts,
        round_done,
        now_us,
        eff_rtt,
        newest_lost_sent_us,
    );
    return true;
}

fn bind_initial_server_cids(conn: quic::QuicConnection&, hdr: const quic::QuicHeader&) {
    guard conn.role == quic::QuicRole.Server && conn.packets_rx == 1 else { return; }
    if conn.dcid.len == 0 {
        conn.dcid.append(hdr.scid[..]);
    }
    if conn.original_dcid.len == 0 {
        conn.original_dcid.append(hdr.dcid[..]);
    }
}

inline fn dispatch_one_rtt_packet(
    conn:       quic::QuicConnection&,
    hdr:        const quic::QuicHeader&,
    out_ack:    quic::AckFrame&,
    rx_path_id: u64 = 0,
    now_us:     u64 = 0,
) -> quic::ProcessResult {
    if conn.state == quic::QuicConnState.Initial || conn.state == quic::QuicConnState.Handshake {
        conn.state = quic::QuicConnState.Established;
        conn.validated_address = true;
    }
    if rx_path_id > 0 {
        let p_idx = quic::mp_find_path_slot(conn.mp, rx_path_id);
        guard p_idx >= 0 && p_idx < conn.mp.paths.len else {
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        let slot .= conn.mp.paths[p_idx];
        if hdr.packet_number > slot.rx_largest_pn || slot.rx_recv_ranges.len == 0 {
            if now_us > 0 { slot.largest_recv_time_us = now_us; }
        }
        quic::mp_record_path_rx_pn(slot, hdr.packet_number);
        let delay = calc_encoded_ack_delay(slot.largest_recv_time_us, now_us, conn.local_ack_delay_exponent);
        let ack, needs_ack = quic::build_ack_frame(slot.rx_recv_ranges, delay);
        if needs_ack { out_ack = ack; }
        return quic::ProcessResult { handled: true, needs_ack: needs_ack };
    }
    record_space_recv_packet(conn.app_space, hdr.packet_number, now_us);
    let ack, needs_ack = generate_space_ack(conn.app_space, now_us, conn.local_ack_delay_exponent);
    if needs_ack { out_ack = ack; }
    return quic::ProcessResult { handled: true, needs_ack: needs_ack };
}

fn dispatch_packet_type(
    conn:       quic::QuicConnection&,
    hdr:        const quic::QuicHeader&,
    out_ack:    quic::AckFrame&,
    rx_path_id: u64 = 0,
    now_us:     u64 = 0,
) -> quic::ProcessResult {
    guard !quic_conn_is_closing_or_closed(conn.state) else {
        return quic::ProcessResult { handled: false, needs_ack: false };
    }

    if hdr.header_type == quic::QuicHeaderType.Initial {
        record_space_recv_packet(conn.initial_space, hdr.packet_number, now_us);
        let ack, needs_ack = generate_space_ack(conn.initial_space, 0, conn.local_ack_delay_exponent);
        if needs_ack { out_ack = ack; }
        return quic::ProcessResult { handled: true, needs_ack: needs_ack };
    }

    if hdr.header_type == quic::QuicHeaderType.Handshake {
        if conn.state == quic::QuicConnState.Initial {
            conn.state = quic::QuicConnState.Handshake;
        }
        if conn.role == quic::QuicRole.Server {
            conn.validated_address = true;
        }
        record_space_recv_packet(conn.handshake_space, hdr.packet_number, now_us);
        let ack, needs_ack = generate_space_ack(conn.handshake_space, 0, conn.local_ack_delay_exponent);
        if needs_ack { out_ack = ack; }
        return quic::ProcessResult { handled: true, needs_ack: needs_ack };
    }

    if hdr.header_type == quic::QuicHeaderType.ZeroRtt {
        // RFC 9000 Section 12.3: Packet Numbers - 0-RTT packets share the Application Data PN space for duplicate suppression.
        record_space_recv_packet(conn.app_space, hdr.packet_number, now_us);
        return quic::ProcessResult { handled: true, needs_ack: false };
    }

    if hdr.header_type == quic::QuicHeaderType.OneRtt {
        return dispatch_one_rtt_packet(conn, hdr, out_ack, rx_path_id, now_us);
    }

    if hdr.header_type == quic::QuicHeaderType.VersionNegotiation {
        return quic::ProcessResult { handled: true, needs_ack: false };
    }

    return quic::ProcessResult { handled: false, needs_ack: false };
}

inline fn get_bounded_payload(
    dgram:       const u8[:],
    start:       i64,
    payload_len: u64,
    pn_len:      u8,
) -> u8[:] {
    guard start >= 0 && payload_len >= pn_len else { return dgram[..0]; }
    let blen = (payload_len - pn_len) as i64;
    let end = start + blen;
    guard blen >= 0 && end >= start && end <= dgram.len else { return dgram[..0]; }
    return dgram[start..end];
}

fn get_packet_payload(dgram: const u8[:], hdr: const quic::QuicHeader&) -> u8[:] {
    let start: i64 = hdr.header_len;
    guard start >= 0 && start <= dgram.len else { return dgram[..0]; }
    if hdr.header_type != quic::QuicHeaderType.OneRtt {
        return get_bounded_payload(dgram, start, hdr.payload_length, hdr.pn_length);
    }
    return dgram[start..];
}

inline fn validate_stream_recv_final_size(
    s:          const quic::QuicStream&,
    end_offset: u64,
    fin:        bool,
) -> bool {
    if s.has_recv_final_size {
        if end_offset > s.recv_final_size || (fin && end_offset != s.recv_final_size) {
            return false;
        }
    }
    if fin && !s.has_recv_final_size {
        if end_offset < s.bytes_recv || end_offset < s.recv_consumed {
            return false;
        }
    }
    return true;
}

// Resolves inbound stream index, returning >=0 for active slot, -1 for evicted closed stream, -2 on error.
// Defense(quic-stream-fc-guards): Validates stream direction, local existence
// (STREAM_STATE_ERROR), and peer MAX_STREAMS (STREAM_LIMIT_ERROR) on stream flow-control frames.
fn resolve_inbound_stream_idx(conn: quic::QuicConnection&, stream_id: u64, require_recv: bool) -> i64 {
    let dir_ok = if require_recv {
        quic_stream_can_recv(stream_id, conn.role)
    } else {
        quic_stream_can_send(stream_id, conn.role)
    };
    guard dir_ok else {
        quic::close(conn, rfc::QUIC_ERR_STREAM_STATE);
        return -2;
    }
    if quic::is_evicted_closed_stream(conn.stream_table, stream_id) { return -1; }
    if !is_peer_initiated_stream(stream_id, conn.role) {
        let _, found = quic::find_stream(conn.stream_table, stream_id);
        guard found else {
            quic::close(conn, rfc::QUIC_ERR_STREAM_STATE);
            return -2;
        }
    }
    let idx, ok = quic::get_or_open_stream(conn.stream_table, stream_id, conn.flow_ctrl.local_window_size);
    guard ok && idx >= 0 && idx < conn.stream_table.streams.len else {
        quic::close(conn, rfc::QUIC_ERR_STREAM_LIMIT);
        return -2;
    }
    return idx;
}

fn retire_stopped_stream_recv(conn: quic::QuicConnection&, s: quic::QuicStream&) {
    guard s.stop_sending_sent else { return; }
    let unread = goose_core::sub_sat_u64(s.bytes_recv, s.recv_consumed);
    if unread > 0 { quic::on_app_read(conn.flow_ctrl, s, unread); }
}

fn dispatch_stream_inbound(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let idx = resolve_inbound_stream_idx(conn, frame.stream_id, true);
    if idx == -1 { return quic::ProcessResult { handled: true, needs_ack: true }; }
    guard idx >= 0 && idx < conn.stream_table.streams.len else {
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let s .= conn.stream_table.streams[idx];
    let end_offset = frame.offset + frame.length;
    guard validate_stream_recv_final_size(s, end_offset, frame.fin) else {
        quic::close(conn, rfc::QUIC_ERR_FINAL_SIZE);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let prev_s_recv = s.bytes_recv;
    let prev_conn_recv = conn.flow_ctrl.bytes_recv_total;
    let fc_err, fc_ok = quic::record_recv_stream(conn.flow_ctrl, s, frame.offset, frame.length);
    guard fc_ok else {
        quic::close(conn, fc_err);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let st_err, st_ok = quic::on_recv_stream_frame(s, frame.offset, frame.length, frame.fin);
    guard st_ok else {
        s.bytes_recv = prev_s_recv;
        conn.flow_ctrl.bytes_recv_total = prev_conn_recv;
        quic::close(conn, st_err);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    retire_stopped_stream_recv(conn, s);
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_reset_stream_inbound(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let idx = resolve_inbound_stream_idx(conn, frame.stream_id, true);
    if idx == -1 { return quic::ProcessResult { handled: true, needs_ack: true }; }
    guard idx >= 0 && idx < conn.stream_table.streams.len else {
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let s .= conn.stream_table.streams[idx];
    let fc_err, fc_ok = quic::record_recv_reset(conn.flow_ctrl, s, frame.final_size);
    guard fc_ok else {
        quic::close(conn, fc_err);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let st_err, st_ok = quic::on_recv_reset(s, frame.error_code, frame.final_size);
    guard st_ok else {
        quic::close(conn, st_err);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_stop_sending_inbound(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let idx = resolve_inbound_stream_idx(conn, frame.stream_id, false);
    if idx == -1 { return quic::ProcessResult { handled: true, needs_ack: true }; }
    guard idx >= 0 && idx < conn.stream_table.streams.len else {
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let st_err, st_ok = quic::on_recv_stop_sending(conn.stream_table.streams[idx], frame.error_code, conn.role);
    guard st_ok else {
        quic::close(conn, st_err);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_max_stream_data_inbound(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let idx = resolve_inbound_stream_idx(conn, frame.stream_id, false);
    if idx == -1 { return quic::ProcessResult { handled: true, needs_ack: true }; }
    guard idx >= 0 && idx < conn.stream_table.streams.len else {
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    quic::update_send_max_data(conn.stream_table.streams[idx], frame.max_data);
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_stream_data_blocked_inbound(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
) -> quic::ProcessResult {
    // RFC 9000 §19.13: Reject STREAM_DATA_BLOCKED on send-only stream with STREAM_STATE_ERROR.
    let idx = resolve_inbound_stream_idx(conn, frame.stream_id, true);
    guard idx >= -1 else { return quic::ProcessResult { handled: false, needs_ack: false }; }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_flow_control_inbound(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    if frame.frame_type == quic::QuicFrameType.MaxData {
        quic::update_remote_max_data(conn.flow_ctrl, frame.max_data);
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if frame.frame_type == quic::QuicFrameType.MaxStreamData {
        return dispatch_max_stream_data_inbound(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.MaxStreamsBidi {
        let cur_lim = if conn.stream_table.has_remote_max_streams_bidi {
            conn.stream_table.remote_max_streams_bidi
        } else {
            conn.stream_table.max_streams_bidi
        };
        if !conn.stream_table.has_remote_max_streams_bidi || frame.max_data > cur_lim {
            conn.stream_table.remote_max_streams_bidi = frame.max_data;
            conn.stream_table.has_remote_max_streams_bidi = true;
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if frame.frame_type == quic::QuicFrameType.MaxStreamsUni {
        let cur_lim = if conn.stream_table.has_remote_max_streams_uni {
            conn.stream_table.remote_max_streams_uni
        } else {
            conn.stream_table.max_streams_uni
        };
        if !conn.stream_table.has_remote_max_streams_uni || frame.max_data > cur_lim {
            conn.stream_table.remote_max_streams_uni = frame.max_data;
            conn.stream_table.has_remote_max_streams_uni = true;
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if frame.frame_type == quic::QuicFrameType.StreamDataBlocked {
        return dispatch_stream_data_blocked_inbound(conn, frame);
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn queue_pending_retire_cid(conn: quic::QuicConnection&, seq: u64) -> bool {
    for i in conn.pending_retire_cids.len {
        if conn.pending_retire_cids[i] == seq { return true; }
    }
    return conn.pending_retire_cids.try_push(seq);
}

inline fn compact_peer_reset_tokens(conn: quic::QuicConnection&, target: u64, drop_less_than: bool) {
    var w: i64 = 0;
    for i in conn.peer_reset_token_seqs.len {
        guard i < conn.peer_reset_tokens.len else { break; }
        let s = conn.peer_reset_token_seqs[i];
        if (drop_less_than && s < target) || (!drop_less_than && s == target) { continue; }
        guard w >= 0 && w < conn.peer_reset_token_seqs.len && w < conn.peer_reset_tokens.len else { break; }
        conn.peer_reset_token_seqs[w] = s;
        conn.peer_reset_tokens[w] = conn.peer_reset_tokens[i];
        w += 1;
    }
    conn.peer_reset_token_seqs.resize(w);
    conn.peer_reset_tokens.resize(w);
}

inline fn evict_peer_cids_prior_to(conn: quic::QuicConnection&, prior_to: u64) -> bool {
    var w: i64 = 0;
    var ok_all = true;
    for i in conn.peer_cid_seqs.len {
        guard i < conn.peer_cid_seqs.len && i < conn.peer_cids.len else { break; }
        let seq = conn.peer_cid_seqs[i];
        if seq < prior_to && ok_all {
            if queue_pending_retire_cid(conn, seq) { continue; }
            ok_all = false;
        }
        guard i < conn.peer_cid_seqs.len && i < conn.peer_cids.len
            && w >= 0 && w < conn.peer_cid_seqs.len && w < conn.peer_cids.len else {
            break;
        }
        conn.peer_cid_seqs[w] = seq;
        conn.peer_cids[w] = conn.peer_cids[i];
        w += 1;
    }
    conn.peer_cid_seqs.resize(w);
    conn.peer_cids.resize(w);
    guard ok_all else { return false; }
    compact_peer_reset_tokens(conn, prior_to, true);
    return true;
}

inline fn retire_peer_cid_seq(conn: quic::QuicConnection&, seq: u64) -> bool {
    compact_peer_reset_tokens(conn, seq, false);
    var w: i64 = 0;
    for i in conn.peer_cid_seqs.len {
        guard i < conn.peer_cid_seqs.len && i < conn.peer_cids.len else { break; }
        if conn.peer_cid_seqs[i] == seq { continue; }
        guard w >= 0 && w < conn.peer_cid_seqs.len && w < conn.peer_cids.len else { break; }
        conn.peer_cid_seqs[w] = conn.peer_cid_seqs[i];
        conn.peer_cids[w] = conn.peer_cids[i];
        w += 1;
    }
    conn.peer_cid_seqs.resize(w);
    conn.peer_cids.resize(w);
    return queue_pending_retire_cid(conn, seq);
}

inline fn find_peer_cid_by_seq(conn: const quic::QuicConnection&, seq: u64) -> i64 {
    for i in conn.peer_cid_seqs.len {
        if conn.peer_cid_seqs[i] == seq { return i; }
    }
    return -1;
}

inline fn register_peer_cid_and_token(
    conn:        quic::QuicConnection&,
    seq:         u64,
    cid_slice:   const u8[:],
    token_slice: const u8[:],
) -> bool {
    guard token_slice.len >= 16 else { return false; }
    var cid_copy: u8[..20] = [];
    guard cid_copy.try_set(cid_slice) else { return false; }
    guard conn.peer_cids.len < conn.peer_cids.cap
        && conn.peer_cid_seqs.len < conn.peer_cid_seqs.cap else {
        return false;
    }
    var dup_pair = false;
    for i in conn.peer_reset_tokens.len {
        guard i < conn.peer_reset_token_seqs.len else { break; }
        if conn.peer_reset_token_seqs[i] == seq
            && core::ct_eq_bytes(conn.peer_reset_tokens[i][..], token_slice) {
            dup_pair = true;
        }
    }
    if !dup_pair {
        guard push_peer_reset_token(conn, seq, token_slice) else { return false; }
    }
    guard conn.peer_cids.try_push(cid_copy) else { return false; }
    guard conn.peer_cid_seqs.try_push(seq) else { return false; }
    return true;
}

inline fn push_peer_reset_token(
    conn:        quic::QuicConnection&,
    seq:         u64,
    token_slice: const u8[:],
) -> bool {
    guard token_slice.len >= 16 else { return false; }
    var tok: u8[16] = [0; 16];
    for i in 16 { tok[i] = token_slice[i]; }
    if conn.peer_reset_tokens.len >= conn.peer_reset_tokens.cap {
        quic_shift_remove_at(conn.peer_reset_tokens, 0);
        if conn.peer_reset_token_seqs.len > 0 { quic_shift_remove_at(conn.peer_reset_token_seqs, 0); }
    }
    return conn.peer_reset_tokens.try_push(tok) && conn.peer_reset_token_seqs.try_push(seq);
}

inline fn handle_new_connection_id_frame(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
) -> quic::ProcessResult {
    // RFC 9000 Section 19.15: Zero-length DCID or retire_prior_to > sequence_number is PROTOCOL_VIOLATION.
    let seq = frame.stream_id;
    let retire_prior_to = frame.offset;
    guard conn.dcid.len > 0 && retire_prior_to <= seq else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    guard frame.length >= 1 && frame.length <= 20 && (frame.payload.len as u64) == frame.length + 16 else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let cid_len = frame.length as i64;
    guard cid_len >= 0 && cid_len <= frame.payload.len else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let cid_slice = frame.payload[..cid_len];
    let token_slice = frame.payload[cid_len..];

    if seq < conn.peer_retire_prior_to {
        guard queue_pending_retire_cid(conn, seq) else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if seq == conn.active_peer_cid_seq {
        guard cid_slice == conn.dcid[..] else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    let dup_idx = find_peer_cid_by_seq(conn, seq);
    if dup_idx >= 0 && dup_idx < conn.peer_cids.len {
        let dup .= conn.peer_cids[dup_idx];
        guard dup[..] == cid_slice else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }

    var active_dcid_retired = false;
    if retire_prior_to > conn.peer_retire_prior_to {
        guard evict_peer_cids_prior_to(conn, retire_prior_to) else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        if conn.active_peer_cid_seq < retire_prior_to {
            active_dcid_retired = true;
            guard queue_pending_retire_cid(conn, conn.active_peer_cid_seq) else {
                quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
                return quic::ProcessResult { handled: false, needs_ack: false };
            }
        }
        conn.peer_retire_prior_to = retire_prior_to;
    }

    let eff_active_base: u64 = if active_dcid_retired { 0 } else { 1 };
    let new_total_cids = eff_active_base + (conn.peer_cids.len as u64) + 1;
    guard new_total_cids <= conn.active_connection_id_limit else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if active_dcid_retired {
        guard conn.dcid.try_set(cid_slice) && push_peer_reset_token(conn, seq, token_slice) else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        conn.active_peer_cid_seq = seq;
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    guard register_peer_cid_and_token(conn, seq, cid_slice, token_slice) else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_retire_conn_id_path0(
    conn:     quic::QuicConnection&,
    seq:      u64,
    pkt_dcid: const u8[:],
) -> quic::ProcessResult {
    // RFC 9000 Section 19.16: RETIRE_CONNECTION_ID Frames - Zero-length SCID, unissued sequence
    // number, or retiring the active packet DCID MUST be treated as PROTOCOL_VIOLATION.
    if conn.scid.len == 0 || seq > (conn.alt_scids.len as u64) {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if seq == 0 {
        if pkt_dcid.len > 0 && core::ct_eq_bytes(pkt_dcid, conn.scid[..]) {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        conn.scid_retired = true;
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    let alt_i = (seq - 1) as i64;
    if alt_i >= 0 && alt_i < conn.alt_scids.len {
        let alt .= conn.alt_scids[alt_i];
        let cur = alt[..];
        if cur.len > 0 && pkt_dcid.len > 0 && core::ct_eq_bytes(pkt_dcid, cur) {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        conn.alt_scids[alt_i].clear();
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn dispatch_conn_id_frame(
    conn:     quic::QuicConnection&,
    frame:    const quic::QuicFrame&,
    pkt_dcid: const u8[:] = "",
) -> quic::ProcessResult {
    if frame.frame_type == quic::QuicFrameType.NewConnectionId {
        return handle_new_connection_id_frame(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.RetireConnectionId {
        return handle_retire_conn_id_path0(conn, frame.stream_id, pkt_dcid);
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_datagram_session_frame(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
) -> quic::ProcessResult {
    let wire_len = if frame.wire_len > 0 {
        frame.wire_len
    } else {
        goose_core::add_sat_u64(1, frame.payload.len as u64)
    };
    // RFC 9221 Section 3: Reject unnegotiated or oversized DATAGRAM frames with PROTOCOL_VIOLATION.
    guard conn.local_max_datagram_frame_size > 0 && wire_len <= conn.local_max_datagram_frame_size else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_handshake_done_frame(conn: quic::QuicConnection&) -> quic::ProcessResult {
    if conn.role == quic::QuicRole.Server {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if !quic_conn_is_closing_or_closed(conn.state) {
        conn.state = quic::QuicConnState.Established;
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_new_token_frame(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
) -> quic::ProcessResult {
    // RFC 9000 §19.7: "Clients MUST NOT send NEW_TOKEN frames. A server MUST treat receipt
    // of a NEW_TOKEN frame as a connection error of type PROTOCOL_VIOLATION."
    if conn.role == quic::QuicRole.Server {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if frame.payload.len > 0 {
        guard conn.received_new_token.try_set(frame.payload) else {
            conn.received_new_token.clear();
            return quic::ProcessResult { handled: true, needs_ack: true };
        }
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_ack_frequency_frame(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
) -> quic::ProcessResult {
    guard frame.length >= 1 else {
        quic::close(conn, rfc::QUIC_ERR_FRAME_ENCODING);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if !conn.has_ack_freq || frame.stream_id > conn.ack_freq_seq {
        conn.ack_freq_seq = frame.stream_id;
        conn.has_ack_freq = true;
        conn.peer_ack_eliciting_thresh = frame.length;
        conn.peer_requested_max_ack_delay = max(frame.max_data, rfc::QUIC_TIMER_GRANULARITY_US);
        conn.peer_reordering_threshold = frame.offset;
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_conn_close_frame(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    // RFC 9000 Section 10.2.2: Draining Connection State - Receipt of CONNECTION_CLOSE enters Draining state.
    conn.close_code = frame.error_code;
    conn.state = quic::QuicConnState.Draining;
    return quic::ProcessResult { handled: true, needs_ack: false };
}

fn store_pending_path_challenge(conn: quic::QuicConnection&, payload: const u8[:]) {
    guard payload.len == 8 else { return; }
    for i in 8 {
        conn.pending_path_response[i] = payload[i];
    }
    conn.has_pending_path_response = true;
}

fn dispatch_session_frame(
    conn:     quic::QuicConnection&,
    frame:    const quic::QuicFrame&,
    pkt_dcid: const u8[:] = "",
) -> quic::ProcessResult {
    match frame.frame_type {
        ConnectionClose => { return handle_conn_close_frame(conn, frame); },
        ConnectionCloseApp => { return handle_conn_close_frame(conn, frame); },
        HandshakeDone => { return handle_handshake_done_frame(conn); },
        NewToken => { return handle_new_token_frame(conn, frame); },
        PathChallenge => {
            store_pending_path_challenge(conn, frame.payload);
            return quic::ProcessResult { handled: true, needs_ack: true };
        },
        PathResponse => {
            if quic::on_path_response(conn.migration, frame.payload) {
                quic::complete(conn.migration);
                conn.validated_address = true;
            }
            return quic::ProcessResult { handled: true, needs_ack: true };
        },
        NewConnectionId => { return dispatch_conn_id_frame(conn, frame, pkt_dcid); },
        RetireConnectionId => { return dispatch_conn_id_frame(conn, frame, pkt_dcid); },
        Datagram => { return handle_datagram_session_frame(conn, frame); },
        PathAck => { return quic::ProcessResult { handled: true, needs_ack: false }; },
        PathAckEcn => { return quic::ProcessResult { handled: true, needs_ack: false }; },
        PathAbandon => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathStatusBackup => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathStatusAvailable => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathNewConnectionId => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathRetireConnectionId => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        MaxPathId => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathsBlocked => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        PathCidsBlocked => { return dispatch_multipath_frame(conn, frame, pkt_dcid); },
        DataBlocked => {
            conn.data_blocked_received = true;
            return quic::ProcessResult { handled: true, needs_ack: true };
        },
        StreamsBlockedBidi => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        StreamsBlockedUni => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        ImmediateAck => {
            conn.immediate_ack_requested = true;
            return quic::ProcessResult { handled: true, needs_ack: true };
        },
        AckFrequency => { return handle_ack_frequency_frame(conn, frame); },
        ObservedAddress => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        AddAddress => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        ReachOut => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        RemoveAddress => { return quic::ProcessResult { handled: true, needs_ack: true }; },
        _ => {
            quic::close(conn, rfc::QUIC_ERR_FRAME_ENCODING);
            return quic::ProcessResult { handled: false, needs_ack: false };
        },
    }
}

fn apply_mp_peer_cid_update(
    conn:            quic::QuicConnection&,
    slot:            quic::QuicMpPathSlot&,
    seq:             u64,
    retire_prior_to: u64,
    cid_slice:       const u8[:],
    tok_slice:       const u8[:],
) -> quic::ProcessResult {
    if slot.has_peer_dcid && seq == slot.peer_dcid_seq {
        guard core::ct_eq_bytes(cid_slice, slot.peer_dcid[..]) else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return quic::ProcessResult { handled: false, needs_ack: false };
        }
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if seq < slot.peer_retire_prior_to || (slot.has_peer_dcid && seq < slot.peer_dcid_seq) {
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    guard tok_slice.len >= 16 && slot.peer_dcid.try_set(cid_slice) else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if slot.has_peer_dcid && seq > slot.peer_dcid_seq {
        slot.retire_cid_seq = slot.peer_dcid_seq;
        slot.retire_cid_tx_pending = true;
    }
    slot.peer_dcid_seq = seq;
    slot.peer_retire_prior_to = retire_prior_to;
    slot.has_peer_dcid = true;
    if tok_slice.len >= 16 {
        for i in 16 { slot.peer_reset_token[i] = tok_slice[i]; }
    }
    if slot.lifecycle == quic::QuicMpPathLifecycle.Unused {
        slot.lifecycle = quic::QuicMpPathLifecycle.CidReady;
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn handle_mp_new_conn_id_frame(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let seq = frame.stream_id;
    let retire_prior_to = frame.offset;
    guard retire_prior_to <= seq
        && frame.length >= 1
        && frame.length <= 20
        && (frame.payload.len as u64) == frame.length + 16 else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if frame.path_id == 0 {
        return handle_new_connection_id_frame(conn, frame);
    }
    let p_idx = quic::mp_ensure_path_slot(conn.mp, frame.path_id);
    let cid_len = frame.length as i64;
    guard p_idx >= 0 && p_idx < conn.mp.paths.len && cid_len >= 0 && cid_len <= frame.payload.len else {
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    return apply_mp_peer_cid_update(
        conn, conn.mp.paths[p_idx], seq, retire_prior_to,
        frame.payload[..cid_len], frame.payload[cid_len..],
    );
}

fn handle_mp_retire_conn_id_frame(
    conn:     quic::QuicConnection&,
    frame:    const quic::QuicFrame&,
    pkt_dcid: const u8[:],
) -> quic::ProcessResult {
    if frame.path_id == 0 {
        return handle_retire_conn_id_path0(conn, frame.stream_id, pkt_dcid);
    }
    let p_idx = quic::mp_find_path_slot(conn.mp, frame.path_id);
    guard p_idx >= 0 && p_idx < conn.mp.paths.len && frame.stream_id <= conn.mp.paths[p_idx].local_cid_seq else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    let slot .= conn.mp.paths[p_idx];
    if frame.stream_id == slot.local_cid_seq
        && slot.local_cid.len > 0
        && pkt_dcid.len > 0
        && core::ct_eq_bytes(pkt_dcid, slot.local_cid[..]) {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if frame.stream_id == slot.local_cid_seq {
        slot.local_cid_retired = true;
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn handle_mp_path_abandon_frame(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) -> quic::ProcessResult {
    let was_abandoned = quic::mp_is_path_abandoned(conn.mp, frame.path_id);
    let p_idx = quic::mp_find_path_slot(conn.mp, frame.path_id);
    guard quic::mp_mark_path_abandoned(conn.mp, frame.path_id) else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if p_idx >= 0 && p_idx < conn.mp.paths.len {
        let slot .= conn.mp.paths[p_idx];
        if !was_abandoned && !slot.remote_abandoned {
            slot.abandon_event_pending = true;
        }
        slot.remote_abandoned = true;
        if !slot.local_abandoned {
            quic::mp_begin_slot_drain(slot, frame.error_code);
        } else {
            slot.abandon_error = frame.error_code;
        }
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_mp_max_path_id_frame(conn: quic::QuicConnection&, max_pid: u64) -> quic::ProcessResult {
    guard max_pid >= conn.mp.remote_initial_max_path && max_pid <= rfc::QUIC_MAX_PATH_ID else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if max_pid > conn.mp.remote_max_path_id {
        conn.mp.remote_max_path_id = max_pid;
        conn.mp.effective_max_path_id = min(conn.mp.local_max_path_id, conn.mp.remote_max_path_id);
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

inline fn handle_mp_status_frame(conn: quic::QuicConnection&, frame: const quic::QuicFrame&) {
    let st = if frame.frame_type == quic::QuicFrameType.PathStatusAvailable {
        quic::QuicPathStatus.Available
    } else {
        quic::QuicPathStatus.Backup
    };
    let _ = quic::mp_apply_path_status(conn.mp, frame.path_id, st, frame.offset);
}

fn dispatch_multipath_frame(
    conn:     quic::QuicConnection&,
    frame:    const quic::QuicFrame&,
    pkt_dcid: const u8[:] = "",
) -> quic::ProcessResult {
    // draft-ietf-quic-multipath-21 §4: Reject multipath frames when unnegotiated or exceeding local max_path_id.
    guard conn.mp.negotiated else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if frame.frame_type == quic::QuicFrameType.MaxPathId {
        return handle_mp_max_path_id_frame(conn, frame.path_id);
    }
    guard frame.path_id <= conn.mp.local_max_path_id else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    if frame.frame_type == quic::QuicFrameType.PathAbandon {
        return handle_mp_path_abandon_frame(conn, frame);
    }
    if quic::mp_is_path_abandoned(conn.mp, frame.path_id) {
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if frame.frame_type == quic::QuicFrameType.PathNewConnectionId {
        return handle_mp_new_conn_id_frame(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.PathRetireConnectionId {
        return handle_mp_retire_conn_id_frame(conn, frame, pkt_dcid);
    }
    if frame.frame_type == quic::QuicFrameType.PathStatusAvailable
        || frame.frame_type == quic::QuicFrameType.PathStatusBackup {
        handle_mp_status_frame(conn, frame);
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

// RFC 9000 Section 7.5: Cryptographic Message Buffering - Stage out-of-order CRYPTO ranges per
// epoch; close with CRYPTO_BUFFER_EXCEEDED only when buffering limits or offset bounds fail.
fn dispatch_crypto_inbound(
    conn:  quic::QuicConnection&,
    frame: const quic::QuicFrame&,
    htype: quic::QuicHeaderType,
) -> quic::ProcessResult {
    guard frame.payload.len > 0 else {
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    var stream .= conn.app_crypto;
    if htype == quic::QuicHeaderType.Initial {
        stream .= conn.initial_crypto;
    } else if htype == quic::QuicHeaderType.Handshake {
        stream .= conn.handshake_crypto;
    }
    let _, ingested = tls::quic_crypto_stream_ingest(stream, frame.offset, frame.payload);
    guard ingested else {
        quic::close(conn, rfc::QUIC_ERR_CRYPTO_BUFFER_EXCEEDED);
        return quic::ProcessResult { handled: false, needs_ack: false };
    }
    return quic::ProcessResult { handled: true, needs_ack: true };
}

fn dispatch_inbound_frame(
    conn:     quic::QuicConnection&,
    frame:    const quic::QuicFrame&,
    htype:    quic::QuicHeaderType = quic::QuicHeaderType.OneRtt,
    pkt_dcid: const u8[:]          = "",
) -> quic::ProcessResult {
    if frame.frame_type == quic::QuicFrameType.Padding {
        return quic::ProcessResult { handled: true, needs_ack: false };
    }
    if frame.frame_type == quic::QuicFrameType.Ping {
        return quic::ProcessResult { handled: true, needs_ack: true };
    }
    if frame.frame_type == quic::QuicFrameType.Ack || frame.frame_type == quic::QuicFrameType.AckEcn {
        return quic::ProcessResult { handled: true, needs_ack: false };
    }
    if frame.frame_type == quic::QuicFrameType.PathAck || frame.frame_type == quic::QuicFrameType.PathAckEcn {
        return quic::ProcessResult { handled: true, needs_ack: false };
    }
    if frame.frame_type == quic::QuicFrameType.Crypto {
        return dispatch_crypto_inbound(conn, frame, htype);
    }
    if frame.frame_type == quic::QuicFrameType.Stream {
        return dispatch_stream_inbound(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.ResetStream {
        return dispatch_reset_stream_inbound(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.StopSending {
        return dispatch_stop_sending_inbound(conn, frame);
    }
    if frame.frame_type == quic::QuicFrameType.MaxData
        || frame.frame_type == quic::QuicFrameType.MaxStreamData
        || frame.frame_type == quic::QuicFrameType.StreamDataBlocked
        || frame.frame_type == quic::QuicFrameType.MaxStreamsBidi
        || frame.frame_type == quic::QuicFrameType.MaxStreamsUni {
        return dispatch_flow_control_inbound(conn, frame);
    }
    return dispatch_session_frame(conn, frame, pkt_dcid);
}

inline fn header_type_to_space_id(htype: quic::QuicHeaderType) -> quic::PnSpaceId {
    if htype == quic::QuicHeaderType.Initial {
        return quic::PnSpaceId.Initial;
    }
    if htype == quic::QuicHeaderType.Handshake {
        return quic::PnSpaceId.Handshake;
    }
    return quic::PnSpaceId.ApplicationData;
}

fn dispatch_inbound_ack_frame(
    conn:   quic::QuicConnection&,
    frame:  const quic::QuicFrame&,
    htype:  quic::QuicHeaderType,
    now_us: u64,
) -> bool {
    var ack_f = quic::AckFrame {
        is_ecn:          frame.frame_type == quic::QuicFrameType.AckEcn,
        largest_acked:   frame.offset,
        ack_delay:       frame.max_data,
        first_ack_range: frame.length,
        ..
    };
    if frame.payload.len > 0 {
        let decoded, _, ok = quic::decode_ack_frame(frame.payload, 0);
        guard ok else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return false;
        }
        ack_f = decoded;
    }
    let space_id = header_type_to_space_id(htype);
    var has_sent = conn.app_space.has_sent_packets;
    if space_id == quic::PnSpaceId.Initial {
        has_sent = conn.initial_space.has_sent_packets;
    } else if space_id == quic::PnSpaceId.Handshake {
        has_sent = conn.handshake_space.has_sent_packets;
    }
    guard has_sent else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }
    return quic::on_ack(conn, ack_f, now_us, space_id);
}

fn dispatch_inbound_path_ack_frame(
    conn:   quic::QuicConnection&,
    frame:  const quic::QuicFrame&,
    now_us: u64,
) -> bool {
    guard conn.mp.negotiated && frame.path_id <= conn.mp.local_max_path_id else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }
    if quic::mp_is_path_abandoned(conn.mp, frame.path_id) {
        return true;
    }
    let is_ecn = frame.frame_type == quic::QuicFrameType.PathAckEcn;
    let ack_f, _, ok = quic::decode_ack_body(frame.payload, 0, is_ecn);
    guard ok else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }
    if frame.path_id == 0 {
        guard conn.app_space.has_sent_packets else {
            quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
            return false;
        }
        return quic::on_ack(conn, ack_f, now_us, quic::PnSpaceId.ApplicationData);
    }
    let p_idx = quic::mp_find_path_slot(conn.mp, frame.path_id);
    guard p_idx >= 0 && p_idx < conn.mp.paths.len else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }
    let slot .= conn.mp.paths[p_idx];
    if slot.local_abandoned {
        return true;
    }
    guard slot.tx_has_sent && quic::mp_apply_path_ack(slot, ack_f, now_us, conn.peer_ack_delay_exponent) else {
        quic::close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return false;
    }
    if slot.tx_has_acked && slot.tx_has_phase_lowest_pn
        && slot.tx_key_phase_gen == conn.tx_app_space.key_update_count
        && slot.tx_largest_acked_pn >= slot.tx_phase_lowest_pn {
        conn.tx_phase_confirmed = true;
        conn.tx_app_space.phase_ack_confirmed = true;
    }
    return true;
}

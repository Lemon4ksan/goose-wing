// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// QUIC endpoint stream reclamation and inbound plaintext frame handlers.
// ----------------------------------------------------------------------------
//   Split by protocol concern; shares the parent module namespace and imports.
//
// Usage:
//   Internal helpers are resolved through the parent package namespace.
// ============================================================================

namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import rfc.h3_quic;
import .packet;
import .packet_internal;
import .frames;
import .frames_internal;
import .nat_discovery;
import .multipath;
import .stream;
import .flow_control;
import .AckFrame;
import .bbr;
import .internal;
import .conn_internal;
import .conn_crypto_internal;
import .connection;
import .endpoint_core_internal;
import tls.types;
import tls.record;
import tls.quic_handshake;
import .endpoint;
import .endpoint_conn;
import .endpoint_tx;
import .endpoint_api;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Stream Reclamation & Plaintext Frame Handlers -------------------------

fn reclaim_ep_stream_at_idx(cslot: QuicEpConnSlot&, st_idx: i64, s_slot: i64) {
    var need_bidi = (cslot.flow_tx_mask & QUIC_EP_FLOW_TX_MAX_STREAMS_BIDI) != 0;
    var need_uni = (cslot.flow_tx_mask & QUIC_EP_FLOW_TX_MAX_STREAMS_UNI) != 0;
    quic_internal::ep_reclaim_stream_at_idx(
        cslot.conn, cslot.conn.role, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        st_idx, s_slot, cslot.reclaimed_bidi_streams, cslot.reclaimed_uni_streams,
        need_bidi, cslot.max_streams_bidi_tx_val,
        need_uni, cslot.max_streams_uni_tx_val,
    );
    ep_set_mask_bit(cslot.flow_tx_mask, QUIC_EP_FLOW_TX_MAX_STREAMS_BIDI, need_bidi);
    ep_set_mask_bit(cslot.flow_tx_mask, QUIC_EP_FLOW_TX_MAX_STREAMS_UNI, need_uni);
}

fn try_reclaim_ep_single_stream(cslot: QuicEpConnSlot&, c_idx: i64, stream_id: u64) {
    let st_idx, found = find_stream(cslot.conn.stream_table, stream_id);
    guard found && st_idx >= 0 && st_idx < cslot.conn.stream_table.streams.len else { return; }
    let s_slot, ok = quic_internal::ep_can_reclaim_stream_slot(
        cslot.conn.role, cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
        cslot.conn.stream_table.streams[st_idx], cslot.conn.stream_table,
    );
    guard ok else { return; }
    reclaim_ep_stream_at_idx(cslot, st_idx, s_slot);
}

fn reclaim_closed_ep_streams(cslot: QuicEpConnSlot&, c_idx: i64) {
    let max_iters = cslot.conn.stream_table.streams.len;
    var i: i64 = 0;
    for _ in max_iters {
        guard i < cslot.conn.stream_table.streams.len else { break; }
        let s_slot, ok = quic_internal::ep_can_reclaim_stream_slot(
            cslot.conn.role, cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
            cslot.conn.stream_table.streams[i], cslot.conn.stream_table,
        );
        if ok {
            reclaim_ep_stream_at_idx(cslot, i, s_slot);
        } else {
            i += 1;
        }
    }
}

inline fn retire_ep_acked_tokens_and_nat(
    cslot:       QuicEpConnSlot&,
    ranges:      const AckInterval[..65]&,
    ack_path_id: u64,
) {
    for i in cslot.pending_nat_tx.len {
        let n .= cslot.pending_nat_tx[i];
        if n.active && n.in_flight && n.path_id == ack_path_id &&
           quic_internal::ep_is_pn_in_ack_ranges(ranges, n.pn) {
            n.active = false;
            n.in_flight = false;
        }
    }
    for i in cslot.pending_new_tokens.len {
        guard i < cslot.pending_new_tokens.len else { return; }
        let tok .= cslot.pending_new_tokens[i];
        if tok.active && tok.in_flight && tok.path_id == ack_path_id &&
           quic_internal::ep_is_pn_in_ack_ranges(ranges, tok.pn) {
            tok.active = false;
            tok.in_flight = false;
        }
    }
}

fn handle_ep_inbound_ack(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    c_idx:  i64,
    htype:  QuicHeaderType,
    frame:  const QuicFrame&,
    now_ns: u64,
) {
    let space_id = quic_internal::header_type_to_space_id(htype);
    var space .= cslot.conn.app_space;
    if space_id == PnSpaceId.Initial {
        space .= cslot.conn.initial_space;
    } else if space_id == PnSpaceId.Handshake {
        space .= cslot.conn.handshake_space;
    }
    var ack_f = AckFrame {
        is_ecn:          frame.frame_type == QuicFrameType.AckEcn,
        largest_acked:   frame.offset,
        ack_delay:       frame.max_data,
        first_ack_range: frame.length,
        ..
    };
    if frame.payload.len > 0 {
        let dec, _, ok_d = decode_ack_frame(frame.payload, 0);
        guard ok_d else {
            close_ep_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "malformed ack frame", false, now_ns,
            );
            return;
        }
        ack_f = dec;
    }
    var ranges: AckInterval[..65] = [];
    guard parse_and_validate_ack(space, ack_f, ranges) else {
        if space.skipped_pns.len > 0 {
            close_ep_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "skipped pn ack", false, now_ns,
            );
        }
        return;
    }
    quic_internal::ep_retire_acked_chunks_in_space(
        cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
        g_quic_ep_free_slab, c_idx, cslot.conn_id, space_id, ranges,
    );
    if space_id == PnSpaceId.ApplicationData {
        if ep_dpl_has_in_flight(cslot.dplpmtud_state)
            && quic_internal::ep_is_pn_in_ack_ranges(ranges, cslot.dplpmtud_probe_pn) {
            ep_dpl_clear_in_flight(cslot.dplpmtud_state);
            let _ = on_probe_acked(cslot.conn, cslot.dplpmtud_probe_size, now_ns / 1000000);
        }
        retire_ep_acked_tokens_and_nat(cslot, ranges, 0);
    }
    cslot.pto_count = 0;
}

fn handle_ep_reset_stream(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    c_idx:     i64,
    stream_id: u64,
    err_code:  u64,
) {
    let emit_ev, need_md, new_md = quic_internal::ep_apply_reset_stream_frame(
        cslot.conn, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, cslot.conn_id, stream_id, err_code,
    );
    if need_md {
        cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
        cslot.max_data_tx_val = new_md;
    }
    if emit_ev {
        let queued = enqueue_ep_event(
            eslot, QuicEndpointEventKind.StreamReset, cslot.conn_id, stream_id, "",
            cslot.conn.role == QuicRole.Client, err_code, false, tls::Alert.InternalError,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_ep_streams, c_idx, cslot.conn_id, stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_ep_streams.slots.len {
                g_quic_ep_streams.slots[s_slot].rx.rx_reset_delivered = false;
            }
        }
    }
}

fn handle_ep_stop_sending(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    c_idx:     i64,
    stream_id: u64,
) {
    let emit_ev, err_code = quic_internal::ep_apply_stop_sending_frame(
        cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, cslot.conn_id, stream_id,
    );
    if emit_ev {
        let queued = enqueue_ep_event(
            eslot, QuicEndpointEventKind.StreamReset, cslot.conn_id, stream_id, "",
            cslot.conn.role == QuicRole.Client, err_code, false, tls::Alert.InternalError,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_ep_streams, c_idx, cslot.conn_id, stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_ep_streams.slots.len {
                g_quic_ep_streams.slots[s_slot].tx.tx_stop_notified = false;
            }
        }
    }
}
fn handle_ep_retire_cid(
    eslot:    QuicEpEndpointSlot&,
    cslot:    QuicEpConnSlot&,
    pkt_dcid: const u8[:],
    seq:      u64,
    now_ns:   u64,
) -> bool {
    var retired_cid: u8[..20] = [];
    if seq == 0 {
        let _ = retired_cid.try_set(cslot.conn.scid[..]);
    } else {
        for i in cslot.conn.alt_scids.len {
            if (i as u64) == seq - 1 {
                let alt .= cslot.conn.alt_scids[i];
                let _ = retired_cid.try_set(alt[..]);
                break;
            }
        }
    }
    let reason, ok = quic_internal::ep_retire_local_cid_seq(
        cslot.conn, cslot.issued_cid_max_seq, cslot.scid_retired, cslot.alt_cid, pkt_dcid, seq,
    );
    guard ok else {
        close_ep_conn_with_error(eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, reason, false, now_ns);
        return false;
    }
    if retired_cid.len > 0 {
        let c_idx = find_ep_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
        if c_idx >= 0 {
            quic_internal::ep_cid_map_remove(
                g_quic_ep_cid_map, g_quic_ep_cid_count,
                cslot.ep_idx, cslot.ep_gen, retired_cid[..], c_idx,
            );
        }
    }
    return true;
}

fn maybe_queue_ep_max_data(cslot: QuicEpConnSlot&) {
    let new_md, need_md = check_conn_window_update(cslot.conn.flow_ctrl);
    if need_md {
        cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
        cslot.max_data_tx_val = new_md;
    }
}

fn handle_ep_stream_frame(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    c_idx:  i64,
    frame:  const QuicFrame&,
    now_ns: u64,
) -> bool {
    let ok_f, emit_r = quic_internal::ep_ingest_stream_bytes(
        cslot.conn, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, cslot.conn_id, frame.stream_id, frame.offset, frame.payload, frame.fin,
    );
    guard ok_f else {
        close_ep_conn_with_error(
            eslot, cslot, rfc::QUIC_ERR_FLOW_CONTROL, "stream buffer exceeded", false, now_ns,
        );
        return false;
    }
    if emit_r {
        let queued = enqueue_ep_event(
            eslot, QuicEndpointEventKind.StreamReadable, cslot.conn_id, frame.stream_id, "",
            cslot.conn.role == QuicRole.Client, 0, false, tls::Alert.InternalError,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_ep_streams, c_idx, cslot.conn_id, frame.stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_ep_streams.slots.len {
                g_quic_ep_streams.slots[s_slot].rx.rx_readable_queued = false;
            }
        }
    }
    maybe_queue_ep_max_data(cslot);
    return true;
}

fn format_nat_frame_ip(raw_ip: const u8[:], out: u8[..64]&) -> bool {
    out.clear();
    var addr = url::IpAddr { .. };
    if raw_ip.len == 4 {
        addr.family = url::IpFamily.V4;
        for i in 4 { addr.bytes[i] = raw_ip[i]; }
        return url::format_ip_addr(addr, out);
    }
    if raw_ip.len == 16 {
        addr.family = url::IpFamily.V6;
        for i in 16 { addr.bytes[i] = raw_ip[i]; }
        return url::format_ip_addr(addr, out);
    }
    return false;
}

fn store_ep_path_challenge(
    cslot:     QuicEpConnSlot&,
    payload:   const u8[:],
    peer_ip:   const u8[:] = "",
    peer_port: u16         = 0,
) {
    guard payload.len == 8 else { return; }
    for k in 8 { cslot.pending_path_resp[k] = payload[k]; }
    cslot.has_path_resp = true;
    if peer_ip.len > 0 && peer_port > 0 {
        if !wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port) {
            cslot.path_resp_bytes_rx = 0;
            cslot.path_resp_bytes_tx = 0;
        }
        let _ = cslot.path_resp_ip.try_set(peer_ip);
        cslot.path_resp_port = peer_port;
    }
}

fn is_ep_qad_rx_allowed(eslot: const QuicEpEndpointSlot&, cslot: const QuicEpConnSlot&) -> bool {
    guard cslot.peer_tp_applied && eslot.enable_address_discovery && cslot.peer_has_address_discovery else {
        return false;
    }
    let local_wants = eslot.address_discovery_mode == 1 || eslot.address_discovery_mode == 2;
    let peer_sends = cslot.peer_address_discovery_mode == 0 || cslot.peer_address_discovery_mode == 2;
    return local_wants && peer_sends;
}

fn is_ep_n0_nat_rx_allowed(eslot: const QuicEpEndpointSlot&, cslot: const QuicEpConnSlot&) -> bool {
    return cslot.peer_tp_applied && eslot.nat_traversal_concurrency > 0 && cslot.peer_nat_concurrency > 0;
}

fn dispatch_ep_nat_addr_frame(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    frame:  const QuicFrame&,
    now_ns: u64,
) -> bool {
    if frame.frame_type == QuicFrameType.ObservedAddress {
        guard is_ep_qad_rx_allowed(eslot, cslot) else {
            close_ep_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "unnegotiated qad frame", false, now_ns,
            );
            return false;
        }
        var ip_txt: u8[..64] = [];
        guard format_nat_frame_ip(frame.payload, ip_txt) else { return true; }
        enqueue_ep_addr_event(
            eslot, cslot, QuicEndpointEventKind.ObservedAddress, cslot.conn_id,
            frame.stream_id, ip_txt[..], frame.max_data as u16, true,
        );
        return true;
    }
    guard is_ep_n0_nat_rx_allowed(eslot, cslot) else {
        close_ep_conn_with_error(
            eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "unnegotiated nat frame", false, now_ns,
        );
        return false;
    }
    if frame.frame_type == QuicFrameType.RemoveAddress {
        enqueue_ep_addr_event(
            eslot, cslot, QuicEndpointEventKind.NatRemoveAddress, cslot.conn_id,
            frame.stream_id, "", 0, true,
        );
        return true;
    }
    var ip_txt: u8[..64] = [];
    guard format_nat_frame_ip(frame.payload, ip_txt) else { return true; }
    let kind = if frame.frame_type == QuicFrameType.AddAddress {
        QuicEndpointEventKind.NatAddAddress
    } else {
        QuicEndpointEventKind.NatReachOut
    };
    enqueue_ep_addr_event(
        eslot, cslot, kind, cslot.conn_id, frame.stream_id, ip_txt[..], frame.max_data as u16, true,
    );
    return true;
}

fn handle_ep_inbound_path_ack(
    cslot:  QuicEpConnSlot&,
    c_idx:  i64,
    frame:  const QuicFrame&,
    now_ns: u64,
) {
    guard cslot.conn.mp.negotiated && frame.path_id <= cslot.conn.mp.local_max_path_id else {
        return;
    }
    guard !mp_is_path_abandoned(cslot.conn.mp, frame.path_id) else { return; }
    let is_ecn = frame.frame_type == QuicFrameType.PathAckEcn;
    let ack_f, _, ok_d = decode_ack_body(frame.payload, 0, is_ecn);
    guard ok_d else { return; }
    var ranges: AckInterval[..65] = [];
    if frame.path_id == 0 {
        guard parse_and_validate_ack(cslot.conn.app_space, ack_f, ranges) else { return; }
        quic_internal::ep_retire_acked_chunks_in_space(
            cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
            g_quic_ep_free_slab, c_idx, cslot.conn_id, PnSpaceId.ApplicationData, ranges, 0,
        );
        if ep_dpl_has_in_flight(cslot.dplpmtud_state)
            && quic_internal::ep_is_pn_in_ack_ranges(ranges, cslot.dplpmtud_probe_pn) {
            ep_dpl_clear_in_flight(cslot.dplpmtud_state);
            let _ = on_probe_acked(cslot.conn, cslot.dplpmtud_probe_size, now_ns / 1000000);
        }
        retire_ep_acked_tokens_and_nat(cslot, ranges, 0);
        cslot.pto_count = 0;
        return;
    }
    let p_idx = mp_find_path_slot(cslot.conn.mp, frame.path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard parse_and_validate_ack_bounds(
        slot.tx_has_sent, slot.tx_largest_sent_pn, slot.tx_skipped_pns, ack_f, ranges,
    ) else {
        return;
    }
    quic_internal::ep_retire_acked_chunks_in_space(
        cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
        g_quic_ep_free_slab, c_idx, cslot.conn_id, PnSpaceId.ApplicationData, ranges, frame.path_id,
    );
    retire_ep_acked_tokens_and_nat(cslot, ranges, frame.path_id);
    if slot.tx_has_acked && slot.tx_has_phase_lowest_pn
        && slot.tx_key_phase_gen == cslot.conn.tx_app_space.key_update_count
        && slot.tx_largest_acked_pn >= slot.tx_phase_lowest_pn {
        cslot.conn.tx_phase_confirmed = true;
        cslot.conn.tx_app_space.phase_ack_confirmed = true;
    }
    cslot.pto_count = 0;
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    if mp_detect_lost_path_packets(slot, now_us) {
        quic_internal::ep_mark_lost_chunks_in_space(
            cslot.conn, cslot.sent_chunks, PnSpaceId.ApplicationData, frame.path_id,
        );
    }
}

fn handle_ep_mp_path_challenge(cslot: QuicEpConnSlot&, rx_path_id: u64, payload: const u8[:]) {
    if rx_path_id == 0 {
        store_ep_path_challenge(cslot, payload);
        return;
    }
    guard payload.len == 8 && !mp_is_path_abandoned(cslot.conn.mp, rx_path_id) else { return; }
    let p_idx = mp_find_path_slot(cslot.conn.mp, rx_path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard !mp_is_slot_abandoned(slot) else { return; }
    for k in 8 { slot.resp_data[k] = payload[k]; }
    slot.has_resp = true;
    if slot.lifecycle == QuicMpPathLifecycle.CidReady {
        slot.lifecycle = QuicMpPathLifecycle.Opening;
    }
    if !slot.validated && !slot.has_challenge {
        if quic_internal::quic_random_bytes(slot.challenge_data[..], cslot.conn.use_system_crypto) {
            slot.has_challenge = true;
            slot.challenge_tx_pending = true;
        }
    }
}

fn handle_ep_mp_path_response(
    eslot:      QuicEpEndpointSlot&,
    cslot:      QuicEpConnSlot&,
    rx_path_id: u64,
    payload:    const u8[:],
) {
    if rx_path_id == 0 {
        let new_addr .= cslot.conn.migration.active_path.remote_addr;
        guard !cslot.conn.migration.has_probing_path
            && cslot.conn.validated_address
            && new_addr.ip.len > 0 else {
            return;
        }
        cslot.probe_deadline_ns = 0;
        if ep_peer_addr_matches(cslot, new_addr.ip[..], new_addr.port) {
            return;
        }
        if cslot.peer_ip.try_set(new_addr.ip[..]) {
            cslot.peer_port = new_addr.port;
            quic_internal::ep_rotate_active_peer_cid(cslot.conn);
            enqueue_ep_addr_event(
                eslot, cslot, QuicEndpointEventKind.PathMigrated, cslot.conn_id, 0,
                new_addr.ip[..], new_addr.port, false,
            );
        }
        return;
    }
    guard payload.len == 8 && !mp_is_path_abandoned(cslot.conn.mp, rx_path_id) else { return; }
    let p_idx = mp_find_path_slot(cslot.conn.mp, rx_path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard !mp_is_slot_abandoned(slot) else { return; }
    guard slot.has_challenge && core::ct_eq_bytes(payload, slot.challenge_data[..]) else {
        return;
    }
    slot.has_challenge = false;
    core::secure_zeroize_slice(slot.challenge_data[..]);
    let newly_valid = !slot.validated;
    slot.validated = true;
    slot.lifecycle = QuicMpPathLifecycle.Active;
    if newly_valid {
        enqueue_ep_mp_event(
            eslot, cslot, QuicEndpointEventKind.PathOpened, rx_path_id,
            slot.local_status, slot.peer_ip[..], slot.peer_port, 0,
        );
    }
}

fn handle_ep_mp_abandon_event(
    eslot:   QuicEpEndpointSlot&,
    cslot:   QuicEpConnSlot&,
    path_id: u64,
    err:     u64,
    now_ns:  u64,
) {
    let p_idx = mp_find_path_slot(cslot.conn.mp, path_id);
    if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len {
        let slot .= cslot.conn.mp.paths[p_idx];
        if slot.drain_deadline_ns == 0 && now_ns > 0 {
            slot.drain_deadline_ns = goose_core::add_sat_u64(
                now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
            );
        }
    }
    quic_internal::ep_requeue_drained_path_chunks(cslot.sent_chunks, path_id);
    enqueue_ep_mp_event(
        eslot, cslot, QuicEndpointEventKind.PathAbandoned, path_id, QuicPathStatus.Backup, "", 0, err,
    );
    if mp_count_open_paths(cslot.conn.mp) == 0
        && cslot.conn.mp.no_path_grace_deadline_ns == 0
        && now_ns > 0 {
        cslot.conn.mp.no_path_grace_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
}

fn handle_ep_mp_control_frame(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    frame:  const QuicFrame&,
    now_ns: u64,
) -> bool {
    if frame.frame_type == QuicFrameType.PathStatusAvailable
        || frame.frame_type == QuicFrameType.PathStatusBackup {
        let p_idx = mp_find_path_slot(cslot.conn.mp, frame.path_id);
        if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len && cslot.conn.mp.paths[p_idx].status_event_pending {
            cslot.conn.mp.paths[p_idx].status_event_pending = false;
            enqueue_ep_mp_event(
                eslot, cslot, QuicEndpointEventKind.PathStatusChanged, frame.path_id,
                cslot.conn.mp.paths[p_idx].remote_status, "", 0, 0,
            );
        }
        return true;
    }
    if frame.frame_type == QuicFrameType.PathAbandon {
        let p_idx = mp_find_path_slot(cslot.conn.mp, frame.path_id);
        if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len && cslot.conn.mp.paths[p_idx].abandon_event_pending {
            cslot.conn.mp.paths[p_idx].abandon_event_pending = false;
            handle_ep_mp_abandon_event(eslot, cslot, frame.path_id, frame.error_code, now_ns);
        }
        return true;
    }
    if frame.frame_type == QuicFrameType.MaxPathId {
        provision_ep_mp_local_cids(eslot, cslot);
        return true;
    }
    if frame.frame_type == QuicFrameType.PathRetireConnectionId && frame.path_id > 0 {
        let p_idx = mp_find_path_slot(cslot.conn.mp, frame.path_id);
        if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len && cslot.conn.mp.paths[p_idx].local_cid_retired
            && !cslot.conn.mp.paths[p_idx].local_abandoned {
            let next_seq = goose_core::add_sat_u64(cslot.conn.mp.paths[p_idx].local_cid_seq, 1);
            let _ = provision_ep_single_mp_cid(eslot, cslot, frame.path_id, next_seq);
        }
    }
    return true;
}

fn handle_ep_nat_or_path_frame(
    eslot:      QuicEpEndpointSlot&,
    cslot:      QuicEpConnSlot&,
    frame:      const QuicFrame&,
    now_ns:     u64,
    rx_path_id: u64         = 0,
    peer_ip:    const u8[:] = "",
    peer_port:  u16         = 0,
) -> bool {
    if frame.frame_type == QuicFrameType.PathChallenge {
        handle_ep_mp_path_challenge(cslot, rx_path_id, frame.payload);
        if rx_path_id == 0 && peer_ip.len > 0 && peer_port > 0 {
            if !wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port) {
                cslot.path_resp_bytes_rx = 0;
                cslot.path_resp_bytes_tx = 0;
            }
            let _ = cslot.path_resp_ip.try_set(peer_ip);
            cslot.path_resp_port = peer_port;
        }
        return true;
    }
    if frame.frame_type == QuicFrameType.PathResponse {
        handle_ep_mp_path_response(eslot, cslot, rx_path_id, frame.payload);
        return true;
    }
    if frame.frame_type == QuicFrameType.DataBlocked {
        let new_md, need_md = check_conn_window_update(cslot.conn.flow_ctrl);
        if need_md {
            cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
            cslot.max_data_tx_val = new_md;
        }
        return true;
    }
    if frame.frame_type == QuicFrameType.ImmediateAck {
        cslot.conn.immediate_ack_requested = true;
        cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_APP;
        cslot.app_ack_deadline_ns = 0;
        return true;
    }
    if frame.frame_type == QuicFrameType.NewToken {
        guard cslot.conn.role == QuicRole.Client && frame.payload.len > 0 &&
              frame.payload.len <= cslot.conn.received_new_token.cap else {
            return false;
        }
        return cslot.conn.received_new_token.try_set(frame.payload);
    }
    if frame.frame_type == QuicFrameType.AckFrequency {
        guard frame.length >= 1 else { return false; }
        if !cslot.conn.has_ack_freq || frame.stream_id > cslot.conn.ack_freq_seq {
            cslot.conn.ack_freq_seq = frame.stream_id;
            cslot.conn.has_ack_freq = true;
            cslot.conn.peer_ack_eliciting_thresh = frame.length;
            cslot.conn.peer_requested_max_ack_delay = max(frame.max_data, rfc::QUIC_TIMER_GRANULARITY_US);
            cslot.conn.peer_reordering_threshold = frame.offset;
        }
        return true;
    }
    if frame.frame_type == QuicFrameType.ObservedAddress
        || frame.frame_type == QuicFrameType.AddAddress
        || frame.frame_type == QuicFrameType.ReachOut
        || frame.frame_type == QuicFrameType.RemoveAddress {
        return dispatch_ep_nat_addr_frame(eslot, cslot, frame, now_ns);
    }
    return handle_ep_mp_control_frame(eslot, cslot, frame, now_ns);
}

fn dispatch_ep_plain_frame(
    eslot:      QuicEpEndpointSlot&,
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    htype:      QuicHeaderType,
    frame:      const QuicFrame&,
    now_ns:     u64,
    pkt_dcid:   const u8[:],
    had_ack:    bool&,
    rx_path_id: u64         = 0,
    peer_ip:    const u8[:] = "",
    peer_port:  u16         = 0,
) -> bool {
    match frame.frame_type {
        Ack => {
            handle_ep_inbound_ack(eslot, cslot, c_idx, htype, frame, now_ns);
            had_ack = true;
            return true;
        },
        AckEcn => {
            handle_ep_inbound_ack(eslot, cslot, c_idx, htype, frame, now_ns);
            had_ack = true;
            return true;
        },
        PathAck => {
            handle_ep_inbound_path_ack(cslot, c_idx, frame, now_ns);
            had_ack = true;
            return true;
        },
        PathAckEcn => {
            handle_ep_inbound_path_ack(cslot, c_idx, frame, now_ns);
            had_ack = true;
            return true;
        },
        Stream => { return handle_ep_stream_frame(eslot, cslot, c_idx, frame, now_ns); },
        ResetStream => {
            handle_ep_reset_stream(eslot, cslot, c_idx, frame.stream_id, frame.error_code);
            return true;
        },
        StopSending => {
            handle_ep_stop_sending(eslot, cslot, c_idx, frame.stream_id);
            return true;
        },
        RetireConnectionId => { return handle_ep_retire_cid(eslot, cslot, pkt_dcid, frame.stream_id, now_ns); },
        HandshakeDone => {
            if cslot.conn.role == QuicRole.Client {
                ep_hs_mark_client_confirmed(cslot.hs_phase);
            }
            return true;
        },
        Datagram => {
            enqueue_ep_dgram_event(eslot, cslot, rx_path_id, frame.payload);
            return true;
        },
        _ => { return handle_ep_nat_or_path_frame(eslot, cslot, frame, now_ns, rx_path_id, peer_ip, peer_port); },
    }
}

inline fn is_ep_probing_frame(ft: QuicFrameType) -> bool {
    return ft == QuicFrameType.Padding
        || ft == QuicFrameType.NewConnectionId
        || ft == QuicFrameType.PathChallenge
        || ft == QuicFrameType.PathResponse;
}

fn handle_ep_decrypted_plain_frames(
    eslot:      QuicEpEndpointSlot&,
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    htype:      QuicHeaderType,
    plain:      const u8[:],
    now_ns:     u64,
    pkt_dcid:   const u8[:] = "",
    rx_path_id: u64         = 0,
    peer_ip:    const u8[:] = "",
    peer_port:  u16         = 0,
) {
    var idx: i64 = 0;
    var had_ack = false;
    let plain_len = plain.len;
    while idx < plain_len {
        let frame, ok = decode_frame_cursor(plain, idx);
        guard ok else { return; }
        if frame.frame_type == QuicFrameType.ConnectionClose ||
            frame.frame_type == QuicFrameType.ConnectionCloseApp {
            break;
        }
        if htype == QuicHeaderType.OneRtt && rx_path_id == 0 && !is_ep_probing_frame(frame.frame_type) {
            cslot.rx_saw_non_probing_path0 = true;
        }
        guard dispatch_ep_plain_frame(
            eslot, cslot, c_idx, htype, frame, now_ns, pkt_dcid, had_ack, rx_path_id, peer_ip, peer_port,
        ) else {
            return;
        }
    }
    quic_internal::ep_mark_lost_chunks_in_space(
        cslot.conn, cslot.sent_chunks, quic_internal::header_type_to_space_id(htype), rx_path_id,
    );
    if had_ack && htype == QuicHeaderType.OneRtt {
        reclaim_closed_ep_streams(cslot, c_idx);
    }
}

inline fn has_app_ack_reordering(cslot: const QuicEpConnSlot&) -> bool {
    let thresh = cslot.conn.peer_reordering_threshold;
    guard thresh > 0 else { return false; }
    let ranges .= cslot.conn.app_space.recv_ranges;
    if ranges.len > 1 { return true; }
    return false;
}

fn mark_ep_space_ack_needed(
    cslot:      QuicEpConnSlot&,
    htype:      QuicHeaderType,
    rx_path_id: u64 = 0,
    now_ns:     u64 = 0,
) {
    if htype == QuicHeaderType.Initial {
        cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_INITIAL;
    } else if htype == QuicHeaderType.Handshake {
        cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_HS;
    } else if htype == QuicHeaderType.OneRtt || htype == QuicHeaderType.ZeroRtt {
        if rx_path_id > 0 {
            let p_idx = mp_find_path_slot(cslot.conn.mp, rx_path_id);
            if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len {
                cslot.conn.mp.paths[p_idx].needs_ack = true;
            }
            return;
        }
        if !cslot.conn.has_ack_freq || htype == QuicHeaderType.ZeroRtt {
            cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_APP;
            return;
        }
        cslot.app_ack_el_rx_since_ack = goose_core::add_sat_u64(cslot.app_ack_el_rx_since_ack, 1);
        let eff_thresh = max(1, cslot.conn.peer_ack_eliciting_thresh);
        if cslot.conn.immediate_ack_requested ||
           cslot.app_ack_el_rx_since_ack >= eff_thresh ||
           has_app_ack_reordering(cslot) {
            cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_APP;
            cslot.app_ack_deadline_ns = 0;
        } else if cslot.app_ack_deadline_ns == 0 && now_ns > 0 {
            let delay_ns = goose_core::mul_sat_u64(cslot.conn.peer_requested_max_ack_delay, 1000);
            cslot.app_ack_deadline_ns = goose_core::add_sat_u64(now_ns, delay_ns);
        }
    }
}

// Defense(quic-alert-bound): Decodes peer TLS alerts only when Draining && !handshake_confirmed
// and close_code is inside QUIC_CRYPTO_ERROR_BASE..QUIC_EP_CRYPTO_ERROR_MAX (0x0100..0x01FF).
inline fn maybe_decode_ep_peer_tls_alert(cslot: QuicEpConnSlot&) {
    guard cslot.conn.state == QuicConnState.Draining
        && !cslot.has_tls_alert
        && !ep_hs_is_confirmed(cslot.hs_phase)
        && cslot.conn.close_code >= rfc::QUIC_CRYPTO_ERROR_BASE
        && cslot.conn.close_code <= QUIC_EP_CRYPTO_ERROR_MAX else {
        return;
    }
    let code_u8 = goose_core::sub_sat_u64(cslot.conn.close_code, rfc::QUIC_CRYPTO_ERROR_BASE) as u8;
    let alert, ok_al = tls::u8_to_alert(code_u8);
    if ok_al {
        cslot.has_tls_alert = true;
        cslot.tls_alert = alert;
    }
}

inline fn close_ep_conn_on_rx_terminal(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    now_ns: u64,
) -> bool {
    guard quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { return false; }
    maybe_decode_ep_peer_tls_alert(cslot);
    let reason = if cslot.conn.state == QuicConnState.Closing { "protocol error" } else { "" };
    close_ep_conn_with_error(eslot, cslot, cslot.conn.close_code, reason, false, now_ns);
    return true;
}

// Invariant(quic-client-dcid-vn): On clients, Retry latches vn_processed = true and resets
// Initial TX state, while client_dcid_locked locks the server SCID from the first valid Initial
// packet only (RFC 9000 Section 7.2).
fn handle_ep_post_packet_transition(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    htype:     QuicHeaderType,
    rx_hdr:    const QuicHeader&,
    ok_rx_hdr: bool,
    now_ns:    u64,
) -> bool {
    if cslot.conn.role == QuicRole.Client {
        if htype == QuicHeaderType.Retry {
            cslot.vn_processed = true;
            cslot.tx_init_crypto_sent = 0;
            cslot.ack_pending_mask &= ~QUIC_EP_ACK_PENDING_INITIAL;
            if ok_rx_hdr {
                let _ = cslot.retry_scid.try_set(rx_hdr.scid[..]);
            }
            cslot.conn.initial_space.sent_packets.clear();
            quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Initial);
            return true;
        }
        if htype == QuicHeaderType.Initial && !cslot.client_dcid_locked && ok_rx_hdr {
            let _ = cslot.conn.dcid.try_set(rx_hdr.scid[..]);
            cslot.client_dcid_locked = true;
        }
    } else if htype == QuicHeaderType.Handshake {
        discard_ep_initial_keys(cslot);
    }
    if close_ep_conn_on_rx_terminal(eslot, cslot, now_ns) {
        return false;
    }
    return pump_ep_tls_crypto(eslot, cslot, now_ns);
}

// Parses a short or masked long header from `slice_pkt`.
//
// Example:
//   slice_pkt = <masked QUIC Initial>, scid_len = 8
//   returns: QuicHeader, true
fn parse_ep_masked_header(slice_pkt: const u8[:], scid_len: u8, allow_grease: bool = false) -> QuicHeader, bool {
    let opts = quic_internal::QuicHeaderOptions { allow_grease: allow_grease, is_masked: true };
    if slice_pkt.len > 0 && (slice_pkt[0] & 0x80) != 0 {
        return quic_internal::parse_quic_long_header(slice_pkt, slice_pkt[0], opts);
    }
    guard slice_pkt.len > 0 else { return QuicHeader { .. }, false; }
    return quic_internal::parse_quic_short_header(slice_pkt, slice_pkt[0], scid_len, opts);
}

inline fn record_ep_mp_rx_packet_stats(cslot: QuicEpConnSlot&, rx_path_id: u64, consumed: i64, now_ns: u64) {
    guard cslot.conn.mp.negotiated else { return; }
    let p_idx = mp_find_path_slot(cslot.conn.mp, rx_path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    slot.bytes_rx = goose_core::add_sat_u64(slot.bytes_rx, consumed as u64);
    slot.last_activity_ns = now_ns;
}

inline fn record_ep_rx_one_rtt_path(
    cslot:           QuicEpConnSlot&,
    htype:           QuicHeaderType,
    rx_path_id:      u64,
    peer_ip:         const u8[:],
    peer_port:       u16,
    consumed:        i64,
    now_ns:          u64,
    saw_1rtt_path0:  bool&,
    last_rx_path_id: u64&,
) {
    guard htype == QuicHeaderType.OneRtt else { return; }
    if rx_path_id == 0 { saw_1rtt_path0 = true; } else { last_rx_path_id = rx_path_id; }
    update_ep_mp_rx_path_addr(cslot, rx_path_id, peer_ip, peer_port);
    record_ep_mp_rx_packet_stats(cslot, rx_path_id, consumed, now_ns);
}

inline fn resolve_ep_pkt_dcid(
    cslot:      const QuicEpConnSlot&,
    rx_path_id: u64,
    rx_hdr:     const QuicHeader&,
    ok_rx_hdr:  bool,
    out_dcid:   u8[..20]&,
) {
    out_dcid.clear();
    if rx_path_id > 0 {
        for &p in cslot.conn.mp.paths {
            if p.active && p.path_id == rx_path_id {
                let _ = out_dcid.try_set(p.local_cid[..]);
                return;
            }
        }
    }
    if ok_rx_hdr {
        let _ = out_dcid.try_set(rx_hdr.dcid[..]);
    }
}

struct QuicEpDgramRxState {
    any_handled:     bool = false,
    saw_1rtt_path0:  bool = false,
    is_new:          bool = false,
    last_rx_path_id: u64  = 0,
}

// Decodes one coalesced QUIC packet at `offset`, advancing `offset` when processed.
//
// Example:
//   pkt = <Initial + Handshake>, offset = 0
//   returns: true, offset = consumed Initial length
fn step_ep_coalesced_packet(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    c_idx:     i64,
    pkt:       const u8[:],
    now_ns:    u64,
    rx_st:     QuicEpDgramRxState&,
    plain:     u8[..16384]&,
    offset:    i64&,
    peer_ip:   const u8[:] = "",
    peer_port: u16         = 0,
) -> bool {
    let off = offset;
    guard off >= 0 && off <= pkt.len else { return false; }
    let tail = pkt[off..];
    let rx_hdr, ok_rx_hdr = parse_ep_masked_header(
        tail, cslot.conn.scid.len as u8, cslot.conn.allow_grease_quic_bit,
    );
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    var ack = AckFrame { .. };
    var htype = QuicHeaderType.Initial;
    var rx_path_id = 0 as u64;
    let consumed, res = process_coalesced_packet_on_path(
        cslot.conn, tail, pkt.len, now_us, ack, plain, htype, rx_path_id,
    );
    if !res.handled {
        if !(rx_st.is_new && !rx_st.any_handled) && close_ep_conn_on_rx_terminal(eslot, cslot, now_ns) {
            return false;
        }
        if consumed > 0 && consumed <= tail.len {
            offset = goose_core::add_sat_i64(offset, consumed);
            return true;
        }
        return false;
    }
    guard consumed > 0 else { return false; }
    rx_st.any_handled = true;
    record_ep_rx_one_rtt_path(
        cslot, htype, rx_path_id, peer_ip, peer_port, consumed, now_ns,
        rx_st.saw_1rtt_path0, rx_st.last_rx_path_id,
    );
    if res.needs_ack { mark_ep_space_ack_needed(cslot, htype, rx_path_id, now_ns); }
    var pkt_dcid: u8[..20] = [];
    resolve_ep_pkt_dcid(cslot, rx_path_id, rx_hdr, ok_rx_hdr, pkt_dcid);
    if plain.len > 0 {
        handle_ep_decrypted_plain_frames(
            eslot, cslot, c_idx, htype, plain[..], now_ns, pkt_dcid[..], rx_path_id, peer_ip, peer_port,
        );
    }
    offset = goose_core::add_sat_i64(offset, consumed);
    return handle_ep_post_packet_transition(eslot, cslot, htype, rx_hdr, ok_rx_hdr, now_ns);
}
inline fn ep_peer_addr_matches(cslot: const QuicEpConnSlot&, peer_ip: const u8[:], peer_port: u16) -> bool {
    return wire_addr_text_eq(peer_ip, peer_port, cslot.peer_ip[..], cslot.peer_port);
}

inline fn update_ep_mp_rx_path_addr(
    cslot:      QuicEpConnSlot&,
    rx_path_id: u64,
    peer_ip:    const u8[:],
    peer_port:  u16,
) {
    guard rx_path_id > 0 && !mp_is_path_abandoned(cslot.conn.mp, rx_path_id) else { return; }
    let p_idx = mp_find_path_slot(cslot.conn.mp, rx_path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard !mp_is_slot_abandoned(slot) else { return; }
    if slot.peer_ip.len == 0 {
        let _ = slot.peer_ip.try_set(peer_ip);
        slot.peer_port = peer_port;
        slot.bytes_rx = 0;
        slot.bytes_tx = 0;
        return;
    }
    if !slot.validated {
        let same_addr = wire_addr_text_eq(
            slot.peer_ip[..], slot.peer_port, peer_ip, peer_port,
        );
        if !same_addr {
            let _ = slot.peer_ip.try_set(peer_ip);
            slot.peer_port = peer_port;
            slot.bytes_rx = 0;
            slot.bytes_tx = 0;
        }
    }
}

inline fn matches_ep_unvalidated_probing(
    cslot: const QuicEpConnSlot&,
    ip:    const u8[:],
    port:  u16,
) -> bool {
    return cslot.conn.migration.has_probing_path
        && cslot.conn.migration.probing_path.state != PathValidationState.Validated
        && wire_addr_text_eq(
            cslot.conn.migration.probing_path.remote_addr.ip[..],
            cslot.conn.migration.probing_path.remote_addr.port,
            ip,
            port,
        );
}

fn update_ep_authenticated_peer_addr(
    cslot:     QuicEpConnSlot&,
    peer_ip:   const u8[:],
    peer_port: u16,
    dgram_len: u64,
    now_ns:    u64 = 0,
) -> bool {
    if ep_peer_addr_matches(cslot, peer_ip, peer_port) {
        return true;
    }
    guard !cslot.conn.migration.migration_disabled else { return true; }
    let new_addr = new_endpoint_addr(peer_ip, peer_port);
    if cslot.conn.migration.has_probing_path && addr_eq(cslot.conn.migration.probing_path.remote_addr, new_addr) {
        cslot.conn.migration.probing_path.bytes_received = goose_core::add_sat_u64(
            cslot.conn.migration.probing_path.bytes_received, dgram_len,
        );
        return true;
    }
    var tok: u8[8] = [0; 8];
    defer core::secure_zeroize_slice(tok[..]);
    guard quic_internal::quic_random_bytes(tok[..], cslot.conn.use_system_crypto) else { return false; }
    // RFC 9000 Section 9.3: Validate new path via PATH_CHALLENGE/PATH_RESPONSE before switching peer_ip:peer_port.
    start_probing(cslot.conn.migration, new_addr, tok);
    // Defense(quic-anti-amplification): Share one 3x byte budget across PATH_RESPONSE and
    // PATH_CHALLENGE probes targeting the same unvalidated address.
    let match_resp = cslot.has_path_resp
        && wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port);
    if match_resp {
        cslot.conn.migration.probing_path.bytes_received = cslot.path_resp_bytes_rx;
        cslot.conn.migration.probing_path.bytes_sent = cslot.path_resp_bytes_tx;
    } else {
        cslot.conn.migration.probing_path.bytes_received = dgram_len;
    }
    cslot.path_probe_state = QuicEpPathProbeState.ChallengeProbing;
    if now_ns > 0 {
        let pto_ns = goose_core::mul_sat_u64(compute_pto_duration(cslot.conn.rtt, 0, true), 1000);
        cslot.probe_deadline_ns = goose_core::add_sat_u64(now_ns, max(pto_ns, 50000000));
    }
    return true;
}

// Defense(quic-close-backoff): Throttles Closing CONNECTION_CLOSE retransmits with exponential
// backoff starting at QUIC_EP_CLOSE_MIN_RETRY_NS (5 ms) up to shift 6 (320 ms).
inline fn maybe_schedule_ep_closing_close_tx(cslot: QuicEpConnSlot&, now_ns: u64) {
    guard cslot.conn.state == QuicConnState.Closing && !ep_close_pending_tx(cslot.close_state) else { return; }
    let shift = min(cslot.close_tx_count, 6);
    let interval = QUIC_EP_CLOSE_MIN_RETRY_NS << shift;
    if cslot.last_close_tx_ns == 0
        || (now_ns >= cslot.last_close_tx_ns && (now_ns - cslot.last_close_tx_ns) >= interval) {
        ep_close_set_pending_tx(cslot.close_state, true);
    }
}

fn process_ep_conn_datagram(
    eslot:     QuicEpEndpointSlot&,
    c_idx:     i64,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
    is_new:    bool,
) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    if cslot.conn.state != QuicConnState.Established
        && (cslot.conn.role == QuicRole.Client || !cslot.conn.validated_address) {
        guard ep_peer_addr_matches(cslot, peer_ip, peer_port) else { return false; }
    }
    if cslot.conn.state == QuicConnState.Closing {
        guard ep_peer_addr_matches(cslot, peer_ip, peer_port) else { return false; }
        guard quic_internal::verify_closing_datagram_authentic(cslot.conn, pkt) else {
            return false;
        }
        cslot.conn.bytes_received = goose_core::add_sat_u64(cslot.conn.bytes_received, pkt.len as u64);
        maybe_schedule_ep_closing_close_tx(cslot, now_ns);
        return true;
    }

    var offset: i64 = 0;
    var rx_st = QuicEpDgramRxState { is_new: is_new, .. };
    cslot.rx_saw_non_probing_path0 = false;
    var plain: u8[..16384] = [];
    defer core::secure_zeroize_slice(plain[..]);
    let pkt_len = pkt.len;
    while offset < pkt_len {
        let ok = step_ep_coalesced_packet(
            eslot, cslot, c_idx, pkt, now_ns, rx_st, plain, offset, peer_ip, peer_port,
        );
        if !ok { break; }
    }

    if is_new && !rx_st.any_handled {
        zeroize_and_free_ep_conn_slot(c_idx);
        return false;
    }
    if rx_st.any_handled {
        let same_peer = ep_peer_addr_matches(cslot, peer_ip, peer_port);
        let match_path_resp = cslot.has_path_resp
            && wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port);
        if match_path_resp {
            cslot.path_resp_bytes_rx = goose_core::add_sat_u64(cslot.path_resp_bytes_rx, pkt.len as u64);
        }
        cslot.last_activity_ns = now_ns;
        cslot.ack_eliciting_sent_since_rx = false;
        if rx_st.saw_1rtt_path0 && cslot.rx_saw_non_probing_path0 && !same_peer
            && cslot.conn.role == QuicRole.Server && ep_hs_is_confirmed(cslot.hs_phase) {
            guard update_ep_authenticated_peer_addr(cslot, peer_ip, peer_port, pkt.len as u64, now_ns) else {
                return false;
            }
        } else if same_peer {
            cslot.conn.bytes_received = goose_core::add_sat_u64(cslot.conn.bytes_received, pkt.len as u64);
        } else if match_path_resp && matches_ep_unvalidated_probing(cslot, peer_ip, peer_port) {
            let pr .= cslot.conn.migration.probing_path;
            pr.bytes_received = goose_core::add_sat_u64(pr.bytes_received, pkt.len as u64);
        }
    }
    return rx_st.any_handled;
}

fn configure_ep_srv_tls(
    eslot:      const QuicEpEndpointSlot&,
    scid:       const u8[:],
    odcid:      const u8[:],
    retry_scid: const u8[:],
    reset_t:    const u8[16]&,
) -> tls::QuicTlsServer, bool {
    var local_tp: u8[..2048] = [];
    guard build_ep_local_tp(
        eslot, true, odcid, scid, reset_t, local_tp, retry_scid,
    ) else {
        return tls::QuicTlsServer { .. }, false;
    }
    let creds .= eslot.default_creds;
    if creds.kind == QuicEndpointCredsKind.X509Pem {
        let srv = tls::quic_tls_server_open(
            eslot.alpn_wire[..], local_tp[..], false, creds.cert_pem[..], creds.key_pem[..],
            tls::QuicServerPqMode.PreferX25519Mlkem768, eslot.tls_backend,
        );
        return srv, srv.generation != 0;
    }
    let srv_backend = if creds.kind == QuicEndpointCredsKind.Rpk {
        tls::TlsBackendKind.PureGoose
    } else {
        eslot.tls_backend
    };
    var srv = tls::quic_tls_server_open(
        eslot.alpn_wire[..], local_tp[..], true, "", "",
        tls::QuicServerPqMode.PreferX25519Mlkem768, srv_backend,
    );
    guard srv.generation != 0 else { return tls::QuicTlsServer { .. }, false; }
    if creds.kind == QuicEndpointCredsKind.Rpk {
        guard tls::quic_tls_server_set_credentials_rpk(
            srv, creds.spki_der[..], creds.priv_seed, creds.client_auth,
        ) else {
            tls::quic_tls_server_close(srv);
            return tls::QuicTlsServer { .. }, false;
        }
    }
    return srv, true;
}

fn build_ep_retry_aad(
    peer_ip:    const u8[:],
    peer_port:  u16,
    retry_scid: const u8[:],
    aad:        u8[..96]&,
) -> bool {
    aad.clear();
    var p2: u8[2] = [0; 2];
    goose_core::write_be_u16_at(p2[..], 0, peer_port);
    return aad.try_append(p2[..])
        && aad.try_push(peer_ip.len as u8)
        && aad.try_append(peer_ip)
        && aad.try_push(retry_scid.len as u8)
        && aad.try_append(retry_scid);
}

fn seal_ep_retry_token(
    eslot:      const QuicEpEndpointSlot&,
    odcid:      const u8[:],
    peer_ip:    const u8[:],
    peer_port:  u16,
    now_ns:     u64,
    retry_scid: const u8[:],
    out_token:  u8[..128]&,
    tok_ver:    u8 = QUIC_EP_RETRY_TOKEN_VERSION,
) -> bool {
    guard now_ns > 0 && odcid.len <= rfc::QUIC_MAX_CID_LEN else { return false; }
    var nonce: u8[12] = [0; 12];
    defer core::secure_zeroize_slice(nonce[..]);
    guard quic_internal::quic_random_bytes(nonce[..], eslot.use_system_crypto) else { return false; }
    var aad: u8[..96] = [];
    if tok_ver == QUIC_EP_RETRY_TOKEN_VERSION {
        guard odcid.len > 0 && build_ep_retry_aad(peer_ip, peer_port, retry_scid, aad) else { return false; }
    } else {
        guard aad.try_set(peer_ip) else { return false; }
    }

    var ts8: u8[8] = [0; 8];
    goose_core::write_be_u64_at(ts8[..], 0, now_ns);
    var plain: u8[..32] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard plain.try_push(tok_ver)
        && plain.try_append(ts8[..])
        && plain.try_push(odcid.len as u8)
        && plain.try_append(odcid) else {
        return false;
    }
    let tag, ok_seal = quic_internal::quic_token_aead_seal(
        eslot.retry_secret, nonce, plain[..], aad[..], eslot.use_system_crypto,
    );
    guard ok_seal else { return false; }
    out_token.clear();
    return out_token.try_append(nonce[..])
        && out_token.try_append(plain[..])
        && out_token.try_append(tag[..]);
}

// Defense(quic-token-replay): Verifies AES-128-GCM tag (AAD (peer_ip, peer_port, hdr.dcid) with
// peer_ip-only fallback), enforces 10 s Retry / 24 h NEW_TOKEN TTL, bounds odcid_len, and inserts
// into the 64-entry single-use retry_seen_hashes ring buffer.
fn open_ep_retry_token(
    eslot:     QuicEpEndpointSlot&,
    hdr:       const QuicHeader&,
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
    out_odcid: u8[..20]&,
    out_is_nt: bool&,
) -> bool {
    out_is_nt = false;
    guard hdr.token.len >= 38 && hdr.token.len <= 64 else { return false; }
    var nonce: u8[12] = [0; 12];
    var tag:   u8[16] = [0; 16];
    for i in 12 { nonce[i] = hdr.token[i]; }
    let tag_off = hdr.token.len - 16;
    guard tag_off >= 12 && tag_off <= hdr.token.len && tag_off + 16 <= hdr.token.len else { return false; }
    for i in 16 { tag[i] = hdr.token[tag_off + i]; }
    let enc_plain = hdr.token[12..tag_off];
    var plain: u8[..32] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard plain.try_set(enc_plain) else { return false; }

    var aad: u8[..96] = [];
    guard build_ep_retry_aad(peer_ip, peer_port, hdr.dcid[..], aad) else { return false; }
    var ok_open = quic_internal::quic_token_aead_open_inplace(
        eslot.retry_secret, nonce, plain[..], aad[..], tag, eslot.use_system_crypto,
    );
    if !ok_open {
        guard plain.try_set(enc_plain) else { return false; }
        ok_open = quic_internal::quic_token_aead_open_inplace(
            eslot.retry_secret, nonce, plain[..], peer_ip, tag, eslot.use_system_crypto,
        );
    }
    guard ok_open && plain.len >= 10 else { return false; }
    let ver = plain[0];
    guard ver == QUIC_EP_RETRY_TOKEN_VERSION || ver == QUIC_EP_NEW_TOKEN_VERSION else { return false; }
    let issued_ns = goose_core::read_be_u64(plain[..], 1);
    let max_age_ns = if ver == QUIC_EP_NEW_TOKEN_VERSION {
        QUIC_EP_NEW_TOKEN_MAX_AGE_NS
    } else {
        QUIC_EP_RETRY_MAX_AGE_NS
    };
    guard now_ns > 0 && now_ns >= issued_ns && goose_core::sub_sat_u64(now_ns, issued_ns) <= max_age_ns else {
        return false;
    }
    let odcid_len = plain[9] as i64;
    guard odcid_len <= rfc::QUIC_MAX_CID_LEN && plain.len == 10 + odcid_len else {
        return false;
    }
    // Single-use Retry/NEW_TOKEN replay cache (RFC 9000 §8.1.3).
    guard quic_internal::ep_replay_cache_check_and_insert(
        eslot.retry_seen_hashes, eslot.retry_seen_cursor, hdr.token[..],
    ) else {
        return false;
    }
    if ver == QUIC_EP_NEW_TOKEN_VERSION {
        out_is_nt = true;
        return out_odcid.try_set(hdr.dcid[..]);
    }
    guard odcid_len > 0 && plain.len >= 10 else { return false; }
    return out_odcid.try_set(plain[10..]);
}

fn maybe_queue_ep_retry(
    eslot:     QuicEpEndpointSlot&,
    hdr:       const QuicHeader&,
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    guard hdr.dcid.len > 0 && eslot.stateless_tx.len < eslot.stateless_tx.cap else { return false; }
    var rscid: u8[8] = [0; 8];
    guard quic_internal::quic_random_bytes(rscid[..], eslot.use_system_crypto) else { return false; }
    if core::ct_eq_bytes(rscid[..], hdr.dcid[..]) {
        rscid[0] = rscid[0] ^ 0xFF;
    }
    var tok: u8[..128] = [];
    guard seal_ep_retry_token(eslot, hdr.dcid[..], peer_ip, peer_port, now_ns, rscid[..], tok) else {
        return false;
    }
    let first_b0: u8 = if hdr.version == rfc::QUIC_VERSION_2 { 0xCF } else { 0xF0 };
    var tx = QuicEpStatelessTx { peer_port: peer_port, .. };
    guard tx.peer_ip.try_set(peer_ip)
        && tx.pkt.try_push(first_b0) else {
        return false;
    }
    tx.pkt.append_u32_be(hdr.version);
    guard tx.pkt.try_push(hdr.scid.len as u8)
        && tx.pkt.try_append(hdr.scid[..])
        && tx.pkt.try_push(8)
        && tx.pkt.try_append(rscid[..])
        && tx.pkt.try_append(tok[..]) else {
        return false;
    }
    let tag, ok_tag = compute_retry_integrity_tag(
        hdr.dcid[..], tx.pkt[..], hdr.version, eslot.use_system_crypto,
    );
    guard ok_tag && tx.pkt.try_append(tag[..]) else { return false; }
    return eslot.stateless_tx.try_push(tx);
}

inline fn derive_ep_reset_token(eslot: const QuicEpEndpointSlot&, scid: const u8[:]) -> u8[16], bool {
    return quic_internal::quic_token_hmac16(eslot.reset_secret[..], scid, eslot.use_system_crypto);
}

fn accept_ep_new_initial(
    eslot:     QuicEpEndpointSlot&,
    ep_idx:    i64,
    pkt:       const u8[:],
    hdr:       const QuicHeader&,
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    guard eslot.accept_incoming && (eslot.active_conns as i32) < eslot.max_conns && peer_ip.len <= 64 else {
        return false;
    }
    var orig_dcid:  u8[..20] = [];
    var retry_scid: u8[..20] = [];
    var retry_validated = false;
    if eslot.enable_retry {
        if hdr.token.len == 0 {
            return maybe_queue_ep_retry(eslot, hdr, peer_ip, peer_port, now_ns);
        }
        var is_nt = false;
        if !open_ep_retry_token(eslot, hdr, peer_ip, peer_port, now_ns, orig_dcid, is_nt) {
            return maybe_queue_ep_retry(eslot, hdr, peer_ip, peer_port, now_ns);
        }
        if !is_nt {
            guard retry_scid.try_set(hdr.dcid[..]) else { return false; }
        }
        retry_validated = true;
    } else {
        guard orig_dcid.try_set(hdr.dcid[..]) else { return false; }
    }
    var scid: u8[..20] = [];
    guard generate_ep_unique_cid(ep_idx, eslot.generation, scid) else { return false; }
    let reset_tok_v, ok_reset_tok = derive_ep_reset_token(eslot, scid[..]);
    guard ok_reset_tok else { return false; }
    var reset_tok = reset_tok_v;
    defer core::secure_zeroize_16(reset_tok);
    var tls_srv, ok_tls = configure_ep_srv_tls(eslot, scid[..], orig_dcid[..], retry_scid[..], reset_tok);
    guard ok_tls else { return false; }

    let c_idx = alloc_ep_conn_slot();
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else {
        tls::quic_tls_server_close(tls_srv);
        return false;
    }
    let cid = core::next_generation(g_quic_ep_next_conn_id);
    let cslot .= g_quic_ep_conns[c_idx].value;
    cslot = QuicEpConnSlot {
        active:               true,
        ep_idx:               ep_idx,
        ep_gen:               eslot.generation,
        conn_id:              cid,
        conn:                 new_server_connection(scid[..]),
        tls_srv:              tls_srv,
        peer_port:            peer_port,
        idle_timeout_ms:      eslot.idle_timeout_ms,
        last_activity_ns:     now_ns,
        peer_max_udp_payload: rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN,
        ..
    };
    cslot.conn.version = hdr.version;
    cslot.conn.use_system_crypto = tls::quic_tls_server_active_backend(cslot.tls_srv) !=
        tls::TlsBackendKind.PureGoose;
    cslot.conn.bbr.strict_draft = true;
    cslot.conn.validated_address = retry_validated;
    cslot.conn.flow_ctrl = new_flow_control(
        quic_internal::QUIC_EP_DEFAULT_WINDOW, quic_internal::QUIC_EP_DEFAULT_WINDOW,
    );
    let _ = cslot.peer_ip.try_set(peer_ip);
    init_ep_conn_dgram_and_mp(eslot, cslot, peer_ip, peer_port);
    let _ = install_initial_keys(cslot.conn, hdr.dcid[..], hdr.version);
    cslot.pn_skip_rng = init_ep_skip_rng(now_ns, cslot.conn.use_system_crypto);
    eslot.active_conns = goose_core::add_sat_u32(eslot.active_conns, 1);
    ep_index_conn_slot(c_idx);
    return process_ep_conn_datagram(eslot, c_idx, pkt, peer_ip, peer_port, now_ns, true);
}

// Invariant(quic-vn-oneshot): Accepts Version Negotiation only when role == Client,
// !vn_processed, packets_rx == 0, and hdr.scid matches conn.dcid; then latches vn_processed = true
// and resets Initial TX state (RFC 9000 Section 6.2).
fn handle_ep_client_vn(
    eslot:  QuicEpEndpointSlot&,
    ep_idx: i64,
    pkt:    const u8[:],
) -> bool {
    let hdr, ok_vn = parse_header(pkt, 0);
    guard ok_vn && hdr.header_type == QuicHeaderType.VersionNegotiation else { return false; }
    let c_idx = find_ep_conn_by_dcid(ep_idx, eslot.generation, hdr.dcid[..], QuicEpCidLookup.Short);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Client
        && !cslot.vn_processed
        && cslot.conn.packets_rx == 0
        && core::ct_eq_bytes(hdr.scid[..], cslot.conn.dcid[..]) else {
        return false;
    }
    var chosen = 0 as u32;
    var v_off = hdr.header_len as i64;
    guard v_off >= 0 && v_off < pkt.len && ((pkt.len - v_off) % 4) == 0 else { return false; }
    while v_off + 4 <= pkt.len {
        let v = goose_core::read_be_u32(pkt, v_off);
        if v == cslot.conn.version { return false; }
        if chosen == 0 && (v == rfc::QUIC_VERSION_2 || v == rfc::QUIC_VERSION_1) {
            chosen = v;
        }
        v_off += 4;
    }
    guard chosen != 0 else { return false; }
    let odcid = if cslot.conn.original_dcid.len > 0 { cslot.conn.original_dcid[..] } else { cslot.conn.dcid[..] };
    guard install_initial_keys(cslot.conn, odcid, chosen) else { return false; }
    cslot.vn_processed = true;
    cslot.tx_init_crypto_sent = 0;
    cslot.next_tx_pn_init = 0;
    cslot.conn.initial_space.sent_packets.clear();
    quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Initial);
    return true;
}

fn queue_ep_version_negotiation(
    eslot:     QuicEpEndpointSlot&,
    pkt:       const u8[:],
    raw_ver:   u32,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    guard eslot.accept_incoming
        && raw_ver != rfc::QUIC_VERSION_NEGOTIATION
        && pkt.len >= (rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN as i64)
        && eslot.stateless_tx.len < eslot.stateless_tx.cap else {
        return false;
    }
    let dcid_len = pkt[5] as i64;
    let dcid_end = goose_core::add_sat_i64(6, dcid_len);
    guard dcid_end >= 6 && dcid_end < pkt.len else { return false; }
    let dcid = pkt[6..dcid_end];
    let scid_len = pkt[dcid_end] as i64;
    let scid_start = goose_core::add_sat_i64(dcid_end, 1);
    let scid_end = goose_core::add_sat_i64(scid_start, scid_len);
    guard scid_start >= 0 && scid_end >= scid_start && scid_end <= pkt.len else { return false; }
    let scid = pkt[scid_start..scid_end];
    var item = QuicEpStatelessTx { peer_port: peer_port, .. };
    guard item.peer_ip.try_set(peer_ip) && item.pkt.try_push(0xC0) else { return false; }
    item.pkt.append_u32_be(rfc::QUIC_VERSION_NEGOTIATION);
    guard item.pkt.try_push(scid.len as u8)
        && item.pkt.try_append(scid)
        && item.pkt.try_push(dcid.len as u8)
        && item.pkt.try_append(dcid) else {
        return false;
    }
    item.pkt.append_u32_be(rfc::QUIC_VERSION_1);
    item.pkt.append_u32_be(rfc::QUIC_VERSION_2);
    return eslot.stateless_tx.try_push(item);
}

fn feed_ep_long_datagram(
    eslot:     QuicEpEndpointSlot&,
    ep_idx:    i64,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    guard pkt.len > 0 else { return false; }
    if pkt.len >= 7 {
        let raw_ver = goose_core::read_be_u32(pkt, 1);
        if raw_ver == rfc::QUIC_VERSION_NEGOTIATION {
            return handle_ep_client_vn(eslot, ep_idx, pkt);
        }
        if raw_ver != rfc::QUIC_VERSION_1 && raw_ver != rfc::QUIC_VERSION_2 {
            return queue_ep_version_negotiation(eslot, pkt, raw_ver, peer_ip, peer_port);
        }
    }
    let hdr, ok_hdr = quic_internal::parse_quic_long_header(
        pkt, pkt[0], quic_internal::QuicHeaderOptions { is_masked: true, .. },
    );
    guard ok_hdr && (hdr.version == rfc::QUIC_VERSION_1 || hdr.version == rfc::QUIC_VERSION_2) else {
        return false;
    }
    let is_init = hdr.header_type == QuicHeaderType.Initial;
    let lookup = if is_init { QuicEpCidLookup.Initial } else { QuicEpCidLookup.LongOther };
    let c_idx = find_ep_conn_by_dcid(ep_idx, eslot.generation, hdr.dcid[..], lookup);
    if c_idx >= 0 {
        return process_ep_conn_datagram(eslot, c_idx, pkt, peer_ip, peer_port, now_ns, false);
    }
    guard is_init && (pkt.len as u64) >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN else { return false; }
    guard hdr.dcid.len >= QUIC_EP_CID_LEN else { return false; }
    return accept_ep_new_initial(eslot, ep_idx, pkt, hdr, peer_ip, peer_port, now_ns);
}

fn maybe_queue_ep_stateless_reset(
    eslot:     QuicEpEndpointSlot&,
    pkt:       const u8[:],
    dcid:      const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    guard pkt.len > 42 && eslot.stateless_tx.len < eslot.stateless_tx.cap else { return false; }
    if now_ns < eslot.stateless_reset_window_ns
        || goose_core::sub_sat_u64(now_ns, eslot.stateless_reset_window_ns) >= 1000000000 {
        eslot.stateless_reset_window_ns = now_ns;
        eslot.stateless_reset_count = 0;
    }
    guard eslot.stateless_reset_count < 8 else { return false; }
    let rand_len = min(goose_core::sub_sat_i64(pkt.len, 17), 25);
    guard rand_len >= 5 else { return false; }
    var rand_bytes: u8[..25] = [];
    rand_bytes.resize(rand_len, 0);
    guard quic_internal::quic_random_bytes(rand_bytes[..], eslot.use_system_crypto) else { return false; }

    let tok_v, ok_tok = quic_internal::quic_token_hmac16(
        eslot.reset_secret[..], dcid, eslot.use_system_crypto,
    );
    guard ok_tok else { return false; }
    var tok = tok_v;
    defer core::secure_zeroize_16(tok);
    var item = QuicEpStatelessTx { peer_port: peer_port, .. };
    guard item.peer_ip.try_set(peer_ip) && encode_stateless_reset_packet(rand_bytes[..], tok, item.pkt) else {
        return false;
    }
    guard item.pkt.len < pkt.len && eslot.stateless_tx.try_push(item) else { return false; }
    eslot.stateless_reset_count += 1;
    return true;
}

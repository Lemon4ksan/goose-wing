// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// QUIC endpoint outbound packet assembly, retransmission, probing, and TX scheduling.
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
import .endpoint_rx;
import .endpoint_api;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Outbound Packet Assembly & TX Scheduler -------------------------------

fn select_ep_close_space_and_pn(cslot: const QuicEpConnSlot&) -> PnSpaceId, QuicHeaderType, u64, bool {
    if cslot.conn.tx_app_space.keys_installed
        && (ep_hs_is_confirmed(cslot.hs_phase) || !cslot.conn.tx_handshake_space.keys_installed) {
        return PnSpaceId.ApplicationData, QuicHeaderType.OneRtt, cslot.next_tx_pn_app, true;
    }
    if cslot.conn.tx_handshake_space.keys_installed {
        return PnSpaceId.Handshake, QuicHeaderType.Handshake, cslot.next_tx_pn_hs, true;
    }
    if cslot.conn.tx_initial_space.keys_installed {
        return PnSpaceId.Initial, QuicHeaderType.Initial, cslot.next_tx_pn_init, true;
    }
    return PnSpaceId.Initial, QuicHeaderType.Initial, 0, false;
}

fn advance_ep_space_tx_pn(cslot: QuicEpConnSlot&, space_id: PnSpaceId) {
    if space_id == PnSpaceId.Initial {
        cslot.next_tx_pn_init = goose_core::add_sat_u64(cslot.next_tx_pn_init, 1);
    } else if space_id == PnSpaceId.Handshake {
        cslot.next_tx_pn_hs = goose_core::add_sat_u64(cslot.next_tx_pn_hs, 1);
    } else {
        quic_internal::ep_advance_app_tx_pn(
            cslot.conn, cslot.next_tx_pn_app, cslot.pn_skip_rng, cslot.next_app_skip_pn,
        );
    }
}

fn try_emit_ep_close_packet<B>(
    cslot:   QuicEpConnSlot&,
    now_ns:  u64,
    now_us:  u64,
    out_pkt: B&,
) -> bool {
    let space_id, htype, pn, has_keys = select_ep_close_space_and_pn(cslot);
    guard has_keys else {
        ep_close_set_pending_tx(cslot.close_state, false);
        return false;
    }
    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    let want_app = cslot.close_kind == QuicEpCloseKind.App;
    let is_app = want_app && space_id == PnSpaceId.ApplicationData;
    let downgrade_app = want_app && !is_app;
    let err = if downgrade_app { rfc::QUIC_ERR_APPLICATION_ERROR } else { cslot.close_error };
    let reason_wire = if downgrade_app { "" } else { cslot.close_reason[..] };
    guard encode_connection_close_frame(err, 0, reason_wire, plain, is_app) else {
        ep_close_set_pending_tx(cslot.close_state, false);
        return false;
    }
    var hdr = QuicHeader { header_type: htype, version: cslot.conn.version, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) else { return false; }
    if htype != QuicHeaderType.OneRtt {
        guard hdr.scid.try_set(cslot.conn.scid[..]) else { return false; }
    }
    let budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, quic_internal::QUIC_EP_MAX_DGRAM_OUT,
    );
    guard budget >= goose_core::add_sat_u64(plain.len as u64, 64) else { return false; }
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, space_id, hdr, plain, false, now_us, out_pkt,
    ) else {
        return false;
    }
    advance_ep_space_tx_pn(cslot, space_id);
    ep_close_set_pending_tx(cslot.close_state, false);
    cslot.last_close_tx_ns = now_ns;
    cslot.close_tx_count = goose_core::add_sat_u32(cslot.close_tx_count, 1);
    if cslot.drain_deadline_ns == 0 && now_ns > 0 {
        cslot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
    return true;
}

fn has_ep_crypto_space_tx_work(cslot: const QuicEpConnSlot&, is_initial: bool) -> i64, bool, bool {
    let space_id = if is_initial { PnSpaceId.Initial } else { PnSpaceId.Handshake };
    let keys_ok = if is_initial {
        cslot.conn.tx_initial_space.keys_installed
    } else {
        cslot.conn.tx_handshake_space.keys_installed
    };
    guard keys_ok else { return -1, false, false; }
    let retx_idx = quic_internal::ep_find_pending_retx_chunk(cslot.sent_chunks, space_id);
    let unsent = if is_initial {
        goose_core::sub_sat_u64(cslot.tx_init_crypto.len as u64, cslot.tx_init_crypto_sent)
    } else {
        goose_core::sub_sat_u64(cslot.tx_hs_crypto.len as u64, cslot.tx_hs_crypto_sent)
    };
    let ack_bit = if is_initial { QUIC_EP_ACK_PENDING_INITIAL } else { QUIC_EP_ACK_PENDING_HS };
    let needs_ack = (cslot.ack_pending_mask & ack_bit) != 0;
    let has_probe = cslot.ping_probe_pending && cslot.ping_probe_space == space_id;
    let has_work = retx_idx >= 0 || unsent > 0 || needs_ack || has_probe;
    return retx_idx, has_probe, has_work;
}

fn calc_ep_crypto_hdr_overhead(cslot: const QuicEpConnSlot&, is_initial: bool, pn_len: u8) -> u64 {
    let base_ov: u64 = (if is_initial { 26 } else { 25 }) + (pn_len as u64);
    let cid_len = goose_core::add_sat_u64(cslot.conn.dcid.len as u64, cslot.conn.scid.len as u64);
    var tok_len = 0 as u64;
    if is_initial && cslot.conn.role == QuicRole.Client && cslot.conn.retry_token.len > 0 {
        let extra_varint: u64 = if cslot.conn.retry_token.len >= 64 { 1 } else { 0 };
        tok_len = goose_core::add_sat_u64(extra_varint, cslot.conn.retry_token.len as u64);
    }
    return goose_core::add_sat_u64(base_ov, goose_core::add_sat_u64(cid_len, tok_len));
}

fn populate_ep_crypto_frames(
    cslot:      QuicEpConnSlot&,
    is_initial: bool,
    retx_idx:   i64,
    has_probe:  bool,
    pn:         u64,
    max_plain:  u64,
    plain:      u8[..1500]&,
    out_ack_el: bool&,
) {
    let ack_bit = if is_initial { QUIC_EP_ACK_PENDING_INITIAL } else { QUIC_EP_ACK_PENDING_HS };
    var needs_ack = (cslot.ack_pending_mask & ack_bit) != 0;
    if is_initial {
        quic_internal::ep_populate_crypto_space_frames(
            cslot.conn.initial_space, cslot.sent_chunks, cslot.tx_init_crypto[..], cslot.tx_init_crypto_sent,
            PnSpaceId.Initial, needs_ack, retx_idx, has_probe, pn, cslot.ping_probe_pending,
            max_plain, plain, out_ack_el,
        );
    } else {
        quic_internal::ep_populate_crypto_space_frames(
            cslot.conn.handshake_space, cslot.sent_chunks, cslot.tx_hs_crypto[..], cslot.tx_hs_crypto_sent,
            PnSpaceId.Handshake, needs_ack, retx_idx, has_probe, pn, cslot.ping_probe_pending,
            max_plain, plain, out_ack_el,
        );
    }
    ep_set_mask_bit(cslot.ack_pending_mask, ack_bit, needs_ack);
}

fn seal_ep_crypto_packet<B>(
    cslot:          QuicEpConnSlot&,
    is_initial:     bool,
    pn:             u64,
    hdr_overhead:   u64,
    pad_target_len: u64,
    budget:         u64,
    now_us:         u64,
    plain:          u8[..1500]&,
    out_ack_el:     bool,
    out_pkt:        B&,
) -> bool {
    let total_est = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
    let pad_required = out_ack_el || !is_initial || cslot.conn.role == QuicRole.Client;
    if pad_required && pad_target_len > total_est && pad_target_len <= budget {
        let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(pad_target_len, total_est));
    }
    let space_id = if is_initial { PnSpaceId.Initial } else { PnSpaceId.Handshake };
    let htype = if is_initial { QuicHeaderType.Initial } else { QuicHeaderType.Handshake };
    var hdr = QuicHeader { header_type: htype, version: cslot.conn.version, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) && hdr.scid.try_set(cslot.conn.scid[..]) else { return false; }
    if is_initial && cslot.conn.role == QuicRole.Client && cslot.conn.retry_token.len > 0 {
        guard hdr.token.try_set(cslot.conn.retry_token[..]) else { return false; }
    }
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, space_id, hdr, plain, out_ack_el, now_us, out_pkt,
    ) else {
        return false;
    }
    advance_ep_space_tx_pn(cslot, space_id);
    return true;
}

fn emit_ep_crypto_space_packet<B>(
    cslot:          QuicEpConnSlot&,
    is_initial:     bool,
    budget:         u64,
    now_us:         u64,
    out_pkt:        B&,
    pad_target_len: u64,
    out_ack_el:     bool&,
) -> bool {
    out_ack_el = false;
    let retx_idx, has_probe, has_work = has_ep_crypto_space_tx_work(cslot, is_initial);
    guard has_work else { return false; }

    let space_id = if is_initial { PnSpaceId.Initial } else { PnSpaceId.Handshake };
    let pn = if is_initial { cslot.next_tx_pn_init } else { cslot.next_tx_pn_hs };
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, space_id, pn);
    let hdr_overhead = calc_ep_crypto_hdr_overhead(cslot, is_initial, pn_len);
    guard budget > goose_core::add_sat_u64(hdr_overhead, 16) else { return false; }
    let max_plain = goose_core::sub_sat_u64(budget, hdr_overhead);

    let saved_ack = cslot.ack_pending_mask;
    let saved_init_sent = cslot.tx_init_crypto_sent;
    let saved_hs_sent = cslot.tx_hs_crypto_sent;
    let saved_ping = cslot.ping_probe_pending;
    let saved_chunks = cslot.sent_chunks;
    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    populate_ep_crypto_frames(cslot, is_initial, retx_idx, has_probe, pn, max_plain, plain, out_ack_el);
    var committed = false;
    defer if !committed {
        cslot.ack_pending_mask = saved_ack;
        cslot.tx_init_crypto_sent = saved_init_sent;
        cslot.tx_hs_crypto_sent = saved_hs_sent;
        cslot.ping_probe_pending = saved_ping;
        cslot.sent_chunks = saved_chunks;
    };
    guard plain.len > 0 && (plain.len as u64) <= max_plain else { return false; }
    guard seal_ep_crypto_packet(
        cslot, is_initial, pn, hdr_overhead, pad_target_len, budget, now_us, plain, out_ack_el, out_pkt,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

fn encode_single_pending_nat_item(item: const QuicEpPendingNatTx&, out: u8[..1500]&) -> bool {
    if item.ftype == rfc::QUIC_FRAME_REMOVE_ADDRESS {
        return encode_remove_address_frame(item.seq_val, out);
    }
    if item.ftype == rfc::QUIC_FRAME_OBSERVED_ADDRESS_V4 || item.ftype == rfc::QUIC_FRAME_OBSERVED_ADDRESS_V6 {
        return encode_observed_address_frame(item.seq_val, item.ip_bytes[..], item.port, out);
    }
    if item.ftype == rfc::QUIC_FRAME_ADD_ADDRESS_V4 || item.ftype == rfc::QUIC_FRAME_ADD_ADDRESS_V6 {
        return encode_add_address_frame(item.seq_val, item.ip_bytes[..], item.port, out);
    }
    if item.ftype == rfc::QUIC_FRAME_REACH_OUT_V4 || item.ftype == rfc::QUIC_FRAME_REACH_OUT_V6 {
        return encode_reach_out_frame(item.seq_val, item.ip_bytes[..], item.port, out);
    }
    return false;
}

fn encode_ep_pending_nat_tx(
    cslot:      QuicEpConnSlot&,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) {
    for i in cslot.pending_nat_tx.len {
        guard max_plain >= 32 && (plain.len as u64) <= max_plain - 32
            && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) else {
            return;
        }
        guard i < cslot.pending_nat_tx.len else { return; }
        let n .= cslot.pending_nat_tx[i];
        guard n.active && !n.in_flight else { continue; }
        let mark = plain.len;
        if encode_single_pending_nat_item(n, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.NatFrame, i as u64, n.seq_val, mark, plain, ack_el, tx_path_id,
            ) {
                n.in_flight = true;
                n.retransmit = false;
                n.pn = pn;
                n.path_id = tx_path_id;
            } else {
                plain.resize(mark);
            }
    }
}

inline fn is_ep_path_resp_unvalidated(cslot: const QuicEpConnSlot&) -> bool {
    return cslot.path_resp_ip.len > 0 &&
        !(cslot.conn.validated_address && ep_peer_addr_matches(cslot, cslot.path_resp_ip[..], cslot.path_resp_port));
}

fn encode_ep_path_frames(
    cslot:     QuicEpConnSlot&,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
) {
    if cslot.has_path_resp && !is_ep_path_resp_unvalidated(cslot) &&
        goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_response_frame(cslot.pending_path_resp, plain) {
            cslot.has_path_resp = false;
            ack_el = true;
        }
    }
    if cslot.path_probe_state == QuicEpPathProbeState.ChallengeActive
        && cslot.conn.migration.has_probing_path
        && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_challenge_frame(cslot.conn.migration.probing_path.challenge_data, plain) {
            cslot.path_probe_state = QuicEpPathProbeState.Idle;
            ack_el = true;
        }
    }
}

fn encode_ep_app_window_frames(
    cslot:      QuicEpConnSlot&,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) {
    if tx_path_id == 0 {
        encode_ep_path_frames(cslot, plain, max_plain, ack_el);
        encode_ep_pending_nat_tx(cslot, pn, plain, max_plain, ack_el);
    }
    if (cslot.flow_tx_mask & QUIC_EP_FLOW_TX_MAX_DATA) != 0
        && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_max_data_frame(cslot.max_data_tx_val, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.MaxData, 0,
                cslot.max_data_tx_val, mark, plain, ack_el, tx_path_id,
            ) {
                cslot.flow_tx_mask &= ~QUIC_EP_FLOW_TX_MAX_DATA;
            }
    }
    var need_bidi = (cslot.flow_tx_mask & QUIC_EP_FLOW_TX_MAX_STREAMS_BIDI) != 0;
    quic_internal::ep_try_emit_max_streams_kind(
        cslot.sent_chunks, true, pn, need_bidi,
        cslot.max_streams_bidi_tx_val, plain, max_plain, ack_el, tx_path_id,
    );
    ep_set_mask_bit(cslot.flow_tx_mask, QUIC_EP_FLOW_TX_MAX_STREAMS_BIDI, need_bidi);
    var need_uni = (cslot.flow_tx_mask & QUIC_EP_FLOW_TX_MAX_STREAMS_UNI) != 0;
    quic_internal::ep_try_emit_max_streams_kind(
        cslot.sent_chunks, false, pn, need_uni,
        cslot.max_streams_uni_tx_val, plain, max_plain, ack_el, tx_path_id,
    );
    ep_set_mask_bit(cslot.flow_tx_mask, QUIC_EP_FLOW_TX_MAX_STREAMS_UNI, need_uni);
}

fn encode_ep_retire_cids(
    cslot:     QuicEpConnSlot&,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
) {
    while cslot.conn.pending_retire_cids.len > 0
        && goose_core::add_sat_u64(plain.len as u64, 9) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let rseq = cslot.conn.pending_retire_cids[0];
        let mark = plain.len;
        guard encode_retire_conn_id_frame(rseq, plain) else { return; }
        guard quic_internal::ep_commit_tracked_ctrl_frame(
            cslot.sent_chunks, pn, QuicSentChunkKind.RetireConnectionId, rseq, 0, mark, plain, ack_el,
        ) else {
            return;
        }
        quic_internal::quic_shift_remove_at(cslot.conn.pending_retire_cids, 0);
    }
}

inline fn encode_ep_mp_slot_cid_frames(
    cslot:      QuicEpConnSlot&,
    p_idx:      i64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64,
) {
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    if slot.local_cid_tx_pending && slot.local_cid.len > 0
        && goose_core::add_sat_u64(plain.len as u64, 48) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_path_new_conn_id_frame(
            slot.path_id, slot.local_cid_seq, slot.local_cid_seq,
            slot.local_cid[..], slot.local_reset_token, plain,
        ) && quic_internal::ep_commit_tracked_ctrl_frame(
            cslot.sent_chunks, pn, QuicSentChunkKind.PathNewConnectionId,
            slot.path_id, slot.local_cid_seq, mark, plain, ack_el, tx_path_id,
        ) {
            slot.local_cid_tx_pending = false;
        }
    }
    if slot.retire_cid_tx_pending
        && goose_core::add_sat_u64(plain.len as u64, 18) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_path_retire_conn_id_frame(slot.path_id, slot.retire_cid_seq, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.PathRetireConnectionId,
                slot.path_id, slot.retire_cid_seq, mark, plain, ack_el, tx_path_id,
            ) {
                slot.retire_cid_tx_pending = false;
            }
    }
}

inline fn encode_ep_mp_slot_state_frames(
    cslot:      QuicEpConnSlot&,
    p_idx:      i64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64,
) {
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    if slot.abandon_tx_pending
        && goose_core::add_sat_u64(plain.len as u64, 24) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_path_abandon_frame(slot.path_id, slot.abandon_error, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.PathAbandon,
                slot.path_id, slot.abandon_error, mark, plain, ack_el, tx_path_id,
            ) {
                slot.abandon_tx_pending = false;
            }
    }
    if slot.status_tx_pending && !slot.local_abandoned
        && goose_core::add_sat_u64(plain.len as u64, 24) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_path_status_frame(slot.path_id, slot.local_status, slot.local_status_seq, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.PathStatus,
                slot.path_id, slot.local_status_seq, mark, plain, ack_el, tx_path_id,
            ) {
                slot.status_tx_pending = false;
            }
    }
    if slot.cids_blocked_tx_pending && goose_core::add_sat_u64(plain.len as u64, 24) <= max_plain {
        if encode_path_cids_blocked_frame(slot.path_id, slot.cids_blocked_seq, plain) {
            slot.cids_blocked_tx_pending = false;
            ack_el = true;
        }
    }
}

fn encode_ep_mp_ctrl_frames(
    cslot:      QuicEpConnSlot&,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) {
    guard cslot.conn.mp.negotiated else { return; }
    if cslot.conn.mp.max_path_id_tx_pending
        && goose_core::add_sat_u64(plain.len as u64, 18) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_max_path_id_frame(cslot.conn.mp.local_max_path_id, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.MaxPathId, 0,
                cslot.conn.mp.local_max_path_id, mark, plain, ack_el, tx_path_id,
            ) {
                cslot.conn.mp.max_path_id_tx_pending = false;
            }
    }
    if cslot.conn.mp.paths_blocked_tx_pending && goose_core::add_sat_u64(plain.len as u64, 18) <= max_plain {
        if encode_paths_blocked_frame(cslot.conn.mp.paths_blocked_val, plain) {
            cslot.conn.mp.paths_blocked_tx_pending = false;
            ack_el = true;
        }
    }
    for i in cslot.conn.mp.paths.len {
        guard i < cslot.conn.mp.paths.len && cslot.conn.mp.paths[i].active else { continue; }
        encode_ep_mp_slot_cid_frames(cslot, i, pn, plain, max_plain, ack_el, tx_path_id);
        encode_ep_mp_slot_state_frames(cslot, i, pn, plain, max_plain, ack_el, tx_path_id);
    }
}

fn encode_ep_path0_ack(cslot: QuicEpConnSlot&, now_us: u64, max_plain: u64, plain: u8[..1500]&) {
    var needs_ack_app = (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_APP) != 0;
    if !cslot.conn.mp.negotiated {
        quic_internal::ep_encode_space_ack(
            cslot.conn.app_space, needs_ack_app, max_plain, plain, now_us, cslot.conn.local_ack_delay_exponent,
        );
        ep_set_mask_bit(cslot.ack_pending_mask, QUIC_EP_ACK_PENDING_APP, needs_ack_app);
        if !needs_ack_app {
            cslot.app_ack_el_rx_since_ack = 0;
            cslot.app_ack_deadline_ns = 0;
        }
        return;
    }
    guard needs_ack_app && cslot.conn.app_space.recv_ranges.len > 0 else { return; }
    let mark = plain.len;
    let delay = quic_internal::calc_encoded_ack_delay(
        cslot.conn.app_space.largest_recv_time_us, now_us, cslot.conn.local_ack_delay_exponent,
    );
    let ack, ok_a = build_ack_frame(cslot.conn.app_space.recv_ranges, delay);
    if ok_a && encode_path_ack_frame(0, ack, plain) && (plain.len as u64) <= max_plain {
        cslot.ack_pending_mask &= ~QUIC_EP_ACK_PENDING_APP;
        cslot.app_ack_el_rx_since_ack = 0;
        cslot.app_ack_deadline_ns = 0;
    } else {
        plain.resize(mark);
    }
}

inline fn encode_ep_pending_new_tokens(
    cslot:      QuicEpConnSlot&,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) {
    for i in cslot.pending_new_tokens.len {
        guard i < cslot.pending_new_tokens.len else { return; }
        let tok .= cslot.pending_new_tokens[i];
        guard tok.active && tok.queued && tok.data.len > 0 else { continue; }
        let need = 4 + (tok.data.len as u64);
        guard need <= max_plain && (plain.len as u64) <= max_plain - need
            && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) else {
            return;
        }
        let mark = plain.len;
        if encode_new_token_frame(tok.data[..], plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.NewToken, tok.id, 0, mark, plain, ack_el, tx_path_id,
            ) {
                tok.queued = false;
                tok.in_flight = true;
                tok.pn = pn;
                tok.path_id = tx_path_id;
            } else {
                plain.resize(mark);
            }
    }
}

fn encode_ep_app_control_frames(
    cslot:          QuicEpConnSlot&,
    pn:             u64,
    now_us:         u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    has_path_probe: bool&,
    paced_ok:       bool,
) {
    encode_ep_path0_ack(cslot, now_us, max_plain, plain);
    if ep_hs_is_done_queued(cslot.hs_phase) && (plain.len as u64) < max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_handshake_done_frame(plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.HandshakeDone, 0, 0, mark, plain, ack_el,
            ) {
                ep_hs_clear_done_queued(cslot.hs_phase);
            }
    }
    if cslot.has_path_resp && !is_ep_path_resp_unvalidated(cslot) &&
        goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_response_frame(cslot.pending_path_resp, plain) {
            cslot.has_path_resp = false;
            ack_el = true;
            has_path_probe = true;
        }
    }
    guard paced_ok else { return; }
    if cslot.new_cid_queued && cslot.alt_cid.len > 0
        && goose_core::add_sat_u64(plain.len as u64, 32) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_new_conn_id_frame(1, 0, cslot.alt_cid[..], cslot.alt_reset_token, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.NewConnectionId, 1, 0, mark, plain, ack_el,
            ) {
                cslot.new_cid_queued = false;
            }
    }
    encode_ep_pending_new_tokens(cslot, pn, plain, max_plain, ack_el, 0);
    encode_ep_retire_cids(cslot, pn, plain, max_plain, ack_el);
    encode_ep_app_window_frames(cslot, pn, plain, max_plain, ack_el, 0);
    encode_ep_mp_ctrl_frames(cslot, pn, plain, max_plain, ack_el, 0);
}

inline fn try_retx_ep_mp_slot_chunk(
    cslot:     QuicEpConnSlot&,
    ch_idx:    i64,
    copy_ch:   const QuicSentChunk&,
    plain:     u8[..1500]&,
    max_plain: u64,
    out_val:   u64&,
) -> bool {
    guard ch_idx >= 0 && ch_idx < cslot.sent_chunks.len else { return false; }
    let p_idx = mp_find_path_slot(cslot.conn.mp, copy_ch.stream_id);
    if p_idx < 0 || p_idx >= cslot.conn.mp.paths.len || cslot.conn.mp.paths[p_idx].local_abandoned {
        cslot.sent_chunks[ch_idx].active = false;
        return false;
    }
    let slot .= cslot.conn.mp.paths[p_idx];
    let plen = plain.len as u64;
    if copy_ch.kind == QuicSentChunkKind.PathStatus {
        guard goose_core::add_sat_u64(plen, 24) <= max_plain else { return false; }
        out_val = slot.local_status_seq;
        return encode_path_status_frame(slot.path_id, slot.local_status, out_val, plain);
    }
    guard !slot.local_cid_retired && slot.local_cid.len > 0 else {
        cslot.sent_chunks[ch_idx].active = false;
        return false;
    }
    guard goose_core::add_sat_u64(plen, 48) <= max_plain else { return false; }
    out_val = slot.local_cid_seq;
    return encode_path_new_conn_id_frame(
        slot.path_id, out_val, out_val, slot.local_cid[..], slot.local_reset_token, plain,
    );
}

fn try_retx_ep_mp_chunk(
    cslot:      QuicEpConnSlot&,
    ch_idx:     i64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64,
) -> bool {
    guard ch_idx >= 0 && ch_idx < cslot.sent_chunks.len else { return false; }
    let copy_ch = cslot.sent_chunks[ch_idx];
    let plen = plain.len as u64;
    let mark = plain.len;
    var val_out = copy_ch.val;
    var ok_enc = false;
    match copy_ch.kind {
        PathAbandon => {
            ok_enc = goose_core::add_sat_u64(plen, 24) <= max_plain
                && encode_path_abandon_frame(copy_ch.stream_id, copy_ch.val, plain);
        },
        PathRetireConnectionId => {
            ok_enc = goose_core::add_sat_u64(plen, 18) <= max_plain
                && encode_path_retire_conn_id_frame(copy_ch.stream_id, copy_ch.val, plain);
        },
        MaxPathId => {
            val_out = cslot.conn.mp.local_max_path_id;
            ok_enc = goose_core::add_sat_u64(plen, 18) <= max_plain && encode_max_path_id_frame(val_out, plain);
        },
        _ => {
            ok_enc = try_retx_ep_mp_slot_chunk(cslot, ch_idx, copy_ch, plain, max_plain, val_out);
        },
    }
    guard ok_enc else { plain.resize(mark); return false; }
    guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, val_out, tx_path_id) else {
        plain.resize(mark);
        return false;
    }
    ack_el = true;
    return true;
}

inline fn try_retx_ep_new_token_chunk(
    cslot:      QuicEpConnSlot&,
    ch_idx:     i64,
    token_id:   u64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64,
) -> bool {
    var t_idx: i64 = -1;
    for i in cslot.pending_new_tokens.len {
        if cslot.pending_new_tokens[i].active && cslot.pending_new_tokens[i].id == token_id {
            t_idx = i;
            break;
        }
    }
    guard ch_idx >= 0 && ch_idx < cslot.sent_chunks.len else { return false; }
    if t_idx < 0 || t_idx >= cslot.pending_new_tokens.len {
        cslot.sent_chunks[ch_idx].active = false;
        return false;
    }
    let mark = plain.len;
    let tok .= cslot.pending_new_tokens[t_idx];
    let need = goose_core::add_sat_u64(4, tok.data.len as u64);
    guard tok.data.len > 0 && goose_core::add_sat_u64(plain.len as u64, need) <= max_plain
        && encode_new_token_frame(tok.data[..], plain) else {
        return false;
    }
    guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0, tx_path_id) else {
        plain.resize(mark);
        return false;
    }
    tok.pn = pn;
    tok.path_id = tx_path_id;
    tok.in_flight = true;
    tok.queued = false;
    ack_el = true;
    return true;
}

fn try_retx_ep_single_app_chunk(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    ch_idx:     i64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) -> bool {
    guard ch_idx >= 0 && ch_idx < cslot.sent_chunks.len else { return false; }
    let copy_ch = cslot.sent_chunks[ch_idx];
    let plen = plain.len as u64;
    guard !copy_ch.in_flight || quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) else {
        return false;
    }
    let mark = plain.len;
    match copy_ch.kind {
        HandshakeDone => {
            guard plen < max_plain && encode_handshake_done_frame(plain) else { return false; }
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0, tx_path_id) else {
                plain.resize(mark);
                return false;
            }
            ack_el = true;
            return true;
        },
        NewConnectionId => {
            guard cslot.alt_cid.len > 0 && goose_core::add_sat_u64(plen, 32) <= max_plain else { return false; }
            guard encode_new_conn_id_frame(1, 0, cslot.alt_cid[..], cslot.alt_reset_token, plain) else {
                return false;
            }
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0, tx_path_id) else {
                plain.resize(mark);
                return false;
            }
            ack_el = true;
            return true;
        },
        RetireConnectionId => {
            guard goose_core::add_sat_u64(plen, 9) <= max_plain
                && encode_retire_conn_id_frame(copy_ch.stream_id, plain) else {
                return false;
            }
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0, tx_path_id) else {
                plain.resize(mark);
                return false;
            }
            ack_el = true;
            return true;
        },
        MaxData => {
            return quic_internal::ep_try_retx_window_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        MaxStreamData => {
            return quic_internal::ep_try_retx_window_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        MaxStreamsBidi => {
            return quic_internal::ep_try_retx_max_streams_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        MaxStreamsUni => {
            return quic_internal::ep_try_retx_max_streams_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        ResetStream => {
            return quic_internal::ep_try_retx_reset_stream_chunk(
                cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
                ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        StopSending => {
            return quic_internal::ep_try_retx_stop_sending_chunk(
                cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
                ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        StreamData => {
            return quic_internal::ep_try_retx_stream_data_chunk(
                cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
                c_idx, cslot.conn_id, ch_idx, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        NewToken => {
            return try_retx_ep_new_token_chunk(
                cslot, ch_idx, copy_ch.stream_id, pn, plain, max_plain, ack_el, tx_path_id,
            );
        },
        NatFrame => {
            let n_idx = copy_ch.stream_id as i64;
            guard n_idx >= 0 && n_idx < cslot.pending_nat_tx.len && cslot.pending_nat_tx[n_idx].active
                && goose_core::add_sat_u64(plen, 32) <= max_plain
                && encode_single_pending_nat_item(cslot.pending_nat_tx[n_idx], plain) else {
                return false;
            }
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, copy_ch.val, tx_path_id) else {
                plain.resize(mark);
                return false;
            }
            guard n_idx >= 0 && n_idx < cslot.pending_nat_tx.len else { return false; }
            cslot.pending_nat_tx[n_idx].pn = pn;
            cslot.pending_nat_tx[n_idx].path_id = tx_path_id;
            ack_el = true;
            return true;
        },
        PathAbandon => { return try_retx_ep_mp_chunk(cslot, ch_idx, pn, plain, max_plain, ack_el, tx_path_id); },
        PathStatus => { return try_retx_ep_mp_chunk(cslot, ch_idx, pn, plain, max_plain, ack_el, tx_path_id); },
        PathNewConnectionId => {
            return try_retx_ep_mp_chunk(cslot, ch_idx, pn, plain, max_plain, ack_el, tx_path_id);
        },
        PathRetireConnectionId => {
            return try_retx_ep_mp_chunk(cslot, ch_idx, pn, plain, max_plain, ack_el, tx_path_id);
        },
        MaxPathId => { return try_retx_ep_mp_chunk(cslot, ch_idx, pn, plain, max_plain, ack_el, tx_path_id); },
        _ => { return false; },
    }
}

fn encode_ep_app_retransmit_chunks(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    pn:         u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
    tx_path_id: u64 = 0,
) -> bool {
    var sent_any = false;
    for i in cslot.sent_chunks.len {
        guard i < cslot.sent_chunks.len else { break; }
        let ch .= cslot.sent_chunks[i];
        guard ch.active && ch.retransmit && ch.space == PnSpaceId.ApplicationData else { continue; }
        let is_stream = ch.kind == QuicSentChunkKind.StreamData;
        if try_retx_ep_single_app_chunk(cslot, c_idx, i, pn, plain, max_plain, ack_el, tx_path_id) {
            sent_any = true;
            if is_stream { break; }
        }
    }
    return sent_any;
}

fn check_ep_app_pacer(cslot: QuicEpConnSlot&, now_us: u64) -> bool {
    if cslot.conn.pacer.last_pacing_time_us == 0 && now_us > 0 {
        cslot.conn.pacer.last_pacing_time_us = now_us;
        cslot.conn.pacer.bucket_balance_us = cslot.conn.pacer.burst_allowance_us;
    }
    var pacer_probe = cslot.conn.pacer;
    let _, ok_pace = pacer_probe.can_send(now_us, 0);
    return ok_pace;
}

inline fn calc_ep_dgram_wire_len(payload_len: i64, with_len: bool) -> u64 {
    if !with_len { return goose_core::add_sat_u64(1, payload_len as u64); }
    let vlen: u64 = if payload_len < 64 { 1 } else { 2 };
    return goose_core::add_sat_u64(goose_core::add_sat_u64(1, vlen), payload_len as u64);
}

inline fn mp_is_slot_effectively_backup(slot: const QuicMpPathSlot&) -> bool {
    return slot.local_status == QuicPathStatus.Backup
        || (slot.has_remote_status && slot.remote_status == QuicPathStatus.Backup);
}

fn mp_has_other_available_active_path(mp: const QuicMultipathState&, skip_pid: u64) -> bool {
    for i in mp.paths.len {
        let p .= mp.paths[i];
        if p.active && p.path_id != skip_pid && !p.local_abandoned && p.validated
            && p.lifecycle == QuicMpPathLifecycle.Active && !mp_is_slot_effectively_backup(p) {
            return true;
        }
    }
    return false;
}

inline fn try_encode_unframed_dgram(
    cslot:      QuicEpConnSlot&,
    d_idx:      i64,
    target_pid: u64,
    pn:         u64,
    max_dgram:  u64,
    plain:      u8[..1500]&,
    max_plain:  u64,
    ack_el:     bool&,
) -> bool {
    guard d_idx >= 0 && d_idx < cslot.pending_dgram_tx.len else { return false; }
    let item .= cslot.pending_dgram_tx[d_idx];
    let rlen = calc_ep_dgram_wire_len(item.data.len, false);
    guard rlen <= max_dgram else { return false; }
    // RFC 9001 §5.4.2 & RFC 9221 §3: Prepend PADDING before 0x30 so sealing adds no trailing bytes.
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn, target_pid);
    let min_plain_needed = goose_core::sub_sat_i64(4, pn_len);
    let after_dgram = goose_core::add_sat_i64(plain.len, rlen as i64);
    let lead_pad: i64 = if after_dgram < min_plain_needed { min_plain_needed - after_dgram } else { 0 };
    let total_rlen = goose_core::add_sat_u64(rlen, lead_pad as u64);
    guard goose_core::add_sat_u64(plain.len as u64, total_rlen) <= max_plain else { return false; }
    let mark = plain.len;
    for _ in lead_pad {
        guard plain.try_push(0) else {
            plain.resize(mark);
            return false;
        }
    }
    guard encode_datagram_frame(item.data[..], plain, false) else {
        plain.resize(mark);
        return false;
    }
    core::secure_zeroize_slice(item.data[..]);
    cslot.pending_dgram_tx.remove_at(d_idx);
    ack_el = true;
    return true;
}

fn try_encode_one_pending_dgram(
    cslot:          QuicEpConnSlot&,
    d_idx:          i64,
    target_pid:     u64,
    pn:             u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    allow_unframed: bool = true,
) -> i8 {
    guard d_idx >= 0 && d_idx < cslot.pending_dgram_tx.len else { return 0; }
    let item .= cslot.pending_dgram_tx[d_idx];
    if item.path_id >= 0 && mp_is_path_abandoned(cslot.conn.mp, item.path_id as u64) {
        core::secure_zeroize_slice(item.data[..]);
        cslot.pending_dgram_tx.remove_at(d_idx);
        return -1;
    }
    if item.path_id >= 0 && item.path_id != (target_pid as i64) {
        return 0;
    }
    if item.path_id < 0 && cslot.conn.mp.negotiated {
        let p_idx = mp_find_path_slot(cslot.conn.mp, target_pid);
        if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len && mp_is_slot_effectively_backup(cslot.conn.mp.paths[p_idx])
            && mp_has_other_available_active_path(cslot.conn.mp, target_pid) {
            return 0;
        }
    }
    let max_dgram = cslot.conn.peer_max_datagram_frame_size;
    guard max_dgram > 0 else { return 0; }
    let plen = plain.len as u64;
    let wlen = calc_ep_dgram_wire_len(item.data.len, true);
    if wlen <= max_dgram && goose_core::add_sat_u64(plen, wlen) <= max_plain
        && encode_datagram_frame(item.data[..], plain, true) {
        core::secure_zeroize_slice(item.data[..]);
        cslot.pending_dgram_tx.remove_at(d_idx);
        ack_el = true;
        return 1;
    }
    if allow_unframed && try_encode_unframed_dgram(cslot, d_idx, target_pid, pn, max_dgram, plain, max_plain, ack_el) {
        return 2;
    }
    return 0;
}

fn encode_ep_pending_dgrams(
    cslot:          QuicEpConnSlot&,
    target_pid:     u64,
    pn:             u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    allow_unframed: bool = true,
) {
    let max_iters = cslot.pending_dgram_tx.len;
    var i: i64 = 0;
    for _ in max_iters {
        guard i < cslot.pending_dgram_tx.len else { break; }
        let rc = try_encode_one_pending_dgram(
            cslot, i, target_pid, pn, plain, max_plain, ack_el, allow_unframed,
        );
        if rc == 2 { break; }
        if rc == 0 { i += 1; }
    }
}

inline fn encode_ep_app_tail_frames(
    cslot:          QuicEpConnSlot&,
    c_idx:          i64,
    pn:             u64,
    sent_retx:      bool,
    plain:          u8[..1500]&,
    max_plain:      u64,
    out_ack_el:     bool&,
    has_path_probe: bool = false,
) {
    let in_flight = quic_internal::ep_calc_total_in_flight_bytes(cslot.conn);
    if !sent_retx
        && in_flight < cslot.conn.bbr.cwnd_bytes
        && cslot.conn.app_space.sent_packets.len < 120
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 4) {
        cslot.stream_tx_rr = quic_internal::ep_encode_app_unsent_stream_data(
            cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
            c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el, 0, cslot.stream_tx_rr,
        );
    }
    // Emit PING before length-less 0x30 DATAGRAM frames so nothing trails 0x30 (RFC 9221 §3).
    if cslot.ping_probe_pending
        && cslot.ping_probe_space == PnSpaceId.ApplicationData && (plain.len as u64) < max_plain {
        if encode_ping_frame(plain) {
            cslot.ping_probe_pending = false;
            out_ack_el = true;
        }
    }
    if in_flight < cslot.conn.bbr.cwnd_bytes {
        encode_ep_pending_dgrams(cslot, 0, pn, plain, max_plain, out_ack_el, !has_path_probe);
    }
}

inline fn try_pad_ep_probe_packet(
    cslot:          QuicEpConnSlot&,
    pn:             u64,
    hdr_overhead:   u64,
    budget:         u64,
    has_path_probe: bool,
    plain:          u8[..1500]&,
    out_ack_el:     bool&,
    probe_budget:   u64 = 0,
) {
    if has_path_probe {
        let cur_wire = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
        let target = min(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, budget);
        if target > cur_wire {
            let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(target, cur_wire));
        }
        return;
    }
    let eff_probe_cap = max(budget, probe_budget);
    if ep_dpl_is_pending(cslot.dplpmtud_state) && plain.len == 0 {
        let target_pmtu = cslot.conn.dplpmtud.probed_size as u64;
        if target_pmtu > hdr_overhead && target_pmtu <= eff_probe_cap {
            let need_plain = goose_core::sub_sat_u64(target_pmtu, hdr_overhead);
            if generate_ping_probe(need_plain as u32, plain) {
                cslot.dplpmtud_state = QuicEpDplpmtudState.ProbeInFlight;
                cslot.dplpmtud_probe_pn = pn;
                cslot.dplpmtud_probe_size = target_pmtu as u32;
                out_ack_el = true;
            }
        }
    }
}

// Quirk(quic-probe-flag-handoff): Transitions path_probe_state ChallengeProbing -> OverrideProbing
// after sealing a probing PATH_CHALLENGE; dplpmtud_state transitions share the same 1-RTT builder.
fn try_emit_ep_probe_packet<B>(
    cslot:      QuicEpConnSlot&,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    guard out_pkt.len == 0 else { return false; }
    guard cslot.path_probe_state == QuicEpPathProbeState.ChallengeProbing
        && cslot.conn.migration.has_probing_path else {
        return false;
    }
    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), cslot.conn.dcid.len as u64);
    let min_need = goose_core::add_sat_u64(hdr_overhead, 9);
    // Defense(quic-anti-amplification): Enforce 3x budget on server probes even before the first
    // byte is sent, and clear pending probe flags when the unvalidated AA budget is exhausted.
    let enforce_aa = cslot.conn.migration.probing_path.state != PathValidationState.Validated
        && (cslot.conn.role == QuicRole.Server || cslot.conn.migration.probing_path.bytes_sent > 0);
    let p_lim = quic_internal::calc_amplification_limit(
        cslot.conn.migration.probing_path.bytes_received,
    );
    let p_rem = goose_core::sub_sat_u64(p_lim, cslot.conn.migration.probing_path.bytes_sent);
    let rem_budget = if enforce_aa { min(budget, p_rem) } else { budget };
    guard rem_budget >= min_need else {
        if enforce_aa && p_rem < min_need {
            cslot.path_probe_state = QuicEpPathProbeState.Idle;
        }
        return false;
    }

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard encode_path_challenge_frame(
        cslot.conn.migration.probing_path.challenge_data, plain,
    ) else {
        return false;
    }
    var hdr = QuicHeader { header_type: QuicHeaderType.OneRtt, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) else { return false; }
    let pkt_start = out_pkt.len;
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, PnSpaceId.ApplicationData, hdr, plain, true, now_us, out_pkt,
    ) else {
        return false;
    }
    let tx_bytes = goose_core::sub_sat_i64(out_pkt.len, pkt_start) as u64;
    cslot.conn.migration.probing_path.bytes_sent = goose_core::add_sat_u64(
        cslot.conn.migration.probing_path.bytes_sent, tx_bytes,
    );
    let paddr .= cslot.conn.migration.probing_path.remote_addr;
    if cslot.has_path_resp && cslot.path_resp_port == paddr.port
        && wire_addr_text_eq(
            cslot.path_resp_ip[..], cslot.path_resp_port, paddr.ip[..], paddr.port,
        ) {
            cslot.path_resp_bytes_tx = goose_core::add_sat_u64(cslot.path_resp_bytes_tx, tx_bytes);
        }
    cslot.path_probe_state = QuicEpPathProbeState.OverrideProbing;
    out_ack_el = true;
    let _, _ = cslot.conn.pacer.can_send(now_us, tx_bytes);
    advance_ep_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    return true;
}

// Defense(quic-anti-amplification): Clamps PATH_RESPONSE datagrams to
// calc_amplification_limit(path_resp_bytes_rx) - path_resp_bytes_tx and skips padding to 1200 B
// when the remaining 3x budget is smaller.
fn try_emit_ep_unvalidated_path_resp_packet<B>(
    cslot:      QuicEpConnSlot&,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    guard out_pkt.len == 0 else { return false; }
    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), cslot.conn.dcid.len as u64);
    let aa_lim = quic_internal::calc_amplification_limit(cslot.path_resp_bytes_rx);
    var aa_rem = goose_core::sub_sat_u64(aa_lim, cslot.path_resp_bytes_tx);
    let match_probe = matches_ep_unvalidated_probing(
        cslot, cslot.path_resp_ip[..], cslot.path_resp_port,
    );
    if match_probe {
        let p_lim = quic_internal::calc_amplification_limit(
            cslot.conn.migration.probing_path.bytes_received,
        );
        aa_rem = min(aa_rem, goose_core::sub_sat_u64(p_lim, cslot.conn.migration.probing_path.bytes_sent));
    }
    let eff_budget = min(budget, aa_rem);
    guard eff_budget >= goose_core::add_sat_u64(hdr_overhead, 10) else {
        cslot.has_path_resp = false;
        cslot.path_resp_ip.clear();
        cslot.path_resp_port = 0;
        return false;
    }

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard encode_path_response_frame(cslot.pending_path_resp, plain) else {
        return false;
    }
    // RFC 9000 Section 8.2.2: Path Validation - MUST NOT expand PATH_RESPONSE datagram beyond anti-amplification limit.
    if eff_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN {
        let cur_wire = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
        if rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN > cur_wire {
            let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, cur_wire));
        }
    }
    var hdr = QuicHeader { header_type: QuicHeaderType.OneRtt, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) else { return false; }
    let pkt_start = out_pkt.len;
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, PnSpaceId.ApplicationData, hdr, plain, true, now_us, out_pkt,
    ) else {
        return false;
    }
    let tx_bytes = goose_core::sub_sat_i64(out_pkt.len, pkt_start) as u64;
    cslot.path_resp_bytes_tx = goose_core::add_sat_u64(cslot.path_resp_bytes_tx, tx_bytes);
    if match_probe {
        cslot.conn.migration.probing_path.bytes_sent = goose_core::add_sat_u64(
            cslot.conn.migration.probing_path.bytes_sent, tx_bytes,
        );
    }
    cslot.has_path_resp = false;
    out_ack_el = true;
    advance_ep_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    return true;
}

struct QuicEpMpTxFlags {
    max_path_id_tx_pending:   bool  = false,
    paths_blocked_tx_pending: bool  = false,
    slot_masks:               u8[6] = [0; 6],
}

inline fn save_ep_mp_tx_flags(mp: const QuicMultipathState&) -> QuicEpMpTxFlags {
    var snap = QuicEpMpTxFlags {
        max_path_id_tx_pending:   mp.max_path_id_tx_pending,
        paths_blocked_tx_pending: mp.paths_blocked_tx_pending,
        ..
    };
    for i in mp.paths.len {
        guard i < snap.slot_masks.len else { break; }
        let p .= mp.paths[i];
        var m = 0 as u8;
        if p.local_cid_tx_pending { m |= 1; }
        if p.retire_cid_tx_pending { m |= 2; }
        if p.abandon_tx_pending { m |= 4; }
        if p.status_tx_pending { m |= 8; }
        if p.cids_blocked_tx_pending { m |= 16; }
        snap.slot_masks[i] = m;
    }
    return snap;
}

inline fn restore_ep_mp_tx_flags(mp: QuicMultipathState&, snap: const QuicEpMpTxFlags&) {
    mp.max_path_id_tx_pending = snap.max_path_id_tx_pending;
    mp.paths_blocked_tx_pending = snap.paths_blocked_tx_pending;
    for i in mp.paths.len {
        guard i < snap.slot_masks.len else { break; }
        let m = snap.slot_masks[i];
        let p .= mp.paths[i];
        p.local_cid_tx_pending = (m & 1) != 0;
        p.retire_cid_tx_pending = (m & 2) != 0;
        p.abandon_tx_pending = (m & 4) != 0;
        p.status_tx_pending = (m & 8) != 0;
        p.cids_blocked_tx_pending = (m & 16) != 0;
    }
}

// Invariant(quic-tx-rollback): Snapshots 24 connection, probe, DPLPMTUD, and multipath flags
// plus chunk/flow/stream tables before assembling a 1-RTT packet, restoring all of them via
// defer if !committed when encoding or sealing fails.
fn try_emit_ep_app_packet<B>(
    cslot:        QuicEpConnSlot&,
    c_idx:        i64,
    budget:       u64,
    now_us:       u64,
    out_pkt:      B&,
    out_ack_el:   bool&,
    probe_budget: u64 = 0,
) -> bool {
    out_ack_el = false;
    guard cslot.conn.tx_app_space.keys_installed && cslot.conn.state == QuicConnState.Established else {
        return false;
    }
    let path_resp_unvalidated = cslot.has_path_resp && is_ep_path_resp_unvalidated(cslot);
    if path_resp_unvalidated {
        if try_emit_ep_unvalidated_path_resp_packet(cslot, budget, now_us, out_pkt, out_ack_el) {
            return true;
        }
    }
    guard !(cslot.conn.mp.negotiated && mp_is_path_abandoned(cslot.conn.mp, 0)) else {
        return false;
    }
    let ok_pace = check_ep_app_pacer(cslot, now_us);
    let has_exempt = ((cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_APP) != 0
            && cslot.conn.app_space.recv_ranges.len > 0)
        || ep_hs_is_done_queued(cslot.hs_phase)
        || (cslot.has_path_resp && !path_resp_unvalidated);
    guard ok_pace || has_exempt else { return false; }
    if ok_pace && cslot.path_probe_state == QuicEpPathProbeState.ChallengeProbing {
        if try_emit_ep_probe_packet(cslot, budget, now_us, out_pkt, out_ack_el) {
            return true;
        }
    }

    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), cslot.conn.dcid.len as u64);
    guard budget > goose_core::add_sat_u64(hdr_overhead, 4) else { return false; }
    let max_plain = goose_core::sub_sat_u64(budget, hdr_overhead);

    let saved_ack_mask = cslot.ack_pending_mask;
    let saved_hs_phase = cslot.hs_phase;
    let saved_cid = cslot.new_cid_queued;
    let saved_nt = copy(cslot.pending_new_tokens);
    let saved_resp = cslot.has_path_resp;
    let saved_probe_state = cslot.path_probe_state;
    let saved_flow_mask = cslot.flow_tx_mask;
    let saved_ping = cslot.ping_probe_pending;
    let saved_dpl_state = cslot.dplpmtud_state;
    let saved_dpl_pn = cslot.dplpmtud_probe_pn;
    let saved_dpl_sz = cslot.dplpmtud_probe_size;
    let saved_rr = cslot.stream_tx_rr;
    let saved_retire = copy(cslot.conn.pending_retire_cids);
    let saved_nat = copy(cslot.pending_nat_tx);
    let saved_dgram = copy(cslot.pending_dgram_tx);
    let saved_chunks = cslot.sent_chunks;
    let saved_fc = cslot.conn.flow_ctrl;
    let saved_streams = cslot.conn.stream_table;
    let saved_mp_flags = save_ep_mp_tx_flags(cslot.conn.mp);
    var committed = false;
    defer if !committed {
        quic_internal::ep_rollback_app_tx_pn_chunks(cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn);
        cslot.ack_pending_mask = saved_ack_mask;
        cslot.hs_phase = saved_hs_phase;
        cslot.new_cid_queued = saved_cid;
        cslot.pending_new_tokens = saved_nt;
        cslot.has_path_resp = saved_resp;
        cslot.path_probe_state = saved_probe_state;
        cslot.flow_tx_mask = saved_flow_mask;
        cslot.ping_probe_pending = saved_ping;
        cslot.dplpmtud_state = saved_dpl_state;
        cslot.dplpmtud_probe_pn = saved_dpl_pn;
        cslot.dplpmtud_probe_size = saved_dpl_sz;
        cslot.stream_tx_rr = saved_rr;
        cslot.conn.pending_retire_cids = saved_retire;
        cslot.pending_nat_tx = saved_nat;
        cslot.pending_dgram_tx = saved_dgram;
        cslot.sent_chunks = saved_chunks;
        cslot.conn.flow_ctrl = saved_fc;
        cslot.conn.stream_table = saved_streams;
        restore_ep_mp_tx_flags(cslot.conn.mp, saved_mp_flags);
    };

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    var has_path_probe = false;
    encode_ep_app_control_frames(cslot, pn, now_us, plain, max_plain, out_ack_el, has_path_probe, ok_pace);
    if ok_pace {
        quic_internal::ep_encode_app_stream_resets(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        quic_internal::ep_encode_app_stream_stop_sendings(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        quic_internal::ep_encode_app_stream_window_updates(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        let sent_retx = encode_ep_app_retransmit_chunks(cslot, c_idx, pn, plain, max_plain, out_ack_el, 0);
        encode_ep_app_tail_frames(cslot, c_idx, pn, sent_retx, plain, max_plain, out_ack_el, has_path_probe);
        try_pad_ep_probe_packet(
            cslot, pn, hdr_overhead, budget, has_path_probe, plain, out_ack_el, probe_budget,
        );
    } else if has_path_probe {
        try_pad_ep_probe_packet(cslot, pn, hdr_overhead, budget, true, plain, out_ack_el, probe_budget);
    }
    let probe_max_plain = if probe_budget > hdr_overhead {
        goose_core::sub_sat_u64(probe_budget, hdr_overhead)
    } else {
        max_plain
    };
    let allowed_plain = if ep_dpl_has_in_flight(cslot.dplpmtud_state) && pn == cslot.dplpmtud_probe_pn {
        max(max_plain, probe_max_plain)
    } else {
        max_plain
    };
    guard plain.len > 0 && (plain.len as u64) <= allowed_plain else { return false; }

    var hdr = QuicHeader { header_type: QuicHeaderType.OneRtt, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) else { return false; }
    let pkt_start = out_pkt.len;
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, PnSpaceId.ApplicationData, hdr, plain, out_ack_el, now_us, out_pkt,
    ) else {
        return false;
    }
    if ok_pace && out_ack_el {
        let tx_bytes = goose_core::sub_sat_i64(out_pkt.len, pkt_start) as u64;
        let _, _ = cslot.conn.pacer.can_send(now_us, tx_bytes);
    }
    advance_ep_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    committed = true;
    return true;
}

fn populate_ep_mp_validated_frames(
    cslot:          QuicEpConnSlot&,
    c_idx:          i64,
    p_idx:          i64,
    pn:             u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    out_ack_el:     bool&,
    has_path_probe: bool&,
) {
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard slot.validated else { return; }
    encode_ep_mp_ctrl_frames(cslot, pn, plain, max_plain, out_ack_el, slot.path_id);
    if !slot.local_abandoned && !mp_is_slot_effectively_backup(slot) {
        if mp_is_path_abandoned(cslot.conn.mp, 0) {
            encode_ep_app_window_frames(cslot, pn, plain, max_plain, out_ack_el, slot.path_id);
        }
        quic_internal::ep_encode_app_stream_resets(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
            pn, plain, max_plain, out_ack_el, slot.path_id,
        );
        quic_internal::ep_encode_app_stream_stop_sendings(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
            pn, plain, max_plain, out_ack_el, slot.path_id,
        );
        quic_internal::ep_encode_app_stream_window_updates(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id,
            pn, plain, max_plain, out_ack_el, slot.path_id,
        );
        let sent_retx = encode_ep_app_retransmit_chunks(
            cslot, c_idx, pn, plain, max_plain, out_ack_el, slot.path_id,
        );
        if !sent_retx && slot.bytes_in_flight < slot.cwnd_bytes
            && slot.tx_sent_packets.len < 28 && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 4) {
            cslot.stream_tx_rr = quic_internal::ep_encode_app_unsent_stream_data(
                cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
                c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el, slot.path_id, cslot.stream_tx_rr,
            );
        }
    }
    if slot.bytes_in_flight < slot.cwnd_bytes && slot.tx_sent_packets.len < 28 {
        encode_ep_pending_dgrams(cslot, slot.path_id, pn, plain, max_plain, out_ack_el, !has_path_probe);
    }
}

inline fn encode_ep_mp_path_probe_and_ack(
    slot:           QuicMpPathSlot&,
    now_us:         u64,
    ack_delay_exp:  u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    out_ack_el:     bool&,
    has_path_probe: bool&,
) {
    if slot.needs_ack && slot.rx_recv_ranges.len > 0 {
        let mark = plain.len;
        let delay = quic_internal::calc_encoded_ack_delay(slot.largest_recv_time_us, now_us, ack_delay_exp);
        let ack, ok_a = build_ack_frame(slot.rx_recv_ranges, delay);
        if ok_a && encode_path_ack_frame(slot.path_id, ack, plain) && (plain.len as u64) <= max_plain {
            slot.needs_ack = false;
        } else {
            plain.resize(mark);
        }
    }
    if slot.has_resp && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_response_frame(slot.resp_data, plain) {
            slot.has_resp = false;
            out_ack_el = true;
            has_path_probe = true;
        }
    }
    if slot.challenge_tx_pending && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_challenge_frame(slot.challenge_data, plain) {
            slot.challenge_tx_pending = false;
            out_ack_el = true;
            has_path_probe = true;
        }
    }
}

inline fn calc_ep_mp_path_tx_budget(slot: const QuicMpPathSlot&, budget: u64, hdr_overhead: u64) -> u64 {
    if slot.validated { return budget; }
    let is_init_probe = slot.bytes_rx == 0 && slot.bytes_tx == 0
        && slot.challenge_tx_pending && !slot.has_resp && !slot.needs_ack;
    if is_init_probe {
        return min(budget, goose_core::add_sat_u64(hdr_overhead, 24));
    }
    let path_lim = quic_internal::calc_amplification_limit(slot.bytes_rx);
    let path_rem = goose_core::sub_sat_u64(path_lim, slot.bytes_tx);
    return min(budget, path_rem);
}

fn try_emit_ep_single_mp_path_pkt<B>(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    p_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    guard out_pkt.len == 0 else { return false; }
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard slot.active && slot.path_id > 0 && !slot.local_abandoned && slot.has_peer_dcid
        && slot.peer_ip.len > 0 && slot.peer_port > 0 else {
        return false;
    }
    let pn = slot.next_tx_pn;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn, slot.path_id);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), slot.peer_dcid.len as u64);
    let eff_budget = calc_ep_mp_path_tx_budget(slot, budget, hdr_overhead);
    guard eff_budget > goose_core::add_sat_u64(hdr_overhead, 4) else { return false; }
    let max_plain = goose_core::sub_sat_u64(eff_budget, hdr_overhead);
    let saved_needs_ack = slot.needs_ack;
    let saved_has_resp = slot.has_resp;
    let saved_chall = slot.challenge_tx_pending;
    let saved_flow_mask = cslot.flow_tx_mask;
    let saved_dgram = copy(cslot.pending_dgram_tx);
    let saved_chunks = cslot.sent_chunks;
    let saved_fc = cslot.conn.flow_ctrl;
    let saved_streams = cslot.conn.stream_table;
    let saved_rr = cslot.stream_tx_rr;
    let saved_mp_flags = save_ep_mp_tx_flags(cslot.conn.mp);
    var committed = false;
    defer if !committed {
        quic_internal::ep_rollback_app_tx_pn_chunks(
            cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn, slot.path_id,
        );
        slot.needs_ack = saved_needs_ack;
        slot.has_resp = saved_has_resp;
        slot.challenge_tx_pending = saved_chall;
        cslot.flow_tx_mask = saved_flow_mask;
        cslot.pending_dgram_tx = saved_dgram;
        cslot.sent_chunks = saved_chunks;
        cslot.conn.flow_ctrl = saved_fc;
        cslot.conn.stream_table = saved_streams;
        cslot.stream_tx_rr = saved_rr;
        restore_ep_mp_tx_flags(cslot.conn.mp, saved_mp_flags);
    };

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    var has_path_probe = false;
    encode_ep_mp_path_probe_and_ack(
        slot, now_us, cslot.conn.local_ack_delay_exponent, plain, max_plain, out_ack_el, has_path_probe,
    );
    populate_ep_mp_validated_frames(cslot, c_idx, p_idx, pn, plain, max_plain, out_ack_el, has_path_probe);
    if has_path_probe && (slot.validated || eff_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN) {
        let cur_wire = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
        let target = min(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, eff_budget);
        if target > cur_wire {
            let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(target, cur_wire));
        }
    }
    guard plain.len > 0 && (plain.len as u64) <= max_plain else { return false; }

    var hdr = QuicHeader { header_type: QuicHeaderType.OneRtt, packet_number: pn, .. };
    guard hdr.dcid.try_set(slot.peer_dcid[..]) else { return false; }
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, PnSpaceId.ApplicationData, hdr, plain, out_ack_el, now_us, out_pkt, slot.path_id,
    ) else {
        return false;
    }
    slot.next_tx_pn = goose_core::add_sat_u64(pn, 1);
    if saved_has_resp && !slot.has_resp {
        core::secure_zeroize_slice(slot.resp_data[..]);
    }
    cslot.tx_override_path_id = slot.path_id;
    cslot.has_tx_override_path = true;
    committed = true;
    return true;
}

fn try_emit_ep_mp_path_packet<B>(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    out_ack_el = false;
    guard cslot.conn.mp.negotiated
        && cslot.conn.tx_app_space.keys_installed
        && cslot.conn.state == QuicConnState.Established
        && cslot.conn.mp.paths.len > 0 else {
        return false;
    }
    let total = cslot.conn.mp.paths.len;
    var p_idx = if cslot.conn.mp.tx_path_rr >= 0 && cslot.conn.mp.tx_path_rr < total {
        cslot.conn.mp.tx_path_rr
    } else {
        0
    };
    for _ in total {
        let next_idx = if p_idx + 1 >= total { 0 } else { p_idx + 1 };
        if try_emit_ep_single_mp_path_pkt(cslot, c_idx, p_idx, budget, now_us, out_pkt, out_ack_el) {
            cslot.conn.mp.tx_path_rr = next_idx;
            return true;
        }
        p_idx = next_idx;
    }
    return false;
}
fn calc_ep_initial_pad_target(cslot: const QuicEpConnSlot&, rem_budget: u64) -> u64 {
    let has_hs_ack = (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_HS) != 0
        && cslot.conn.handshake_space.recv_ranges.len > 0;
    let has_hs_to_coalesce = cslot.conn.tx_handshake_space.keys_installed && (
        has_hs_ack || cslot.tx_hs_crypto_sent < (cslot.tx_hs_crypto.len as u64)
        || quic_internal::ep_find_pending_retx_chunk(cslot.sent_chunks, PnSpaceId.Handshake) >= 0
        || (cslot.ping_probe_pending && cslot.ping_probe_space == PnSpaceId.Handshake)
    );
    if !has_hs_to_coalesce && rem_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN {
        return rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN;
    }
    return 0;
}

fn emit_ep_closing_datagram<B>(cslot: QuicEpConnSlot&, now_ns: u64, now_us: u64, out_pkt: B&) -> bool {
    guard ep_close_pending_tx(cslot.close_state) else { return false; }
    guard cslot.conn.validated_address || can_send(cslot.conn, 128) else {
        ep_close_set_pending_tx(cslot.close_state, false);
        if cslot.drain_deadline_ns == 0 && now_ns > 0 {
            cslot.drain_deadline_ns = goose_core::add_sat_u64(
                now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
            );
        }
        return false;
    }
    return try_emit_ep_close_packet(cslot, now_ns, now_us, out_pkt);
}

fn emit_ep_app_or_mp_packet<B>(
    cslot:        QuicEpConnSlot&,
    c_idx:        i64,
    rem_budget:   u64,
    now_us:       u64,
    out_pkt:      B&,
    app_ack_el:   bool&,
    probe_budget: u64 = 0,
) -> bool {
    if !cslot.conn.mp.negotiated {
        return try_emit_ep_app_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el, probe_budget);
    }
    if cslot.conn.mp.tx_path_rr > 0 {
        if try_emit_ep_mp_path_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el) {
            return true;
        }
        cslot.conn.mp.tx_path_rr = 0;
        return try_emit_ep_app_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el, probe_budget);
    }
    if try_emit_ep_app_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el, probe_budget) {
        cslot.conn.mp.tx_path_rr = 1;
        return true;
    }
    return try_emit_ep_mp_path_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el);
}

fn seal_ep_zero_rtt_bytes<B>(
    cslot:       QuicEpConnSlot&,
    pn:          u64,
    pn_len:      u8,
    plain_slice: const u8[:],
    now_us:      u64,
    out_pkt:     B&,
) -> bool {
    var hdr = QuicHeader {
        header_type:   QuicHeaderType.ZeroRtt,
        version:       cslot.conn.version,
        packet_number: pn,
        ..
    };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) && hdr.scid.try_set(cslot.conn.scid[..]) else {
        return false;
    }
    var z_space = PnSpaceState {
        cipher_suite:      cslot.tx_zero_rtt_keys.cipher_suite,
        keys_installed:    true,
        use_system_crypto: cslot.conn.use_system_crypto,
        ..
    };
    defer clear_space_keys(z_space);
    guard z_space.hp_key.try_set(cslot.tx_zero_rtt_keys.hp_key[..])
        && z_space.aead_key.try_set(cslot.tx_zero_rtt_keys.aead_key[..])
        && z_space.aead_iv.try_set(cslot.tx_zero_rtt_keys.aead_iv[..]) else {
        return false;
    }
    let before_len = out_pkt.len;
    guard seal_packet(z_space, hdr, pn_len, plain_slice, out_pkt) else {
        out_pkt.resize(before_len);
        return false;
    }
    let pkt_sz = goose_core::sub_sat_u64(out_pkt.len as u64, before_len as u64);
    record_sent(cslot.conn, PnSpaceId.ApplicationData, pn, pkt_sz, true, now_us);
    return true;
}

fn emit_ep_zero_rtt_packet<B>(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    guard cslot.conn.role == QuicRole.Client
        && cslot.tx_zero_rtt_keys.keys_installed
        && !cslot.conn.tx_app_space.keys_installed
        && !cslot.conn.zero_rtt_rejected else {
        return false;
    }
    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let cid_len = goose_core::add_sat_u64(cslot.conn.dcid.len as u64, cslot.conn.scid.len as u64);
    let hdr_overhead = goose_core::add_sat_u64(25 + (pn_len as u64), cid_len);
    guard budget > goose_core::add_sat_u64(hdr_overhead, 4) else { return false; }
    let max_plain = goose_core::sub_sat_u64(budget, hdr_overhead);

    let saved_rr = cslot.stream_tx_rr;
    let saved_chunks = cslot.sent_chunks;
    let saved_fc = cslot.conn.flow_ctrl;
    let saved_streams = cslot.conn.stream_table;
    var committed = false;
    defer if !committed {
        quic_internal::ep_rollback_app_tx_pn_chunks(cslot.sent_chunks, g_quic_ep_streams, c_idx, cslot.conn_id, pn);
        cslot.stream_tx_rr = saved_rr;
        cslot.sent_chunks = saved_chunks;
        cslot.conn.flow_ctrl = saved_fc;
        cslot.conn.stream_table = saved_streams;
    };

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    cslot.stream_tx_rr = quic_internal::ep_encode_app_unsent_stream_data(
        cslot.conn, cslot.sent_chunks, g_quic_ep_streams, g_quic_ep_slabs,
        c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el, 0, cslot.stream_tx_rr,
    );
    guard plain.len > 0 && (plain.len as u64) <= max_plain else { return false; }
    while plain.len + pn_len < 4 {
        guard plain.try_push(0) else { return false; }
    }
    guard seal_ep_zero_rtt_bytes(cslot, pn, pn_len, plain[..], now_us, out_pkt) else { return false; }
    cslot.next_tx_pn_app = goose_core::add_sat_u64(pn, 1);
    out_ack_el = true;
    committed = true;
    return true;
}

fn try_build_ep_conn_datagram<B>(c_idx: i64, now_ns: u64, out_pkt: B&) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    guard cslot.conn.state != QuicConnState.Draining && cslot.conn.state != QuicConnState.Closed else {
        return false;
    }
    if cslot.conn.state == QuicConnState.Closing {
        return emit_ep_closing_datagram(cslot, now_ns, now_us, out_pkt);
    }
    guard !ep_creds_pending(cslot.creds_state) else { return false; }

    let out_cap = out_pkt.cap as u64;
    let _, _, has_init_tx = has_ep_crypto_space_tx_work(cslot, true);
    let dgram_cap = min(
        min(
            max(quic_internal::QUIC_EP_MAX_DGRAM_OUT, cslot.conn.dplpmtud.current_pmtu),
            cslot.peer_max_udp_payload,
        ),
        out_cap,
    );
    let probe_cap = min(
        max(dgram_cap, cslot.conn.dplpmtud.probed_size),
        min(cslot.peer_max_udp_payload, out_cap),
    );
    var rem_budget = quic_internal::ep_calc_remaining_aa_budget(cslot.conn, dgram_cap);
    guard rem_budget > 32 else { return false; }
    guard !has_init_tx || (out_cap >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN
        && dgram_cap >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN
        && rem_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN) else {
        return false;
    }

    var init_ack_el = false;
    let init_pad = calc_ep_initial_pad_target(cslot, rem_budget);
    let init_budget = if has_init_tx && init_pad == 0 && rem_budget > 128 {
        rem_budget - 128
    } else {
        rem_budget
    };
    let sent_init = emit_ep_crypto_space_packet(cslot, true, init_budget, now_us, out_pkt, init_pad, init_ack_el);
    rem_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(dgram_cap, out_pkt.len as u64),
    );

    var zero_ack_el = false;
    let sent_zero = emit_ep_zero_rtt_packet(cslot, c_idx, rem_budget, now_us, out_pkt, zero_ack_el);
    rem_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(dgram_cap, out_pkt.len as u64),
    );

    var hs_ack_el = false;
    let need_init_pad = sent_init && (init_ack_el || cslot.conn.role == QuicRole.Client);
    let min_pad = if need_init_pad {
        goose_core::sub_sat_u64(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, out_pkt.len as u64)
    } else {
        0
    };
    let sent_hs = emit_ep_crypto_space_packet(cslot, false, rem_budget, now_us, out_pkt, min_pad, hs_ack_el);
    if sent_hs && cslot.conn.role == QuicRole.Client {
        // RFC 9001 Section 4.9.1: Client MUST discard Initial keys when it first sends a Handshake packet.
        discard_ep_initial_keys(cslot);
    }

    if (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_APP) == 0 && cslot.app_ack_el_rx_since_ack > 0
        && cslot.app_ack_deadline_ns > 0 && now_ns >= cslot.app_ack_deadline_ns {
        cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_APP;
        cslot.app_ack_deadline_ns = 0;
    }
    rem_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(dgram_cap, out_pkt.len as u64),
    );
    let probe_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(probe_cap, out_pkt.len as u64),
    );
    var app_ack_el = false;
    let sent_app = emit_ep_app_or_mp_packet(
        cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el, probe_budget,
    );
    if cslot.path_probe_state == QuicEpPathProbeState.OverrideProbing
        && cslot.probe_deadline_ns == 0 && now_ns > 0 {
        let pto_ns = goose_core::mul_sat_u64(compute_pto_duration(cslot.conn.rtt, 0, true), 1000);
        cslot.probe_deadline_ns = goose_core::add_sat_u64(now_ns, max(pto_ns, 50000000));
    }
    discard_ep_handshake_keys_if_confirmed(cslot);

    let any_ack_el = init_ack_el || zero_ack_el || hs_ack_el || app_ack_el;
    if any_ack_el && !cslot.ack_eliciting_sent_since_rx {
        cslot.last_activity_ns = now_ns;
        cslot.ack_eliciting_sent_since_rx = true;
    }
    return sent_init || sent_zero || sent_hs || sent_app;
}

inline fn process_ep_closing_timeout(cslot: QuicEpConnSlot&, c_idx: i64, now_ns: u64) {
    if cslot.drain_deadline_ns == 0 && now_ns > 0 {
        cslot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
        return;
    }
    if cslot.drain_deadline_ns > 0 && now_ns >= cslot.drain_deadline_ns {
        zeroize_and_free_ep_conn_slot(c_idx);
    }
}

inline fn step_ep_mp_slot_timeout(cslot: QuicEpConnSlot&, p_idx: i64, now_ns: u64, now_us: u64) {
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard slot.active else { return; }
    if slot.lifecycle != QuicMpPathLifecycle.Draining {
        guard slot.path_id > 0 && !slot.local_abandoned && slot.tx_has_acked else { return; }
        if mp_detect_lost_path_packets(slot, now_us) {
            quic_internal::ep_mark_lost_chunks_in_space(
                cslot.conn, cslot.sent_chunks, PnSpaceId.ApplicationData, slot.path_id,
            );
        }
        return;
    }
    if slot.drain_deadline_ns == 0 && now_ns > 0 {
        slot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
        return;
    }
    guard slot.drain_deadline_ns > 0 && now_ns >= slot.drain_deadline_ns else { return; }
    // Defense(quic-cid-map-retire-leak): Unindex and clear path > 0 local_cid on drain expiry
    // so mp_ensure_path_slot cannot overwrite the inactive slot and leak its CID entry.
    ep_retire_mp_path_cid(cslot, slot.path_id, slot.local_cid);
    core::secure_zeroize_16(slot.local_reset_token);
    core::secure_zeroize_16(slot.peer_reset_token);
    core::secure_zeroize_slice(slot.challenge_data[..]);
    core::secure_zeroize_slice(slot.resp_data[..]);
    slot.active = false;
    slot.lifecycle = QuicMpPathLifecycle.Abandoned;
}

fn process_ep_mp_timeouts(eslot: QuicEpEndpointSlot&, cslot: QuicEpConnSlot&, now_ns: u64, now_us: u64) {
    guard cslot.conn.mp.negotiated else { return; }
    for i in cslot.conn.mp.paths.len {
        step_ep_mp_slot_timeout(cslot, i, now_ns, now_us);
    }
    guard mp_count_open_paths(cslot.conn.mp) == 0 else { return; }
    if cslot.conn.mp.no_path_grace_deadline_ns == 0 && now_ns > 0 {
        cslot.conn.mp.no_path_grace_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    } else if cslot.conn.mp.no_path_grace_deadline_ns > 0
        && now_ns >= cslot.conn.mp.no_path_grace_deadline_ns {
        close_ep_conn_with_error(eslot, cslot, rfc::QUIC_ERR_NO_ERROR, "all paths abandoned", true, now_ns);
    }
}

fn retry_ep_creds_and_hs_events(eslot: QuicEpEndpointSlot&, cslot: QuicEpConnSlot&) {
    if cslot.creds_state == QuicEpCredsState.Needed {
        let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
        if enqueue_ep_event(
            eslot, QuicEndpointEventKind.NeedCredentials, cslot.conn_id, 0, sni[..],
            false, 0, false, tls::Alert.InternalError,
        ) {
            cslot.creds_state = QuicEpCredsState.Emitted;
        }
    }
    if cslot.conn.state == QuicConnState.Established && !ep_hs_is_complete_emitted(cslot.hs_phase) {
        let is_client = cslot.conn.role == QuicRole.Client;
        var sni: u8[..255] = [];
        if !is_client {
            sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
        }
        if enqueue_ep_event(
            eslot, QuicEndpointEventKind.HandshakeComplete, cslot.conn_id, 0, sni[..],
            is_client, 0, false, tls::Alert.InternalError,
        ) {
            ep_hs_mark_complete_emitted(cslot.hs_phase);
        }
    }
}

fn retry_ep_deferred_events(eslot: QuicEpEndpointSlot&, cslot: QuicEpConnSlot&, c_idx: i64) {
    retry_ep_creds_and_hs_events(eslot, cslot);
    for i in cslot.conn.stream_table.streams.len {
        guard i < cslot.conn.stream_table.streams.len else { break; }
        let qstream .= cslot.conn.stream_table.streams[i];
        let sid = qstream.stream_id;
        let s_slot = quic_internal::ep_stream_find_or_alloc(
            g_quic_ep_streams, c_idx, cslot.conn_id, sid, false,
        );
        guard s_slot >= 0 && s_slot < g_quic_ep_streams.slots.len else { continue; }
        let rx .= g_quic_ep_streams.slots[s_slot].rx;
        guard !quic_internal::ep_is_rx_stream_aborted(qstream, rx) else { continue; }
        if quic_internal::ep_poll_rx_readable_signal(rx) {
            let queued = enqueue_ep_event(
                eslot, QuicEndpointEventKind.StreamReadable, cslot.conn_id, sid, "",
                cslot.conn.role == QuicRole.Client, 0, false, tls::Alert.InternalError,
            );
            if !queued {
                rx.rx_readable_queued = false;
                return;
            }
        }
    }
}

fn run_ep_loss_detection_step(cslot: QuicEpConnSlot&, space_id: PnSpaceId, now_us: u64) {
    var has_dpl = ep_dpl_has_in_flight(cslot.dplpmtud_state);
    quic_internal::ep_run_loss_detection(
        cslot.conn, cslot.sent_chunks, space_id, now_us, has_dpl, cslot.dplpmtud_probe_pn,
    );
    if !has_dpl {
        ep_dpl_clear_in_flight(cslot.dplpmtud_state);
    }
}

fn maybe_retry_ep_path_probe(cslot: QuicEpConnSlot&, is_srv: bool, now_ns: u64) {
    guard cslot.probe_deadline_ns > 0 && now_ns >= cslot.probe_deadline_ns else { return; }
    let p_lim = quic_internal::calc_amplification_limit(
        cslot.conn.migration.probing_path.bytes_received,
    );
    let aa_ok = !is_srv || cslot.conn.migration.probing_path.bytes_sent < p_lim;
    if aa_ok && retry_probe(cslot.conn.migration) {
        cslot.path_probe_state = QuicEpPathProbeState.ChallengeProbing;
        let pto_ns = goose_core::mul_sat_u64(compute_pto_duration(cslot.conn.rtt, 0, true), 1000);
        let mult = min(cslot.conn.migration.probing_path.retry_count, 3);
        cslot.probe_deadline_ns = goose_core::add_sat_u64(now_ns, max(pto_ns, 50000000) << mult);
        return;
    }
    cslot.probe_deadline_ns = 0;
}

fn process_ep_conn_timeout(eslot: QuicEpEndpointSlot&, c_idx: i64, now_ns: u64) {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    if cslot.conn.state == QuicConnState.Closing ||
        cslot.conn.state == QuicConnState.Draining ||
        cslot.conn.state == QuicConnState.Closed {
        process_ep_closing_timeout(cslot, c_idx, now_ns);
        return;
    }
    let idle_dl = quic_internal::ep_calc_idle_deadline_ns(
        cslot.conn, cslot.idle_timeout_ms, cslot.last_activity_ns,
    );
    if idle_dl > 0 && now_ns >= idle_dl {
        if !ep_close_event_emitted(cslot.close_state) && enqueue_ep_event(
            eslot, QuicEndpointEventKind.ConnectionClosed, cslot.conn_id, 0, "",
            cslot.conn.role == QuicRole.Client, 0, false, tls::Alert.InternalError,
        ) {
            ep_close_mark_event_emitted(cslot.close_state);
        }
        zeroize_and_free_ep_conn_slot(c_idx);
        return;
    }
    retry_ep_deferred_events(eslot, cslot, c_idx);
    let is_srv = cslot.conn.role == QuicRole.Server;
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    discard_expired_prev_keys(cslot.conn, now_us);
    on_search_timer(cslot.conn.dplpmtud, now_us / 1000);
    maybe_retry_ep_path_probe(cslot, is_srv, now_ns);
    if (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_APP) == 0 && cslot.app_ack_el_rx_since_ack > 0
        && cslot.app_ack_deadline_ns > 0 && now_ns >= cslot.app_ack_deadline_ns {
        cslot.ack_pending_mask |= QUIC_EP_ACK_PENDING_APP;
        cslot.app_ack_deadline_ns = 0;
    }
    process_ep_mp_timeouts(eslot, cslot, now_ns, now_us);
    guard cslot.active && !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { return; }
    let dec = quic_internal::ep_eval_role_pto(cslot.conn, cslot.sent_chunks, is_srv, cslot.pto_count, now_us);
    if dec.mode == PtoTimerMode.LossTime && dec.target_time_us > 0 && now_us >= dec.target_time_us {
        run_ep_loss_detection_step(cslot, dec.space_id, now_us);
        return;
    }
    if (dec.mode == PtoTimerMode.StandardPto || dec.mode == PtoTimerMode.AntiDeadlock)
        && dec.target_time_us > 0 && now_us >= dec.target_time_us {
        cslot.pto_count = min(goose_core::add_sat_u32(cslot.pto_count, 1), 16);
        quic_internal::ep_schedule_pto_probe(
            cslot.conn, cslot.sent_chunks, is_srv, dec.space_id,
            cslot.ping_probe_pending, cslot.ping_probe_space,
        );
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// QUIC endpoint CID demultiplexing, connection slot initialization, and TLS CRYPTO pumping.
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
import .endpoint_rx;
import .endpoint_tx;
import .endpoint_api;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Single-Namespace CID Demultiplexing & Connection Slot Init ----------

// QuicEpCidLookup controls which connection IDs ep_cid_matches_conn accepts during
// connection demultiplexing in find_ep_conn_by_dcid.
enum QuicEpCidLookup {
    // Initial long-header lookup: matches active scid, alt_scids, and server original_dcid.
    Initial,
    // Non-Initial long-header lookup (Handshake/0-RTT): matches scid and alt_scids only.
    LongOther,
    // Short-header (1-RTT) lookup: matches scid, alt_scids, and multipath path_id > 0 local_cid.
    Short,
    // Unfiltered lookup: matches scid, alt_scids, multipath local_cid, and server original_dcid.
    Any,
}

inline fn ep_alt_or_mp_cid_matches(cslot: const QuicEpConnSlot&, cid: const u8[:], lookup: QuicEpCidLookup) -> bool {
    for i in cslot.conn.alt_scids.len {
        let alt .= cslot.conn.alt_scids[i];
        if alt.len > 0 && core::ct_eq_bytes(cid, alt[..]) {
            return true;
        }
    }
    let allow_mp = lookup == QuicEpCidLookup.Short || lookup == QuicEpCidLookup.Any;
    guard cslot.conn.mp.negotiated && allow_mp && cid.len > 0 else { return false; }
    for i in cslot.conn.mp.paths.len {
        let p .= cslot.conn.mp.paths[i];
        if p.active && p.path_id > 0 && !p.local_cid_retired && p.local_cid.len > 0
            && core::ct_eq_bytes(cid, p.local_cid[..]) {
            return true;
        }
    }
    return false;
}

fn ep_cid_matches_conn(cslot: const QuicEpConnSlot&, cid: const u8[:], lookup: QuicEpCidLookup) -> bool {
    if !cslot.scid_retired && cid.len > 0 && core::ct_eq_bytes(cid, cslot.conn.scid[..]) {
        return true;
    }
    if cid.len == 0 && cslot.conn.scid.len == 0 {
        return true;
    }
    if ep_alt_or_mp_cid_matches(cslot, cid, lookup) {
        return true;
    }
    let allow_orig = lookup == QuicEpCidLookup.Initial || lookup == QuicEpCidLookup.Any;
    if allow_orig && cslot.conn.role == QuicRole.Server && cslot.conn.original_dcid.len > 0 {
        return core::ct_eq_bytes(cid, cslot.conn.original_dcid[..]);
    }
    return false;
}

fn find_ep_conn_by_dcid(ep_idx: i64, ep_gen: u64, cid: const u8[:], lookup: QuicEpCidLookup) -> i64 {
    let c_idx = quic_internal::ep_cid_map_find(g_quic_ep_cid_map, ep_idx, ep_gen, cid);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return -1; }
    let slot .= g_quic_ep_conns[c_idx];
    let cslot .= slot.value;
    guard slot.molt.phase == core::MoltPhase.Live && cslot.active
        && cslot.ep_idx == ep_idx && cslot.ep_gen == ep_gen
        && ep_cid_matches_conn(cslot, cid, lookup) else {
        return -1;
    }
    return c_idx;
}

fn generate_ep_unique_cid(ep_idx: i64, ep_gen: u64, out_cid: u8[..20]&) -> bool {
    out_cid.clear();
    let use_sys = ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len &&
        g_quic_ep_endpoints[ep_idx].value.use_system_crypto;
    var buf: u8[8] = [0; 8];
    for _ in 16 {
        guard quic_internal::quic_random_bytes(buf[..], use_sys) else { return false; }
        if find_ep_conn_by_dcid(ep_idx, ep_gen, buf[..], QuicEpCidLookup.Any) < 0 {
            return out_cid.try_set(buf[..]);
        }
    }
    return false;
}

fn init_ep_skip_rng(now_ns: u64, use_system_crypto: bool = false) -> goose_core::WyRand {
    var seed_bytes: u8[8] = [0; 8];
    if !quic_internal::quic_random_bytes(seed_bytes[..], use_system_crypto) {
        seed_bytes[0] = 1;
    }
    return goose_core::new_wyrand(goose_core::read_le_u64(seed_bytes[..], 0) ^ (now_ns | 1));
}

fn alloc_ep_conn_slot() -> i64 {
    let h, ok = core::nest_arena_acquire(g_quic_ep_conns, g_quic_ep_conns_fs, 0, QuicEpConnSlot { .. });
    return if ok { h.slot_idx } else { -1 };
}

fn build_ep_local_tp(
    eslot:       const QuicEpEndpointSlot&,
    is_server:   bool,
    odcid:       const u8[:],
    iscid:       const u8[:],
    reset_token: const u8[16]&,
    out_tp:      u8[..2048]&,
    retry_scid:  const u8[:] = "",
) -> bool {
    out_tp.clear();
    let win = quic_internal::QUIC_EP_DEFAULT_WINDOW;
    var tp = QuicTransportParams {
        max_idle_timeout:                    eslot.idle_timeout_ms,
        stateless_reset_token:               reset_token,
        has_stateless_reset_token:           is_server,
        max_udp_payload_size:                1500,
        initial_max_data:                    win,
        initial_max_stream_data_bidi_local:  win,
        initial_max_stream_data_bidi_remote: win,
        initial_max_stream_data_uni:         win,
        initial_max_streams_bidi:            quic_internal::QUIC_EP_INIT_MAX_STREAMS_BIDI,
        initial_max_streams_uni:             quic_internal::QUIC_EP_INIT_MAX_STREAMS_UNI,
        active_connection_id_limit:          4,
        max_datagram_frame_size:             eslot.max_datagram_frame_size,
        has_address_discovery:               eslot.enable_address_discovery,
        address_discovery_mode:              eslot.address_discovery_mode,
        nat_traversal_concurrency:           eslot.nat_traversal_concurrency,
        has_initial_max_path_id:             eslot.enable_multipath,
        initial_max_path_id:                 eslot.initial_max_path_id,
        ..
    };
    if is_server {
        guard tp.original_destination_connection_id.try_set(odcid) else { return false; }
        if retry_scid.len > 0 {
            guard tp.retry_source_connection_id.try_set(retry_scid) else { return false; }
        }
    }
    guard tp.initial_source_connection_id.try_set(iscid) else { return false; }
    return encode_transport_params(tp, is_server, out_tp);
}

// Invariant(quic-close-latch): close_initiated and close_event_emitted are one-way latches so
// repeated errors do not overwrite close_reason or emit duplicate ConnectionClosed events.
// Entering from Draining or Closed suppresses pending_close_tx.
fn close_ep_conn_with_error(
    eslot:    QuicEpEndpointSlot&,
    cslot:    QuicEpConnSlot&,
    err_code: u64,
    reason:   const u8[:],
    is_app:   bool,
    now_ns:   u64,
) {
    if cslot.close_state == QuicEpCloseState.Open {
        cslot.close_state = QuicEpCloseState.Initiated;
        if cslot.conn.state == QuicConnState.Draining || cslot.conn.state == QuicConnState.Closed {
            ep_close_set_pending_tx(cslot.close_state, false);
        } else {
            cslot.conn.state = QuicConnState.Closing;
            cslot.conn.close_code = err_code;
            ep_close_set_pending_tx(cslot.close_state, true);
            cslot.close_kind = if is_app { QuicEpCloseKind.App } else { QuicEpCloseKind.Transport };
            cslot.close_error = err_code;
            cslot.close_reason.clear();
            quic_internal::quic_try_set_capped(cslot.close_reason, reason);
        }
    }
    if cslot.drain_deadline_ns == 0 && now_ns > 0 {
        cslot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
    if !ep_close_event_emitted(cslot.close_state) {
        if enqueue_ep_event(
            eslot, QuicEndpointEventKind.ConnectionClosed, cslot.conn_id, 0, "",
            cslot.conn.role == QuicRole.Client, err_code, cslot.has_tls_alert, cslot.tls_alert,
        ) {
            ep_close_mark_event_emitted(cslot.close_state);
        }
    }
}

fn validate_ep_peer_tp_cids(cslot: const QuicEpConnSlot&, tp: const QuicTransportParams&) -> bool {
    let conn .= cslot.conn;
    guard core::ct_eq_bytes(tp.initial_source_connection_id[..], conn.dcid[..]) else {
        return false;
    }
    if conn.role == QuicRole.Client {
        guard core::ct_eq_bytes(tp.original_destination_connection_id[..], conn.original_dcid[..]) else {
            return false;
        }
        if conn.retry_received {
            return tp.retry_source_connection_id.len > 0
                && core::ct_eq_bytes(tp.retry_source_connection_id[..], cslot.retry_scid[..]);
        }
        return tp.retry_source_connection_id.len == 0;
    }
    return true;
}

fn init_ep_conn_dgram_and_mp(
    eslot:     const QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    peer_ip:   const u8[:],
    peer_port: u16,
) {
    cslot.conn.local_max_datagram_frame_size = eslot.max_datagram_frame_size;
    cslot.conn.mp.local_enabled = eslot.enable_multipath;
    cslot.conn.mp.local_max_path_id = eslot.initial_max_path_id;
    guard eslot.enable_multipath else { return; }
    let p0 = mp_ensure_path_slot(cslot.conn.mp, 0);
    guard p0 >= 0 && p0 < cslot.conn.mp.paths.len else { return; }
    let slot .= cslot.conn.mp.paths[p0];
    slot.lifecycle = QuicMpPathLifecycle.Active;
    slot.local_status = QuicPathStatus.Available;
    slot.validated = cslot.conn.validated_address || cslot.conn.role == QuicRole.Client;
    slot.peer_port = peer_port;
    slot.has_peer_dcid = cslot.conn.dcid.len > 0;
    slot.cwnd_bytes = cslot.conn.bbr.cwnd_bytes;
    let _ = slot.peer_ip.try_set(peer_ip);
    let _ = slot.local_cid.try_set(cslot.conn.scid[..]);
    let _ = slot.peer_dcid.try_set(cslot.conn.dcid[..]);
}

fn apply_ep_peer_nat_tp(cslot: QuicEpConnSlot&, tp: const QuicTransportParams&) {
    cslot.peer_has_address_discovery = tp.has_address_discovery;
    cslot.peer_address_discovery_mode = tp.address_discovery_mode;
    cslot.peer_nat_concurrency = tp.nat_traversal_concurrency;
    cslot.conn.peer_max_datagram_frame_size = tp.max_datagram_frame_size;
    if tp.has_initial_max_path_id {
        cslot.conn.mp.peer_enabled = true;
        cslot.conn.mp.remote_initial_max_path = tp.initial_max_path_id;
        cslot.conn.mp.remote_max_path_id = tp.initial_max_path_id;
        if cslot.conn.mp.local_enabled {
            cslot.conn.mp.negotiated = true;
            cslot.conn.mp.effective_max_path_id = min(
                cslot.conn.mp.local_max_path_id,
                cslot.conn.mp.remote_max_path_id,
            );
            let p0 = mp_find_path_slot(cslot.conn.mp, 0);
            if p0 >= 0 && p0 < cslot.conn.mp.paths.len {
                let s0 .= cslot.conn.mp.paths[p0];
                let _ = s0.peer_dcid.try_set(cslot.conn.dcid[..]);
                s0.has_peer_dcid = cslot.conn.dcid.len > 0;
            }
        }
    }
}

fn apply_ep_peer_tp_once(
    eslot:          QuicEpEndpointSlot&,
    cslot:          QuicEpConnSlot&,
    allow_deferred: bool,
    now_ns:         u64,
) -> bool {
    guard !cslot.peer_tp_applied else { return true; }
    let raw_tp = ep_tls_peer_tp(cslot);
    if raw_tp.len == 0 {
        guard allow_deferred else {
            close_ep_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "missing transport params", false, now_ns,
            );
            return false;
        }
        return true;
    }
    let peer_is_server = cslot.conn.role == QuicRole.Client;
    let tp, ok_tp = decode_transport_params(raw_tp[..], peer_is_server);
    guard ok_tp && validate_ep_peer_tp_cids(cslot, tp) else {
        close_ep_conn_with_error(
            eslot, cslot, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "bad transport params", false, now_ns,
        );
        return false;
    }
    if tp.has_initial_max_path_id && cslot.conn.mp.local_enabled
        && (cslot.conn.dcid.len == 0 || cslot.conn.scid.len == 0) {
        close_ep_conn_with_error(
            eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "multipath requires non-zero cid", false, now_ns,
        );
        return false;
    }
    cslot.peer_tp_applied = true;
    quic_internal::ep_apply_common_peer_tp(
        cslot.conn, tp, cslot.peer_max_udp_payload, cslot.peer_active_cid_limit, cslot.idle_timeout_ms,
    );
    if tp.has_stateless_reset_token {
        let _ = quic_internal::push_peer_reset_token(cslot.conn, 0, tp.stateless_reset_token[..]);
    }
    apply_ep_peer_nat_tp(cslot, tp);
    return true;
}
// ---- TLS CRYPTO Pumping, Key Discard Asymmetry & Plaintext Frames ----------

fn drain_ep_tls_secrets_and_crypto(cslot: QuicEpConnSlot&) -> bool {
    var sec = tls::QuicTlsSecrets { .. };
    defer {
        core::secure_zeroize_48(sec.read_secret);
        core::secure_zeroize_48(sec.write_secret);
    };
    while ep_tls_take_secrets(cslot, sec) {
        if sec.has_read {
            guard install_tls_secret(
                cslot.conn, sec.level, true, sec.read_secret[..], sec.cipher_suite,
            ) else {
                return false;
            }
        }
        if sec.has_write {
            guard install_tls_secret(
                cslot.conn, sec.level, false, sec.write_secret[..], sec.cipher_suite,
            ) else {
                return false;
            }
        }
    }
    var tmp_crypto: u8[>..] = [];
    defer core::secure_zeroize_slice(tmp_crypto[..]);
    let n_init = ep_tls_drain_crypto(cslot, tls::QuicTlsLevel.Initial, tmp_crypto);
    if n_init > 0 {
        guard cslot.tx_init_crypto.try_append(tmp_crypto[..]) else { return false; }
    }
    core::secure_zeroize_slice(tmp_crypto[..]);
    tmp_crypto.clear();
    let n_hs = ep_tls_drain_crypto(cslot, tls::QuicTlsLevel.Handshake, tmp_crypto);
    if n_hs > 0 {
        guard cslot.tx_hs_crypto.try_append(tmp_crypto[..]) else { return false; }
    }
    return true;
}

fn queue_ep_alt_cid(eslot: const QuicEpEndpointSlot&, cslot: QuicEpConnSlot&) {
    guard cslot.peer_active_cid_limit >= 2 && cslot.alt_cid.len == 0 else { return; }
    var new_cid: u8[..20] = [];
    guard generate_ep_unique_cid(cslot.ep_idx, cslot.ep_gen, new_cid) else { return; }
    let tok_v, ok_tok = quic_internal::quic_token_hmac16(
        eslot.reset_secret[..], new_cid[..], eslot.use_system_crypto,
    );
    guard ok_tok else { return; }
    var new_tok = tok_v;
    defer core::secure_zeroize_16(new_tok);
    guard cslot.conn.alt_scids.try_push(new_cid) && cslot.alt_cid.try_set(new_cid[..]) else { return; }
    cslot.alt_reset_token = new_tok;
    cslot.issued_cid_max_seq = 1;
    cslot.new_cid_queued = true;
    let c_idx = find_ep_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
    if c_idx >= 0 {
        quic_internal::ep_cid_map_insert(
            g_quic_ep_cid_map, g_quic_ep_cid_count, cslot.ep_idx, cslot.ep_gen, new_cid[..], c_idx,
        );
    }
}

// Defense(quic-cid-map-retire-leak): Removes a path > 0 local CID from g_quic_ep_cid_map (even
// when local_cid_retired is true, since handle_mp_retire_conn_id_frame does not unindex it) and
// clears it so rotations and drain-expiry slot reuse cannot leak global map entries.
fn ep_retire_mp_path_cid(cslot: const QuicEpConnSlot&, path_id: u64, cid: u8[..20]&) {
    guard path_id > 0 && cid.len > 0 else { return; }
    let c_idx = find_ep_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
    if c_idx >= 0 {
        quic_internal::ep_cid_map_remove(
            g_quic_ep_cid_map, g_quic_ep_cid_count,
            cslot.ep_idx, cslot.ep_gen, cid[..], c_idx,
        );
    }
    cid.clear();
}

fn provision_ep_single_mp_cid(
    eslot:   const QuicEpEndpointSlot&,
    cslot:   QuicEpConnSlot&,
    pid:     u64,
    new_seq: u64,
) -> bool {
    let p_idx = mp_ensure_path_slot(cslot.conn.mp, pid);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    var cid_buf: u8[..20] = [];
    guard generate_ep_unique_cid(cslot.ep_idx, cslot.ep_gen, cid_buf) else { return false; }
    let tok_v, ok_tok = quic_internal::quic_token_hmac16(
        eslot.reset_secret[..], cid_buf[..], eslot.use_system_crypto,
    );
    guard ok_tok else { return false; }
    var tok_buf = tok_v;
    defer core::secure_zeroize_16(tok_buf);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    let slot .= cslot.conn.mp.paths[p_idx];
    var prev_cid = slot.local_cid;
    if slot.lifecycle == QuicMpPathLifecycle.Unused {
        slot.lifecycle = QuicMpPathLifecycle.CidReady;
    }
    guard slot.local_cid.try_set(cid_buf[..]) else { return false; }
    slot.local_cid_seq = new_seq;
    slot.local_cid_retired = false;
    slot.local_reset_token = tok_buf;
    slot.local_cid_tx_pending = true;
    if slot.cwnd_bytes == 0 {
        slot.cwnd_bytes = QUIC_MP_INITIAL_CWND;
    }
    // Defense(quic-cid-map-retire-leak): Unindex replaced CID before inserting the new one so
    // PathRetireConnectionId floods cannot exhaust QUIC_EP_INDEX_MAX_CAP across endpoints.
    ep_retire_mp_path_cid(cslot, pid, prev_cid);
    let c_idx = find_ep_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
    if c_idx >= 0 {
        quic_internal::ep_cid_map_insert(
            g_quic_ep_cid_map, g_quic_ep_cid_count, cslot.ep_idx, cslot.ep_gen, cid_buf[..], c_idx,
        );
    }
    return true;
}

fn provision_ep_mp_local_cids(eslot: const QuicEpEndpointSlot&, cslot: QuicEpConnSlot&) {
    guard cslot.conn.mp.negotiated else { return; }
    let eff_max = min(cslot.conn.mp.local_max_path_id, cslot.conn.mp.remote_max_path_id);
    cslot.conn.mp.effective_max_path_id = eff_max;
    let limit = min(eff_max, 5) as i64;
    for pid_i in 1..limit + 1 {
        let pid = pid_i as u64;
        if !mp_is_path_abandoned(cslot.conn.mp, pid) {
            let existing = mp_find_path_slot(cslot.conn.mp, pid);
            let need_cid = existing < 0
                || (existing < cslot.conn.mp.paths.len && cslot.conn.mp.paths[existing].local_cid.len == 0);
            if need_cid && !provision_ep_single_mp_cid(eslot, cslot, pid, 0) {
                break;
            }
        }
    }
    cslot.conn.mp.cids_provisioned = true;
}

// Invariant(quic-hs-done-latch): Servers set handshake_confirmed immediately and latch
// handshake_done_sent_or_queued so HANDSHAKE_DONE queues once. Clients keep handshake_confirmed
// false until HANDSHAKE_DONE arrives.
fn on_ep_tls_handshake_established(eslot: QuicEpEndpointSlot&, cslot: QuicEpConnSlot&) {
    cslot.conn.state = QuicConnState.Established;
    cslot.conn.dplpmtud.max_pmtu = min(cslot.peer_max_udp_payload as u32, 1500);
    let is_client = cslot.conn.role == QuicRole.Client;
    if !is_client {
        ep_hs_mark_server_established(cslot.hs_phase);
        queue_ep_alt_cid(eslot, cslot);
    }
    provision_ep_mp_local_cids(eslot, cslot);
    if !ep_hs_is_complete_emitted(cslot.hs_phase) {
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

fn apply_ep_tls_status(
    eslot:  QuicEpEndpointSlot&,
    cslot:  QuicEpConnSlot&,
    st:     tls::QuicTlsStatus,
    now_ns: u64,
) -> bool {
    if st == tls::QuicTlsStatus.AlertError {
        let alert = ep_tls_last_alert(cslot);
        cslot.has_tls_alert = true;
        cslot.tls_alert = alert;
        let qerr = goose_core::add_sat_u64(rfc::QUIC_CRYPTO_ERROR_BASE, tls::alert_to_u8(alert));
        close_ep_conn_with_error(eslot, cslot, qerr, "tls alert", false, now_ns);
        return false;
    }
    let native_tls = tls::quic_tls_server_active_backend(cslot.tls_srv) != tls::TlsBackendKind.PureGoose;
    let allow_deferred = st == tls::QuicTlsStatus.WantMore
        || (native_tls && st == tls::QuicTlsStatus.NeedSniCredentials)
        || (cslot.conn.role == QuicRole.Client && st != tls::QuicTlsStatus.Established);
    guard apply_ep_peer_tp_once(eslot, cslot, allow_deferred, now_ns) else { return false; }
    guard drain_ep_tls_secrets_and_crypto(cslot) else {
        close_ep_conn_with_error(eslot, cslot, rfc::QUIC_ERR_INTERNAL, "crypto buffer", false, now_ns);
        return false;
    }
    if st == tls::QuicTlsStatus.NeedSniCredentials {
        if cslot.creds_state == QuicEpCredsState.None || cslot.creds_state == QuicEpCredsState.Needed {
            cslot.creds_state = QuicEpCredsState.Needed;
            let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
            if enqueue_ep_event(
                eslot, QuicEndpointEventKind.NeedCredentials, cslot.conn_id, 0, sni[..],
                false, 0, false, tls::Alert.InternalError,
            ) {
                cslot.creds_state = QuicEpCredsState.Emitted;
            }
        }
        return true;
    }
    if st == tls::QuicTlsStatus.Established {
        on_ep_tls_handshake_established(eslot, cslot);
    }
    return true;
}

fn pump_ep_tls_crypto(eslot: QuicEpEndpointSlot&, cslot: QuicEpConnSlot&, now_ns: u64) -> bool {
    if cslot.conn.initial_crypto.buf.len > 0 {
        let st = ep_tls_provide_crypto(cslot, tls::QuicTlsLevel.Initial, cslot.conn.initial_crypto.buf[..]);
        core::secure_zeroize_slice(cslot.conn.initial_crypto.buf[..]);
        cslot.conn.initial_crypto.buf.clear();
        guard apply_ep_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    if cslot.conn.handshake_crypto.buf.len > 0 {
        let st = ep_tls_provide_crypto(cslot, tls::QuicTlsLevel.Handshake, cslot.conn.handshake_crypto.buf[..]);
        core::secure_zeroize_slice(cslot.conn.handshake_crypto.buf[..]);
        cslot.conn.handshake_crypto.buf.clear();
        guard apply_ep_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    if cslot.conn.app_crypto.buf.len > 0 {
        let st = ep_tls_provide_crypto(cslot, tls::QuicTlsLevel.Application, cslot.conn.app_crypto.buf[..]);
        core::secure_zeroize_slice(cslot.conn.app_crypto.buf[..]);
        cslot.conn.app_crypto.buf.clear();
        guard apply_ep_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    return true;
}

// Invariant(quic-key-discard-latch): One-way latch (init_keys_discarded) wipes Initial keys and
// tx_init_crypto, latches vn_processed = true, clears needs_ack_initial, and retires Initial
// chunks. Clients trigger on first Handshake TX; servers on first Handshake RX (RFC 9001 §4.9.1).
fn discard_ep_initial_keys(cslot: QuicEpConnSlot&) {
    guard (cslot.key_discard_mask & QUIC_EP_KEY_DISCARD_INIT) == 0 else { return; }
    // RFC 9001 Section 4.9.1: Client discards Initial on first Handshake TX; server on first Handshake RX.
    clear_space_keys(cslot.conn.initial_space);
    clear_space_keys(cslot.conn.tx_initial_space);
    core::secure_zeroize_slice(cslot.tx_init_crypto[..]);
    cslot.tx_init_crypto.clear();
    cslot.vn_processed = true;
    cslot.tx_init_crypto_sent = 0;
    cslot.ack_pending_mask &= ~QUIC_EP_ACK_PENDING_INITIAL;
    quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Initial);
    cslot.key_discard_mask |= QUIC_EP_KEY_DISCARD_INIT;
}

// Invariant(quic-hs-key-discard): One-way latch (hs_keys_discarded) requires
// handshake_confirmed && !needs_ack_hs && tx_hs_crypto_sent >= tx_hs_crypto.len so Handshake keys
// drop only after pending ACKs and CRYPTO bytes flush (RFC 9001 §4.9.2).
fn discard_ep_handshake_keys_if_confirmed(cslot: QuicEpConnSlot&) {
    guard (cslot.key_discard_mask & QUIC_EP_KEY_DISCARD_HS) == 0 && ep_hs_is_confirmed(cslot.hs_phase) else { return; }
    guard (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_HS) == 0
        && cslot.tx_hs_crypto_sent >= (cslot.tx_hs_crypto.len as u64) else { return; }
    // RFC 9001 Section 4.9.2: Discard Handshake keys when handshake is confirmed.
    clear_space_keys(cslot.conn.handshake_space);
    clear_space_keys(cslot.conn.tx_handshake_space);
    core::secure_zeroize_slice(cslot.tx_hs_crypto[..]);
    cslot.tx_hs_crypto.clear();
    cslot.tx_hs_crypto_sent = 0;
    quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Handshake);
    cslot.key_discard_mask |= QUIC_EP_KEY_DISCARD_HS;
}

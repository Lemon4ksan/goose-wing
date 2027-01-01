// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO multi-client QUIC server endpoint with DCID demultiplexing, RFC 9001 TLS CRYPTO
// handshake, deferred SNI credentials, flow-controlled bidirectional/unidirectional streams,
// 3x anti-amplification, and RFC 9002 PTO/loss recovery (RFC 9000, RFC 9001, RFC 9002).
// ============================================================================
// QUIC Server Endpoint (quic/server_endpoint.goose, RFC 9000/9001/9002)
// ----------------------------------------------------------------------------
//   Initial DCID demux -> Retry token issue/open -> accept_new_initial_conn
//     -> pump_conn_tls_crypto -> discard Initial/HS keys -> established streams
//     -> 3x anti-amplification / PTO recovery / path validation / closing retry
//     -> quic_server_drop_stats / quic_server_trim_arenas
//
// Usage:
//   let stats = quic::quic_server_drop_stats(ep);
//   let _ = quic::quic_server_trim_arenas();
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.h3_quic;
import .packet;
import .packet_internal;
import .frames;
import .frames_internal;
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
import tls.backend;
import tls.quic_handshake;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Public Endpoint Limits & Constants ------------------------------------

const QUIC_SRV_CID_LEN:               i64 = 8;
const QUIC_SRV_SHORT_PKT_MIN_LEN:     i64 = 9;
const QUIC_SRV_MAX_ENDPOINTS:         i64 = 256;
const QUIC_SRV_MAX_CONNS_CAP:         i32 = 1024;
const QUIC_SRV_DEFAULT_WINDOW:        u64 = 65536;
const QUIC_SRV_MAX_STREAM_TX_BUF:     u64 = 262144;
const QUIC_SRV_SLAB_BYTES:            u64 = 4096;
const QUIC_SRV_SLAB_SHIFT:            u64 = 12;
const QUIC_SRV_SLAB_MASK:             u64 = 4095;
const QUIC_SRV_MAX_DGRAM_OUT:         u64 = 1280;
const QUIC_SRV_INIT_MAX_STREAMS_BIDI: u64 = 100;
const QUIC_SRV_INIT_MAX_STREAMS_UNI:  u64 = 100;
const QUIC_SRV_MAX_GLOBAL_EVENTS:     i64 = 4096;

// ---- Public Event & Handle Types -------------------------------------------

// QuicServerEventKind classifies events returned by quic_server_poll_event for the
// server-only endpoint (server_endpoint.goose). Unlike QuicEndpointEventKind (endpoint.goose),
// it omits QAD, NAT traversal, migration, datagram, and multipath events. Default is None.
enum QuicServerEventKind {
    // Empty/no-event sentinel value (default in QuicServerEvent).
    None,
    // Server TLS needs certificate/key credentials for `sni` before completing handshake.
    NeedSniCredentials,
    // Connection handshake reached Established state.
    HandshakeComplete,
    // At least one unread byte or FIN is available on `stream_id`.
    StreamReadable,
    // Peer sent either RESET_STREAM or STOP_SENDING on `stream_id`; polling advances ResetRead.
    StreamReset,
    // Connection entered closing/draining/closed with `error_code`.
    ConnectionClosed,
}

struct QuicServerEvent {
    kind:       QuicServerEventKind = QuicServerEventKind.None,
    conn_id:    u64                 = 0,
    stream_id:  u64                 = 0,
    sni:        u8[..255]           = [],
    error_code: u64                 = 0,
}

struct QuicServerEndpoint {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

struct QuicSrvEventNode {
    active:     bool                = false,
    kind:       QuicServerEventKind = QuicServerEventKind.None,
    conn_id:    u64                 = 0,
    stream_id:  u64                 = 0,
    sni:        u8[..255]           = [],
    error_code: u64                 = 0,
}

struct QuicServerDropStats {
    global_pool_full: u64 = 0,
}

struct QuicSrvStatelessTx {
    pkt:       u8[..540] = [],
    peer_ip:   u8[..64]  = [],
    peer_port: u16       = 0,
}

const QUIC_SRV_RETRY_TOKEN_VERSION:  u8  = 1;
const QUIC_SRV_NEW_TOKEN_VERSION:    u8  = 2;
const QUIC_SRV_RETRY_MAX_AGE_NS:     u64 = 10000000000;
const QUIC_SRV_NEW_TOKEN_MAX_AGE_NS: u64 = 86400000000000;
const QUIC_SRV_CLOSE_MIN_RETRY_NS:   u64 = 5000000;

struct QuicSrvEndpointSlot {
    active:                    bool                    = false,
    generation:                u64                     = 0,
    enable_retry:              bool                    = false,
    max_conns:                 i32                     = 256,
    active_conns:              u32                     = 0,
    idle_timeout_ms:           u64                     = 30000,
    alpn_wire:                 u8[..255]               = [],
    ev_fifo:                   core::NestFifo          = core::NestFifo { .. },
    pending_events:            u32                     = 0,
    drops:                     QuicServerDropStats     = QuicServerDropStats { .. },
    tx_rr_cursor:              i64                     = 0,
    stateless_tx:              QuicSrvStatelessTx[..4] = [],
    reset_secret:              u8[32]                  = [0; 32],
    retry_secret:              u8[16]                  = [0; 16],
    retry_seen_hashes:         u64[..64]               = [],
    retry_seen_cursor:         u32                     = 0,
    stateless_reset_window_ns: u64                     = 0,
    stateless_reset_count:     u32                     = 0,
    tls_backend:               tls::TlsBackendKind     = tls::TlsBackendKind.PureGoose,
    use_system_crypto:         bool                    = false,
}

struct QuicSrvConnSlot {
    active:                        bool                 = false,
    ep_idx:                        i64                  = -1,
    ep_gen:                        u64                  = 0,
    conn_id:                       u64                  = 0,
    conn:                          QuicConnection       = QuicConnection { .. },
    tls_srv:                       tls::QuicTlsServer   = tls::QuicTlsServer { .. },
    peer_ip:                       u8[..64]             = [],
    peer_port:                     u16                  = 0,
    retry_scid:                    u8[..20]             = [],
    peer_tp_applied:               bool                 = false,
    need_sni_creds:                bool                 = false,
    sni_event_emitted:             bool                 = false,
    hs_complete_emitted:           bool                 = false,
    handshake_confirmed:           bool                 = false,
    handshake_done_sent_or_queued: bool                 = false,
    close_initiated:               bool                 = false,
    close_event_emitted:           bool                 = false,
    handshake_done_queued:         bool                 = false,
    new_cid_queued:                bool                 = false,
    new_token_queued:              bool                 = false,
    pending_new_token:             u8[..128]            = [],
    scid_retired:                  bool                 = false,
    issued_cid_max_seq:            u64                  = 0,
    init_keys_discarded:           bool                 = false,
    hs_keys_discarded:             bool                 = false,
    pending_close_tx:              bool                 = false,
    close_is_app:                  bool                 = false,
    close_error:                   u64                  = 0,
    close_reason:                  u8[..128]            = [],
    last_close_tx_ns:              u64                  = 0,
    close_tx_count:                u32                  = 0,
    needs_ack_initial:             bool                 = false,
    needs_ack_hs:                  bool                 = false,
    needs_ack_app:                 bool                 = false,
    has_path_resp:                 bool                 = false,
    pending_path_resp:             u8[8]                = [0; 8],
    path_resp_ip:                  u8[..64]             = [],
    path_resp_port:                u16                  = 0,
    path_resp_bytes_rx:            u64                  = 0,
    path_resp_bytes_tx:            u64                  = 0,
    has_path_challenge:            bool                 = false,
    probe_uses_probing_addr:       bool                 = false,
    tx_override_probing:           bool                 = false,
    probe_deadline_ns:             u64                  = 0,
    dplpmtud_probe_pending:        bool                 = false,
    has_dplpmtud_probe:            bool                 = false,
    dplpmtud_probe_pn:             u64                  = 0,
    dplpmtud_probe_size:           u32                  = 0,
    ping_probe_pending:            bool                 = false,
    ping_probe_space:              PnSpaceId            = PnSpaceId.Initial,
    stream_tx_rr:                  i64                  = 0,
    next_tx_pn_init:               u64                  = 0,
    next_tx_pn_hs:                 u64                  = 0,
    next_tx_pn_app:                u64                  = 0,
    pn_skip_rng:                   goose_core::WyRand   = goose_core::WyRand {},
    next_app_skip_pn:              u64                  = 0,
    pto_count:                     u32                  = 0,
    idle_timeout_ms:               u64                  = 30000,
    last_activity_ns:              u64                  = 0,
    ack_eliciting_sent_since_rx:   bool                 = false,
    drain_deadline_ns:             u64                  = 0,
    peer_max_udp_payload:          u64                  = 1200,
    peer_active_cid_limit:         u64                  = 2,
    need_max_data_tx:              bool                 = false,
    max_data_tx_val:               u64                  = 0,
    reclaimed_bidi_streams:        u64                  = 0,
    reclaimed_uni_streams:         u64                  = 0,
    need_max_streams_bidi_tx:      bool                 = false,
    max_streams_bidi_tx_val:       u64                  = 100,
    need_max_streams_uni_tx:       bool                 = false,
    max_streams_uni_tx_val:        u64                  = 100,
    tx_init_crypto:                u8[..4096]           = [],
    tx_init_crypto_sent:           u64                  = 0,
    tx_hs_crypto:                  u8[..24576]          = [],
    tx_hs_crypto_sent:             u64                  = 0,
    sent_chunks:                   QuicSentChunk[..256] = [],
    alt_cid:                       u8[..20]             = [],
    alt_reset_token:               u8[16]               = [0; 16],
}

var g_quic_srv_endpoints:    core::NestSlot<QuicSrvEndpointSlot>[>..] = [];
var g_quic_srv_endpoints_fs: core::NestFreeState                      = core::NestFreeState { .. };
var g_quic_srv_conns:        core::NestSlot<QuicSrvConnSlot>[>..]     = [];
var g_quic_srv_conns_fs:     core::NestFreeState                      = core::NestFreeState { .. };
var g_quic_srv_next_conn_id = 0 as u64;
var g_quic_srv_events:        core::NestSlot<QuicSrvEventNode>[>..]  = [];
var g_quic_srv_events_fs:     core::NestFreeState                    = core::NestFreeState { .. };
var g_quic_srv_conn_id_map:   quic_internal::QuicConnIdMapEntry[>..] = [];
var g_quic_srv_conn_id_count: i64                                    = 0;
var g_quic_srv_cid_map:       quic_internal::QuicCidMapEntry[>..]    = [];
var g_quic_srv_cid_count:     i64                                    = 0;
var g_quic_srv_streams:       quic_internal::QuicEpStreamArena       = quic_internal::QuicEpStreamArena { .. };
var g_quic_srv_slabs:         quic_internal::QuicEpSlab[>..]         = [];
var g_quic_srv_free_slab:     i64                                    = -1;

// ---- Generation & Arena Lookup Helpers -------------------------------------

fn lookup_live_ep_idx(ep: const QuicServerEndpoint&) -> i64 {
    return core::nest_lookup(
        g_quic_srv_endpoints[..],
        core::NestHandle { slot_idx: ep.slot_idx, generation: ep.generation },
    );
}

fn srv_index_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let slot .= g_quic_srv_conns[c_idx];
    guard slot.molt.phase == core::MoltPhase.Live && slot.value.active else { return; }
    let cslot .= slot.value;
    quic_internal::ep_conn_id_map_insert(
        g_quic_srv_conn_id_map, g_quic_srv_conn_id_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn_id, c_idx,
    );
    if !cslot.scid_retired {
        quic_internal::ep_cid_map_insert(
            g_quic_srv_cid_map, g_quic_srv_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.scid[..], c_idx,
        );
    }
    if cslot.conn.original_dcid.len > 0 {
        quic_internal::ep_cid_map_insert(
            g_quic_srv_cid_map, g_quic_srv_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.original_dcid[..], c_idx,
        );
    }
    for i in cslot.conn.alt_scids.len {
        guard i < cslot.conn.alt_scids.len else { break; }
        let alt .= cslot.conn.alt_scids[i];
        if alt.len > 0 {
            quic_internal::ep_cid_map_insert(
                g_quic_srv_cid_map, g_quic_srv_cid_count,
                cslot.ep_idx, cslot.ep_gen, alt[..], c_idx,
            );
        }
    }
}

fn srv_unindex_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    quic_internal::ep_conn_id_map_remove(
        g_quic_srv_conn_id_map, g_quic_srv_conn_id_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn_id,
    );
    quic_internal::ep_cid_map_remove(
        g_quic_srv_cid_map, g_quic_srv_cid_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn.scid[..], c_idx,
    );
    if cslot.conn.original_dcid.len > 0 {
        quic_internal::ep_cid_map_remove(
            g_quic_srv_cid_map, g_quic_srv_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.original_dcid[..], c_idx,
        );
    }
    for i in cslot.conn.alt_scids.len {
        guard i < cslot.conn.alt_scids.len else { break; }
        let alt .= cslot.conn.alt_scids[i];
        if alt.len > 0 {
            quic_internal::ep_cid_map_remove(
                g_quic_srv_cid_map, g_quic_srv_cid_count,
                cslot.ep_idx, cslot.ep_gen, alt[..], c_idx,
            );
        }
    }
}

fn find_conn_idx_by_id(ep_idx: i64, ep_gen: u64, conn_id: u64) -> i64 {
    guard conn_id != 0 else { return -1; }
    let c_idx = quic_internal::ep_conn_id_map_find(g_quic_srv_conn_id_map, ep_idx, ep_gen, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return -1; }
    let slot .= g_quic_srv_conns[c_idx];
    let cslot .= slot.value;
    guard slot.molt.phase == core::MoltPhase.Live && cslot.active
        && cslot.ep_idx == ep_idx && cslot.ep_gen == ep_gen && cslot.conn_id == conn_id else {
        return -1;
    }
    return c_idx;
}

fn alloc_srv_event_node() -> core::NestHandle, bool {
    return core::nest_arena_acquire(
        g_quic_srv_events,
        g_quic_srv_events_fs,
        QUIC_SRV_MAX_GLOBAL_EVENTS as! i32,
        QuicSrvEventNode { active: true, .. },
    );
}

fn free_srv_event_node(ev_h: core::NestHandle) {
    let _ = core::nest_release(g_quic_srv_events[..], g_quic_srv_events_fs, ev_h);
}

fn clear_ep_event_queue(eslot: QuicSrvEndpointSlot&) {
    var ev_h, ok = core::nest_fifo_pop(g_quic_srv_events[..], eslot.ev_fifo);
    while ok {
        free_srv_event_node(ev_h);
        ev_h, ok = core::nest_fifo_pop(g_quic_srv_events[..], eslot.ev_fifo);
    }
    eslot.pending_events = 0;
}

// Defense(quic-close-delivery): Preserve all accepted ConnectionClosed, NeedSniCredentials,
// HandshakeComplete, StreamReadable, and StreamReset events in g_quic_srv_events so H3 reactor
// cleanup, TLS credential prompts, and stream notifications are never silently dropped.
fn enqueue_srv_event(
    eslot:      QuicSrvEndpointSlot&,
    kind:       QuicServerEventKind,
    conn_id:    u64,
    stream_id:  u64,
    sni:        const u8[:],
    error_code: u64,
) -> bool {
    let ev_h, ok_ev = alloc_srv_event_node();
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_srv_events.len else {
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        return false;
    }
    let node .= g_quic_srv_events[ev_idx].value;
    node.kind = kind;
    node.conn_id = conn_id;
    node.stream_id = stream_id;
    node.error_code = error_code;
    quic_internal::quic_try_set_capped(node.sni, sni);
    guard core::nest_fifo_push(g_quic_srv_events[..], eslot.ev_fifo, ev_h) else {
        free_srv_event_node(ev_h);
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        return false;
    }
    eslot.pending_events = goose_core::add_sat_u32(eslot.pending_events, 1);
    return true;
}

fn zeroize_and_free_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let gen = g_quic_srv_conns[c_idx].molt.generation;
    let phase = g_quic_srv_conns[c_idx].molt.phase;
    guard phase == core::MoltPhase.Live && gen != 0 else { return; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    let ep_i = cslot.ep_idx;
    guard cslot.active && ep_i >= 0 && ep_i < g_quic_srv_endpoints.len else { return; }
    srv_unindex_conn_slot(c_idx);
    let eslot .= g_quic_srv_endpoints[ep_i].value;
    if eslot.active && eslot.generation == cslot.ep_gen && eslot.active_conns > 0 {
        eslot.active_conns = goose_core::sub_sat_u32(eslot.active_conns, 1);
    }
    quic_internal::ep_stream_free_conn(
        g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab, c_idx, cslot.conn_id,
    );
    tls::quic_tls_server_close(cslot.tls_srv);
    zeroize_connection_secrets(cslot.conn);
    core::secure_zeroize_slice(cslot.tx_init_crypto[..]);
    core::secure_zeroize_slice(cslot.tx_hs_crypto[..]);
    core::secure_zeroize_16(cslot.alt_reset_token);
    let c_h = core::NestHandle { slot_idx: c_idx, generation: gen };
    let _ = core::nest_release(g_quic_srv_conns[..], g_quic_srv_conns_fs, c_h);
}

// ---- Connection Slot Initialization & CID Demuxing -------------------------

fn cid_matches_conn(cslot: const QuicSrvConnSlot&, cid: const u8[:], is_initial: bool) -> bool {
    if !cslot.scid_retired && cid.len > 0 && core::ct_eq_bytes(cid, cslot.conn.scid[..]) {
        return true;
    }
    if cid.len == 0 && cslot.conn.scid.len == 0 {
        return true;
    }
    for i in cslot.conn.alt_scids.len {
        guard i < cslot.conn.alt_scids.len else { break; }
        let alt .= cslot.conn.alt_scids[i];
        if alt.len > 0 && core::ct_eq_bytes(cid, alt[..]) {
            return true;
        }
    }
    if is_initial && cslot.conn.original_dcid.len > 0 && core::ct_eq_bytes(cid, cslot.conn.original_dcid[..]) {
        return true;
    }
    return false;
}

fn find_conn_by_dcid(ep_idx: i64, ep_gen: u64, cid: const u8[:], is_initial: bool) -> i64 {
    let c_idx = quic_internal::ep_cid_map_find(g_quic_srv_cid_map, ep_idx, ep_gen, cid);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return -1; }
    let slot .= g_quic_srv_conns[c_idx];
    let cslot .= slot.value;
    guard slot.molt.phase == core::MoltPhase.Live && cslot.active
        && cslot.ep_idx == ep_idx && cslot.ep_gen == ep_gen
        && cid_matches_conn(cslot, cid, is_initial) else {
        return -1;
    }
    return c_idx;
}

fn generate_unique_server_cid(ep_idx: i64, ep_gen: u64, out_cid: u8[..20]&) -> bool {
    out_cid.clear();
    let use_sys = ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len &&
        g_quic_srv_endpoints[ep_idx].value.use_system_crypto;
    var buf: u8[8] = [0; 8];
    for _ in 16 {
        guard quic_internal::quic_random_bytes(buf[..], use_sys) else { return false; }
        if find_conn_by_dcid(ep_idx, ep_gen, buf[..], true) < 0 {
            return out_cid.try_set(buf[..]);
        }
    }
    return false;
}

fn init_conn_inplace(conn: QuicConnection&, scid: const u8[:], version: u32) {
    conn = QuicConnection {
        role:              QuicRole.Server,
        state:             QuicConnState.Initial,
        version:           version,
        stream_table:      new_stream_table(QuicRole.Server),
        flow_ctrl:         new_flow_control(QUIC_SRV_DEFAULT_WINDOW, QUIC_SRV_DEFAULT_WINDOW),
        validated_address: false,
        ..
    };
    conn.pacer = conn.bbr.pacer;
    quic_internal::quic_try_set_capped(conn.scid, scid);
}

fn build_server_local_tp(
    odcid:           const u8[:],
    iscid:           const u8[:],
    idle_timeout_ms: u64,
    reset_token:     const u8[16]&,
    out_tp:          u8[..2048]&,
    retry_scid:      const u8[:] = "",
) -> bool {
    out_tp.clear();
    var tp = QuicTransportParams {
        max_idle_timeout:                    idle_timeout_ms,
        stateless_reset_token:               reset_token,
        has_stateless_reset_token:           true,
        max_udp_payload_size:                1500,
        initial_max_data:                    QUIC_SRV_DEFAULT_WINDOW,
        initial_max_stream_data_bidi_local:  QUIC_SRV_DEFAULT_WINDOW,
        initial_max_stream_data_bidi_remote: QUIC_SRV_DEFAULT_WINDOW,
        initial_max_stream_data_uni:         QUIC_SRV_DEFAULT_WINDOW,
        initial_max_streams_bidi:            QUIC_SRV_INIT_MAX_STREAMS_BIDI,
        initial_max_streams_uni:             QUIC_SRV_INIT_MAX_STREAMS_UNI,
        active_connection_id_limit:          4,
        ..
    };
    guard tp.original_destination_connection_id.try_set(odcid)
        && tp.initial_source_connection_id.try_set(iscid) else {
        return false;
    }
    if retry_scid.len > 0 {
        guard tp.retry_source_connection_id.try_set(retry_scid) else { return false; }
    }
    return encode_transport_params(tp, true, out_tp);
}

fn build_srv_retry_aad(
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

fn seal_srv_address_token(
    eslot:      const QuicSrvEndpointSlot&,
    tok_ver:    u8,
    odcid:      const u8[:],
    peer_ip:    const u8[:],
    peer_port:  u16,
    now_ns:     u64,
    retry_scid: const u8[:],
    out_token:  u8[..128]&,
) -> bool {
    guard now_ns > 0 && odcid.len <= rfc::QUIC_MAX_CID_LEN else { return false; }
    var nonce: u8[12] = [0; 12];
    defer core::secure_zeroize_slice(nonce[..]);
    guard quic_internal::quic_random_bytes(nonce[..], eslot.use_system_crypto) else { return false; }
    var aad: u8[..96] = [];
    if tok_ver == QUIC_SRV_RETRY_TOKEN_VERSION {
        guard build_srv_retry_aad(peer_ip, peer_port, retry_scid, aad) else { return false; }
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

fn open_srv_retry_token(
    eslot:     QuicSrvEndpointSlot&,
    hdr:       const QuicHeader&,
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
    out_odcid: u8[..20]&,
    out_is_nt: bool&,
) -> bool {
    out_is_nt = false;
    let tok = hdr.token;
    guard tok.len >= 38 && tok.len <= 64 else { return false; }
    var nonce: u8[12] = [0; 12];
    var tag:   u8[16] = [0; 16];
    for i in 12 { nonce[i] = tok[i]; }
    let tag_off = tok.len - 16;
    guard tag_off >= 12 && tag_off <= tok.len && tag_off + 16 <= tok.len else { return false; }
    let tag_slice = tok[tag_off..tag_off + 16];
    for i in 16 { tag[i] = tag_slice[i]; }
    let enc_plain = tok[12..tag_off];
    var plain_r: u8[..32] = [];
    defer core::secure_zeroize_slice(plain_r[..]);
    guard plain_r.try_set(enc_plain) else { return false; }

    var aad: u8[..96] = [];
    guard build_srv_retry_aad(peer_ip, peer_port, hdr.dcid[..], aad) else { return false; }
    var ok_open = quic_internal::quic_token_aead_open_inplace(
        eslot.retry_secret, nonce, plain_r[..], aad[..], tag, eslot.use_system_crypto,
    );
    if !ok_open {
        guard plain_r.try_set(enc_plain) else { return false; }
        ok_open = quic_internal::quic_token_aead_open_inplace(
            eslot.retry_secret, nonce, plain_r[..], peer_ip, tag, eslot.use_system_crypto,
        );
    }
    guard ok_open && plain_r.len >= 10 else { return false; }
    let ver = plain_r[0];
    guard ver == QUIC_SRV_RETRY_TOKEN_VERSION || ver == QUIC_SRV_NEW_TOKEN_VERSION else { return false; }
    let issued_ns = goose_core::read_be_u64(plain_r[..], 1);
    let max_age = if ver == QUIC_SRV_NEW_TOKEN_VERSION {
        QUIC_SRV_NEW_TOKEN_MAX_AGE_NS
    } else {
        QUIC_SRV_RETRY_MAX_AGE_NS
    };
    guard now_ns > 0 && now_ns >= issued_ns && goose_core::sub_sat_u64(now_ns, issued_ns) <= max_age else {
        return false;
    }
    let odcid_len = plain_r[9] as i64;
    guard odcid_len <= rfc::QUIC_MAX_CID_LEN && plain_r.len == 10 + odcid_len else { return false; }
    guard quic_internal::ep_replay_cache_check_and_insert(
        eslot.retry_seen_hashes, eslot.retry_seen_cursor, tok,
    ) else {
        return false;
    }
    if ver == QUIC_SRV_NEW_TOKEN_VERSION {
        out_is_nt = true;
        return out_odcid.try_set(hdr.dcid[..]);
    }
    guard odcid_len > 0 && plain_r.len >= 10 else { return false; }
    return out_odcid.try_set(plain_r[10..]);
}

fn maybe_queue_srv_retry(
    eslot:     QuicSrvEndpointSlot&,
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
    guard seal_srv_address_token(
        eslot, QUIC_SRV_RETRY_TOKEN_VERSION, hdr.dcid[..], peer_ip, peer_port, now_ns, rscid[..], tok,
    ) else {
        return false;
    }
    let first_b0: u8 = if hdr.version == rfc::QUIC_VERSION_2 { 0xCF } else { 0xF0 };
    var item = QuicSrvStatelessTx { peer_port: peer_port, .. };
    guard item.peer_ip.try_set(peer_ip)
        && item.pkt.try_push(first_b0)
        && push_vn_u32_be(item.pkt, hdr.version)
        && item.pkt.try_push(hdr.scid.len as u8)
        && item.pkt.try_append(hdr.scid[..])
        && item.pkt.try_push(8)
        && item.pkt.try_append(rscid[..])
        && item.pkt.try_append(tok[..]) else {
        return false;
    }
    let tag, ok_tag = compute_retry_integrity_tag(
        hdr.dcid[..], item.pkt[..], hdr.version, eslot.use_system_crypto,
    );
    guard ok_tag && item.pkt.try_append(tag[..]) else { return false; }
    return eslot.stateless_tx.try_push(item);
}

inline fn derive_srv_reset_token(eslot: const QuicSrvEndpointSlot&, cid: const u8[:]) -> u8[16], bool {
    return quic_internal::quic_token_hmac16(eslot.reset_secret[..], cid, eslot.use_system_crypto);
}

fn reset_conn_slot_for_initial(
    c_idx:      i64,
    ep_idx:     i64,
    hdr:        const QuicHeader&,
    orig_dcid:  const u8[:],
    retry_scid: const u8[:],
    validated:  bool,
    peer_ip:    const u8[:],
    peer_port:  u16,
    now_ns:     u64,
) -> bool {
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len && c_idx >= 0 && c_idx < g_quic_srv_conns.len else {
        return false;
    }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    var scid: u8[..20] = [];
    guard generate_unique_server_cid(ep_idx, eslot.generation, scid) else {
        return false;
    }
    let reset_tok_v, ok_reset_tok = derive_srv_reset_token(eslot, scid[..]);
    guard ok_reset_tok else { return false; }
    var reset_tok = reset_tok_v;
    defer core::secure_zeroize_16(reset_tok);
    var skip_seed_bytes: u8[8] = [0; 8];
    defer core::secure_zeroize_slice(skip_seed_bytes[..]);
    if !quic_internal::quic_random_bytes(skip_seed_bytes[..], eslot.use_system_crypto) {
        skip_seed_bytes[0] = 1;
    }
    let skip_seed = goose_core::read_le_u64(skip_seed_bytes[..], 0) ^ (now_ns | 1);
    var local_tp: u8[..2048] = [];
    guard build_server_local_tp(
        orig_dcid, scid[..], eslot.idle_timeout_ms, reset_tok, local_tp, retry_scid,
    ) else {
        return false;
    }
    let tls_srv = tls::quic_tls_server_open(
        eslot.alpn_wire[..], local_tp[..], true, "", "",
        tls::QuicServerPqMode.PreferX25519Mlkem768, eslot.tls_backend,
    );
    guard tls_srv.generation != 0 && c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }

    let cslot .= g_quic_srv_conns[c_idx].value;
    cslot = QuicSrvConnSlot {
        active:                  true,
        ep_idx:                  ep_idx,
        ep_gen:                  eslot.generation,
        conn_id:                 core::next_generation(g_quic_srv_next_conn_id),
        tls_srv:                 tls_srv,
        peer_port:               peer_port,
        pn_skip_rng:             goose_core::new_wyrand(skip_seed),
        idle_timeout_ms:         eslot.idle_timeout_ms,
        last_activity_ns:        now_ns,
        max_streams_bidi_tx_val: QUIC_SRV_INIT_MAX_STREAMS_BIDI,
        max_streams_uni_tx_val:  QUIC_SRV_INIT_MAX_STREAMS_UNI,
        ..
    };
    eslot.active_conns = goose_core::add_sat_u32(eslot.active_conns, 1);
    init_conn_inplace(cslot.conn, scid[..], hdr.version);
    cslot.conn.use_system_crypto = tls::quic_tls_server_active_backend(cslot.tls_srv) !=
        tls::TlsBackendKind.PureGoose;
    cslot.conn.bbr.strict_draft = true;
    cslot.conn.validated_address = validated;
    if retry_scid.len > 0 {
        let _ = cslot.retry_scid.try_set(retry_scid);
    }
    guard cslot.peer_ip.try_set(peer_ip) && install_initial_keys(cslot.conn, hdr.dcid[..], hdr.version) else {
        zeroize_and_free_conn_slot(c_idx);
        return false;
    }
    srv_index_conn_slot(c_idx);
    return true;
}

fn accept_new_initial_conn(
    ep_idx:    i64,
    pkt:       const u8[:],
    hdr:       const QuicHeader&,
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> i64 {
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return -1; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    // RFC 9000 Section 14.1: Initial Datagram Size - Discard unvalidated Initial datagrams < 1200 bytes.
    guard pkt.len >= (rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN as i64) else { return -1; }
    guard hdr.dcid.len >= QUIC_SRV_CID_LEN && eslot.active_conns < (eslot.max_conns as u32) else { return -1; }

    var orig_dcid:  u8[..20] = [];
    var retry_scid: u8[..20] = [];
    var validated = false;
    if eslot.enable_retry {
        if hdr.token.len == 0 {
            let _ = maybe_queue_srv_retry(eslot, hdr, peer_ip, peer_port, now_ns);
            return -1;
        }
        var is_nt = false;
        if !open_srv_retry_token(eslot, hdr, peer_ip, peer_port, now_ns, orig_dcid, is_nt) {
            let _ = maybe_queue_srv_retry(eslot, hdr, peer_ip, peer_port, now_ns);
            return -1;
        }
        if !is_nt {
            guard retry_scid.try_set(hdr.dcid[..]) else { return -1; }
        }
        validated = true;
    } else {
        guard orig_dcid.try_set(hdr.dcid[..]) else { return -1; }
    }

    let c_h, ok_ch = core::nest_arena_acquire(
        g_quic_srv_conns, g_quic_srv_conns_fs, 0, QuicSrvConnSlot { .. },
    );
    guard ok_ch else { return -1; }
    let c_idx = c_h.slot_idx;
    guard reset_conn_slot_for_initial(
        c_idx, ep_idx, hdr, orig_dcid[..], retry_scid[..], validated, peer_ip, peer_port, now_ns,
    ) else {
        if c_idx >= 0 && c_idx < g_quic_srv_conns.len
            && g_quic_srv_conns[c_idx].molt.phase == core::MoltPhase.Live
            && !g_quic_srv_conns[c_idx].value.active {
            let _ = core::nest_release(g_quic_srv_conns[..], g_quic_srv_conns_fs, c_h);
        }
        return -1;
    }
    return c_idx;
}

fn handle_inbound_ack_retirement(
    eslot:  QuicSrvEndpointSlot&,
    cslot:  QuicSrvConnSlot&,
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
            close_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "malformed ack frame", false, now_ns,
            );
            return;
        }
        ack_f = dec;
    }
    var ranges: AckInterval[..65] = [];
    guard parse_and_validate_ack(space, ack_f, ranges) else {
        if space.skipped_pns.len > 0 {
            close_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "skipped pn ack", false, now_ns,
            );
        }
        return;
    }
    quic_internal::ep_retire_acked_chunks_in_space(
        cslot.conn, cslot.sent_chunks, g_quic_srv_streams, g_quic_srv_slabs,
        g_quic_srv_free_slab, c_idx, cslot.conn_id, space_id, ranges,
    );
    if space_id == PnSpaceId.ApplicationData && cslot.has_dplpmtud_probe
        && quic_internal::ep_is_pn_in_ack_ranges(ranges, cslot.dplpmtud_probe_pn) {
        cslot.has_dplpmtud_probe = false;
        let _ = on_probe_acked(cslot.conn, cslot.dplpmtud_probe_size, now_ns / 1000000);
    }
    cslot.pto_count = 0;
}

// ---- Stream Reclamation & MAX_STREAMS Replenishment ------------------------

fn reclaim_stream_at_table_idx(cslot: QuicSrvConnSlot&, st_idx: i64, s_slot: i64) {
    quic_internal::ep_reclaim_stream_at_idx(
        cslot.conn, QuicRole.Server, cslot.sent_chunks, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        st_idx, s_slot, cslot.reclaimed_bidi_streams, cslot.reclaimed_uni_streams,
        cslot.need_max_streams_bidi_tx, cslot.max_streams_bidi_tx_val,
        cslot.need_max_streams_uni_tx, cslot.max_streams_uni_tx_val,
    );
}

fn try_reclaim_single_stream(cslot: QuicSrvConnSlot&, c_idx: i64, stream_id: u64) {
    let st_idx, found = find_stream(cslot.conn.stream_table, stream_id);
    guard found && st_idx >= 0 && st_idx < cslot.conn.stream_table.streams.len else { return; }
    let s_slot, ok = quic_internal::ep_can_reclaim_stream_slot(
        QuicRole.Server, cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id,
        cslot.conn.stream_table.streams[st_idx], cslot.conn.stream_table,
    );
    guard ok else { return; }
    reclaim_stream_at_table_idx(cslot, st_idx, s_slot);
}

fn reclaim_closed_conn_streams(cslot: QuicSrvConnSlot&, c_idx: i64) {
    let max_iters = cslot.conn.stream_table.streams.len;
    var i: i64 = 0;
    for _ in max_iters {
        guard i < cslot.conn.stream_table.streams.len else { break; }
        let s_slot, ok = quic_internal::ep_can_reclaim_stream_slot(
            QuicRole.Server, cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id,
            cslot.conn.stream_table.streams[i], cslot.conn.stream_table,
        );
        if ok {
            reclaim_stream_at_table_idx(cslot, i, s_slot);
        } else {
            i += 1;
        }
    }
}

// ---- Inbound Stream Buffering & Event Dispatch -----------------------------

fn maybe_queue_srv_max_data(cslot: QuicSrvConnSlot&) {
    let new_md, need_md = check_conn_window_update(cslot.conn.flow_ctrl);
    if need_md {
        cslot.need_max_data_tx = true;
        cslot.max_data_tx_val = new_md;
    }
}

fn ingest_stream_frame_bytes(
    eslot:     QuicSrvEndpointSlot&,
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    stream_id: u64,
    offset:    u64,
    data:      const u8[:],
    fin:       bool,
    now_ns:    u64,
) {
    let ok_flow, emit_readable = quic_internal::ep_ingest_stream_bytes(
        cslot.conn, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        c_idx, cslot.conn_id, stream_id, offset, data, fin,
    );
    guard ok_flow else {
        close_conn_with_error(
            eslot, cslot, rfc::QUIC_ERR_FLOW_CONTROL, "stream buffer exceeded", false, now_ns,
        );
        return;
    }
    if emit_readable {
        let queued = enqueue_srv_event(
            eslot, QuicServerEventKind.StreamReadable, cslot.conn_id, stream_id, "", 0,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_srv_streams, c_idx, cslot.conn_id, stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_srv_streams.slots.len {
                g_quic_srv_streams.slots[s_slot].rx.rx_readable_queued = false;
            }
        }
    }
    maybe_queue_srv_max_data(cslot);
}

fn handle_reset_stream_frame(
    eslot:     QuicSrvEndpointSlot&,
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    stream_id: u64,
    err_code:  u64,
) {
    let emit_ev, need_md, new_md = quic_internal::ep_apply_reset_stream_frame(
        cslot.conn, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        c_idx, cslot.conn_id, stream_id, err_code,
    );
    if need_md {
        cslot.need_max_data_tx = true;
        cslot.max_data_tx_val = new_md;
    }
    if emit_ev {
        let queued = enqueue_srv_event(
            eslot, QuicServerEventKind.StreamReset, cslot.conn_id, stream_id, "", err_code,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_srv_streams, c_idx, cslot.conn_id, stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_srv_streams.slots.len {
                g_quic_srv_streams.slots[s_slot].rx.rx_reset_delivered = false;
            }
        }
    }
}

fn handle_stop_sending_frame(
    eslot:     QuicSrvEndpointSlot&,
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    stream_id: u64,
) {
    let emit_ev, err_code = quic_internal::ep_apply_stop_sending_frame(
        cslot.conn, cslot.sent_chunks, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        c_idx, cslot.conn_id, stream_id,
    );
    if emit_ev {
        let queued = enqueue_srv_event(
            eslot, QuicServerEventKind.StreamReset, cslot.conn_id, stream_id, "", err_code,
        );
        if !queued {
            let s_slot = quic_internal::ep_stream_find_or_alloc(
                g_quic_srv_streams, c_idx, cslot.conn_id, stream_id, false,
            );
            if s_slot >= 0 && s_slot < g_quic_srv_streams.slots.len {
                g_quic_srv_streams.slots[s_slot].tx.tx_stop_notified = false;
            }
        }
    }
}

fn handle_retire_conn_id_frame(
    eslot:    QuicSrvEndpointSlot&,
    cslot:    QuicSrvConnSlot&,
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
        close_conn_with_error(eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, reason, false, now_ns);
        return false;
    }
    if retired_cid.len > 0 {
        let c_idx = find_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
        if c_idx >= 0 {
            quic_internal::ep_cid_map_remove(
                g_quic_srv_cid_map, g_quic_srv_cid_count,
                cslot.ep_idx, cslot.ep_gen, retired_cid[..], c_idx,
            );
        }
    }
    return true;
}

// SrvPlainFrameAction tells handle_decrypted_plain_frames how to proceed after
// dispatch_srv_plain_frame processes one decrypted 1-RTT/Handshake frame.
enum SrvPlainFrameAction {
    // Keep decoding subsequent frames in the current packet payload.
    Continue,
    // Stop decoding this packet (CONNECTION_CLOSE seen), but still run post-packet loss/reclaim.
    StopPacket,
    // Return immediately from handle_decrypted_plain_frames (fatal error or connection closed).
    AbortFunc,
}

fn handle_srv_path_response(cslot: QuicSrvConnSlot&, payload: const u8[:]) {
    if on_path_response(cslot.conn.migration, payload) {
        guard complete(cslot.conn.migration) else { return; }
    }
    let validated_addr .= cslot.conn.migration.active_path.remote_addr;
    guard !cslot.conn.migration.has_probing_path
        && cslot.conn.validated_address
        && validated_addr.ip.len > 0 else {
        return;
    }
    cslot.probe_deadline_ns = 0;
    cslot.probe_uses_probing_addr = false;
    cslot.has_path_challenge = false;
    if peer_addr_matches_conn(cslot, validated_addr.ip[..], validated_addr.port) {
        return;
    }
    if cslot.peer_ip.try_set(validated_addr.ip[..]) {
        cslot.peer_port = validated_addr.port;
        cslot.conn.validated_address = true;
        quic_internal::ep_rotate_active_peer_cid(cslot.conn);
    }
}

fn dispatch_srv_plain_frame(
    eslot:     QuicSrvEndpointSlot&,
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    htype:     QuicHeaderType,
    frame:     const QuicFrame&,
    now_ns:    u64,
    pkt_dcid:  const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    had_ack:   bool&,
) -> SrvPlainFrameAction {
    if frame.frame_type == QuicFrameType.ConnectionClose ||
        frame.frame_type == QuicFrameType.ConnectionCloseApp {
        return SrvPlainFrameAction.StopPacket;
    }
    if frame.frame_type == QuicFrameType.Ack || frame.frame_type == QuicFrameType.AckEcn {
        handle_inbound_ack_retirement(eslot, cslot, c_idx, htype, frame, now_ns);
        had_ack = true;
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.Stream {
        ingest_stream_frame_bytes(
            eslot, cslot, c_idx, frame.stream_id, frame.offset, frame.payload, frame.fin, now_ns,
        );
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.ResetStream {
        handle_reset_stream_frame(eslot, cslot, c_idx, frame.stream_id, frame.error_code);
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.StopSending {
        handle_stop_sending_frame(eslot, cslot, c_idx, frame.stream_id);
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.RetireConnectionId {
        if !handle_retire_conn_id_frame(eslot, cslot, pkt_dcid, frame.stream_id, now_ns) {
            return SrvPlainFrameAction.AbortFunc;
        }
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.PathChallenge && frame.payload.len == 8 {
        if !wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port) {
            cslot.path_resp_bytes_rx = 0;
            cslot.path_resp_bytes_tx = 0;
        }
        cslot.pending_path_resp.copy_from(frame.payload);
        cslot.has_path_resp = true;
        let _ = cslot.path_resp_ip.try_set(peer_ip);
        cslot.path_resp_port = peer_port;
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.PathResponse && frame.payload.len == 8 {
        handle_srv_path_response(cslot, frame.payload);
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.DataBlocked {
        let new_md, need_md = check_conn_window_update(cslot.conn.flow_ctrl);
        if need_md {
            cslot.need_max_data_tx = true;
            cslot.max_data_tx_val = new_md;
        }
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.ImmediateAck {
        cslot.needs_ack_app = true;
        return SrvPlainFrameAction.Continue;
    }
    if frame.frame_type == QuicFrameType.NewToken {
        close_conn_with_error(eslot, cslot, rfc::QUIC_ERR_PROTOCOL_VIOLATION, "client sent new_token", false, now_ns);
        return SrvPlainFrameAction.AbortFunc;
    }
    return SrvPlainFrameAction.Continue;
}

fn handle_decrypted_plain_frames(
    eslot:           QuicSrvEndpointSlot&,
    cslot:           QuicSrvConnSlot&,
    c_idx:           i64,
    htype:           QuicHeaderType,
    plain:           const u8[:],
    now_ns:          u64,
    pkt_dcid:        const u8[:],
    peer_ip:         const u8[:],
    peer_port:       u16,
    has_non_probing: bool&,
) {
    var idx: i64 = 0;
    var had_ack = false;
    let plain_len = plain.len;
    while idx < plain_len {
        let frame, ok = decode_frame_cursor(plain, idx);
        guard ok else { return; }
        if htype == QuicHeaderType.OneRtt
            && frame.frame_type != QuicFrameType.Padding
            && frame.frame_type != QuicFrameType.NewConnectionId
            && frame.frame_type != QuicFrameType.PathChallenge
            && frame.frame_type != QuicFrameType.PathResponse {
            has_non_probing = true;
        }
        let act = dispatch_srv_plain_frame(
            eslot, cslot, c_idx, htype, frame, now_ns, pkt_dcid, peer_ip, peer_port, had_ack,
        );
        if act == SrvPlainFrameAction.AbortFunc { return; }
        if act == SrvPlainFrameAction.StopPacket { break; }
    }
    quic_internal::ep_mark_lost_chunks_in_space(
        cslot.conn, cslot.sent_chunks, quic_internal::header_type_to_space_id(htype),
    );
    if had_ack && htype == QuicHeaderType.OneRtt {
        reclaim_closed_conn_streams(cslot, c_idx);
    }
}

// ---- TLS CRYPTO Pumping, Transport Params & Key Transitions ----------------

fn close_conn_with_error(
    eslot:    QuicSrvEndpointSlot&,
    cslot:    QuicSrvConnSlot&,
    err_code: u64,
    reason:   const u8[:],
    is_app:   bool,
    now_ns:   u64,
) {
    if !cslot.close_initiated {
        cslot.close_initiated = true;
        let suppress_tx = cslot.conn.state == QuicConnState.Draining ||
            cslot.conn.state == QuicConnState.Closed;
        if !suppress_tx && cslot.conn.state != QuicConnState.Closing {
            close(cslot.conn, err_code);
        }
        if suppress_tx {
            cslot.pending_close_tx = false;
        } else {
            cslot.pending_close_tx = true;
            cslot.close_is_app = is_app;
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
    if !cslot.close_event_emitted {
        cslot.close_event_emitted = enqueue_srv_event(
            eslot, QuicServerEventKind.ConnectionClosed, cslot.conn_id, 0, "", err_code,
        );
    }
}

fn apply_peer_transport_params_once(
    eslot:          QuicSrvEndpointSlot&,
    cslot:          QuicSrvConnSlot&,
    allow_deferred: bool,
    now_ns:         u64,
) -> bool {
    guard !cslot.peer_tp_applied else { return true; }
    let raw_tp = tls::quic_tls_server_peer_tp(cslot.tls_srv);
    if raw_tp.len == 0 {
        guard allow_deferred else {
            close_conn_with_error(
                eslot, cslot, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "missing transport params", false, now_ns,
            );
            return false;
        }
        return true;
    }
    let tp, ok_tp = decode_transport_params(raw_tp[..], false);
    // RFC 9000 Section 7.3: Authenticating Connection IDs - Verify client initial_source_connection_id matches SCID.
    guard ok_tp && core::ct_eq_bytes(tp.initial_source_connection_id[..], cslot.conn.dcid[..]) else {
        close_conn_with_error(eslot, cslot, rfc::QUIC_ERR_TRANSPORT_PARAMETER, "bad transport params", false, now_ns);
        return false;
    }
    cslot.peer_tp_applied = true;
    quic_internal::ep_apply_common_peer_tp(
        cslot.conn, tp, cslot.peer_max_udp_payload, cslot.peer_active_cid_limit, cslot.idle_timeout_ms,
    );
    return true;
}

fn drain_tls_secrets_and_crypto(cslot: QuicSrvConnSlot&) -> bool {
    var sec = tls::QuicTlsSecrets { .. };
    defer {
        core::secure_zeroize_48(sec.read_secret);
        core::secure_zeroize_48(sec.write_secret);
    };
    while tls::quic_tls_server_take_secrets(cslot.tls_srv, sec) {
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
    let n_init = tls::quic_tls_server_drain_crypto(cslot.tls_srv, tls::QuicTlsLevel.Initial, tmp_crypto);
    if n_init > 0 {
        guard cslot.tx_init_crypto.try_append(tmp_crypto[..]) else { return false; }
    }
    core::secure_zeroize_slice(tmp_crypto[..]);
    tmp_crypto.clear();
    let n_hs = tls::quic_tls_server_drain_crypto(cslot.tls_srv, tls::QuicTlsLevel.Handshake, tmp_crypto);
    if n_hs > 0 {
        guard cslot.tx_hs_crypto.try_append(tmp_crypto[..]) else { return false; }
    }
    return true;
}

fn queue_srv_alt_cid(eslot: const QuicSrvEndpointSlot&, cslot: QuicSrvConnSlot&) {
    guard cslot.peer_active_cid_limit >= 2 && cslot.alt_cid.len == 0 else { return; }
    var new_cid: u8[..20] = [];
    guard generate_unique_server_cid(cslot.ep_idx, cslot.ep_gen, new_cid) else { return; }
    let new_tok_v, ok_new_tok = derive_srv_reset_token(eslot, new_cid[..]);
    guard ok_new_tok else { return; }
    var new_tok = new_tok_v;
    defer core::secure_zeroize_16(new_tok);
    guard cslot.conn.alt_scids.try_push(new_cid) && cslot.alt_cid.try_set(new_cid[..]) else { return; }
    cslot.alt_reset_token = new_tok;
    cslot.issued_cid_max_seq = 1;
    cslot.new_cid_queued = true;
    let c_idx = find_conn_idx_by_id(cslot.ep_idx, cslot.ep_gen, cslot.conn_id);
    if c_idx >= 0 {
        quic_internal::ep_cid_map_insert(
            g_quic_srv_cid_map, g_quic_srv_cid_count,
            cslot.ep_idx, cslot.ep_gen, new_cid[..], c_idx,
        );
    }
}

fn on_tls_handshake_established(eslot: QuicSrvEndpointSlot&, cslot: QuicSrvConnSlot&) {
    cslot.conn.state = QuicConnState.Established;
    cslot.handshake_confirmed = true;
    cslot.conn.dplpmtud.max_pmtu = min(cslot.peer_max_udp_payload as u32, 1500);
    if !cslot.handshake_done_sent_or_queued {
        cslot.handshake_done_sent_or_queued = true;
        cslot.handshake_done_queued = true;
    }
    queue_srv_alt_cid(eslot, cslot);
    if !cslot.hs_complete_emitted {
        let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
        cslot.hs_complete_emitted = enqueue_srv_event(
            eslot, QuicServerEventKind.HandshakeComplete, cslot.conn_id, 0, sni[..], 0,
        );
    }
}

fn apply_tls_status(
    eslot:  QuicSrvEndpointSlot&,
    cslot:  QuicSrvConnSlot&,
    st:     tls::QuicTlsStatus,
    now_ns: u64,
) -> bool {
    if st == tls::QuicTlsStatus.AlertError {
        let alert = tls::quic_tls_server_last_alert(cslot.tls_srv);
        let qerr = goose_core::add_sat_u64(rfc::QUIC_CRYPTO_ERROR_BASE, tls::alert_to_u8(alert));
        close_conn_with_error(eslot, cslot, qerr, "tls alert", false, now_ns);
        return false;
    }
    let native_tls = tls::quic_tls_server_active_backend(cslot.tls_srv) != tls::TlsBackendKind.PureGoose;
    let allow_deferred = st == tls::QuicTlsStatus.WantMore
        || (native_tls && st == tls::QuicTlsStatus.NeedSniCredentials);
    guard apply_peer_transport_params_once(eslot, cslot, allow_deferred, now_ns) else {
        return false;
    }
    guard drain_tls_secrets_and_crypto(cslot) else {
        close_conn_with_error(eslot, cslot, rfc::QUIC_ERR_INTERNAL, "crypto buffer", false, now_ns);
        return false;
    }
    if st == tls::QuicTlsStatus.NeedSniCredentials {
        cslot.need_sni_creds = true;
        if !cslot.sni_event_emitted {
            let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
            cslot.sni_event_emitted = enqueue_srv_event(
                eslot, QuicServerEventKind.NeedSniCredentials, cslot.conn_id, 0, sni[..], 0,
            );
        }
        return true;
    }
    if st == tls::QuicTlsStatus.Established {
        on_tls_handshake_established(eslot, cslot);
    }
    return true;
}

fn pump_conn_tls_crypto(eslot: QuicSrvEndpointSlot&, cslot: QuicSrvConnSlot&, now_ns: u64) -> bool {
    if cslot.conn.initial_crypto.buf.len > 0 {
        let st = tls::quic_tls_server_provide_crypto(
            cslot.tls_srv, tls::QuicTlsLevel.Initial, cslot.conn.initial_crypto.buf[..],
        );
        core::secure_zeroize_slice(cslot.conn.initial_crypto.buf[..]);
        cslot.conn.initial_crypto.buf.clear();
        guard apply_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    if cslot.conn.handshake_crypto.buf.len > 0 {
        let st = tls::quic_tls_server_provide_crypto(
            cslot.tls_srv, tls::QuicTlsLevel.Handshake, cslot.conn.handshake_crypto.buf[..],
        );
        core::secure_zeroize_slice(cslot.conn.handshake_crypto.buf[..]);
        cslot.conn.handshake_crypto.buf.clear();
        guard apply_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    if cslot.conn.app_crypto.buf.len > 0 {
        let st = tls::quic_tls_server_provide_crypto(
            cslot.tls_srv, tls::QuicTlsLevel.Application, cslot.conn.app_crypto.buf[..],
        );
        core::secure_zeroize_slice(cslot.conn.app_crypto.buf[..]);
        cslot.conn.app_crypto.buf.clear();
        guard apply_tls_status(eslot, cslot, st, now_ns) else { return false; }
    }
    return true;
}

fn discard_initial_space_on_handshake(cslot: QuicSrvConnSlot&) {
    guard !cslot.init_keys_discarded else { return; }
    // RFC 9001 Section 4.9.1: Discarding Initial Keys - Server discards Initial keys on first Handshake packet.
    clear_space_keys(cslot.conn.initial_space);
    clear_space_keys(cslot.conn.tx_initial_space);
    core::secure_zeroize_slice(cslot.tx_init_crypto[..]);
    cslot.tx_init_crypto.clear();
    cslot.tx_init_crypto_sent = 0;
    cslot.needs_ack_initial = false;
    quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Initial);
    cslot.init_keys_discarded = true;
}

fn discard_handshake_space_if_confirmed(cslot: QuicSrvConnSlot&) {
    guard !cslot.hs_keys_discarded && cslot.conn.state == QuicConnState.Established else { return; }
    guard !cslot.needs_ack_hs && cslot.tx_hs_crypto_sent >= (cslot.tx_hs_crypto.len as u64) else { return; }
    // RFC 9001 Section 4.9.2: Discarding Handshake Keys - Discard Handshake keys when handshake is confirmed.
    clear_space_keys(cslot.conn.handshake_space);
    clear_space_keys(cslot.conn.tx_handshake_space);
    core::secure_zeroize_slice(cslot.tx_hs_crypto[..]);
    cslot.tx_hs_crypto.clear();
    cslot.tx_hs_crypto_sent = 0;
    quic_internal::ep_retire_space_chunks(cslot.sent_chunks, PnSpaceId.Handshake);
    cslot.hs_keys_discarded = true;
}

// ---- Ingress Datagram Processing -------------------------------------------

fn mark_space_ack_needed(cslot: QuicSrvConnSlot&, htype: QuicHeaderType) {
    if htype == QuicHeaderType.Initial {
        cslot.needs_ack_initial = true;
    } else if htype == QuicHeaderType.Handshake {
        cslot.needs_ack_hs = true;
    } else if htype == QuicHeaderType.OneRtt {
        cslot.needs_ack_app = true;
    }
}

fn handle_post_packet_transition(
    eslot:  QuicSrvEndpointSlot&,
    cslot:  QuicSrvConnSlot&,
    htype:  QuicHeaderType,
    now_ns: u64,
) -> bool {
    if htype == QuicHeaderType.Handshake {
        discard_initial_space_on_handshake(cslot);
    }
    if cslot.conn.state == QuicConnState.Draining ||
        cslot.conn.state == QuicConnState.Closing ||
        cslot.conn.state == QuicConnState.Closed {
        let reason = if cslot.conn.state == QuicConnState.Closing { "protocol error" } else { "" };
        close_conn_with_error(eslot, cslot, cslot.conn.close_code, reason, false, now_ns);
        return false;
    }
    return pump_conn_tls_crypto(eslot, cslot, now_ns);
}

struct QuicSrvDgramRxState {
    any_handled:     bool = false,
    saw_1rtt:        bool = false,
    has_non_probing: bool = false,
    is_new:          bool = false,
}

// Processes one coalesced packet at `offset`, advancing `offset` when handled or leaving it unchanged on false.
//
// Example:
//   pkt = <Initial + Handshake>, offset = 0
//   returns: true, offset = consumed Initial length
fn step_coalesced_srv_packet(
    eslot:     QuicSrvEndpointSlot&,
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    pkt:       const u8[:],
    now_ns:    u64,
    plain:     u8[..16384]&,
    offset:    i64&,
    rx_st:     QuicSrvDgramRxState&,
    peer_ip:   const u8[:] = "",
    peer_port: u16         = 0,
) -> bool {
    let off = offset;
    guard off >= 0 && off <= pkt.len else { return false; }
    let tail = pkt[off..];
    let rx_hdr, ok_rx_hdr = quic_internal::parse_quic_packet_pre_hp(cslot.conn, tail, cslot.conn.scid.len as u8);
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    var ack = AckFrame { .. };
    var htype = QuicHeaderType.Initial;
    let consumed, res = process_coalesced_packet(cslot.conn, tail, pkt.len, now_us, ack, plain, htype);
    if !res.handled {
        if !(rx_st.is_new && !rx_st.any_handled)
            && (cslot.conn.state == QuicConnState.Closing || cslot.conn.state == QuicConnState.Closed) {
            let reason = if cslot.conn.state == QuicConnState.Closing { "protocol error" } else { "" };
            close_conn_with_error(eslot, cslot, cslot.conn.close_code, reason, false, now_ns);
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
    if htype == QuicHeaderType.OneRtt {
        rx_st.saw_1rtt = true;
    }
    if res.needs_ack { mark_space_ack_needed(cslot, htype); }
    let pkt_dcid = if ok_rx_hdr { rx_hdr.dcid[..] } else { "" };
    handle_decrypted_plain_frames(
        eslot, cslot, c_idx, htype, plain[..], now_ns, pkt_dcid, peer_ip, peer_port, rx_st.has_non_probing,
    );
    offset = goose_core::add_sat_i64(offset, consumed);
    return handle_post_packet_transition(eslot, cslot, htype, now_ns);
}

inline fn peer_addr_matches_conn(cslot: const QuicSrvConnSlot&, peer_ip: const u8[:], peer_port: u16) -> bool {
    return wire_addr_text_eq(peer_ip, peer_port, cslot.peer_ip[..], cslot.peer_port);
}

inline fn matches_srv_unvalidated_probing(
    cslot: const QuicSrvConnSlot&,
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

fn update_authenticated_peer_addr(
    cslot:     QuicSrvConnSlot&,
    peer_ip:   const u8[:],
    peer_port: u16,
    dgram_len: u64,
    now_ns:    u64 = 0,
) -> bool {
    if peer_addr_matches_conn(cslot, peer_ip, peer_port) {
        return true;
    }
    guard !cslot.conn.migration.migration_disabled else { return true; }
    let new_addr = new_endpoint_addr(peer_ip, peer_port);
    if cslot.conn.migration.has_probing_path
        && addr_eq(cslot.conn.migration.probing_path.remote_addr, new_addr) {
        cslot.conn.migration.probing_path.bytes_received = goose_core::add_sat_u64(
            cslot.conn.migration.probing_path.bytes_received, dgram_len,
        );
        return true;
    }
    var tok: u8[8] = [0; 8];
    defer core::secure_zeroize_slice(tok[..]);
    guard quic_internal::quic_random_bytes(tok[..], cslot.conn.use_system_crypto) else { return false; }
    // RFC 9000 Section 9.3: Validate candidate path via PATH_CHALLENGE/PATH_RESPONSE before switching peer_ip:peer_port.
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
    cslot.has_path_challenge = true;
    cslot.probe_uses_probing_addr = true;
    if now_ns > 0 {
        let pto_ns = goose_core::mul_sat_u64(compute_pto_duration(cslot.conn.rtt, 0, true), 1000);
        cslot.probe_deadline_ns = goose_core::add_sat_u64(now_ns, max(pto_ns, 50000000));
    }
    return true;
}

inline fn maybe_schedule_srv_closing_close_tx(cslot: QuicSrvConnSlot&, now_ns: u64) {
    guard cslot.conn.state == QuicConnState.Closing && !cslot.pending_close_tx else { return; }
    let shift = min(cslot.close_tx_count, 6);
    let interval = QUIC_SRV_CLOSE_MIN_RETRY_NS << shift;
    if cslot.last_close_tx_ns == 0
        || (now_ns >= cslot.last_close_tx_ns && (now_ns - cslot.last_close_tx_ns) >= interval) {
        cslot.pending_close_tx = true;
    }
}

fn process_conn_datagram_packets(
    eslot:     QuicSrvEndpointSlot&,
    c_idx:     i64,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
    is_new:    bool,
) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    if !cslot.conn.validated_address && cslot.conn.state != QuicConnState.Established {
        guard peer_addr_matches_conn(cslot, peer_ip, peer_port) else { return false; }
    }
    if cslot.conn.state == QuicConnState.Closing {
        guard peer_addr_matches_conn(cslot, peer_ip, peer_port) else { return false; }
        guard quic_internal::verify_closing_datagram_authentic(cslot.conn, pkt) else {
            return false;
        }
        cslot.conn.bytes_received = goose_core::add_sat_u64(cslot.conn.bytes_received, pkt.len as u64);
        maybe_schedule_srv_closing_close_tx(cslot, now_ns);
        return true;
    }

    var offset: i64 = 0;
    var rx_st = QuicSrvDgramRxState { is_new: is_new, .. };
    var plain: u8[..16384] = [];
    defer core::secure_zeroize_slice(plain[..]);
    let pkt_len = pkt.len;
    while offset < pkt_len {
        if !step_coalesced_srv_packet(
            eslot, cslot, c_idx, pkt, now_ns, plain, offset, rx_st, peer_ip, peer_port,
        ) {
            break;
        }
    }

    if is_new && !rx_st.any_handled {
        zeroize_and_free_conn_slot(c_idx);
        return false;
    }
    if rx_st.any_handled {
        let same_peer = peer_addr_matches_conn(cslot, peer_ip, peer_port);
        let match_path_resp = cslot.has_path_resp
            && wire_addr_text_eq(cslot.path_resp_ip[..], cslot.path_resp_port, peer_ip, peer_port);
        if match_path_resp {
            cslot.path_resp_bytes_rx = goose_core::add_sat_u64(cslot.path_resp_bytes_rx, pkt.len as u64);
        }
        cslot.last_activity_ns = now_ns;
        cslot.ack_eliciting_sent_since_rx = false;
        if rx_st.saw_1rtt && rx_st.has_non_probing && !same_peer && cslot.handshake_confirmed {
            guard update_authenticated_peer_addr(cslot, peer_ip, peer_port, pkt.len as u64, now_ns) else {
                return false;
            }
        } else if same_peer {
            cslot.conn.bytes_received = goose_core::add_sat_u64(cslot.conn.bytes_received, pkt.len as u64);
        } else if match_path_resp && matches_srv_unvalidated_probing(cslot, peer_ip, peer_port) {
            cslot.conn.migration.probing_path.bytes_received = goose_core::add_sat_u64(
                cslot.conn.migration.probing_path.bytes_received, pkt.len as u64,
            );
        }
    }
    return rx_st.any_handled;
}

// ---- Outbound Packet Assembly & Transmit Scheduler -------------------------

fn select_close_space_and_pn(cslot: const QuicSrvConnSlot&) -> PnSpaceId, QuicHeaderType, u64, bool {
    let app_confirmed = cslot.handshake_confirmed || !cslot.conn.tx_handshake_space.keys_installed;
    if cslot.conn.tx_app_space.keys_installed && app_confirmed {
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

fn advance_space_tx_pn(cslot: QuicSrvConnSlot&, space_id: PnSpaceId) {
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

inline fn encode_srv_close_payload(
    cslot:    const QuicSrvConnSlot&,
    space_id: PnSpaceId,
    plain:    u8[..1500]&,
) -> bool {
    let is_app = cslot.close_is_app && space_id == PnSpaceId.ApplicationData;
    let downgrade_app = cslot.close_is_app && !is_app;
    let err = if downgrade_app { rfc::QUIC_ERR_APPLICATION_ERROR } else { cslot.close_error };
    let reason = if downgrade_app { "" } else { cslot.close_reason[..] };
    return encode_connection_close_frame(err, 0, reason, plain, is_app);
}

fn try_emit_close_packet<B>(
    cslot:   QuicSrvConnSlot&,
    now_ns:  u64,
    now_us:  u64,
    out_pkt: B&,
) -> bool {
    let space_id, htype, pn, has_keys = select_close_space_and_pn(cslot);
    guard has_keys else {
        cslot.pending_close_tx = false;
        return false;
    }
    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard encode_srv_close_payload(cslot, space_id, plain) else {
        cslot.pending_close_tx = false;
        return false;
    }
    var hdr = QuicHeader { header_type: htype, version: cslot.conn.version, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) else { return false; }
    if htype != QuicHeaderType.OneRtt {
        guard hdr.scid.try_set(cslot.conn.scid[..]) else { return false; }
    }
    let budget = quic_internal::ep_calc_remaining_aa_budget(cslot.conn, QUIC_SRV_MAX_DGRAM_OUT);
    guard budget >= goose_core::add_sat_u64(plain.len as u64, 64) else { return false; }
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, space_id, hdr, plain, false, now_us, out_pkt,
    ) else {
        return false;
    }
    advance_space_tx_pn(cslot, space_id);
    cslot.pending_close_tx = false;
    cslot.last_close_tx_ns = now_ns;
    cslot.close_tx_count = goose_core::add_sat_u32(cslot.close_tx_count, 1);
    if cslot.drain_deadline_ns == 0 && now_ns > 0 {
        cslot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
    return true;
}

fn has_crypto_space_tx_work(cslot: const QuicSrvConnSlot&, is_initial: bool) -> i64, bool, bool {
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
    let needs_ack = if is_initial { cslot.needs_ack_initial } else { cslot.needs_ack_hs };
    let has_probe = cslot.ping_probe_pending && cslot.ping_probe_space == space_id;
    let has_work = retx_idx >= 0 || unsent > 0 || needs_ack || has_probe;
    return retx_idx, has_probe, has_work;
}

inline fn restore_crypto_needs_ack(cslot: QuicSrvConnSlot&, space_id: PnSpaceId, saved_ack: bool) {
    if space_id == PnSpaceId.Initial {
        cslot.needs_ack_initial = saved_ack;
    } else {
        cslot.needs_ack_hs = saved_ack;
    }
}

fn seal_crypto_space_packet<B>(
    cslot:          QuicSrvConnSlot&,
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
    let pad_required = out_ack_el || !is_initial;
    if pad_required && pad_target_len > total_est && pad_target_len <= budget {
        let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(pad_target_len, total_est));
    }
    let space_id = if is_initial { PnSpaceId.Initial } else { PnSpaceId.Handshake };
    let htype = if is_initial { QuicHeaderType.Initial } else { QuicHeaderType.Handshake };
    var hdr = QuicHeader { header_type: htype, version: cslot.conn.version, packet_number: pn, .. };
    guard hdr.dcid.try_set(cslot.conn.dcid[..]) && hdr.scid.try_set(cslot.conn.scid[..]) else { return false; }
    guard quic_internal::ep_seal_and_track_packet(
        cslot.conn, space_id, hdr, plain, out_ack_el, now_us, out_pkt,
    ) else {
        return false;
    }
    advance_space_tx_pn(cslot, space_id);
    return true;
}

fn populate_crypto_space_frames(
    cslot:      QuicSrvConnSlot&,
    is_initial: bool,
    retx_idx:   i64,
    has_probe:  bool,
    pn:         u64,
    max_plain:  u64,
    plain:      u8[..1500]&,
    out_ack_el: bool&,
) {
    if is_initial {
        quic_internal::ep_populate_crypto_space_frames(
            cslot.conn.initial_space, cslot.sent_chunks, cslot.tx_init_crypto[..], cslot.tx_init_crypto_sent,
            PnSpaceId.Initial, cslot.needs_ack_initial, retx_idx, has_probe, pn, cslot.ping_probe_pending,
            max_plain, plain, out_ack_el,
        );
        return;
    }
    quic_internal::ep_populate_crypto_space_frames(
        cslot.conn.handshake_space, cslot.sent_chunks, cslot.tx_hs_crypto[..], cslot.tx_hs_crypto_sent,
        PnSpaceId.Handshake, cslot.needs_ack_hs, retx_idx, has_probe, pn, cslot.ping_probe_pending,
        max_plain, plain, out_ack_el,
    );
}

fn emit_crypto_space_packet<B>(
    cslot:          QuicSrvConnSlot&,
    is_initial:     bool,
    budget:         u64,
    now_us:         u64,
    out_pkt:        B&,
    pad_target_len: u64,
    out_ack_el:     bool&,
) -> bool {
    out_ack_el = false;
    let retx_idx, has_probe, has_work = has_crypto_space_tx_work(cslot, is_initial);
    guard has_work else { return false; }

    let ack_space = if is_initial { PnSpaceId.Initial } else { PnSpaceId.Handshake };
    let pn = if is_initial { cslot.next_tx_pn_init } else { cslot.next_tx_pn_hs };
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, ack_space, pn);
    let base_ov: u64 = (if is_initial { 26 } else { 25 }) + (pn_len as u64);
    let cid_len = goose_core::add_sat_u64(cslot.conn.dcid.len as u64, cslot.conn.scid.len as u64);
    let hdr_overhead = goose_core::add_sat_u64(base_ov, cid_len);
    guard budget > goose_core::add_sat_u64(hdr_overhead, 16) else { return false; }
    let max_plain = goose_core::sub_sat_u64(budget, hdr_overhead);

    let saved_ack = if is_initial { cslot.needs_ack_initial } else { cslot.needs_ack_hs };
    let saved_init_sent = cslot.tx_init_crypto_sent;
    let saved_hs_sent = cslot.tx_hs_crypto_sent;
    let saved_ping = cslot.ping_probe_pending;
    let saved_chunks = cslot.sent_chunks;
    var committed = false;
    defer if !committed {
        restore_crypto_needs_ack(cslot, ack_space, saved_ack);
        cslot.tx_init_crypto_sent = saved_init_sent;
        cslot.tx_hs_crypto_sent = saved_hs_sent;
        cslot.ping_probe_pending = saved_ping;
        cslot.sent_chunks = saved_chunks;
    };
    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    populate_crypto_space_frames(
        cslot, is_initial, retx_idx, has_probe, pn, max_plain, plain, out_ack_el,
    );
    guard plain.len > 0 && (plain.len as u64) <= max_plain else {
        return false;
    }
    guard seal_crypto_space_packet(
        cslot, is_initial, pn, hdr_overhead, pad_target_len, budget, now_us, plain, out_ack_el, out_pkt,
    ) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn is_srv_path_resp_unvalidated(cslot: const QuicSrvConnSlot&) -> bool {
    return cslot.path_resp_ip.len > 0 &&
        !(cslot.conn.validated_address && peer_addr_matches_conn(cslot, cslot.path_resp_ip[..], cslot.path_resp_port));
}

fn encode_app_path_frames(
    cslot:          QuicSrvConnSlot&,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    has_path_probe: bool&,
) {
    let path_resp_unvalidated = is_srv_path_resp_unvalidated(cslot);
    if cslot.has_path_resp && !path_resp_unvalidated && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_response_frame(cslot.pending_path_resp, plain) {
            cslot.has_path_resp = false;
            ack_el = true;
            has_path_probe = true;
        }
    }
    if !cslot.probe_uses_probing_addr && cslot.has_path_challenge && cslot.conn.migration.has_probing_path
        && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain {
        if encode_path_challenge_frame(cslot.conn.migration.probing_path.challenge_data, plain) {
            cslot.has_path_challenge = false;
            ack_el = true;
            has_path_probe = true;
        }
    }
}

fn encode_app_window_frames(
    cslot:          QuicSrvConnSlot&,
    pn:             u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    has_path_probe: bool&,
) {
    encode_app_path_frames(cslot, plain, max_plain, ack_el, has_path_probe);
    if cslot.need_max_data_tx && goose_core::add_sat_u64(plain.len as u64, 10) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_max_data_frame(cslot.max_data_tx_val, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.MaxData, 0, cslot.max_data_tx_val, mark, plain, ack_el,
            ) {
                cslot.need_max_data_tx = false;
            }
    }
    quic_internal::ep_try_emit_max_streams_kind(
        cslot.sent_chunks, true, pn, cslot.need_max_streams_bidi_tx,
        cslot.max_streams_bidi_tx_val, plain, max_plain, ack_el,
    );
    quic_internal::ep_try_emit_max_streams_kind(
        cslot.sent_chunks, false, pn, cslot.need_max_streams_uni_tx,
        cslot.max_streams_uni_tx_val, plain, max_plain, ack_el,
    );
}

inline fn encode_app_retire_cid_frames(
    cslot:     QuicSrvConnSlot&,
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
        if encode_retire_conn_id_frame(rseq, plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.RetireConnectionId, rseq, 0, mark, plain, ack_el,
            ) {
                quic_internal::quic_shift_remove_at(cslot.conn.pending_retire_cids, 0);
            } else {
                break;
            }
    }
}

fn encode_app_control_frames(
    cslot:          QuicSrvConnSlot&,
    pn:             u64,
    now_us:         u64,
    plain:          u8[..1500]&,
    max_plain:      u64,
    ack_el:         bool&,
    has_path_probe: bool&,
    paced_ok:       bool,
) {
    quic_internal::ep_encode_space_ack(
        cslot.conn.app_space, cslot.needs_ack_app, max_plain, plain, now_us, cslot.conn.local_ack_delay_exponent,
    );
    if cslot.handshake_done_queued && (plain.len as u64) < max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_handshake_done_frame(plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.HandshakeDone, 0, 0, mark, plain, ack_el,
            ) {
                cslot.handshake_done_queued = false;
            }
    }
    if cslot.has_path_resp && !is_srv_path_resp_unvalidated(cslot) &&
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
    if cslot.new_token_queued && cslot.pending_new_token.len > 0
        && goose_core::add_sat_u64(
            plain.len as u64,
            goose_core::add_sat_u64(4, cslot.pending_new_token.len as u64),
        ) <= max_plain
        && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 1) {
        let mark = plain.len;
        if encode_new_token_frame(cslot.pending_new_token[..], plain)
            && quic_internal::ep_commit_tracked_ctrl_frame(
                cslot.sent_chunks, pn, QuicSentChunkKind.NewToken, 0, 0, mark, plain, ack_el,
            ) {
                cslot.new_token_queued = false;
            }
    }
    encode_app_retire_cid_frames(cslot, pn, plain, max_plain, ack_el);
    encode_app_window_frames(cslot, pn, plain, max_plain, ack_el, has_path_probe);
}

fn try_retx_single_app_chunk(
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    ch_idx:    i64,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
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
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0) else {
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
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0) else {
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
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0) else {
                plain.resize(mark);
                return false;
            }
            ack_el = true;
            return true;
        },
        MaxData => {
            return quic_internal::ep_try_retx_window_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        MaxStreamData => {
            return quic_internal::ep_try_retx_window_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        MaxStreamsBidi => {
            return quic_internal::ep_try_retx_max_streams_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        MaxStreamsUni => {
            return quic_internal::ep_try_retx_max_streams_chunk(
                cslot.conn, cslot.sent_chunks, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        ResetStream => {
            return quic_internal::ep_try_retx_reset_stream_chunk(
                cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        StopSending => {
            return quic_internal::ep_try_retx_stop_sending_chunk(
                cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        StreamData => {
            return quic_internal::ep_try_retx_stream_data_chunk(
                cslot.conn, cslot.sent_chunks, g_quic_srv_streams, g_quic_srv_slabs,
                c_idx, cslot.conn_id, ch_idx, pn, plain, max_plain, ack_el,
            );
        },
        NewToken => {
            let nt_len = goose_core::add_sat_u64(4, cslot.pending_new_token.len as u64);
            guard cslot.pending_new_token.len > 0
                && goose_core::add_sat_u64(plen, nt_len) <= max_plain
                && encode_new_token_frame(cslot.pending_new_token[..], plain) else {
                return false;
            }
            guard quic_internal::ep_commit_retx_chunk(cslot.sent_chunks, ch_idx, pn, 0) else {
                plain.resize(mark);
                return false;
            }
            ack_el = true;
            return true;
        },
        _ => { return false; },
    }
}

fn encode_app_retransmit_chunks(
    cslot:     QuicSrvConnSlot&,
    c_idx:     i64,
    pn:        u64,
    plain:     u8[..1500]&,
    max_plain: u64,
    ack_el:    bool&,
) -> bool {
    var sent_any = false;
    for i in cslot.sent_chunks.len {
        guard i < cslot.sent_chunks.len else { break; }
        let ch .= cslot.sent_chunks[i];
        guard ch.active && ch.retransmit && ch.space == PnSpaceId.ApplicationData else { continue; }
        let is_stream = ch.kind == QuicSentChunkKind.StreamData;
        if try_retx_single_app_chunk(cslot, c_idx, i, pn, plain, max_plain, ack_el) {
            sent_any = true;
            if is_stream { break; }
        }
    }
    return sent_any;
}

inline fn try_pad_srv_probe_packet(
    cslot:          QuicSrvConnSlot&,
    pn:             u64,
    hdr_overhead:   u64,
    budget:         u64,
    has_path_probe: bool,
    plain:          u8[..1500]&,
    out_ack_el:     bool&,
) -> bool {
    var did_pmtu = false;
    if has_path_probe {
        let cur_wire = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
        let target = min(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, budget);
        if target > cur_wire {
            let _ = encode_padding_frame(plain, goose_core::sub_sat_u64(target, cur_wire));
        }
    } else if cslot.dplpmtud_probe_pending && plain.len == 0 {
        let target_pmtu = cslot.conn.dplpmtud.probed_size as u64;
        if target_pmtu > hdr_overhead && target_pmtu <= budget {
            let need_plain = goose_core::sub_sat_u64(target_pmtu, hdr_overhead);
            if generate_ping_probe(need_plain as u32, plain) {
                cslot.dplpmtud_probe_pending = false;
                cslot.has_dplpmtud_probe = true;
                cslot.dplpmtud_probe_pn = pn;
                cslot.dplpmtud_probe_size = target_pmtu as u32;
                out_ack_el = true;
                did_pmtu = true;
            }
        }
    }
    return did_pmtu;
}

fn try_emit_srv_unvalidated_path_resp_packet<B>(
    cslot:      QuicSrvConnSlot&,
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
    let match_probe = matches_srv_unvalidated_probing(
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
    advance_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    return true;
}

fn try_emit_srv_probe_packet<B>(
    cslot:      QuicSrvConnSlot&,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    guard out_pkt.len == 0 else { return false; }
    guard cslot.has_path_challenge && cslot.probe_uses_probing_addr
        && cslot.conn.migration.has_probing_path else {
        return false;
    }
    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), cslot.conn.dcid.len as u64);
    let p_lim = quic_internal::calc_amplification_limit(
        cslot.conn.migration.probing_path.bytes_received,
    );
    let p_rem = goose_core::sub_sat_u64(p_lim, cslot.conn.migration.probing_path.bytes_sent);
    let rem_budget = min(budget, p_rem);
    guard rem_budget >= goose_core::add_sat_u64(hdr_overhead, 10) else {
        cslot.has_path_challenge = false;
        cslot.probe_uses_probing_addr = false;
        return false;
    }
    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    guard encode_path_challenge_frame(
        cslot.conn.migration.probing_path.challenge_data, plain,
    ) else {
        return false;
    }
    // RFC 9000 Section 8.2.1: MUST expand probe to 1200B only when probing path AA allows it.
    if rem_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN {
        let cur_wire = goose_core::add_sat_u64(hdr_overhead, plain.len as u64);
        if rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN > cur_wire {
            let _ = encode_padding_frame(
                plain, goose_core::sub_sat_u64(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, cur_wire),
            );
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
    cslot.has_path_challenge = false;
    cslot.probe_uses_probing_addr = false;
    cslot.tx_override_probing = true;
    out_ack_el = true;
    let _, _ = cslot.conn.pacer.can_send(now_us, tx_bytes);
    advance_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    return true;
}

fn try_emit_app_packet<B>(
    cslot:      QuicSrvConnSlot&,
    c_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    B&,
    out_ack_el: bool&,
) -> bool {
    out_ack_el = false;
    guard cslot.conn.tx_app_space.keys_installed && cslot.conn.state == QuicConnState.Established else {
        return false;
    }
    let path_resp_unvalidated = cslot.has_path_resp && is_srv_path_resp_unvalidated(cslot);
    if path_resp_unvalidated {
        if try_emit_srv_unvalidated_path_resp_packet(cslot, budget, now_us, out_pkt, out_ack_el) {
            return true;
        }
    }
    if cslot.conn.pacer.last_pacing_time_us == 0 && now_us > 0 {
        cslot.conn.pacer.last_pacing_time_us = now_us;
        cslot.conn.pacer.bucket_balance_us = cslot.conn.pacer.burst_allowance_us;
    }
    var pacer_probe = cslot.conn.pacer;
    let _, ok_pace = pacer_probe.can_send(now_us, 0);
    let has_exempt = (cslot.needs_ack_app && cslot.conn.app_space.recv_ranges.len > 0)
        || cslot.handshake_done_queued
        || (cslot.has_path_resp && !path_resp_unvalidated);
    guard ok_pace || has_exempt else { return false; }
    if ok_pace && cslot.has_path_challenge && cslot.probe_uses_probing_addr {
        if try_emit_srv_probe_packet(cslot, budget, now_us, out_pkt, out_ack_el) {
            return true;
        }
    }

    let pn = cslot.next_tx_pn_app;
    let pn_len = quic_internal::ep_calc_pn_len(cslot.conn, PnSpaceId.ApplicationData, pn);
    let hdr_overhead = goose_core::add_sat_u64(17 + (pn_len as u64), cslot.conn.dcid.len as u64);
    guard budget > goose_core::add_sat_u64(hdr_overhead, 4) else { return false; }
    let max_plain = goose_core::sub_sat_u64(budget, hdr_overhead);

    let saved_ack = cslot.needs_ack_app;
    let saved_hs = cslot.handshake_done_queued;
    let saved_cid = cslot.new_cid_queued;
    let saved_nt = cslot.new_token_queued;
    let saved_resp = cslot.has_path_resp;
    let saved_chal = cslot.has_path_challenge;
    let saved_md = cslot.need_max_data_tx;
    let saved_msb = cslot.need_max_streams_bidi_tx;
    let saved_msu = cslot.need_max_streams_uni_tx;
    let saved_ping = cslot.ping_probe_pending;
    let saved_rr = cslot.stream_tx_rr;
    let saved_retire = copy(cslot.conn.pending_retire_cids);
    let saved_chunks = cslot.sent_chunks;
    let saved_fc = cslot.conn.flow_ctrl;
    let saved_streams = cslot.conn.stream_table;
    var committed = false;
    defer if !committed {
        quic_internal::ep_rollback_app_tx_pn_chunks(cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, pn);
        cslot.needs_ack_app = saved_ack;
        cslot.handshake_done_queued = saved_hs;
        cslot.new_cid_queued = saved_cid;
        cslot.new_token_queued = saved_nt;
        cslot.has_path_resp = saved_resp;
        cslot.has_path_challenge = saved_chal;
        cslot.need_max_data_tx = saved_md;
        cslot.need_max_streams_bidi_tx = saved_msb;
        cslot.need_max_streams_uni_tx = saved_msu;
        cslot.ping_probe_pending = saved_ping;
        cslot.stream_tx_rr = saved_rr;
        cslot.conn.pending_retire_cids = saved_retire;
        cslot.sent_chunks = saved_chunks;
        cslot.conn.flow_ctrl = saved_fc;
        cslot.conn.stream_table = saved_streams;
    };

    var plain: u8[..1500] = [];
    defer core::secure_zeroize_slice(plain[..]);
    var has_path_probe = false;
    encode_app_control_frames(cslot, pn, now_us, plain, max_plain, out_ack_el, has_path_probe, ok_pace);
    if ok_pace {
        quic_internal::ep_encode_app_stream_resets(
            cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        quic_internal::ep_encode_app_stream_stop_sendings(
            cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        quic_internal::ep_encode_app_stream_window_updates(
            cslot.sent_chunks, g_quic_srv_streams, c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el,
        );
        let sent_retx = encode_app_retransmit_chunks(cslot, c_idx, pn, plain, max_plain, out_ack_el);
        let in_flight = quic_internal::ep_calc_total_in_flight_bytes(cslot.conn);
        if !sent_retx && in_flight < cslot.conn.bbr.cwnd_bytes
            && cslot.conn.app_space.sent_packets.len < 120
            && quic_internal::ep_has_sent_chunk_room(cslot.sent_chunks, 4) {
            cslot.stream_tx_rr = quic_internal::ep_encode_app_unsent_stream_data(
                cslot.conn, cslot.sent_chunks, g_quic_srv_streams, g_quic_srv_slabs,
                c_idx, cslot.conn_id, pn, plain, max_plain, out_ack_el, 0, cslot.stream_tx_rr,
            );
        }
        if cslot.ping_probe_pending && cslot.ping_probe_space == PnSpaceId.ApplicationData
            && (plain.len as u64) < max_plain && encode_ping_frame(plain) {
            cslot.ping_probe_pending = false;
            out_ack_el = true;
        }
        let _ = try_pad_srv_probe_packet(cslot, pn, hdr_overhead, budget, has_path_probe, plain, out_ack_el);
    } else if has_path_probe {
        let _ = try_pad_srv_probe_packet(cslot, pn, hdr_overhead, budget, true, plain, out_ack_el);
    }
    guard plain.len > 0 && (plain.len as u64) <= max_plain else { return false; }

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
    advance_space_tx_pn(cslot, PnSpaceId.ApplicationData);
    committed = true;
    return true;
}

fn calc_initial_pad_target(cslot: const QuicSrvConnSlot&, rem_budget: u64) -> u64 {
    let has_hs_ack = cslot.needs_ack_hs && cslot.conn.handshake_space.recv_ranges.len > 0;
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

fn emit_conn_closing_datagram<B>(cslot: QuicSrvConnSlot&, now_ns: u64, now_us: u64, out_pkt: B&) -> bool {
    guard cslot.pending_close_tx else { return false; }
    guard cslot.conn.validated_address || can_send(cslot.conn, 128) else {
        cslot.pending_close_tx = false;
        if cslot.drain_deadline_ns == 0 && now_ns > 0 {
            cslot.drain_deadline_ns = goose_core::add_sat_u64(
                now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
            );
        }
        return false;
    }
    return try_emit_close_packet(cslot, now_ns, now_us, out_pkt);
}

fn try_build_conn_datagram<B>(c_idx: i64, now_ns: u64, out_pkt: B&) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    guard cslot.conn.state != QuicConnState.Draining && cslot.conn.state != QuicConnState.Closed else {
        return false;
    }
    if cslot.conn.state == QuicConnState.Closing {
        return emit_conn_closing_datagram(cslot, now_ns, now_us, out_pkt);
    }
    guard !cslot.need_sni_creds else { return false; }

    let out_cap = out_pkt.cap as u64;
    let _, _, has_init_tx = has_crypto_space_tx_work(cslot, true);
    let dgram_cap = min(
        min(max(QUIC_SRV_MAX_DGRAM_OUT, cslot.conn.dplpmtud.current_pmtu), cslot.peer_max_udp_payload),
        out_cap,
    );
    var rem_budget = quic_internal::ep_calc_remaining_aa_budget(cslot.conn, dgram_cap);
    guard rem_budget > 32 else { return false; }
    guard !has_init_tx || (out_cap >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN
        && dgram_cap >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN
        && rem_budget >= rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN) else {
        return false;
    }

    var init_ack_el = false;
    let init_pad = calc_initial_pad_target(cslot, rem_budget);
    let init_budget = if has_init_tx && init_pad == 0 && rem_budget > 128 {
        rem_budget - 128
    } else {
        rem_budget
    };
    let sent_init = emit_crypto_space_packet(cslot, true, init_budget, now_us, out_pkt, init_pad, init_ack_el);
    rem_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(dgram_cap, out_pkt.len as u64),
    );

    var hs_ack_el = false;
    let min_pad = if sent_init && init_ack_el {
        goose_core::sub_sat_u64(rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN, out_pkt.len as u64)
    } else {
        0
    };
    let sent_hs = emit_crypto_space_packet(cslot, false, rem_budget, now_us, out_pkt, min_pad, hs_ack_el);

    rem_budget = quic_internal::ep_calc_remaining_aa_budget(
        cslot.conn, goose_core::sub_sat_u64(dgram_cap, out_pkt.len as u64),
    );
    var app_ack_el = false;
    let sent_app = try_emit_app_packet(cslot, c_idx, rem_budget, now_us, out_pkt, app_ack_el);
    discard_handshake_space_if_confirmed(cslot);

    let any_ack_el = init_ack_el || hs_ack_el || app_ack_el;
    if any_ack_el && !cslot.ack_eliciting_sent_since_rx {
        cslot.last_activity_ns = now_ns;
        cslot.ack_eliciting_sent_since_rx = true;
    }
    return sent_init || sent_hs || sent_app;
}

// ---- Timer & Idle Timeout Helpers ------------------------------------------

inline fn eval_conn_pto(cslot: const QuicSrvConnSlot&, now_us: u64) -> PtoTimerDecision {
    return quic_internal::ep_eval_role_pto(cslot.conn, cslot.sent_chunks, true, cslot.pto_count, now_us);
}

fn schedule_pto_probe_in_space(cslot: QuicSrvConnSlot&, space_id: PnSpaceId) {
    quic_internal::ep_schedule_pto_probe(
        cslot.conn, cslot.sent_chunks, true, space_id,
        cslot.ping_probe_pending, cslot.ping_probe_space,
    );
}

inline fn process_closing_conn_timeout(cslot: QuicSrvConnSlot&, c_idx: i64, now_ns: u64) {
    if cslot.drain_deadline_ns == 0 && now_ns > 0 {
        cslot.drain_deadline_ns = goose_core::add_sat_u64(
            now_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
        return;
    }
    if cslot.drain_deadline_ns > 0 && now_ns >= cslot.drain_deadline_ns {
        zeroize_and_free_conn_slot(c_idx);
    }
}

fn retry_srv_deferred_events(eslot: QuicSrvEndpointSlot&, cslot: QuicSrvConnSlot&, c_idx: i64) {
    if cslot.need_sni_creds && !cslot.sni_event_emitted {
        let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
        cslot.sni_event_emitted = enqueue_srv_event(
            eslot, QuicServerEventKind.NeedSniCredentials, cslot.conn_id, 0, sni[..], 0,
        );
    }
    if cslot.conn.state == QuicConnState.Established && !cslot.hs_complete_emitted {
        let sni = tls::quic_tls_server_client_sni(cslot.tls_srv);
        cslot.hs_complete_emitted = enqueue_srv_event(
            eslot, QuicServerEventKind.HandshakeComplete, cslot.conn_id, 0, sni[..], 0,
        );
    }
    for i in cslot.conn.stream_table.streams.len {
        guard i < cslot.conn.stream_table.streams.len else { break; }
        let qstream .= cslot.conn.stream_table.streams[i];
        let sid = qstream.stream_id;
        let s_slot = quic_internal::ep_stream_find_or_alloc(
            g_quic_srv_streams, c_idx, cslot.conn_id, sid, false,
        );
        guard s_slot >= 0 && s_slot < g_quic_srv_streams.slots.len else { continue; }
        let rx .= g_quic_srv_streams.slots[s_slot].rx;
        guard !quic_internal::ep_is_rx_stream_aborted(qstream, rx) else { continue; }
        if quic_internal::ep_poll_rx_readable_signal(rx) {
            let queued = enqueue_srv_event(
                eslot, QuicServerEventKind.StreamReadable, cslot.conn_id, sid, "", 0,
            );
            if !queued {
                rx.rx_readable_queued = false;
                return;
            }
        }
    }
}

fn process_conn_timeout(eslot: QuicSrvEndpointSlot&, c_idx: i64, now_ns: u64) {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    if cslot.conn.state == QuicConnState.Closing ||
        cslot.conn.state == QuicConnState.Draining ||
        cslot.conn.state == QuicConnState.Closed {
        process_closing_conn_timeout(cslot, c_idx, now_ns);
        return;
    }
    let idle_dl = quic_internal::ep_calc_idle_deadline_ns(
        cslot.conn, cslot.idle_timeout_ms, cslot.last_activity_ns,
    );
    if idle_dl > 0 && now_ns >= idle_dl {
        // RFC 9000 Section 10.1: Idle Timeout - Silently close and discard connection state.
        if !cslot.close_event_emitted {
            cslot.close_event_emitted = enqueue_srv_event(
                eslot, QuicServerEventKind.ConnectionClosed, cslot.conn_id, 0, "", 0,
            );
        }
        zeroize_and_free_conn_slot(c_idx);
        return;
    }
    retry_srv_deferred_events(eslot, cslot, c_idx);
    let now_us, _ = goose_core::div_rem_u64(now_ns, 1000);
    discard_expired_prev_keys(cslot.conn, now_us);
    on_search_timer(cslot.conn.dplpmtud, now_us / 1000);
    if cslot.probe_deadline_ns > 0 && now_ns >= cslot.probe_deadline_ns {
        let p_lim = quic_internal::calc_amplification_limit(
            cslot.conn.migration.probing_path.bytes_received,
        );
        if cslot.conn.migration.probing_path.bytes_sent < p_lim && retry_probe(cslot.conn.migration) {
            cslot.has_path_challenge = true;
            cslot.probe_uses_probing_addr = true;
            let pto_ns = goose_core::mul_sat_u64(compute_pto_duration(cslot.conn.rtt, 0, true), 1000);
            let mult = min(cslot.conn.migration.probing_path.retry_count, 3);
            cslot.probe_deadline_ns = goose_core::add_sat_u64(now_ns, max(pto_ns, 50000000) << mult);
        } else {
            cslot.probe_deadline_ns = 0;
        }
    }
    let dec = eval_conn_pto(cslot, now_us);
    if dec.mode == PtoTimerMode.LossTime && dec.target_time_us > 0 && now_us >= dec.target_time_us {
        quic_internal::ep_run_loss_detection(
            cslot.conn, cslot.sent_chunks, dec.space_id, now_us,
            cslot.has_dplpmtud_probe, cslot.dplpmtud_probe_pn,
        );
        return;
    }
    if (dec.mode == PtoTimerMode.StandardPto || dec.mode == PtoTimerMode.AntiDeadlock)
        && dec.target_time_us > 0 && now_us >= dec.target_time_us {
        // RFC 9002 Section 6.2.4: Retransmit unacked data or emit PING probe on PTO / AntiDeadlock.
        cslot.pto_count = min(goose_core::add_sat_u32(cslot.pto_count, 1), 16);
        schedule_pto_probe_in_space(cslot, dec.space_id);
    }
}

// ---- Public Sans-IO QUIC Server Endpoint API ------------------------------

// Opens a thread-local multi-client sans-IO QUIC server endpoint.
fn quic_server_open(
    alpn_wire:       const u8[:],
    max_conns:       i32                 = 256,
    idle_timeout_ms: u64                 = 30000,
    enable_retry:    bool                = false,
    tls_backend:     tls::TlsBackendKind = tls::TlsBackendKind.PureGoose,
) -> QuicServerEndpoint {
    guard alpn_wire.len <= 255 && max_conns > 0 else { return QuicServerEndpoint { .. }; }
    let srv_backend, srv_use_sys, ok_b = resolve_quic_endpoint_backend(tls_backend, false);
    guard ok_b else { return QuicServerEndpoint { .. }; }
    let ep_h, ok_ep = core::nest_arena_acquire(
        g_quic_srv_endpoints,
        g_quic_srv_endpoints_fs,
        QUIC_SRV_MAX_ENDPOINTS as! i32,
        QuicSrvEndpointSlot { .. },
    );
    guard ok_ep && ep_h.slot_idx >= 0 && ep_h.slot_idx < g_quic_srv_endpoints.len else {
        return QuicServerEndpoint { .. };
    }
    let idx = ep_h.slot_idx;
    let gen = ep_h.generation;
    guard idx >= 0 && idx < g_quic_srv_endpoints.len else { return QuicServerEndpoint { .. }; }
    let eslot .= g_quic_srv_endpoints[idx].value;
    eslot = QuicSrvEndpointSlot {
        active:            true,
        generation:        gen,
        enable_retry:      enable_retry,
        max_conns:         min(max_conns, QUIC_SRV_MAX_CONNS_CAP),
        idle_timeout_ms:   idle_timeout_ms,
        tls_backend:       srv_backend,
        use_system_crypto: srv_use_sys,
        ..
    };
    guard eslot.alpn_wire.try_set(alpn_wire)
        && quic_internal::quic_random_bytes(eslot.reset_secret[..], srv_use_sys)
        && quic_internal::quic_random_bytes(eslot.retry_secret[..], srv_use_sys) else {
        let _ = core::nest_release_with(g_quic_srv_endpoints[..], g_quic_srv_endpoints_fs, ep_h) { v =>
            core::secure_zeroize_32(v.reset_secret);
            core::secure_zeroize_16(v.retry_secret);
            v = QuicSrvEndpointSlot { .. };
        };
        return QuicServerEndpoint { .. };
    }
    return QuicServerEndpoint { slot_idx: idx, generation: gen };
}

// Enables or disables stateless Retry address validation on `ep`.
fn quic_server_set_retry(ep: QuicServerEndpoint&, enabled: bool) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    g_quic_srv_endpoints[ep_idx].value.enable_retry = enabled;
    return true;
}

// Closes `ep`, releasing all connections and zeroizing all QUIC and TLS cryptographic secrets.
fn quic_server_close(ep: QuicServerEndpoint&) {
    let ep_idx = lookup_live_ep_idx(ep);
    let ep_h = core::NestHandle { slot_idx: ep.slot_idx, generation: ep.generation };
    ep = QuicServerEndpoint { .. };
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return; }
    let ep_gen = g_quic_srv_endpoints[ep_idx].value.generation;
    for i in g_quic_srv_conns.len {
        guard i < g_quic_srv_conns.len else { break; }
        let slot .= g_quic_srv_conns[i];
        if slot.molt.phase == core::MoltPhase.Live
            && slot.value.active && slot.value.ep_idx == ep_idx && slot.value.ep_gen == ep_gen {
            zeroize_and_free_conn_slot(i);
        }
    }
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return; }
    clear_ep_event_queue(g_quic_srv_endpoints[ep_idx].value);
    let ok = core::nest_release_with(g_quic_srv_endpoints[..], g_quic_srv_endpoints_fs, ep_h) { v =>
        core::secure_zeroize_32(v.reset_secret);
        core::secure_zeroize_16(v.retry_secret);
        v = QuicSrvEndpointSlot { .. };
    };
    guard ok else { return; }
    if g_quic_srv_endpoints_fs.live_count == 0 {
        let _ = quic_server_trim_arenas();
    }
}

// Returns cumulative event-drop counters for `ep`.
fn quic_server_drop_stats(ep: const QuicServerEndpoint&) -> QuicServerDropStats {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return QuicServerDropStats { .. }; }
    return g_quic_srv_endpoints[ep_idx].value.drops;
}

// Reclaims trailing free slots across global server endpoint, connection, event, slab, and stream
// arenas while preserving ABA generation counters. Returns total reclaimed slots.
fn quic_server_trim_arenas() -> i64 {
    var trimmed = core::nest_arena_trim(g_quic_srv_conns, g_quic_srv_conns_fs);
    trimmed += core::nest_arena_trim(g_quic_srv_events, g_quic_srv_events_fs);
    trimmed += core::nest_arena_trim(g_quic_srv_endpoints, g_quic_srv_endpoints_fs);
    trimmed += quic_internal::ep_slab_pool_trim(g_quic_srv_slabs, g_quic_srv_free_slab);
    trimmed += quic_internal::ep_stream_arena_trim(g_quic_srv_streams);
    if g_quic_srv_conns_fs.live_count == 0 {
        quic_internal::ep_conn_id_map_clear(g_quic_srv_conn_id_map, g_quic_srv_conn_id_count);
        quic_internal::ep_cid_map_clear(g_quic_srv_cid_map, g_quic_srv_cid_count);
    }
    return trimmed;
}

fn push_vn_u32_be(out: u8[..540]&, val: u32) -> bool {
    guard out.cap - out.len >= 4 else { return false; }
    out.append_u32_be(val);
    return true;
}

// Queues a stateless Version Negotiation packet for unsupported long-header versions (RFC 9000 Section 6.1).
fn handle_unsupported_version_datagram(
    eslot:     QuicSrvEndpointSlot&,
    pkt:       const u8[:],
    raw_ver:   u32,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    // RFC 9000 Section 6.1: Sending Version Negotiation Packets - Ignore Version == 0 and datagrams < 1200 bytes.
    guard raw_ver != rfc::QUIC_VERSION_NEGOTIATION
        && pkt.len >= (rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN as i64) else {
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
    guard eslot.stateless_tx.len < eslot.stateless_tx.cap else { return false; }

    var item = QuicSrvStatelessTx { peer_port: peer_port, .. };
    // RFC 9000 Section 17.2.1: Version Negotiation Packet - Long Header bit 0x80 set, Version 0, echoed CIDs.
    let first_byte: u8 = 0xC0;
    guard item.peer_ip.try_set(peer_ip)
        && item.pkt.try_push(first_byte)
        && push_vn_u32_be(item.pkt, rfc::QUIC_VERSION_NEGOTIATION)
        && item.pkt.try_push(scid.len as u8)
        && item.pkt.try_append(scid)
        && item.pkt.try_push(dcid.len as u8)
        && item.pkt.try_append(dcid)
        && push_vn_u32_be(item.pkt, rfc::QUIC_VERSION_1)
        && push_vn_u32_be(item.pkt, rfc::QUIC_VERSION_2) else {
        return false;
    }
    guard eslot.stateless_tx.try_push(item) else { return false; }
    return true;
}

fn poll_stateless_tx<B>(
    eslot:         QuicSrvEndpointSlot&,
    out_pkt:       B&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard eslot.stateless_tx.len > 0 else { return false; }
    let front = eslot.stateless_tx[0];
    guard out_pkt.try_set(front.pkt[..]) && out_peer_ip.try_set(front.peer_ip[..]) else {
        return false;
    }
    out_peer_port = front.peer_port;
    quic_internal::quic_shift_remove_at(eslot.stateless_tx, 0);
    return true;
}

fn feed_long_datagram(
    eslot:     QuicSrvEndpointSlot&,
    ep_idx:    i64,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    if pkt.len >= 7 {
        let raw_ver = quic_internal::quic_read_be_u32(pkt[1..]);
        if raw_ver != rfc::QUIC_VERSION_1 && raw_ver != rfc::QUIC_VERSION_2 {
            return handle_unsupported_version_datagram(eslot, pkt, raw_ver, peer_ip, peer_port);
        }
    }
    guard pkt.len > 0 else { return false; }
    let hdr, ok_h = quic_internal::parse_quic_long_header(
        pkt, pkt[0], quic_internal::QuicHeaderOptions { is_masked: true, .. },
    );
    guard ok_h && (hdr.version == rfc::QUIC_VERSION_1 || hdr.version == rfc::QUIC_VERSION_2) else {
        return false;
    }
    let is_init = hdr.header_type == QuicHeaderType.Initial;
    if is_init && pkt.len < (rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN as i64) {
        return false;
    }
    var c_idx = find_conn_by_dcid(ep_idx, eslot.generation, hdr.dcid[..], is_init);
    var is_new = false;
    if c_idx < 0 {
        guard is_init else { return false; }
        c_idx = accept_new_initial_conn(ep_idx, pkt, hdr, peer_ip, peer_port, now_ns);
        guard c_idx >= 0 else { return false; }
        is_new = true;
    }
    return process_conn_datagram_packets(eslot, c_idx, pkt, peer_ip, peer_port, now_ns, is_new);
}

const QUIC_SRV_RESET_WINDOW_NS: u64 = 100000000;
const QUIC_SRV_RESET_BURST_MAX: u32 = 8;

fn maybe_queue_stateless_reset(
    eslot:     QuicSrvEndpointSlot&,
    pkt:       const u8[:],
    dcid:      const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    // RFC 9000 Section 10.3: Stateless Reset - Require > 42B trigger and emit strictly shorter response.
    guard pkt.len > 42 && eslot.stateless_tx.len < eslot.stateless_tx.cap else { return false; }
    if now_ns < eslot.stateless_reset_window_ns
        || goose_core::sub_sat_u64(now_ns, eslot.stateless_reset_window_ns) >= QUIC_SRV_RESET_WINDOW_NS {
        eslot.stateless_reset_window_ns = now_ns;
        eslot.stateless_reset_count = 0;
    }
    guard eslot.stateless_reset_count < QUIC_SRV_RESET_BURST_MAX else { return false; }

    let rand_len = min(goose_core::sub_sat_i64(pkt.len, 17), 25);
    guard rand_len >= 5 else { return false; }
    var rand_bytes: u8[..25] = [];
    rand_bytes.resize(rand_len, 0);
    guard quic_internal::quic_random_bytes(rand_bytes[..], eslot.use_system_crypto) else { return false; }

    let reset_tok_v, ok_reset_tok = derive_srv_reset_token(eslot, dcid);
    guard ok_reset_tok else { return false; }
    var reset_tok = reset_tok_v;
    defer core::secure_zeroize_16(reset_tok);

    var item = QuicSrvStatelessTx { peer_port: peer_port, .. };
    guard item.peer_ip.try_set(peer_ip)
        && encode_stateless_reset_packet(rand_bytes[..], reset_tok, item.pkt) else {
        return false;
    }
    guard item.pkt.len < pkt.len && eslot.stateless_tx.try_push(item) else { return false; }
    eslot.stateless_reset_count += 1;
    return true;
}

// Feeds an inbound UDP datagram from `(peer_ip, peer_port)` into `ep`, demultiplexing by DCID.
fn quic_server_feed_datagram(
    ep:        QuicServerEndpoint&,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len
        && pkt.len > 0 && peer_ip.len > 0 && peer_ip.len <= 64 && peer_port != 0 else {
        return false;
    }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;

    if (pkt[0] & 0x80) == 0 {
        guard pkt.len >= QUIC_SRV_SHORT_PKT_MIN_LEN else { return false; }
        let dcid = pkt[1..QUIC_SRV_SHORT_PKT_MIN_LEN];
        let c_idx = find_conn_by_dcid(ep_idx, eslot.generation, dcid, false);
        if c_idx < 0 {
            // RFC 9000 Section 17.3.1: 1-RTT Packet - Drop unmatched packets with Fixed Bit = 0
            // instead of emitting a Stateless Reset (preserves RFC 9287 grease_quic_bit on live conns).
            guard (pkt[0] & 0x40) != 0 else { return false; }
            return maybe_queue_stateless_reset(eslot, pkt, dcid, peer_ip, peer_port, now_ns);
        }
        return process_conn_datagram_packets(eslot, c_idx, pkt, peer_ip, peer_port, now_ns, false);
    }
    return feed_long_datagram(eslot, ep_idx, pkt, peer_ip, peer_port, now_ns);
}

// Feeds an inbound UDP datagram using a binary `QuicWireAddr` instead of an ASCII IP string.
fn quic_server_feed_datagram_addr(
    ep:     QuicServerEndpoint&,
    pkt:    const u8[:],
    peer:   const QuicWireAddr&,
    now_ns: u64,
) -> bool {
    var ip_text: u8[..64] = [];
    guard wire_addr_to_text(peer, ip_text) else { return false; }
    return quic_server_feed_datagram(ep, pkt, ip_text[..], peer.port, now_ns);
}

// Feeds an inbound UDP datagram using 4/16 raw IP octets and a port.
fn quic_server_feed_datagram_bin(
    ep:        QuicServerEndpoint&,
    pkt:       const u8[:],
    ip_bytes:  const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    let peer, ok = new_wire_addr(ip_bytes, peer_port);
    guard ok else { return false; }
    return quic_server_feed_datagram_addr(ep, pkt, peer, now_ns);
}

fn complete_stream_reset_on_poll(
    eslot:  const QuicSrvEndpointSlot&,
    ep_idx: i64,
    node:   const QuicSrvEventNode&,
) {
    guard node.kind == QuicServerEventKind.StreamReset else { return; }
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, node.conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    let st_idx, found = find_stream(cslot.conn.stream_table, node.stream_id);
    if found && st_idx >= 0 && st_idx < cslot.conn.stream_table.streams.len {
        let _ = on_app_read_reset(cslot.conn.stream_table.streams[st_idx]);
        try_reclaim_single_stream(cslot, c_idx, node.stream_id);
    }
}

// Pops the next pending connection or stream event into `out_ev`.
fn quic_server_poll_event(ep: QuicServerEndpoint&, out_ev: QuicServerEvent&) -> bool {
    out_ev = QuicServerEvent { .. };
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let ev_h, ok_ev = core::nest_fifo_pop(g_quic_srv_events[..], eslot.ev_fifo);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_srv_events.len else { return false; }
    eslot.pending_events = goose_core::sub_sat_u32(eslot.pending_events, 1);

    let node = g_quic_srv_events[ev_idx].value;
    out_ev = QuicServerEvent {
        kind:       node.kind,
        conn_id:    node.conn_id,
        stream_id:  node.stream_id,
        sni:        node.sni,
        error_code: node.error_code,
    };
    complete_stream_reset_on_poll(eslot, ep_idx, node);
    free_srv_event_node(ev_h);
    return true;
}

// Supplies leaf/fullchain PEM certificate and private key for a connection paused on `NeedSniCredentials`.
fn quic_server_set_credentials_pem(
    ep:       QuicServerEndpoint&,
    conn_id:  u64,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard cslot.need_sni_creds else { return false; }

    cslot.need_sni_creds = false;
    let st = tls::quic_tls_server_set_credentials_pem(cslot.tls_srv, cert_pem, key_pem);
    return apply_tls_status(eslot, cslot, st, 0);
}

fn try_poll_conn_slot_transmit<B>(
    eslot:         const QuicSrvEndpointSlot&,
    ep_idx:        i64,
    c_idx:         i64,
    now_ns:        u64,
    out_pkt:       B&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation else { return false; }
    cslot.tx_override_probing = false;
    let had_resp = cslot.has_path_resp;
    guard try_build_conn_datagram(c_idx, now_ns, out_pkt) else {
        cslot.tx_override_probing = false;
        return false;
    }
    if cslot.tx_override_probing && cslot.conn.migration.has_probing_path {
        cslot.tx_override_probing = false;
        let paddr .= cslot.conn.migration.probing_path.remote_addr;
        guard out_peer_ip.try_set(paddr.ip[..]) else { return false; }
        out_peer_port = paddr.port;
        return true;
    }
    if had_resp && !cslot.has_path_resp && cslot.path_resp_ip.len > 0 {
        guard out_peer_ip.try_set(cslot.path_resp_ip[..]) else { return false; }
        out_peer_port = cslot.path_resp_port;
        cslot.path_resp_ip.clear();
        cslot.path_resp_port = 0;
        return true;
    }
    guard out_peer_ip.try_set(cslot.peer_ip[..]) else { return false; }
    out_peer_port = cslot.peer_port;
    return true;
}

// Serializes the next ready encrypted UDP datagram (Initial, Handshake, and/or 1-RTT) for any connection.
fn quic_server_poll_transmit<B>(
    ep:            QuicServerEndpoint&,
    now_ns:        u64,
    out_pkt:       B&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    out_pkt.clear();
    out_peer_ip.clear();
    out_peer_port = 0;
    var committed = false;
    defer if !committed {
        out_pkt.clear();
        out_peer_ip.clear();
        out_peer_port = 0;
    };

    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    if poll_stateless_tx(eslot, out_pkt, out_peer_ip, out_peer_port) {
        committed = true;
        return true;
    }
    guard g_quic_srv_conns.len > 0 else { return false; }
    let total = g_quic_srv_conns.len;
    var c_idx = if eslot.tx_rr_cursor >= 0 && eslot.tx_rr_cursor < total { eslot.tx_rr_cursor } else { 0 };

    for _ in total {
        let next_idx = c_idx + 1;
        let wrapped_next = if next_idx >= total { 0 } else { next_idx };
        if try_poll_conn_slot_transmit(eslot, ep_idx, c_idx, now_ns, out_pkt, out_peer_ip, out_peer_port) {
            eslot.tx_rr_cursor = wrapped_next;
            committed = true;
            return true;
        }
        c_idx = wrapped_next;
    }
    return false;
}

// Emits the next ready encrypted UDP datagram into the caller-owned slot `out_pkt`.
// Returns datagram bytes written (0 when no datagram is ready).
fn quic_server_poll_transmit_into(
    ep:            QuicServerEndpoint&,
    now_ns:        u64,
    out_pkt:       u8[:],
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> i64 {
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_server_poll_transmit(ep, now_ns, sink, out_peer_ip, out_peer_port) else { return 0; }
    return sink.len;
}

// Slice-output variant reporting datagram bytes through `out_len`.
fn quic_server_poll_transmit_into(
    ep:            QuicServerEndpoint&,
    now_ns:        u64,
    out_pkt:       u8[:],
    out_len:       i64&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    out_len = 0;
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_server_poll_transmit(ep, now_ns, sink, out_peer_ip, out_peer_port) else {
        return false;
    }
    out_len = sink.len;
    return true;
}

// Emits the next encrypted datagram and reports the peer as a binary address.
fn quic_server_poll_transmit_addr<B>(
    ep:       QuicServerEndpoint&,
    now_ns:   u64,
    out_pkt:  B&,
    out_peer: QuicWireAddr&,
) -> bool {
    var ip_text:   u8[..64] = [];
    var peer_port: u16      = 0;
    guard quic_server_poll_transmit(ep, now_ns, out_pkt, ip_text, peer_port) else { return false; }
    let addr, ok = wire_addr_from_text(ip_text[..], peer_port);
    guard ok else { return false; }
    out_peer = addr;
    return true;
}

// Writes the next encrypted datagram into `out_pkt` and reports the peer as a binary address.
fn quic_server_poll_transmit_addr_into(
    ep:       QuicServerEndpoint&,
    now_ns:   u64,
    out_pkt:  u8[:],
    out_peer: QuicWireAddr&,
) -> i64 {
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_server_poll_transmit_addr(ep, now_ns, sink, out_peer) else { return 0; }
    return sink.len;
}

// Slice-output binary-address variant reporting datagram bytes through `out_len`.
fn quic_server_poll_transmit_addr_into(
    ep:       QuicServerEndpoint&,
    now_ns:   u64,
    out_pkt:  u8[:],
    out_len:  i64&,
    out_peer: QuicWireAddr&,
) -> bool {
    out_len = 0;
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_server_poll_transmit_addr(ep, now_ns, sink, out_peer) else { return false; }
    out_len = sink.len;
    return true;
}

inline fn calc_single_conn_deadline_ns(cslot: const QuicSrvConnSlot&) -> u64 {
    if cslot.conn.state == QuicConnState.Closing ||
        cslot.conn.state == QuicConnState.Draining ||
        cslot.conn.state == QuicConnState.Closed {
        if cslot.drain_deadline_ns > 0 {
            return cslot.drain_deadline_ns;
        }
        return goose_core::add_sat_u64(
            cslot.last_activity_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
    let idle_dl = quic_internal::ep_calc_idle_deadline_ns(
        cslot.conn, cslot.idle_timeout_ms, cslot.last_activity_ns,
    );
    let dec = eval_conn_pto(cslot, 0);
    let pto_dl = if dec.target_time_us > 0 { goose_core::mul_sat_u64(dec.target_time_us, 1000) } else { 0 };
    var earliest = if idle_dl > 0 && pto_dl > 0 { min(idle_dl, pto_dl) } else { max(idle_dl, pto_dl) };
    if cslot.probe_deadline_ns > 0 {
        let p = cslot.probe_deadline_ns;
        earliest = if earliest > 0 { min(earliest, p) } else { p };
    }
    return earliest;
}

// Returns the earliest absolute monotonic timeout deadline in nanoseconds across all connections, or 0.
fn quic_server_next_timeout_ns(ep: const QuicServerEndpoint&) -> u64 {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return 0; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    var earliest = 0 as u64;

    for i in g_quic_srv_conns.len {
        let cslot .= g_quic_srv_conns[i].value;
        guard cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation else { continue; }
        let conn_dl = calc_single_conn_deadline_ns(cslot);
        if conn_dl > 0 && (earliest == 0 || conn_dl < earliest) {
            earliest = conn_dl;
        }
    }
    return earliest;
}

// Fires expired loss-detection, PTO retransmission, draining, and idle-timeout timers at `now_ns`.
fn quic_server_on_timeout(ep: QuicServerEndpoint&, now_ns: u64) {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    for i in g_quic_srv_conns.len {
        guard i < g_quic_srv_conns.len else { break; }
        let cslot .= g_quic_srv_conns[i].value;
        if cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation {
            process_conn_timeout(eslot, i, now_ns);
        }
    }
}

// Reads contiguous received bytes from `stream_id` into `out`, setting `out_fin` on stream EOF.
fn quic_server_stream_read<B>(
    ep:        QuicServerEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       B&,
    out_fin:   bool&,
    max_bytes: u64 = 0xFFFFFFFFFFFFFFFF,
) -> i64 {
    out_fin = false;
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return -1; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return -1; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { return -1; }

    let n_read, need_md, new_md = quic_internal::ep_read_stream_bytes(
        cslot.conn, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        c_idx, conn_id, stream_id, out, out_fin, max_bytes,
    );
    guard n_read >= 0 else { return -1; }
    if need_md {
        cslot.need_max_data_tx = true;
        cslot.max_data_tx_val = new_md;
    }
    try_reclaim_single_stream(cslot, c_idx, stream_id);
    return n_read;
}

// Reads contiguous received bytes directly into the caller-owned slice `out`.
fn quic_server_stream_read_into(
    ep:        QuicServerEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[:],
    out_fin:   bool&,
) -> i64 {
    var sink = core::new_slice_sink(out);
    let n_read = quic_server_stream_read(
        ep, conn_id, stream_id, sink, out_fin, out.len as u64,
    );
    return if n_read >= 0 { sink.len } else { -1 };
}

// Enqueues stream data (and optional FIN) for flow-controlled transmission on `stream_id`.
fn quic_server_stream_write(
    ep:        QuicServerEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return 0, false; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return 0, false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established && cslot.conn.tx_app_space.keys_installed else {
        return 0, false;
    }
    return quic_internal::ep_write_stream_bytes(
        cslot.conn, QuicRole.Server, g_quic_srv_streams, g_quic_srv_slabs, g_quic_srv_free_slab,
        c_idx, conn_id, stream_id, data, fin,
    );
}

// Closes connection `conn_id` cleanly by queuing an immediate RFC 9000 Section 10.2 `CONNECTION_CLOSE`.
fn quic_server_close_conn(
    ep:        QuicServerEndpoint&,
    conn_id:   u64,
    app_error: u64,
    reason:    const u8[:],
) {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    close_conn_with_error(eslot, cslot, app_error, reason, true, 0);
    cslot.drain_deadline_ns = 0;
}

// Initiates a 1-RTT Key Update on `conn_id` respecting RFC 9001 Section 6.2 preconditions.
fn quic_server_initiate_key_update(ep: QuicServerEndpoint&, conn_id: u64) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let c_idx = find_conn_idx_by_id(ep_idx, g_quic_srv_endpoints[ep_idx].value.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    return initiate_connection_key_update(g_quic_srv_conns[c_idx].value.conn);
}

// Selects the active congestion control algorithm (`Bbr` or `Cubic`) for `conn_id`.
fn quic_server_set_cc(ep: QuicServerEndpoint&, conn_id: u64, algo: QuicCcAlgorithm) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let c_idx = find_conn_idx_by_id(ep_idx, g_quic_srv_endpoints[ep_idx].value.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    set_congestion_control(g_quic_srv_conns[c_idx].value.conn, algo);
    return true;
}

// Issues a fresh encrypted `NEW_TOKEN` address-validation frame to `conn_id`.
fn quic_server_send_new_token(ep: QuicServerEndpoint&, conn_id: u64, now_ns: u64) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let eslot .= g_quic_srv_endpoints[ep_idx].value;
    let c_idx = find_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established else { return false; }
    var tok: u8[..128] = [];
    guard seal_srv_address_token(
        eslot, QUIC_SRV_NEW_TOKEN_VERSION, "", cslot.peer_ip[..], cslot.peer_port, now_ns, "", tok,
    ) else {
        return false;
    }
    guard cslot.pending_new_token.try_set(tok[..]) else { return false; }
    cslot.new_token_queued = true;
    return true;
}

// Schedules a DPLPMTUD probe packet on `conn_id` for the current candidate PMTU.
fn quic_server_trigger_pmtu_probe(ep: QuicServerEndpoint&, conn_id: u64) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_srv_endpoints.len else { return false; }
    let c_idx = find_conn_idx_by_id(ep_idx, g_quic_srv_endpoints[ep_idx].value.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_srv_conns.len else { return false; }
    let cslot .= g_quic_srv_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established
        && cslot.conn.dplpmtud.probed_size <= (cslot.peer_max_udp_payload as u32) else {
        return false;
    }
    cslot.dplpmtud_probe_pending = true;
    return true;
}

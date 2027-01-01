// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// ============================================================================
// Public Sans-IO bidirectional QuicEndpoint API.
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
import .migration;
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
import .endpoint_tx;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Public Sans-IO Bidirectional QuicEndpoint API -------------------------

// Opens a thread-local bidirectional sans-IO QUIC endpoint supporting simultaneous dial and accept.
fn quic_endpoint_open(cfg: const QuicEndpointConfig&) -> QuicEndpoint, bool {
    guard cfg.alpn_wire.len <= 255
        && (cfg.preferred_version == rfc::QUIC_VERSION_1 || cfg.preferred_version == rfc::QUIC_VERSION_2)
        && cfg.max_conns > 0
        && cfg.max_conns <= QUIC_EP_MAX_CONNS_CAP
        && cfg.max_datagram_frame_size <= rfc::QUIC_VARINT_MAX
        // Defense(mp-max-path-id-bound): Caps advertised initial_max_path_id at 63 so peers cannot
        // exhaust the 32-entry sparse abandoned_ranges table and trigger false PROTOCOL_VIOLATION.
        && (!cfg.enable_multipath || cfg.initial_max_path_id <= 63) else {
        return QuicEndpoint { .. }, false;
    }
    let _, ep_use_sys, ok_b = resolve_quic_endpoint_backend(
        cfg.tls_backend, cfg.default_creds.kind == QuicEndpointCredsKind.Rpk,
    );
    guard ok_b else { return QuicEndpoint { .. }, false; }
    let ep_h, ok_ep = core::nest_arena_acquire(
        g_quic_ep_endpoints,
        g_quic_ep_endpoints_fs,
        QUIC_EP_MAX_ENDPOINTS as! i32,
        QuicEpEndpointSlot { .. },
    );
    guard ok_ep && ep_h.slot_idx >= 0 && ep_h.slot_idx < g_quic_ep_endpoints.len else {
        return QuicEndpoint { .. }, false;
    }
    let idx = ep_h.slot_idx;
    let gen = ep_h.generation;
    guard idx >= 0 && idx < g_quic_ep_endpoints.len else { return QuicEndpoint { .. }, false; }
    let eslot .= g_quic_ep_endpoints[idx].value;
    eslot = QuicEpEndpointSlot {
        active:                    true,
        generation:                gen,
        accept_incoming:           cfg.accept_incoming,
        enable_retry:              cfg.enable_retry,
        preferred_version:         cfg.preferred_version,
        max_conns:                 cfg.max_conns,
        idle_timeout_ms:           cfg.idle_timeout_ms,
        max_datagram_frame_size:   cfg.max_datagram_frame_size,
        enable_multipath:          cfg.enable_multipath,
        initial_max_path_id:       cfg.initial_max_path_id,
        enable_address_discovery:  cfg.enable_address_discovery,
        address_discovery_mode:    cfg.address_discovery_mode,
        nat_traversal_concurrency: cfg.nat_traversal_concurrency,
        default_creds:             cfg.default_creds,
        tls_backend:               cfg.tls_backend,
        use_system_crypto:         ep_use_sys,
        ..
    };
    guard eslot.alpn_wire.try_set(cfg.alpn_wire[..])
        && quic_internal::quic_random_bytes(eslot.reset_secret[..], ep_use_sys)
        && quic_internal::quic_random_bytes(eslot.retry_secret[..], ep_use_sys) else {
        let _ = core::nest_release_with(g_quic_ep_endpoints[..], g_quic_ep_endpoints_fs, ep_h) { v =>
            zeroize_ep_creds(v.default_creds);
            core::secure_zeroize_32(v.reset_secret);
            core::secure_zeroize_16(v.retry_secret);
            v = QuicEpEndpointSlot { .. };
        };
        return QuicEndpoint { .. }, false;
    }
    return QuicEndpoint { slot_idx: idx, generation: gen }, true;
}

// Closes `ep`, zeroizing all stored credential seeds and releasing active connections/slabs.
fn quic_endpoint_close(ep: QuicEndpoint&) {
    let ep_idx = lookup_live_ep_idx(ep);
    let ep_h = core::NestHandle { slot_idx: ep.slot_idx, generation: ep.generation };
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return; }
    let ep_gen = g_quic_ep_endpoints[ep_idx].value.generation;
    for i in g_quic_ep_conns.len {
        guard i < g_quic_ep_conns.len else { break; }
        let slot .= g_quic_ep_conns[i];
        if slot.molt.phase == core::MoltPhase.Live
            && slot.value.active && slot.value.ep_idx == ep_idx && slot.value.ep_gen == ep_gen {
            zeroize_and_free_ep_conn_slot(i);
        }
    }
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return; }
    clear_ep_event_queue(g_quic_ep_endpoints[ep_idx].value);
    ep = QuicEndpoint { .. };
    let ok = core::nest_release_with(g_quic_ep_endpoints[..], g_quic_ep_endpoints_fs, ep_h) { v =>
        zeroize_ep_creds(v.default_creds);
        core::secure_zeroize_32(v.reset_secret);
        core::secure_zeroize_16(v.retry_secret);
        v = QuicEpEndpointSlot { .. };
    };
    guard ok else { return; }
    if g_quic_ep_endpoints_fs.live_count == 0 {
        let _ = quic_endpoint_trim_arenas();
    }
}
// Initiates an outbound client-role QUIC connection to `(peer_ip, peer_port)` using `tls_cfg`.
fn quic_endpoint_dial(
    ep:        QuicEndpoint&,
    peer_ip:   const u8[:],
    peer_port: u16,
    alpn_wire: const u8[:],
    tls_cfg:   const tls::ClientHandshakeConfig&,
    now_ns:    u64,
) -> u64, bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len && alpn_wire.len <= 255 && peer_ip.len > 0
        && peer_ip.len <= 64 && peer_port > 0 else {
        return 0, false;
    }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    guard (eslot.active_conns as i32) < eslot.max_conns else { return 0, false; }

    var scid:  u8[..20] = [];
    var odcid: u8[8]    = [0; 8];
    guard generate_ep_unique_cid(ep_idx, eslot.generation, scid) &&
        quic_internal::quic_random_bytes(odcid[..], eslot.use_system_crypto) else {
        return 0, false;
    }
    var local_tp: u8[..2048] = [];
    var zero_tok: u8[16]     = [0; 16];
    guard build_ep_local_tp(eslot, false, "", scid[..], zero_tok, local_tp) else {
        return 0, false;
    }
    var tls_cli = tls::quic_tls_client_open_with_config(
        tls_cfg, alpn_wire, local_tp[..], rfc::GROUP_X25519,
        tls::QuicClientKeyShareMode.SendInitialShare, eslot.tls_backend,
    );
    guard tls_cli.generation != 0 else { return 0, false; }

    let c_idx = alloc_ep_conn_slot();
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else {
        tls::quic_tls_client_close(tls_cli);
        return 0, false;
    }
    let cid = core::next_generation(g_quic_ep_next_conn_id);
    let cslot .= g_quic_ep_conns[c_idx].value;
    cslot = QuicEpConnSlot {
        active:               true,
        ep_idx:               ep_idx,
        ep_gen:               eslot.generation,
        conn_id:              cid,
        conn:                 new_client_connection(odcid[..], scid[..]),
        tls_cli:              tls_cli,
        peer_port:            peer_port,
        idle_timeout_ms:      eslot.idle_timeout_ms,
        last_activity_ns:     now_ns,
        peer_max_udp_payload: rfc::QUIC_MIN_INITIAL_DATAGRAM_LEN,
        ..
    };
    cslot.conn.version = eslot.preferred_version;
    cslot.conn.use_system_crypto = tls::quic_tls_client_active_backend(cslot.tls_cli) !=
        tls::TlsBackendKind.PureGoose;
    cslot.conn.bbr.strict_draft = true;
    cslot.conn.flow_ctrl = new_flow_control(
        quic_internal::QUIC_EP_DEFAULT_WINDOW, quic_internal::QUIC_EP_DEFAULT_WINDOW,
    );
    eslot.active_conns = goose_core::add_sat_u32(eslot.active_conns, 1);
    var committed = false;
    defer if !committed { zeroize_and_free_ep_conn_slot(c_idx); };
    guard cslot.peer_ip.try_set(peer_ip) else { return 0, false; }
    init_ep_conn_dgram_and_mp(eslot, cslot, peer_ip, peer_port);
    guard install_initial_keys(cslot.conn, odcid[..], eslot.preferred_version) else { return 0, false; }
    cslot.pn_skip_rng = init_ep_skip_rng(now_ns, cslot.conn.use_system_crypto);
    ep_index_conn_slot(c_idx);

    let st = tls::quic_tls_client_start(cslot.tls_cli);
    guard apply_ep_tls_status(eslot, cslot, st, now_ns) else { return 0, false; }
    committed = true;
    return cid, true;
}

// Initiates an outbound client-role QUIC connection using a binary peer address.
fn quic_endpoint_dial_addr(
    ep:        QuicEndpoint&,
    peer:      const QuicWireAddr&,
    alpn_wire: const u8[:],
    tls_cfg:   const tls::ClientHandshakeConfig&,
    now_ns:    u64,
) -> u64, bool {
    var ip_text: u8[..64] = [];
    guard wire_addr_to_text(peer, ip_text) else { return 0, false; }
    return quic_endpoint_dial(ep, ip_text[..], peer.port, alpn_wire, tls_cfg, now_ns);
}

// Initiates an outbound client-role QUIC connection using 4/16 raw IP octets and a port.
fn quic_endpoint_dial_bin(
    ep:        QuicEndpoint&,
    ip_bytes:  const u8[:],
    peer_port: u16,
    alpn_wire: const u8[:],
    tls_cfg:   const tls::ClientHandshakeConfig&,
    now_ns:    u64,
) -> u64, bool {
    let peer, ok = new_wire_addr(ip_bytes, peer_port);
    guard ok else { return 0, false; }
    return quic_endpoint_dial_addr(ep, peer, alpn_wire, tls_cfg, now_ns);
}

fn try_handle_ep_stateless_reset(
    eslot:  QuicEpEndpointSlot&,
    ep_idx: i64,
    pkt:    const u8[:],
    now_ns: u64,
) -> bool {
    for i in g_quic_ep_conns.len {
        guard i < g_quic_ep_conns.len else { break; }
        let cslot .= g_quic_ep_conns[i].value;
        guard cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation else { continue; }
        guard !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { continue; }
        if quic_internal::is_stateless_reset_datagram(cslot.conn, pkt) {
            close_ep_conn_with_error(eslot, cslot, 0, "stateless reset", false, now_ns);
            ep_close_set_pending_tx(cslot.close_state, false);
            return true;
        }
    }
    return false;
}

// Feeds an inbound UDP datagram into `ep`, routing across active client and server CIDs.
fn quic_endpoint_feed_datagram(
    ep:        QuicEndpoint&,
    pkt:       const u8[:],
    peer_ip:   const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len && pkt.len > 0 && peer_ip.len > 0
        && peer_ip.len <= 64 && peer_port > 0 else {
        return false;
    }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;

    if (pkt[0] & 0x80) == 0 {
        guard pkt.len >= QUIC_EP_SHORT_PKT_MIN_LEN else { return false; }
        let dcid = pkt[1..QUIC_EP_SHORT_PKT_MIN_LEN];
        let c_idx = find_ep_conn_by_dcid(ep_idx, eslot.generation, dcid, QuicEpCidLookup.Short);
        if c_idx < 0 {
            if try_handle_ep_stateless_reset(eslot, ep_idx, pkt, now_ns) {
                return true;
            }
            // RFC 9000 Section 17.3.1: 1-RTT Packet - Drop unmatched packets with Fixed Bit = 0
            // instead of emitting a Stateless Reset (preserves RFC 9287 grease_quic_bit on live conns).
            guard (pkt[0] & 0x40) != 0 else { return false; }
            return maybe_queue_ep_stateless_reset(eslot, pkt, dcid, peer_ip, peer_port, now_ns);
        }
        return process_ep_conn_datagram(eslot, c_idx, pkt, peer_ip, peer_port, now_ns, false);
    }
    return feed_ep_long_datagram(eslot, ep_idx, pkt, peer_ip, peer_port, now_ns);
}

// Feeds an inbound UDP datagram using a binary `QuicWireAddr` instead of an ASCII IP string.
fn quic_endpoint_feed_datagram_addr(
    ep:     QuicEndpoint&,
    pkt:    const u8[:],
    peer:   const QuicWireAddr&,
    now_ns: u64,
) -> bool {
    var ip_text: u8[..64] = [];
    guard wire_addr_to_text(peer, ip_text) else { return false; }
    return quic_endpoint_feed_datagram(ep, pkt, ip_text[..], peer.port, now_ns);
}

// Feeds an inbound UDP datagram using 4/16 raw IP octets and a port.
fn quic_endpoint_feed_datagram_bin(
    ep:        QuicEndpoint&,
    pkt:       const u8[:],
    ip_bytes:  const u8[:],
    peer_port: u16,
    now_ns:    u64,
) -> bool {
    let peer, ok = new_wire_addr(ip_bytes, peer_port);
    guard ok else { return false; }
    return quic_endpoint_feed_datagram_addr(ep, pkt, peer, now_ns);
}

fn release_ep_addr_event_slot(
    eslot:  const QuicEpEndpointSlot&,
    ep_idx: i64,
    node:   const QuicEpEventNode&,
) {
    let is_addr = node.kind == QuicEndpointEventKind.ObservedAddress
        || node.kind == QuicEndpointEventKind.NatAddAddress
        || node.kind == QuicEndpointEventKind.NatReachOut
        || node.kind == QuicEndpointEventKind.NatRemoveAddress
        || node.kind == QuicEndpointEventKind.PathOpened
        || node.kind == QuicEndpointEventKind.PathStatusChanged
        || node.kind == QuicEndpointEventKind.PathAbandoned;
    let is_dgram = node.kind == QuicEndpointEventKind.DatagramReceived;
    guard is_addr || is_dgram else { return; }
    let c_idx = find_ep_conn_idx_by_id(ep_idx, eslot.generation, node.conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    if is_dgram {
        if cslot.pending_dgram_events > 0 { cslot.pending_dgram_events -= 1; }
        return;
    }
    if cslot.pending_addr_events > 0 { cslot.pending_addr_events -= 1; }
}

fn complete_ep_stream_reset_on_poll(
    eslot:  const QuicEpEndpointSlot&,
    ep_idx: i64,
    node:   const QuicEpEventNode&,
) {
    guard node.kind == QuicEndpointEventKind.StreamReset else { return; }
    let c_idx = find_ep_conn_idx_by_id(ep_idx, eslot.generation, node.conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    let st_idx, found = find_stream(cslot.conn.stream_table, node.stream_id);
    if found && st_idx >= 0 && st_idx < cslot.conn.stream_table.streams.len {
        let _ = on_app_read_reset(cslot.conn.stream_table.streams[st_idx]);
        try_reclaim_ep_single_stream(cslot, c_idx, node.stream_id);
    }
}

// Pops the next pending connection or stream event into `out_ev`.
fn quic_endpoint_poll_event(ep: QuicEndpoint&, out_ev: QuicEndpointEvent&) -> bool {
    out_ev = QuicEndpointEvent { .. };
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    let ev_h, ok_ev = core::nest_fifo_pop(g_quic_ep_events[..], eslot.ev_fifo);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else { return false; }
    eslot.pending_events = goose_core::sub_sat_u32(eslot.pending_events, 1);

    let node = g_quic_ep_events[ev_idx].value;
    out_ev = QuicEndpointEvent {
        kind:          node.kind,
        conn_id:       node.conn_id,
        stream_id:     node.stream_id,
        path_id:       node.path_id,
        path_status:   node.path_status,
        sni:           node.sni,
        peer_ip:       node.peer_ip,
        peer_port:     node.peer_port,
        is_client:     node.is_client,
        error_code:    node.error_code,
        has_tls_alert: node.has_tls_alert,
        tls_alert:     node.tls_alert,
    };
    if node.data.len > 0 {
        let _ = out_ev.data.try_set(node.data[..]);
    }
    release_ep_addr_event_slot(eslot, ep_idx, node);
    complete_ep_stream_reset_on_poll(eslot, ep_idx, node);
    free_ep_event_node(ev_h);
    return true;
}
// Supplies X.509 PEM certificate and key for a connection waiting on `NeedCredentials`.
fn quic_endpoint_set_credentials_pem(
    ep:       QuicEndpoint&,
    conn_id:  u64,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    let c_idx = find_ep_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Server && ep_creds_pending(cslot.creds_state) else { return false; }

    cslot.creds_state = QuicEpCredsState.Ready;
    let st = tls::quic_tls_server_set_credentials_pem(cslot.tls_srv, cert_pem, key_pem);
    return apply_ep_tls_status(eslot, cslot, st, 0);
}

// Supplies Ed25519 SPKI RPK credentials for a server connection waiting on `NeedCredentials`.
fn quic_endpoint_set_credentials_rpk(
    ep:          QuicEndpoint&,
    conn_id:     u64,
    spki_der:    const u8[:],
    priv_seed:   const u8[32]&,
    client_auth: tls::QuicClientAuthMode = tls::QuicClientAuthMode.None,
) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    let c_idx = find_ep_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Server && ep_creds_pending(cslot.creds_state) else { return false; }

    if !tls::quic_tls_server_set_credentials_rpk(cslot.tls_srv, spki_der, priv_seed, client_auth) {
        if tls::quic_tls_server_last_alert(cslot.tls_srv) != tls::Alert.CloseNotify {
            cslot.creds_state = QuicEpCredsState.Ready;
            return apply_ep_tls_status(eslot, cslot, tls::QuicTlsStatus.AlertError, 0);
        }
        return false;
    }
    cslot.creds_state = QuicEpCredsState.Ready;
    return apply_ep_tls_status(eslot, cslot, tls::QuicTlsStatus.Ok, 0);
}

fn poll_ep_stateless_tx<B>(
    eslot:         QuicEpEndpointSlot&,
    out_pkt:       B&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard eslot.stateless_tx.len > 0 else { return false; }
    let item = eslot.stateless_tx[0];
    guard out_pkt.try_set(item.pkt[..]) && out_peer_ip.try_set(item.peer_ip[..]) else {
        return false;
    }
    out_peer_port = item.peer_port;
    quic_internal::quic_shift_remove_at(eslot.stateless_tx, 0);
    return true;
}

// QuicEpTxTargetMode tells select_ep_conn_tx_target which destination address to emit
// for an already-built datagram in try_poll_ep_conn_tx.
enum QuicEpTxTargetMode {
    // Default path destination (tx_override_path_id if set, otherwise connection peer_ip/port).
    Primary,
    // Candidate migration probing_path remote_addr (used when OverrideProbing is active).
    ProbePath,
    // Source address of the pending PATH_CHALLENGE whose PATH_RESPONSE was just serialized.
    PathResp,
}

fn select_ep_conn_tx_target(
    cslot:         QuicEpConnSlot&,
    mode:          QuicEpTxTargetMode,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    if mode == QuicEpTxTargetMode.ProbePath {
        guard out_peer_ip.try_set(cslot.conn.migration.probing_path.remote_addr.ip[..]) else {
            return false;
        }
        out_peer_port = cslot.conn.migration.probing_path.remote_addr.port;
        return true;
    }
    if mode == QuicEpTxTargetMode.PathResp && !cslot.has_path_resp && cslot.path_resp_ip.len > 0 {
        guard out_peer_ip.try_set(cslot.path_resp_ip[..]) else { return false; }
        out_peer_port = cslot.path_resp_port;
        cslot.path_resp_ip.clear();
        cslot.path_resp_port = 0;
        return true;
    }
    if cslot.has_tx_override_path {
        let p_idx = mp_find_path_slot(cslot.conn.mp, cslot.tx_override_path_id);
        if p_idx >= 0 && p_idx < cslot.conn.mp.paths.len {
            let p .= cslot.conn.mp.paths[p_idx];
            if p.peer_ip.len > 0 {
                guard out_peer_ip.try_set(p.peer_ip[..]) else { return false; }
                out_peer_port = p.peer_port;
                return true;
            }
        }
    }
    guard out_peer_ip.try_set(cslot.peer_ip[..]) else { return false; }
    out_peer_port = cslot.peer_port;
    return true;
}

fn try_poll_ep_conn_tx<B>(
    eslot:         const QuicEpEndpointSlot&,
    ep_idx:        i64,
    c_idx:         i64,
    now_ns:        u64,
    out_pkt:       B&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation else { return false; }
    let had_resp = cslot.has_path_resp;
    if cslot.path_probe_state == QuicEpPathProbeState.OverrideProbing {
        cslot.path_probe_state = QuicEpPathProbeState.Idle;
    }
    cslot.has_tx_override_path = false;
    cslot.tx_override_path_id = 0;
    guard try_build_ep_conn_datagram(c_idx, now_ns, out_pkt) else {
        if cslot.path_probe_state == QuicEpPathProbeState.OverrideProbing {
            cslot.path_probe_state = QuicEpPathProbeState.Idle;
        }
        cslot.has_tx_override_path = false;
        return false;
    }
    var mode = QuicEpTxTargetMode.Primary;
    if cslot.path_probe_state == QuicEpPathProbeState.OverrideProbing
        && cslot.conn.migration.has_probing_path {
        mode = QuicEpTxTargetMode.ProbePath;
    } else if had_resp && !cslot.has_path_resp && cslot.path_resp_ip.len > 0 {
        mode = QuicEpTxTargetMode.PathResp;
    }
    if cslot.path_probe_state == QuicEpPathProbeState.OverrideProbing {
        cslot.path_probe_state = QuicEpPathProbeState.Idle;
    }
    let ok_t = select_ep_conn_tx_target(cslot, mode, out_peer_ip, out_peer_port);
    cslot.has_tx_override_path = false;
    return ok_t;
}

// Emits the next ready encrypted UDP datagram (client or server) into `out_pkt`.
fn quic_endpoint_poll_transmit<B>(
    ep:            QuicEndpoint&,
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
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    if poll_ep_stateless_tx(eslot, out_pkt, out_peer_ip, out_peer_port) {
        committed = true;
        return true;
    }
    guard g_quic_ep_conns.len > 0 else { return false; }
    let total = g_quic_ep_conns.len;
    var c_idx = if eslot.tx_rr_cursor >= 0 && eslot.tx_rr_cursor < total { eslot.tx_rr_cursor } else { 0 };

    for _ in total {
        let next_idx = c_idx + 1;
        let wrapped_next = if next_idx >= total { 0 } else { next_idx };
        if try_poll_ep_conn_tx(eslot, ep_idx, c_idx, now_ns, out_pkt, out_peer_ip, out_peer_port) {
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
fn quic_endpoint_poll_transmit_into(
    ep:            QuicEndpoint&,
    now_ns:        u64,
    out_pkt:       u8[:],
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> i64 {
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_endpoint_poll_transmit(ep, now_ns, sink, out_peer_ip, out_peer_port) else { return 0; }
    return sink.len;
}

// Slice-output variant reporting datagram bytes through `out_len`.
fn quic_endpoint_poll_transmit_into(
    ep:            QuicEndpoint&,
    now_ns:        u64,
    out_pkt:       u8[:],
    out_len:       i64&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    out_len = 0;
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_endpoint_poll_transmit(ep, now_ns, sink, out_peer_ip, out_peer_port) else {
        return false;
    }
    out_len = sink.len;
    return true;
}

// Emits the next encrypted datagram and reports the peer as a binary address.
fn quic_endpoint_poll_transmit_addr<B>(
    ep:       QuicEndpoint&,
    now_ns:   u64,
    out_pkt:  B&,
    out_peer: QuicWireAddr&,
) -> bool {
    var ip_text:   u8[..64] = [];
    var peer_port: u16      = 0;
    guard quic_endpoint_poll_transmit(ep, now_ns, out_pkt, ip_text, peer_port) else { return false; }
    let addr, ok = wire_addr_from_text(ip_text[..], peer_port);
    guard ok else { return false; }
    out_peer = addr;
    return true;
}

// Writes the next encrypted datagram into `out_pkt` and reports the peer as a binary address.
fn quic_endpoint_poll_transmit_addr_into(
    ep:       QuicEndpoint&,
    now_ns:   u64,
    out_pkt:  u8[:],
    out_peer: QuicWireAddr&,
) -> i64 {
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_endpoint_poll_transmit_addr(ep, now_ns, sink, out_peer) else { return 0; }
    return sink.len;
}

// Slice-output binary-address variant reporting datagram bytes through `out_len`.
fn quic_endpoint_poll_transmit_addr_into(
    ep:       QuicEndpoint&,
    now_ns:   u64,
    out_pkt:  u8[:],
    out_len:  i64&,
    out_peer: QuicWireAddr&,
) -> bool {
    out_len = 0;
    var sink = core::new_slice_sink(out_pkt);
    if sink.cap > 1500 { sink.cap = 1500; }
    guard quic_endpoint_poll_transmit_addr(ep, now_ns, sink, out_peer) else { return false; }
    out_len = sink.len;
    return true;
}

inline fn calc_ep_single_deadline_ns(cslot: const QuicEpConnSlot&) -> u64 {
    if cslot.conn.state == QuicConnState.Closing ||
        cslot.conn.state == QuicConnState.Draining ||
        cslot.conn.state == QuicConnState.Closed {
        if cslot.drain_deadline_ns > 0 { return cslot.drain_deadline_ns; }
        return goose_core::add_sat_u64(
            cslot.last_activity_ns, quic_internal::ep_calc_drain_duration_ns(cslot.conn),
        );
    }
    let idle_dl = quic_internal::ep_calc_idle_deadline_ns(
        cslot.conn, cslot.idle_timeout_ms, cslot.last_activity_ns,
    );
    let is_srv = cslot.conn.role == QuicRole.Server;
    let dec = quic_internal::ep_eval_role_pto(cslot.conn, cslot.sent_chunks, is_srv, cslot.pto_count, 0);
    let pto_dl = if dec.target_time_us > 0 { goose_core::mul_sat_u64(dec.target_time_us, 1000) } else { 0 };
    var earliest = if idle_dl > 0 && pto_dl > 0 { min(idle_dl, pto_dl) } else { max(idle_dl, pto_dl) };
    if cslot.conn.mp.negotiated && cslot.conn.mp.no_path_grace_deadline_ns > 0 {
        let g = cslot.conn.mp.no_path_grace_deadline_ns;
        earliest = if earliest > 0 { min(earliest, g) } else { g };
    }
    if cslot.probe_deadline_ns > 0 {
        let p = cslot.probe_deadline_ns;
        earliest = if earliest > 0 { min(earliest, p) } else { p };
    }
    if (cslot.ack_pending_mask & QUIC_EP_ACK_PENDING_APP) == 0
        && cslot.app_ack_el_rx_since_ack > 0 && cslot.app_ack_deadline_ns > 0 {
        let a = cslot.app_ack_deadline_ns;
        earliest = if earliest > 0 { min(earliest, a) } else { a };
    }
    return earliest;
}

// Returns the earliest monotonic timeout deadline across active connections on `ep`, or 0.
fn quic_endpoint_next_timeout_ns(ep: const QuicEndpoint&) -> u64 {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return 0; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    var earliest = 0 as u64;
    for i in g_quic_ep_conns.len {
        let cslot .= g_quic_ep_conns[i].value;
        guard cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation else { continue; }
        let conn_dl = calc_ep_single_deadline_ns(cslot);
        if conn_dl > 0 && (earliest == 0 || conn_dl < earliest) {
            earliest = conn_dl;
        }
    }
    return earliest;
}

// Drives expired loss-detection, PTO probes, draining, and idle timeouts at `now_ns`.
fn quic_endpoint_on_timeout(ep: QuicEndpoint&, now_ns: u64) {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    for i in g_quic_ep_conns.len {
        guard i < g_quic_ep_conns.len else { break; }
        let cslot .= g_quic_ep_conns[i].value;
        if cslot.active && cslot.ep_idx == ep_idx && cslot.ep_gen == eslot.generation {
            process_ep_conn_timeout(eslot, i, now_ns);
        }
    }
}
inline fn ep_can_send_early_or_established(cslot: const QuicEpConnSlot&) -> bool {
    if cslot.conn.state == QuicConnState.Established && cslot.conn.tx_app_space.keys_installed {
        return true;
    }
    return cslot.conn.role == QuicRole.Client
        && cslot.tx_zero_rtt_keys.keys_installed
        && !cslot.conn.zero_rtt_rejected
        && !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state);
}

fn open_ep_local_stream(ep: QuicEndpoint&, conn_id: u64, is_bidi: bool) -> u64, bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return 0, false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard ep_can_send_early_or_established(cslot) else { return 0, false; }
    let stream_id = if is_bidi {
        cslot.conn.stream_table.next_local_bidi_id
    } else {
        cslot.conn.stream_table.next_local_uni_id
    };
    let _, ok_st = quic_internal::ep_ensure_role_writable_stream(cslot.conn, cslot.conn.role, stream_id);
    guard ok_st else { return 0, false; }
    let s_slot = quic_internal::ep_stream_find_or_alloc(g_quic_ep_streams, c_idx, conn_id, stream_id, true);
    guard s_slot >= 0 else { return 0, false; }
    return stream_id, true;
}

// Opens the next client-even or server-odd bidirectional stream ID on `conn_id`.
fn quic_endpoint_open_bidi_stream(ep: QuicEndpoint&, conn_id: u64) -> u64, bool {
    return open_ep_local_stream(ep, conn_id, true);
}

// Opens the next client-even or server-odd unidirectional stream ID on `conn_id`.
fn quic_endpoint_open_uni_stream(ep: QuicEndpoint&, conn_id: u64) -> u64, bool {
    return open_ep_local_stream(ep, conn_id, false);
}

// Reads contiguous received stream bytes from `stream_id` into `out`, setting `out_fin` on EOF.
fn quic_endpoint_stream_read<B>(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       B&,
    out_fin:   bool&,
    max_bytes: u64 = 0xFFFFFFFFFFFFFFFF,
) -> i64 {
    out_fin = false;
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return -1; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { return -1; }

    let n_read, need_md, new_md = quic_internal::ep_read_stream_bytes(
        cslot.conn, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, conn_id, stream_id, out, out_fin, max_bytes,
    );
    guard n_read >= 0 else { return -1; }
    if need_md {
        cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
        cslot.max_data_tx_val = new_md;
    }
    try_reclaim_ep_single_stream(cslot, c_idx, stream_id);
    return n_read;
}

// Reads contiguous received stream bytes directly into the caller-owned slice `out`.
fn quic_endpoint_stream_read_into(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[:],
    out_fin:   bool&,
) -> i64 {
    var sink = core::new_slice_sink(out);
    let n_read = quic_endpoint_stream_read(
        ep, conn_id, stream_id, sink, out_fin, out.len as u64,
    );
    return if n_read >= 0 { sink.len } else { -1 };
}

// Enqueues flow-controlled TX stream bytes (and optional FIN) on `stream_id`.
fn quic_endpoint_stream_write(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    data:      const u8[:],
    fin:       bool,
) -> i64, bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return 0, false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard ep_can_send_early_or_established(cslot) else { return 0, false; }
    return quic_internal::ep_write_stream_bytes(
        cslot.conn, cslot.conn.role, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, conn_id, stream_id, data, fin,
    );
}

// Sends a per-stream `RESET_STREAM` frame (`error_code`) on `stream_id` per RFC 9000 Section 19.4.
fn quic_endpoint_stream_reset(
    ep:         QuicEndpoint&,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established && cslot.conn.tx_app_space.keys_installed else {
        return false;
    }
    return quic_internal::ep_reset_stream_tx(
        cslot.conn, cslot.conn.role, cslot.sent_chunks, g_quic_ep_streams,
        g_quic_ep_slabs, g_quic_ep_free_slab, c_idx, conn_id, stream_id, error_code,
    );
}

// Sends a per-stream `STOP_SENDING` frame (`error_code`) on `stream_id` per RFC 9000 Section 19.5.
fn quic_endpoint_stream_stop_sending(
    ep:         QuicEndpoint&,
    conn_id:    u64,
    stream_id:  u64,
    error_code: u64,
) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established && cslot.conn.tx_app_space.keys_installed else {
        return false;
    }
    let ok, need_md, new_md = quic_internal::ep_stop_sending_stream_rx(
        cslot.conn, cslot.conn.role, g_quic_ep_streams,
        g_quic_ep_slabs, g_quic_ep_free_slab, c_idx, conn_id, stream_id, error_code,
    );
    if need_md {
        cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
        cslot.max_data_tx_val = new_md;
    }
    try_reclaim_ep_single_stream(cslot, c_idx, stream_id);
    return ok;
}

// Initiates an RFC 9000 Section 10.2 connection close on `conn_id`.
fn quic_endpoint_close_conn(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    app_error: u64,
    reason:    const u8[:],
) {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    let c_idx = find_ep_conn_idx_by_id(ep_idx, eslot.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    close_ep_conn_with_error(eslot, cslot, app_error, reason, true, 0);
    cslot.drain_deadline_ns = 0;
}

// Returns the authenticated peer DER SPKI (e.g., 44-byte Ed25519 SPKI) when negotiated via RPK.
fn quic_endpoint_peer_spki(ep: const QuicEndpoint&, conn_id: u64) -> u8[..512] {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return []; }
    return ep_tls_peer_spki(g_quic_ep_conns[c_idx].value);
}

// Returns the negotiated ALPN protocol string for `conn_id`.
fn quic_endpoint_negotiated_alpn(ep: const QuicEndpoint&, conn_id: u64) -> u8[..255] {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return []; }
    return ep_tls_negotiated_alpn(g_quic_ep_conns[c_idx].value);
}

// Returns the raw authenticated peer QUIC transport parameters extension payload (`0x0039`).
fn quic_endpoint_peer_tp(ep: const QuicEndpoint&, conn_id: u64) -> u8[..2048] {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return []; }
    return ep_tls_peer_tp(g_quic_ep_conns[c_idx].value);
}

fn push_ep_pending_nat_item(cslot: QuicEpConnSlot&, item: const QuicEpPendingNatTx&) -> bool {
    var entry = item;
    entry.active = true;
    entry.in_flight = false;
    entry.retransmit = false;
    entry.pn = 0;
    let nat_len = cslot.pending_nat_tx.len;
    for i in nat_len {
        guard i < cslot.pending_nat_tx.len else { break; }
        if !cslot.pending_nat_tx[i].active {
            cslot.pending_nat_tx[i] = entry;
            return true;
        }
    }
    return cslot.pending_nat_tx.try_push(entry);
}

fn queue_ep_nat_addr_frame(
    ep:      QuicEndpoint&,
    conn_id: u64,
    type_v4: u64,
    type_v6: u64,
    seq_val: u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    guard port != 0 else { return false; }
    let addr, ok_ip = url::parse_ip_addr(ip_str);
    guard ok_ip && addr.family != url::IpFamily.Unknown else { return false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let is_v6 = addr.family == url::IpFamily.V6;
    var item = QuicEpPendingNatTx {
        ftype:   if is_v6 { type_v6 } else { type_v4 },
        seq_val: seq_val,
        port:    port,
        ..
    };
    let take_len = if is_v6 { 16 } else { 4 };
    guard item.ip_bytes.try_set(addr.bytes[..take_len]) else { return false; }
    return push_ep_pending_nat_item(g_quic_ep_conns[c_idx].value, item);
}

// Queues a QAD `OBSERVED_ADDRESS` frame reporting how `(ip_str, port)` appears to this endpoint.
fn quic_endpoint_send_observed_address(
    ep:      QuicEndpoint&,
    conn_id: u64,
    seq:     u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    return queue_ep_nat_addr_frame(
        ep, conn_id, rfc::QUIC_FRAME_OBSERVED_ADDRESS_V4, rfc::QUIC_FRAME_OBSERVED_ADDRESS_V6,
        seq, ip_str, port,
    );
}

// Queues an n0 `ADD_ADDRESS` candidate frame advertising `(ip_str, port)` under `seq`.
fn quic_endpoint_send_add_address(
    ep:      QuicEndpoint&,
    conn_id: u64,
    seq:     u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    return queue_ep_nat_addr_frame(
        ep, conn_id, rfc::QUIC_FRAME_ADD_ADDRESS_V4, rfc::QUIC_FRAME_ADD_ADDRESS_V6,
        seq, ip_str, port,
    );
}

// Queues an n0 `REACH_OUT` hole-punch coordination frame targeting `(ip_str, port)` in `round`.
fn quic_endpoint_send_reach_out(
    ep:      QuicEndpoint&,
    conn_id: u64,
    round:   u64,
    ip_str:  const u8[:],
    port:    u16,
) -> bool {
    return queue_ep_nat_addr_frame(
        ep, conn_id, rfc::QUIC_FRAME_REACH_OUT_V4, rfc::QUIC_FRAME_REACH_OUT_V6,
        round, ip_str, port,
    );
}

// Queues an n0 `REMOVE_ADDRESS` frame withdrawing previously advertised sequence `seq`.
fn quic_endpoint_send_remove_address(ep: QuicEndpoint&, conn_id: u64, seq: u64) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let item = QuicEpPendingNatTx { ftype: rfc::QUIC_FRAME_REMOVE_ADDRESS, seq_val: seq, .. };
    return push_ep_pending_nat_item(g_quic_ep_conns[c_idx].value, item);
}

// Initiates an RFC 9000 §8.2 `PATH_CHALLENGE` probe toward `(peer_ip, peer_port)` for NAT upgrade.
fn quic_endpoint_probe_path(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    guard peer_ip.len > 0 && peer_ip.len <= 64 && peer_port > 0 else { return false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard !cslot.conn.migration.migration_disabled else { return false; }
    var tok: u8[8] = [0; 8];
    defer core::secure_zeroize_slice(tok[..]);
    guard quic_internal::quic_random_bytes(tok[..], cslot.conn.use_system_crypto) else { return false; }
    let target_addr = new_endpoint_addr(peer_ip, peer_port);
    start_probing(cslot.conn.migration, target_addr, tok);
    cslot.path_probe_state = QuicEpPathProbeState.ChallengeProbing;
    cslot.probe_deadline_ns = 0;
    return true;
}

fn resolve_ep_dgram_target_dcid_len(cslot: const QuicEpConnSlot&, path_id: i64) -> u64, bool {
    if path_id > 0 {
        guard cslot.conn.mp.negotiated else { return 0, false; }
        let p_idx = mp_find_path_slot(cslot.conn.mp, path_id as u64);
        guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len && !cslot.conn.mp.paths[p_idx].local_abandoned
            && cslot.conn.mp.paths[p_idx].has_peer_dcid else {
            return 0, false;
        }
        return cslot.conn.mp.paths[p_idx].peer_dcid.len as u64, true;
    }
    if path_id == 0 && cslot.conn.mp.negotiated {
        guard !mp_is_path_abandoned(cslot.conn.mp, 0) else { return 0, false; }
    } else if path_id < 0 && cslot.conn.mp.negotiated && mp_is_path_abandoned(cslot.conn.mp, 0) {
        let _, has_open = mp_next_open_path_id(cslot.conn.mp, 0);
        guard has_open else { return 0, false; }
    }
    return cslot.conn.dcid.len as u64, true;
}

// Queues an RFC 9221 `DATAGRAM` frame for transmission on `conn_id` (optionally pinned to `path_id >= 0`).
fn quic_endpoint_send_datagram(
    ep:      QuicEndpoint&,
    conn_id: u64,
    payload: const u8[:],
    path_id: i64 = -1,
) -> bool {
    guard payload.len <= 1500 else { return false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state)
        && cslot.conn.state == QuicConnState.Established
        && cslot.peer_tp_applied
        && cslot.conn.peer_max_datagram_frame_size > 0 else {
        return false;
    }
    let dcid_len, ok_tgt = resolve_ep_dgram_target_dcid_len(cslot, path_id);
    guard ok_tgt else { return false; }
    let min_flen = calc_ep_dgram_wire_len(payload.len, false);
    let dgram_cap = min(quic_internal::QUIC_EP_MAX_DGRAM_OUT, cslot.peer_max_udp_payload);
    let max_plain = goose_core::sub_sat_u64(dgram_cap, goose_core::add_sat_u64(19, dcid_len));
    guard min_flen <= cslot.conn.peer_max_datagram_frame_size && min_flen <= max_plain else {
        return false;
    }
    guard cslot.pending_dgram_tx.len < QUIC_EP_MAX_CONN_DGRAM_TX else { return false; }
    var item = QuicEpPendingDgramTx { path_id: path_id, .. };
    guard item.data.try_set(payload) else { return false; }
    return cslot.pending_dgram_tx.try_push(item);
}

fn find_ready_ep_mp_slot(mp: const QuicMultipathState&) -> i64 {
    var best_idx: i64 = -1;
    var best_pid = 0 as u64;
    for i in mp.paths.len {
        let p .= mp.paths[i];
        guard p.active && p.path_id > 0 && p.path_id <= mp.effective_max_path_id
            && !p.local_abandoned && !p.remote_abandoned && p.has_peer_dcid
            && p.lifecycle == QuicMpPathLifecycle.CidReady else {
            continue;
        }
        if best_idx < 0 || p.path_id < best_pid {
            best_idx = i;
            best_pid = p.path_id;
        }
    }
    return best_idx;
}

// Opens and begins `PATH_CHALLENGE` validation for a new multipath path toward `(peer_ip, peer_port)`.
fn quic_endpoint_open_path(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> u64, bool {
    guard peer_ip.len > 0 && peer_ip.len <= 64 && peer_port > 0 else { return 0, false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return 0, false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established && cslot.conn.mp.negotiated else {
        return 0, false;
    }
    let p_idx = find_ready_ep_mp_slot(cslot.conn.mp);
    if p_idx < 0 || p_idx >= cslot.conn.mp.paths.len {
        let next_pid = mp_find_next_open_path_id(cslot.conn.mp);
        if next_pid > cslot.conn.mp.remote_max_path_id {
            cslot.conn.mp.paths_blocked_tx_pending = true;
            cslot.conn.mp.paths_blocked_val = cslot.conn.mp.remote_max_path_id;
        } else if next_pid <= cslot.conn.mp.effective_max_path_id {
            let blk_idx = mp_ensure_path_slot(cslot.conn.mp, next_pid);
            if blk_idx >= 0 && blk_idx < cslot.conn.mp.paths.len {
                cslot.conn.mp.paths[blk_idx].cids_blocked_tx_pending = true;
                cslot.conn.mp.paths[blk_idx].cids_blocked_seq = cslot.conn.mp.paths[blk_idx].peer_dcid_seq;
            }
        }
        return 0, false;
    }
    var tok: u8[8] = [0; 8];
    guard quic_internal::quic_random_bytes(tok[..], cslot.conn.use_system_crypto) else { return 0, false; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard slot.peer_ip.try_set(peer_ip) else { return 0, false; }
    slot.peer_port = peer_port;
    slot.validated = false;
    slot.lifecycle = QuicMpPathLifecycle.Opening;
    slot.challenge_data = tok;
    slot.has_challenge = true;
    slot.challenge_tx_pending = true;
    slot.local_status = QuicPathStatus.Available;
    slot.local_status_seq = goose_core::add_sat_u64(slot.local_status_seq, 1);
    slot.status_tx_pending = true;
    return slot.path_id, true;
}

// Abandons `path_id` locally and queues a `PATH_ABANDON` frame (draft-ietf-quic-multipath-21 §3.4).
fn quic_endpoint_abandon_path(
    ep:         QuicEndpoint&,
    conn_id:    u64,
    path_id:    u64,
    error_code: u64 = 0,
) -> bool {
    guard error_code <= rfc::QUIC_VARINT_MAX else { return false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established
        && cslot.conn.mp.negotiated
        && path_id <= cslot.conn.mp.effective_max_path_id else {
        return false;
    }
    let p_idx = mp_find_path_slot(cslot.conn.mp, path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    if mp_is_path_abandoned(cslot.conn.mp, path_id) { return true; }
    guard mp_mark_path_abandoned(cslot.conn.mp, path_id) else { return false; }
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    mp_begin_slot_drain(cslot.conn.mp.paths[p_idx], error_code);
    quic_internal::ep_requeue_drained_path_chunks(cslot.sent_chunks, path_id);
    return true;
}

// Updates local scheduling preference (`Available` or `Backup`) for `path_id` and queues `PATH_STATUS_*`.
fn quic_endpoint_set_path_status(
    ep:      QuicEndpoint&,
    conn_id: u64,
    path_id: u64,
    status:  QuicPathStatus,
) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established && cslot.conn.mp.negotiated else {
        return false;
    }
    let p_idx = mp_find_path_slot(cslot.conn.mp, path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    let slot .= cslot.conn.mp.paths[p_idx];
    guard !slot.local_abandoned && !slot.remote_abandoned else { return false; }
    slot.local_status = status;
    slot.local_status_seq = goose_core::add_sat_u64(slot.local_status_seq, 1);
    slot.status_tx_pending = true;
    return true;
}

// Increases the local `MAX_PATH_ID` advertisement and provisions CIDs for newly permitted paths.
fn quic_endpoint_set_max_path_id(ep: QuicEndpoint&, conn_id: u64, max_path_id: u64) -> bool {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let c_idx = find_ep_conn_idx_by_id(ep_idx, g_quic_ep_endpoints[ep_idx].value.generation, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established
        && cslot.conn.mp.negotiated
        && max_path_id <= 63
        && max_path_id >= cslot.conn.mp.local_max_path_id else {
        return false;
    }
    cslot.conn.mp.local_max_path_id = max_path_id;
    cslot.conn.mp.effective_max_path_id = min(max_path_id, cslot.conn.mp.remote_max_path_id);
    cslot.conn.mp.max_path_id_tx_pending = true;
    provision_ep_mp_local_cids(g_quic_ep_endpoints[ep_idx].value, cslot);
    return true;
}

// Snapshots state and metrics for `path_id` on `conn_id` into `out_info`.
fn quic_endpoint_get_path_info(
    ep:       const QuicEndpoint&,
    conn_id:  u64,
    path_id:  u64,
    out_info: QuicPathInfo&,
) -> bool {
    out_info = QuicPathInfo { .. };
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    let p_idx = mp_find_path_slot(cslot.conn.mp, path_id);
    guard p_idx >= 0 && p_idx < cslot.conn.mp.paths.len else { return false; }
    let slot .= cslot.conn.mp.paths[p_idx];
    out_info = QuicPathInfo {
        path_id:           slot.path_id,
        active:            slot.active,
        validated:         slot.validated,
        abandoned:         slot.local_abandoned || slot.remote_abandoned,
        local_status:      slot.local_status,
        remote_status:     slot.remote_status,
        has_remote_status: slot.has_remote_status,
        peer_port:         slot.peer_port,
        bytes_tx:          slot.bytes_tx,
        bytes_rx:          slot.bytes_rx,
        srtt_us:           slot.rtt.smoothed_rtt_us,
        cwnd_bytes:        slot.cwnd_bytes,
        abandon_error:     slot.abandon_error,
        ..
    };
    let _ = out_info.peer_ip.try_set(slot.peer_ip[..]);
    return true;
}

// Initiates an RFC 9001 Section 6.2/6.4/6.5 local 1-RTT key update on `conn_id`.
fn quic_endpoint_initiate_key_update(ep: QuicEndpoint&, conn_id: u64) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    guard ep_hs_is_confirmed(g_quic_ep_conns[c_idx].value.hs_phase) else { return false; }
    return initiate_connection_key_update(g_quic_ep_conns[c_idx].value.conn);
}

// Selects `algo` (BBR or CUBIC) for congestion control on `conn_id`.
fn quic_endpoint_set_cc(ep: QuicEndpoint&, conn_id: u64, algo: QuicCcAlgorithm) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    set_congestion_control(g_quic_ep_conns[c_idx].value.conn, algo);
    return true;
}

inline fn queue_ep_new_token(cslot: QuicEpConnSlot&, token: const u8[:]) -> bool {
    guard token.len > 0 && token.len <= 128 else { return false; }
    var slot_idx: i64 = -1;
    for i in cslot.pending_new_tokens.len {
        if !cslot.pending_new_tokens[i].active {
            slot_idx = i;
            break;
        }
    }
    if slot_idx < 0 {
        guard cslot.pending_new_tokens.len < cslot.pending_new_tokens.cap else { return false; }
        let tok_id = core::next_generation(cslot.next_new_token_id);
        var entry = QuicEpPendingNewToken { active: true, queued: true, id: tok_id, .. };
        guard entry.data.try_set(token) else { return false; }
        return cslot.pending_new_tokens.try_push(entry);
    }
    guard slot_idx >= 0 && slot_idx < cslot.pending_new_tokens.len else { return false; }
    let tok_id = core::next_generation(cslot.next_new_token_id);
    let slot .= cslot.pending_new_tokens[slot_idx];
    slot = QuicEpPendingNewToken { active: true, queued: true, id: tok_id, .. };
    return slot.data.try_set(token);
}

// Queues an RFC 9000 Section 19.7 `NEW_TOKEN` frame for transmission on server connection `conn_id`.
fn quic_endpoint_send_new_token(ep: QuicEndpoint&, conn_id: u64, token: const u8[:]) -> bool {
    guard token.len > 0 && token.len <= 128 else { return false; }
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Server && cslot.conn.state == QuicConnState.Established else {
        return false;
    }
    return queue_ep_new_token(cslot, token);
}

// Mints an authenticated `NEW_TOKEN` bound to `peer_ip` and queues it on server connection `conn_id`.
fn quic_endpoint_issue_new_token(ep: QuicEndpoint&, conn_id: u64, now_ns: u64) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Server && cslot.conn.state == QuicConnState.Established else {
        return false;
    }
    let ep_idx = cslot.ep_idx;
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return false; }
    let eslot .= g_quic_ep_endpoints[ep_idx].value;
    guard eslot.active && eslot.generation == cslot.ep_gen else { return false; }
    var tok: u8[..128] = [];
    guard seal_ep_retry_token(
        eslot, "", cslot.peer_ip[..], cslot.peer_port, now_ns, "", tok, QUIC_EP_NEW_TOKEN_VERSION,
    ) else {
        return false;
    }
    return queue_ep_new_token(cslot, tok[..]);
}

// Copies the most recently received client `NEW_TOKEN` payload on `conn_id` into `out_token`.
fn quic_endpoint_get_new_token(ep: const QuicEndpoint&, conn_id: u64, out_token: u8[..128]&) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.received_new_token.len > 0 else { return false; }
    return out_token.try_set(cslot.conn.received_new_token[..]);
}

// Schedules a DPLPMTUD probe packet on `conn_id` (RFC 8899).
fn quic_endpoint_trigger_pmtu_probe(ep: QuicEndpoint&, conn_id: u64) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.state == QuicConnState.Established else { return false; }
    ep_dpl_set_pending(cslot.dplpmtud_state);
    return true;
}

// Installs server-side 0-RTT receive keys on `conn_id` (RFC 9001 Section 5.3).
fn quic_endpoint_install_rx_zero_rtt_keys(
    ep:           QuicEndpoint&,
    conn_id:      u64,
    hp_key:       const u8[:],
    aead_key:     const u8[:],
    aead_iv:      const u8[:],
    cipher_suite: u16 = 0x1301,
) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    return install_zero_rtt_keys(g_quic_ep_conns[c_idx].value.conn, hp_key, aead_key, aead_iv, cipher_suite);
}

// Installs client-side 0-RTT transmit keys on `conn_id` (RFC 9001 Section 5.3).
fn quic_endpoint_install_tx_zero_rtt_keys(
    ep:           QuicEndpoint&,
    conn_id:      u64,
    hp_key:       const u8[:],
    aead_key:     const u8[:],
    aead_iv:      const u8[:],
    cipher_suite: u16 = 0x1301,
) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Client
        && (!cslot.conn.use_system_crypto || quic_internal::is_system_quic_cipher_suite(cipher_suite))
        && is_valid_quic_cipher_key_lens(cipher_suite, hp_key.len, aead_key.len, aead_iv.len) else {
        return false;
    }
    guard cslot.tx_zero_rtt_keys.hp_key.try_set(hp_key)
        && cslot.tx_zero_rtt_keys.aead_key.try_set(aead_key)
        && cslot.tx_zero_rtt_keys.aead_iv.try_set(aead_iv) else {
        return false;
    }
    cslot.tx_zero_rtt_keys.cipher_suite = cipher_suite;
    cslot.tx_zero_rtt_keys.keys_installed = true;
    return true;
}

// Handles RFC 9000 Section 14.2 0-RTT rejection on `conn_id`, marking sent chunks for 1-RTT retransmit.
fn quic_endpoint_reject_zero_rtt(ep: QuicEndpoint&, conn_id: u64) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    cslot.conn.zero_rtt_rejected = true;
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.hp_key[..]);
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.aead_key[..]);
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.aead_iv[..]);
    cslot.tx_zero_rtt_keys = QuicZeroRttKeys { .. };
    for i in cslot.sent_chunks.len {
        if cslot.sent_chunks[i].active && cslot.sent_chunks[i].space == PnSpaceId.ApplicationData {
            cslot.sent_chunks[i].retransmit = true;
            cslot.sent_chunks[i].in_flight = false;
        }
    }
    return true;
}

// Attaches an address-validation token (received via `NEW_TOKEN`) to a client Initial packet.
fn quic_endpoint_set_initial_token(ep: QuicEndpoint&, conn_id: u64, token: const u8[:]) -> bool {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return false; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard cslot.conn.role == QuicRole.Client && token.len <= cslot.conn.retry_token.cap else {
        return false;
    }
    return cslot.conn.retry_token.try_set(token);
}

// Returns cumulative event-drop counters for `ep`.
fn quic_endpoint_drop_stats(ep: const QuicEndpoint&) -> QuicEndpointDropStats {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return QuicEndpointDropStats { .. }; }
    return g_quic_ep_endpoints[ep_idx].value.drops;
}

// Returns per-connection QAD/NAT and DATAGRAM event-drop counters for `conn_id`.
fn quic_endpoint_conn_drop_stats(ep: const QuicEndpoint&, conn_id: u64) -> QuicEndpointDropStats {
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return QuicEndpointDropStats { .. }; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    return QuicEndpointDropStats {
        addr_events:  cslot.dropped_addr_events,
        dgram_events: cslot.dropped_dgram_events,
        ..
    };
}

// Reclaims trailing free slots across global endpoint, connection, event, slab, and stream
// arenas while preserving ABA generation counters. Returns total reclaimed slots.
fn quic_endpoint_trim_arenas() -> i64 {
    var trimmed = core::nest_arena_trim(g_quic_ep_conns, g_quic_ep_conns_fs);
    trimmed += core::nest_arena_trim(g_quic_ep_events, g_quic_ep_events_fs);
    trimmed += core::nest_arena_trim(g_quic_ep_endpoints, g_quic_ep_endpoints_fs);
    trimmed += quic_internal::ep_slab_pool_trim(g_quic_ep_slabs, g_quic_ep_free_slab);
    trimmed += quic_internal::ep_stream_arena_trim(g_quic_ep_streams);
    if g_quic_ep_conns_fs.live_count == 0 {
        quic_internal::ep_conn_id_map_clear(g_quic_ep_conn_id_map, g_quic_ep_conn_id_count);
        quic_internal::ep_cid_map_clear(g_quic_ep_cid_map, g_quic_ep_cid_count);
    }
    return trimmed;
}

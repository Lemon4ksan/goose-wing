// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic QUIC Connection Engine, Packet Number Spaces,
// Loss Recovery Coordinator, and Path Validation Reactor (RFC 9000, RFC 9002).
// ============================================================================
// QUIC Connection Engine (quic/connection.goose, RFC 9000, RFC 9001, RFC 9002)
// ----------------------------------------------------------------------------
//   new_{client,server}_connection -> install_{initial,tls_secret,zero_rtt}_keys
//     -> process_datagram -> process_coalesced_packet{,_on_path} -> process_payload
//     -> seal_packet{,_tracked} / on_ack / record_sent / initiate_key_update
//     -> discard_expired_prev_keys / zeroize_connection_secrets / close
//
// Usage:
//   var conn = quic::new_client_connection(server_dcid, client_scid);
//   let ok = conn.install_initial_keys(server_dcid);
// ============================================================================
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .packet;
import .AckFrame;
import .bbr;
import .frames;
import .stream;
import .flow_control;
import .migration;
import .dplpmtud;
import .multipath;
import .conn_internal;
import .conn_crypto_internal;
import .internal;
import tls.record;
import tls.types;
import tls.backend;
import tls.backend_native_internal;

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// QuicConnState tracks the high-level lifecycle of a QuicConnection (RFC 9000 Section 10).
// QuicConnection defaults to Initial. Closing, Draining, and Closed are all treated as
// closing/closed by quic_conn_is_closing_or_closed.
enum QuicConnState {
    // Initial handshake phase before TLS Handshake keys/frames advance the connection.
    Initial,
    // TLS handshake is in progress; Handshake keys may be installed.
    Handshake,
    // Handshake completed; 1-RTT application data and key updates are permitted.
    Established,
    // Local close() or error triggered; endpoint may still retransmit CONNECTION_CLOSE.
    Closing,
    // Peer CONNECTION_CLOSE received; silently absorbs late packets until drain timeout.
    Draining,
    // Connection fully terminated and ready for slot reclamation.
    Closed,
}

// Outcome of processing an inbound QUIC datagram, packet, or frame payload.
struct ProcessResult {
    handled:   bool = false,
    needs_ack: bool = false,
}

// QuicSentChunkKind classifies a tracked outbound frame inside QuicSentChunk so ACK
// retirement and loss retransmission know how to match sibling chunks and requeue state
// in endpoint.goose and server_endpoint.goose. QuicSentChunk defaults to CryptoInitial.
enum QuicSentChunkKind {
    // Initial-space CRYPTO frame bytes (offset, length).
    CryptoInitial,
    // Handshake-space CRYPTO frame bytes (offset, length).
    CryptoHandshake,
    // Server HANDSHAKE_DONE frame (RFC 9000 Section 19.20).
    HandshakeDone,
    // NEW_CONNECTION_ID frame (RFC 9000 Section 19.15).
    NewConnectionId,
    // RETIRE_CONNECTION_ID frame (RFC 9000 Section 19.16).
    RetireConnectionId,
    // STREAM frame range (stream_id, offset, length, fin).
    StreamData,
    // Connection-level MAX_DATA update (val = new limit).
    MaxData,
    // Per-stream MAX_STREAM_DATA update (stream_id, val = new limit).
    MaxStreamData,
    // MAX_STREAMS bidirectional limit update (val = new limit).
    MaxStreamsBidi,
    // MAX_STREAMS unidirectional limit update (val = new limit).
    MaxStreamsUni,
    // RESET_STREAM frame (stream_id, val = error_code / final_size tracking).
    ResetStream,
    // STOP_SENDING frame (stream_id).
    StopSending,
    // Server NEW_TOKEN frame (stream_id = token id, val = sequence/match key).
    NewToken,
    // Pending QAD OBSERVED_ADDRESS or n0 NAT traversal frame (stream_id = queue index, val = seq).
    NatFrame,
    // Multipath PATH_ABANDON frame (stream_id = path_id, val = error_code).
    PathAbandon,
    // Multipath PATH_STATUS_AVAILABLE / BACKUP frame (stream_id = path_id, val = status seq).
    PathStatus,
    // Multipath PATH_NEW_CONNECTION_ID frame (stream_id = path_id, val = CID seq).
    PathNewConnectionId,
    // Multipath PATH_RETIRE_CONNECTION_ID frame (stream_id = path_id, val = CID seq).
    PathRetireConnectionId,
    // Multipath MAX_PATH_ID frame (val = max path_id).
    MaxPathId,
}

struct QuicSentChunk {
    active:     bool              = false,
    in_flight:  bool              = false,
    retransmit: bool              = false,
    space:      PnSpaceId         = PnSpaceId.Initial,
    pn:         u64               = 0,
    path_id:    u64               = 0,
    kind:       QuicSentChunkKind = QuicSentChunkKind.CryptoInitial,
    stream_id:  u64               = 0,
    offset:     u64               = 0,
    length:     u64               = 0,
    fin:        bool              = false,
    val:        u64               = 0,
}

struct QuicConnection {
    role:                          QuicRole              = QuicRole.Server,
    state:                         QuicConnState         = QuicConnState.Initial,
    version:                       u32                   = rfc::QUIC_VERSION_1,
    scid:                          u8[..20]              = [],
    scid_retired:                  bool                  = false,
    dcid:                          u8[..20]              = [],
    original_dcid:                 u8[..20]              = [],
    initial_space:                 PnSpaceState          = PnSpaceState { space_id: PnSpaceId.Initial, .. },
    handshake_space:               PnSpaceState          = PnSpaceState { space_id: PnSpaceId.Handshake, .. },
    app_space:                     PnSpaceState          = PnSpaceState { space_id: PnSpaceId.ApplicationData, .. },
    tx_initial_space:              PnSpaceState          = PnSpaceState { space_id: PnSpaceId.Initial, .. },
    tx_handshake_space:            PnSpaceState          = PnSpaceState { space_id: PnSpaceId.Handshake, .. },
    tx_app_space:                  PnSpaceState          = PnSpaceState { space_id: PnSpaceId.ApplicationData, .. },
    tx_phase_confirmed:            bool                  = false,
    zero_rtt_keys:                 QuicZeroRttKeys       = QuicZeroRttKeys { .. },
    initial_crypto:                tls::QuicCryptoStream = tls::QuicCryptoStream { .. },
    handshake_crypto:              tls::QuicCryptoStream = tls::QuicCryptoStream { .. },
    app_crypto:                    tls::QuicCryptoStream = tls::QuicCryptoStream { .. },
    rtt:                           RttState              = RttState { .. },
    pacer:                         Pacer                 = Pacer { .. },
    cc_algo:                       QuicCcAlgorithm       = QuicCcAlgorithm.Bbr,
    bbr:                           BbrState              = BbrState { .. },
    cubic:                         CubicState            = CubicState { .. },
    stream_table:                  QuicStreamTable       = QuicStreamTable { .. },
    flow_ctrl:                     QuicFlowControl       = QuicFlowControl { .. },
    peer_ack_delay_exponent:       u64                   = 3,
    local_ack_delay_exponent:      u64                   = 3,
    ack_freq_seq:                  u64                   = 0,
    has_ack_freq:                  bool                  = false,
    peer_ack_eliciting_thresh:     u64                   = 1,
    peer_requested_max_ack_delay:  u64                   = 25000,
    peer_reordering_threshold:     u64                   = 1,
    immediate_ack_requested:       bool                  = false,
    data_blocked_received:         bool                  = false,
    received_new_token:            u8[..128]             = [],
    zero_rtt_rejected:             bool                  = false,
    zero_rtt_accepted:             bool                  = false,
    bytes_received:                u64                   = 0,
    bytes_sent:                    u64                   = 0,
    validated_address:             bool                  = false,
    packets_rx:                    u64                   = 0,
    packets_tx:                    u64                   = 0,
    close_code:                    u64                   = 0,
    allow_grease_quic_bit:         bool                  = false,
    retry_received:                bool                  = false,
    retry_token:                   u8[..512]             = [],
    aead_failed_decrypts:          u64                   = 0,
    peer_reset_tokens:             u8[16][..16]          = [],
    peer_reset_token_seqs:         u64[..16]             = [],
    peer_cids:                     u8[..20][..8]         = [],
    peer_cid_seqs:                 u64[..8]              = [],
    active_peer_cid_seq:           u64                   = 0,
    active_connection_id_limit:    u64                   = 8,
    peer_retire_prior_to:          u64                   = 0,
    pending_retire_cids:           u64[..256]            = [],
    alt_scids:                     u8[..20][..4]         = [],
    migration:                     QuicMigrationManager  = QuicMigrationManager { .. },
    dplpmtud:                      Dplpmtud              = Dplpmtud { .. },
    local_max_datagram_frame_size: u64                   = 0,
    peer_max_datagram_frame_size:  u64                   = 0,
    pending_path_response:         u8[8]                 = [0; 8],
    has_pending_path_response:     bool                  = false,
    use_system_crypto:             bool                  = false,
    mp:                            QuicMultipathState    = QuicMultipathState { .. },
}

inline fn set_bounded_cid(dst: u8[..20]&, src: const u8[:]) {
    if src.len <= dst.cap {
        let _ = dst.try_set(src);
    } else {
        let _ = dst.try_set(src[..20]);
    }
}

fn new_server_connection(scid: const u8[:]) -> QuicConnection {
    var conn = QuicConnection {
        role:              QuicRole.Server,
        state:             QuicConnState.Initial,
        bbr:               BbrState { .. },
        stream_table:      new_stream_table(QuicRole.Server),
        flow_ctrl:         new_flow_control(65536, 65536),
        validated_address: false,
        ..
    };
    conn.pacer = conn.bbr.pacer;
    set_bounded_cid(conn.scid, scid);
    return conn;
}

fn new_client_connection(server_dcid: const u8[:], client_scid: const u8[:]) -> QuicConnection {
    var conn = QuicConnection {
        role:              QuicRole.Client,
        state:             QuicConnState.Initial,
        bbr:               BbrState { .. },
        stream_table:      new_stream_table(QuicRole.Client),
        flow_ctrl:         new_flow_control(65536, 65536),
        validated_address: true, // Client address validation is implicit
        ..
    };
    conn.pacer = conn.bbr.pacer;
    set_bounded_cid(conn.dcid, server_dcid);
    let _ = conn.original_dcid.try_set(conn.dcid[..]);
    set_bounded_cid(conn.scid, client_scid);
    return conn;
}

// RFC 9000 §8.1: Server anti-amplification limit (3x bytes received) and path capacity.
// Enforces the connection-level server limit while !validated_address, otherwise delegates to
// migration.active_path.can_send. Distinct from Pacer.can_send (bbr.goose).
fn can_send(conn: const QuicConnection&, bytes: u64) -> bool {
    guard !conn.validated_address && conn.role == QuicRole.Server else {
        return can_send(conn.migration.active_path, bytes);
    }
    let limit = quic_internal::calc_amplification_limit(conn.bytes_received);
    return quic_internal::is_within_amplification_budget(conn.bytes_sent, bytes, limit);
}

// Advances the connection state machine
fn advance_state(conn: QuicConnection&, new_state: QuicConnState) {
    conn.state = new_state;
}

// Closes connection with RFC 9000 transport or application error code
fn close(conn: QuicConnection&, err_code: u64) {
    conn.close_code = err_code;
    conn.state = QuicConnState.Closing;
}

// Routes an inbound ACK frame to loss recovery, RTT estimation, and the BBRv3 state machine.
fn on_ack(
    conn:      QuicConnection&,
    ack_frame: const AckFrame&,
    now_us:    u64       = 100000,
    space_id:  PnSpaceId = PnSpaceId.ApplicationData,
) -> bool {
    if space_id == PnSpaceId.Initial {
        return quic_internal::process_space_ack(conn, conn.initial_space, ack_frame, now_us, false);
    }
    if space_id == PnSpaceId.Handshake {
        return quic_internal::process_space_ack(conn, conn.handshake_space, ack_frame, now_us, false);
    }
    return quic_internal::process_space_ack(conn, conn.app_space, ack_frame, now_us, true);
}

// Records an egress packet for loss recovery and anti-amplification tracking
fn record_sent(
    conn:          QuicConnection&,
    space_id:      PnSpaceId,
    pn:            u64,
    size_bytes:    u64,
    ack_eliciting: bool,
    now_us:        u64,
) {
    conn.bytes_sent = goose_core::add_sat_u64(conn.bytes_sent, size_bytes);
    conn.packets_tx = conn.packets_tx + 1;

    let meta = SentPacketMeta {
        pn:            pn,
        time_sent_us:  now_us,
        size_bytes:    size_bytes,
        ack_eliciting: ack_eliciting,
        in_flight:     ack_eliciting,
    };

    match space_id {
        Initial => {
            quic_internal::record_space_sent_packet(conn.initial_space, meta);
            conn.tx_initial_space.aead_encrypted_packets = goose_core::add_sat_u64(
                conn.tx_initial_space.aead_encrypted_packets,
                1,
            );
        },
        Handshake => {
            quic_internal::record_space_sent_packet(conn.handshake_space, meta);
            conn.tx_handshake_space.aead_encrypted_packets = goose_core::add_sat_u64(
                conn.tx_handshake_space.aead_encrypted_packets,
                1,
            );
        },
        ApplicationData => {
            quic_internal::record_space_sent_packet(conn.app_space, meta);
            if !conn.tx_app_space.has_phase_lowest_pn {
                conn.tx_app_space.phase_lowest_pn = pn;
                conn.tx_app_space.has_phase_lowest_pn = true;
            }
            conn.tx_app_space.aead_encrypted_packets = goose_core::add_sat_u64(
                conn.tx_app_space.aead_encrypted_packets,
                1,
            );
        },
    }
}

// RFC 9000 Section 9.1: Initiates connection migration toward new remote endpoint
fn migrate(conn: QuicConnection&, new_addr: const QuicEndpointAddr&, token: const u8[8]&) {
    guard !conn.migration.migration_disabled else { return; }
    start_probing(conn.migration, new_addr, token);
}

// RFC 8899 Section 5.1: Handles acknowledgement of DPLPMTUD probe packet
fn on_probe_acked(conn: QuicConnection&, acked_size: u32, now_ms: u64 = 0) -> bool {
    return on_probe_acked(conn.dplpmtud, acked_size, now_ms);
}

// RFC 8899 Section 5.1: Handles loss / timeout of DPLPMTUD probe packet
fn on_probe_lost(conn: QuicConnection&, lost_size: u32, now_ms: u64 = 0) -> bool {
    return on_probe_lost(conn.dplpmtud, lost_size, now_ms);
}

// Defense(quic-frame-packet-matrix): Validates a frame type against RFC 9000 §12.5 Table 3
// before dispatch; removing accepts frames in packet types that must reject them.
// RFC 9000 Section 12.5 (Table 3): Validates whether a frame type is permitted in a packet type.
inline fn is_frame_allowed_in_packet(ftype: QuicFrameType, htype: QuicHeaderType) -> bool {
    guard ftype != QuicFrameType.Unknown else { return false; }
    guard htype != QuicHeaderType.Retry && htype != QuicHeaderType.VersionNegotiation else {
        return false;
    }
    if htype == QuicHeaderType.Initial || htype == QuicHeaderType.Handshake {
        return ftype == QuicFrameType.Padding
            || ftype == QuicFrameType.Ping
            || ftype == QuicFrameType.Ack
            || ftype == QuicFrameType.AckEcn
            || ftype == QuicFrameType.Crypto
            || ftype == QuicFrameType.ConnectionClose;
    }
    if htype == QuicHeaderType.ZeroRtt {
        if ftype == QuicFrameType.Ack
            || ftype == QuicFrameType.AckEcn
            || ftype == QuicFrameType.Crypto
            || ftype == QuicFrameType.HandshakeDone
            || ftype == QuicFrameType.NewToken
            || ftype == QuicFrameType.PathResponse
            || ftype == QuicFrameType.ImmediateAck
            || ftype == QuicFrameType.AckFrequency
            || ftype == QuicFrameType.ObservedAddress
            || ftype == QuicFrameType.AddAddress
            || ftype == QuicFrameType.ReachOut
            || ftype == QuicFrameType.RemoveAddress
            || ftype == QuicFrameType.PathAck
            || ftype == QuicFrameType.PathAckEcn
            || ftype == QuicFrameType.PathAbandon
            || ftype == QuicFrameType.PathStatusBackup
            || ftype == QuicFrameType.PathStatusAvailable
            || ftype == QuicFrameType.PathNewConnectionId
            || ftype == QuicFrameType.PathRetireConnectionId
            || ftype == QuicFrameType.MaxPathId
            || ftype == QuicFrameType.PathsBlocked
            || ftype == QuicFrameType.PathCidsBlocked {
            return false;
        }
        return true;
    }
    return true;
}

// Decodes and dispatches one frame at cursor `idx`, returning 1 to continue, 0 on close, -1 on error.
//
// Example:
//   payload = [0x01], idx = 0, htype = QuicHeaderType.OneRtt
//   returns: 1, idx = 1
inline fn step_payload_frame(
    conn:       QuicConnection&,
    payload:    const u8[:],
    idx:        i64&,
    htype:      QuicHeaderType,
    now_us:     u64,
    pkt_dcid:   const u8[:],
    any_ack_el: bool&,
) -> i8 {
    let frame, ok = decode_frame_cursor(payload, idx);
    guard ok else {
        close(conn, rfc::QUIC_ERR_FRAME_ENCODING);
        return -1;
    }
    guard is_frame_allowed_in_packet(frame.frame_type, htype) else {
        close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return -1;
    }
    if frame.frame_type == QuicFrameType.Ack || frame.frame_type == QuicFrameType.AckEcn {
        guard quic_internal::dispatch_inbound_ack_frame(conn, frame, htype, now_us) else { return -1; }
    } else if frame.frame_type == QuicFrameType.PathAck || frame.frame_type == QuicFrameType.PathAckEcn {
        guard quic_internal::dispatch_inbound_path_ack_frame(conn, frame, now_us) else { return -1; }
    }
    let res = quic_internal::dispatch_inbound_frame(conn, frame, htype, pkt_dcid);
    guard res.handled else { return -1; }
    if quic_internal::quic_conn_is_closing_or_closed(conn.state) { return 0; }
    if res.needs_ack { any_ack_el = true; }
    return 1;
}

fn process_payload(
    conn:     QuicConnection&,
    payload:  const u8[:],
    htype:    QuicHeaderType = QuicHeaderType.OneRtt,
    now_us:   u64            = 100000,
    pkt_dcid: const u8[:]    = "",
) -> ProcessResult {
    guard !quic_internal::quic_conn_is_closing_or_closed(conn.state) else {
        return ProcessResult { handled: false, needs_ack: false };
    }
    // RFC 9000 Section 12.4: Frames and Frame Types - An endpoint MUST treat receipt of a packet containing no frames as a connection error of type PROTOCOL_VIOLATION.
    guard payload.len > 0 else {
        close(conn, rfc::QUIC_ERR_PROTOCOL_VIOLATION);
        return ProcessResult { handled: false, needs_ack: false };
    }
    var rem = payload;
    var any_ack_el = false;
    while rem.len > 0 {
        var step: i64 = 0;
        let rc = step_payload_frame(conn, rem, step, htype, now_us, pkt_dcid, any_ack_el);
        if rc < 0 { return ProcessResult { handled: false, needs_ack: false }; }
        if rc == 0 { return ProcessResult { handled: true, needs_ack: false }; }
        guard step > 0 && step <= rem.len else {
            return ProcessResult { handled: false, needs_ack: false };
        }
        rem = rem[step..];
    }
    return ProcessResult { handled: true, needs_ack: any_ack_el };
}

fn install_initial_keys(
    conn:    QuicConnection&,
    dcid:    const u8[:],
    version: u32 = rfc::QUIC_VERSION_1,
) -> bool {
    guard quic_internal::quic_derive_initial_space_keys(
        dcid,
        version,
        conn.role,
        conn.initial_space,
        conn.tx_initial_space,
        conn.use_system_crypto,
    ) else {
        return false;
    }
    conn.version = version;
    return true;
}

// Resolves a requested QUIC endpoint TLS backend into `(effective_backend, use_system_crypto, ok)`.
// Rejects `SystemSchannel`, `SystemSecureTransport`, RPK with system backends, and unavailable
// `SystemOnly`/`SystemOpenSsl` fail-closed.
fn resolve_quic_endpoint_backend(
    req:    tls::TlsBackendKind,
    is_rpk: bool,
) -> tls::TlsBackendKind, bool, bool {
    if req == tls::TlsBackendKind.PureGoose {
        return tls::TlsBackendKind.PureGoose, false, true;
    }
    if req == tls::TlsBackendKind.SystemSchannel || req == tls::TlsBackendKind.SystemSecureTransport {
        return tls::TlsBackendKind.PureGoose, false, false;
    }
    let avail = tls::quic_tls_backend_available(tls::TlsBackendKind.SystemOpenSsl);
    if req == tls::TlsBackendKind.SystemOnly || req == tls::TlsBackendKind.SystemOpenSsl {
        guard avail && !is_rpk else { return tls::TlsBackendKind.PureGoose, false, false; }
        return req, true, true;
    }
    if avail && !is_rpk {
        return tls::TlsBackendKind.SystemOpenSsl, true, true;
    }
    return tls::TlsBackendKind.PureGoose, false, true;
}

// Derives and installs Handshake or Application traffic keys for `conn` from a TLS 1.3-over-QUIC
// secret (RFC 9001 Section 5.1).
fn install_tls_secret(
    conn:         QuicConnection&,
    level:        tls::QuicTlsLevel,
    is_read:      bool,
    secret:       const u8[:],
    cipher_suite: u16,
) -> bool {
    let mode = if conn.use_system_crypto {
        quic_internal::QuicKeyCryptoMode.System
    } else {
        quic_internal::QuicKeyCryptoMode.PureGoose
    };
    if level == tls::QuicTlsLevel.Handshake {
        if is_read {
            return quic_internal::quic_derive_and_install_keys(
                conn.handshake_space, secret, cipher_suite, conn.version, false, mode,
            );
        }
        return quic_internal::quic_derive_and_install_keys(
            conn.tx_handshake_space, secret, cipher_suite, conn.version, false, mode,
        );
    }
    if level == tls::QuicTlsLevel.Application {
        if is_read {
            return quic_internal::quic_derive_and_install_keys(
                conn.app_space, secret, cipher_suite, conn.version, true, mode,
            );
        }
        return quic_internal::quic_derive_and_install_keys(
            conn.tx_app_space, secret, cipher_suite, conn.version, true, mode,
        );
    }
    return false;
}

// Zeroizes all AEAD, header protection, and traffic secrets in `space` and clears sent tracking
// (RFC 9001 Section 4.9).
fn clear_space_keys(space: PnSpaceState&) {
    quic_internal::zeroize_clear_buf(space.hp_key);
    quic_internal::zeroize_clear_buf(space.aead_key);
    quic_internal::zeroize_clear_buf(space.aead_iv);
    quic_internal::zeroize_clear_buf(space.traffic_secret);
    quic_internal::zeroize_clear_buf(space.prev_aead_key);
    quic_internal::zeroize_clear_buf(space.prev_aead_iv);
    quic_internal::zeroize_clear_buf(space.next_traffic_secret);
    quic_internal::zeroize_clear_buf(space.next_aead_key);
    quic_internal::zeroize_clear_buf(space.next_aead_iv);
    space.keys_installed = false;
    space.has_app_secret = false;
    space.has_prev_keys = false;
    space.has_next_keys = false;
    space.min_tracked_pn = 0;
    space.has_min_tracked_pn = false;
    space.largest_recv_time_us = 0;
    space.phase_highest_pn = 0;
    space.phase_lowest_pn = 0;
    space.has_phase_lowest_pn = false;
    space.prev_keys_discard_us = 0;
    space.key_update_count = 0;
    space.loss_time_us = 0;
    space.sent_packets.clear();
    space.skipped_pns.clear();
}

// Zeroizes all encryption keys, secrets, reset tokens, and CRYPTO buffers owned by `conn`.
fn zeroize_connection_secrets(conn: QuicConnection&) {
    clear_space_keys(conn.initial_space);
    clear_space_keys(conn.tx_initial_space);
    clear_space_keys(conn.handshake_space);
    clear_space_keys(conn.tx_handshake_space);
    clear_space_keys(conn.app_space);
    clear_space_keys(conn.tx_app_space);

    core::secure_zeroize_slice(conn.zero_rtt_keys.hp_key[..]);
    core::secure_zeroize_slice(conn.zero_rtt_keys.aead_key[..]);
    core::secure_zeroize_slice(conn.zero_rtt_keys.aead_iv[..]);
    conn.zero_rtt_keys = QuicZeroRttKeys { .. };

    core::secure_zeroize_slice(conn.initial_crypto.buf[..]);
    core::secure_zeroize_slice(conn.initial_crypto.ooo_ring[..]);
    core::secure_zeroize_slice(conn.handshake_crypto.buf[..]);
    core::secure_zeroize_slice(conn.handshake_crypto.ooo_ring[..]);
    core::secure_zeroize_slice(conn.app_crypto.buf[..]);
    core::secure_zeroize_slice(conn.app_crypto.ooo_ring[..]);
    conn.initial_crypto = tls::QuicCryptoStream { .. };
    conn.handshake_crypto = tls::QuicCryptoStream { .. };
    conn.app_crypto = tls::QuicCryptoStream { .. };
}

inline fn is_valid_quic_cipher_key_lens(
    cipher_suite: u16,
    hp_len:       i64,
    aead_len:     i64,
    iv_len:       i64,
) -> bool {
    guard iv_len == 12 else { return false; }
    if cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 {
        return hp_len == 16 && aead_len == 16;
    }
    if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 ||
       cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        return hp_len == 32 && aead_len == 32;
    }
    return false;
}

// Installs separate 0-RTT receive keys on a server connection (RFC 9001 Section 5.3).
fn install_zero_rtt_keys(
    conn:         QuicConnection&,
    hp_key:       const u8[:],
    aead_key:     const u8[:],
    aead_iv:      const u8[:],
    cipher_suite: u16 = 0x1301,
) -> bool {
    guard conn.role == QuicRole.Server else { return false; }
    guard !conn.use_system_crypto || quic_internal::is_system_quic_cipher_suite(cipher_suite) else {
        return false;
    }
    guard is_valid_quic_cipher_key_lens(cipher_suite, hp_key.len, aead_key.len, aead_iv.len) else {
        return false;
    }
    guard conn.zero_rtt_keys.hp_key.try_set(hp_key)
        && conn.zero_rtt_keys.aead_key.try_set(aead_key)
        && conn.zero_rtt_keys.aead_iv.try_set(aead_iv) else {
        return false;
    }
    conn.zero_rtt_keys.cipher_suite = cipher_suite;
    conn.zero_rtt_keys.keys_installed = true;
    return true;
}

// Computes the 16-byte Retry Integrity Tag over the Retry Pseudo-Packet (RFC 9001 §5.8, RFC 9369 §3.3.3).
fn compute_retry_integrity_tag(
    odcid:             const u8[:],
    retry_without_tag: const u8[:],
    version:           u32  = rfc::QUIC_VERSION_1,
    use_system_crypto: bool = false,
) -> u8[16], bool {
    guard odcid.len <= rfc::QUIC_MAX_CID_LEN && retry_without_tag.len >= 8 else {
        return [0; 16], false;
    }
    let key_slice = rfc::quic_retry_key(version);
    let nonce_slice = rfc::quic_retry_nonce(version);
    guard key_slice.len == 16 && nonce_slice.len == 12 else { return [0; 16], false; }

    var pseudo: u8[..1280] = [];
    guard pseudo.try_push(odcid.len as u8)
        && pseudo.try_append(odcid)
        && pseudo.try_append(retry_without_tag) else {
        return [0; 16], false;
    }

    var key16: u8[16] = [0; 16];
    defer core::secure_zeroize_16(key16);
    for i in 16 { key16[i] = key_slice[i]; }
    var nonce12: u8[12] = [0; 12];
    for i in 12 { nonce12[i] = nonce_slice[i]; }
    var empty_ct: u8[..1] = [];
    if use_system_crypto {
        var tag16: u8[16] = [0; 16];
        let ok = tls_internal::native_quic_crypto_aead_seal(
            rfc::TLS_CIPHER_AES_128_GCM_SHA256,
            key16[..],
            nonce12[..],
            pseudo[..],
            empty_ct[..],
            tag16[..],
        ) != 0;
        if !ok { core::secure_zeroize_16(tag16); }
        return tag16, ok;
    }
    return core::aes128_gcm_seal_inplace(key16, nonce12, empty_ct[..], pseudo[..]);
}

// Verifies the 16-byte Retry Integrity Tag in constant time (RFC 9001 §5.8, RFC 9369 §3.3.3).
fn verify_retry_integrity_tag(
    odcid:             const u8[:],
    retry_pkt:         const u8[:],
    version:           u32  = rfc::QUIC_VERSION_1,
    use_system_crypto: bool = false,
) -> bool {
    guard retry_pkt.len >= 24 else { return false; }
    let tag_off = retry_pkt.len - 16;
    let expected_tag, ok = compute_retry_integrity_tag(
        odcid, retry_pkt[..tag_off], version, use_system_crypto,
    );
    guard ok else { return false; }
    return core::ct_eq_bytes(expected_tag[..], retry_pkt[tag_off..]);
}

// Sets the active congestion control algorithm on `conn` and synchronizes initial cwnd.
fn set_congestion_control(conn: QuicConnection&, algo: QuicCcAlgorithm) {
    conn.cc_algo = algo;
    if algo == QuicCcAlgorithm.Cubic {
        conn.bbr.cwnd_bytes = goose_core::mul_sat_u64(conn.cubic.cwnd_segments, rfc::PMTU_BASE);
    } else {
        update_pacing_and_cwnd(conn.bbr, 0);
    }
}

// Discards previous-phase 1-RTT AEAD keys after the RFC 9001 Section 6.5 3*PTO window expires.
fn discard_expired_prev_keys(conn: QuicConnection&, now_us: u64) {
    guard conn.app_space.has_prev_keys && conn.app_space.prev_keys_discard_us > 0 else { return; }
    guard now_us >= conn.app_space.prev_keys_discard_us else { return; }
    quic_internal::zeroize_clear_buf(conn.app_space.prev_aead_key);
    quic_internal::zeroize_clear_buf(conn.app_space.prev_aead_iv);
    conn.app_space.has_prev_keys = false;
    conn.app_space.prev_keys_discard_us = 0;
}

// Advances a 1-RTT packet number space to the next RFC 9001 Section 6 Key Update phase.
// Low-level space helper; callers on a QuicConnection should prefer
// initiate_connection_key_update, which also checks Established state, key_phase parity,
// and peer ACK confirmation before ratcheting.
fn initiate_key_update(space: PnSpaceState&, version: u32 = rfc::QUIC_VERSION_1) -> bool {
    guard space.keys_installed && space.has_app_secret else { return false; }
    // RFC 9001 Section 6.1: Receiving a Key Update - Wait for ACK of current phase before updating again.
    if space.key_update_count > 0 {
        guard space.phase_ack_confirmed else { return false; }
    }
    return quic_internal::quic_ratchet_space_keys(space, version);
}

// Initiates a connection-level 1-RTT Key Update enforcing RFC 9001 Section 6.2 preconditions.
fn initiate_connection_key_update(conn: QuicConnection&) -> bool {
    guard conn.state == QuicConnState.Established
        && conn.tx_app_space.keys_installed
        && conn.tx_app_space.has_app_secret else {
        return false;
    }
    guard conn.tx_app_space.key_phase == conn.app_space.key_phase else { return false; }
    if conn.tx_app_space.key_update_count > 0 {
        let path0_confirmed = conn.tx_app_space.has_phase_lowest_pn
            && conn.app_space.has_acked_packets
            && conn.app_space.largest_acked_pn >= conn.tx_app_space.phase_lowest_pn;
        guard path0_confirmed || conn.tx_phase_confirmed else {
            return false;
        }
        conn.tx_app_space.phase_ack_confirmed = true;
    }
    guard initiate_key_update(conn.tx_app_space, conn.version) else { return false; }
    conn.tx_phase_confirmed = false;
    return true;
}

inline fn build_sealed_packet_bytes(
    space:     const PnSpaceState&,
    work_hdr:  const u8[:],
    pn:        u64,
    path_id:   u64,
    plaintext: const u8[:],
    full_pkt:  u8[..17000]&,
) -> bool {
    guard space.aead_iv.len == 12 else { return false; }
    var iv12: u8[12] = [0; 12];
    defer core::secure_zeroize_slice(iv12[..]);
    iv12[..].copy_from(space.aead_iv[..]);
    let nonce, ok_nonce = compute_multipath_nonce(iv12, path_id, pn);
    guard ok_nonce else { return false; }

    var ct_buf: u8[..16384] = [];
    guard ct_buf.try_append(plaintext) else { return false; }
    let tag, ok_seal = quic_internal::quic_aead_seal_payload_inplace(space, nonce, work_hdr, ct_buf[..]);
    guard ok_seal else { return false; }

    return full_pkt.try_append(work_hdr)
        && full_pkt.try_append(ct_buf[..])
        && full_pkt.try_append(tag[..]);
}

// Seals and applies RFC 9001 Header Protection to a QUIC packet payload in `space`.
// Does NOT increment `space.aead_encrypted_packets`; use seal_packet_tracked if you are not
// separately calling record_sent to track AEAD confidentiality limits.
fn seal_packet<B>(
    space:     const PnSpaceState&,
    hdr:       const QuicHeader&,
    pn_len:    u8,
    plaintext: const u8[:],
    out:       B&,
    path_id:   u64 = 0,
) -> bool {
    guard space.keys_installed && space.aead_iv.len == 12 else { return false; }
    guard pn_len >= 1 && pn_len <= 4 && plaintext.len > 0 else { return false; }
    // RFC 9000 Section 12.3 & RFC 9001 Section 6.6: Enforce PN ceiling and AEAD confidentiality limit.
    guard hdr.packet_number <= rfc::QUIC_MAX_PN else { return false; }
    guard space.aead_encrypted_packets < quic_internal::quic_aead_confidentiality_limit(space.cipher_suite) else {
        return false;
    }

    var hdr_wire = hdr;
    if hdr_wire.header_type == QuicHeaderType.OneRtt {
        hdr_wire.key_phase = space.key_phase;
    } else {
        hdr_wire.payload_length = (pn_len as u64) + (plaintext.len as u64) + 16;
    }

    var work_hdr: u8[..600] = [];
    guard encode_header(hdr_wire, pn_len, work_hdr) else { return false; }
    let pn_offset = (work_hdr.len - (pn_len as i64)) as u32;
    let eff_pid = if hdr_wire.header_type == QuicHeaderType.OneRtt { path_id } else { 0 };

    var full_pkt: u8[..17000] = [];
    guard build_sealed_packet_bytes(space, work_hdr[..], hdr.packet_number, eff_pid, plaintext, full_pkt) else {
        return false;
    }
    let sample_slice, ok_samp = tls::quic_extract_hp_sample(full_pkt[..], pn_offset);
    guard ok_samp else { return false; }
    let hp_mask, ok_mask = quic_internal::quic_compute_hp_mask(space, sample_slice);
    guard ok_mask else { return false; }

    apply_header_protection(full_pkt[..], pn_offset, pn_len, hp_mask);
    return out.try_append(full_pkt[..]);
}

// Seals a packet and increments `space.aead_encrypted_packets` for RFC 9001 Section 6.6 accounting.
fn seal_packet_tracked<B>(
    space:     PnSpaceState&,
    hdr:       const QuicHeader&,
    pn_len:    u8,
    plaintext: const u8[:],
    out:       B&,
    path_id:   u64 = 0,
) -> bool {
    guard seal_packet(space, hdr, pn_len, plaintext, out, path_id) else { return false; }
    space.aead_encrypted_packets = goose_core::add_sat_u64(space.aead_encrypted_packets, 1);
    return true;
}

// Processes a single QUIC packet slice inside a coalesced datagram, also returning the matched path ID.
// Same as process_coalesced_packet, except callers handling multipath packets also receive
// `out_path_id` for per-path PN/ACK/migration routing.
fn process_coalesced_packet_on_path(
    conn:        QuicConnection&,
    pkt_slice:   const u8[:],
    dgram_len:   i64,
    now_us:      u64,
    out_ack:     AckFrame&,
    out_plain:   u8[..16384]&,
    out_htype:   QuicHeaderType&,
    out_path_id: u64&,
) -> i64, ProcessResult {
    return quic_internal::process_single_coalesced_packet_with_plain(
        conn, pkt_slice, dgram_len, now_us, out_ack, out_plain, out_htype, false, out_path_id,
    );
}

// Processes a single QUIC packet slice inside a coalesced datagram, returning consumed bytes,
// process status, decrypted frame payload, and decoded header type.
fn process_coalesced_packet(
    conn:      QuicConnection&,
    pkt_slice: const u8[:],
    dgram_len: i64,
    now_us:    u64,
    out_ack:   AckFrame&,
    out_plain: u8[..16384]&,
    out_htype: QuicHeaderType&,
) -> i64, ProcessResult {
    var rx_path_id = 0 as u64;
    return quic_internal::process_single_coalesced_packet_with_plain(
        conn, pkt_slice, dgram_len, now_us, out_ack, out_plain, out_htype, false, rx_path_id,
    );
}

// RFC 9000 Section 12.2: Coalescing Packets - Processes an inbound UDP datagram containing one or more coalesced QUIC packets.
fn process_datagram(
    conn:   QuicConnection&,
    dgram:  const u8[:],
    now_us: u64,
    ack:    AckFrame&,
) -> ProcessResult {
    guard dgram.len > 0 && !quic_internal::quic_conn_is_closing_or_closed(conn.state) else {
        return ProcessResult { handled: false, needs_ack: false };
    }

    var rem = dgram;
    var any_handled = false;
    var final_needs_ack = false;
    var handled_bytes = 0 as u64;

    while rem.len > 0 && !quic_internal::quic_conn_is_closing_or_closed(conn.state) {
        let consumed, res = quic_internal::process_single_coalesced_packet(
            conn, rem, dgram.len, now_us, ack,
        );
        guard consumed > 0 && consumed <= rem.len else {
            break;
        }
        if res.handled {
            any_handled = true;
            handled_bytes += consumed as u64;
            if res.needs_ack {
                final_needs_ack = true;
            }
        }
        if quic_internal::quic_conn_is_closing_or_closed(conn.state) {
            break;
        }
        rem = rem[consumed..];
    }

    if any_handled && handled_bytes > 0 {
        conn.bytes_received = goose_core::add_sat_u64(conn.bytes_received, handled_bytes);
    }

    return ProcessResult { handled: any_handled, needs_ack: final_needs_ack };
}

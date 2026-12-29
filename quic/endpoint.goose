// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Sans-IO bidirectional QUIC endpoint supporting simultaneous outgoing dials and incoming accepts,
// RFC 7250 Raw Public Keys / X.509 PEM credentials, single-namespace CID demultiplexing, Retry
// validation, flow-controlled streams, and RFC 9002 PTO/loss recovery (RFC 9000, RFC 9001).
namespace wing_quic;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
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

namespace core = wing_core;
namespace quic_internal = wing_quic_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// =========================================================================
// quic/endpoint.goose - Bidirectional Sans-IO QUIC Endpoint (RFC 9000/9001)
// -------------------------------------------------------------------------
//
//   QuicEpEndpointSlot (Nest, <= 256)    QuicEpConnSlot (Nest, O(1) conn_id/CID maps)
//     +-> retry_secret / reset_secret      +-> 8 enum/mask fields + 13 bool flags
//     +-> retry_seen_hashes[..64]          +-> role: Client | Server
//     +-> stateless_tx[..4]                +-> CID demux: O(1) open-addressed map
//     +-> NestFifo (<= 4096 global)        +-> stream arena + slab freelist
//         addr <= 16, dgram <= 32/conn + explicit drop telemetry
//
//   Key Discard & Handshake Latches:
//     Initial --(cli: 1st HS TX, srv: 1st HS RX)--> init_keys_discarded=true
//     HS --(confirmed && !needs_ack_hs && tx done)--> hs_keys_discarded=true
//     Client: vn_processed (1-shot VN/Retry), client_dcid_locked (1st Init)
//     Server: handshake_confirmed + handshake_done_sent_or_queued on Est.
//
//   Path / Probe / Close Gates:
//     PATH_RESPONSE -> clamped to 3x anti-amplification budget
//     try_emit_ep_app_packet -> snapshots 24 fields, defer rollback on fail
//     Closing -> CONNECTION_CLOSE backoff: 5 ms << min(count, 6) (320 ms)
//     Teardown -> zeroize keys, crypto bufs, reset tokens, dgrams, paths
//
// Usage:
//   let stats = quic::quic_endpoint_drop_stats(ep);
//   let _ = quic::quic_endpoint_trim_arenas();
// =========================================================================

// ---- Public Endpoint Limits & Types ----------------------------------------

// Quirk(quic-event-drops): Unpolled events drop once pending_addr_events >= 16 or
// pending_dgram_events >= 32 per connection, pending_events >= 1024 per endpoint, or
// g_quic_ep_events.len >= 4096 with no free/reclaimable nodes. Drops increment explicit
// counters in QuicEndpointDropStats (quic_endpoint_drop_stats / quic_endpoint_conn_drop_stats).
// Invariant(quic-ttl-and-alert-bounds): Bounds decoded peer TLS alerts to 0x0100..0x01FF
// (QUIC_EP_CRYPTO_ERROR_MAX), Retry token age to 10 s, NEW_TOKEN age to 24 h, and minimum Closing
// CONNECTION_CLOSE retry spacing to 5 ms.
const QUIC_EP_CID_LEN:              i64 = 8;
const QUIC_EP_SHORT_PKT_MIN_LEN:    i64 = 9;
const QUIC_EP_MAX_ENDPOINTS:        i64 = 256;
const QUIC_EP_MAX_CONNS_CAP:        i32 = 1024;
const QUIC_EP_MAX_CONN_ADDR_EV:     u16 = 16;   // Bounded unpolled QAD/NAT events per connection
const QUIC_EP_MAX_CONN_DGRAM_EV:    u16 = 32;   // Bounded unpolled DATAGRAM events per connection
const QUIC_EP_MAX_CONN_DGRAM_TX:    i64 = 16;   // Bounded pending outbound DATAGRAM queue per connection
const QUIC_EP_MAX_EP_EVENTS:        u32 = 1024; // Per-endpoint unpolled event quota in global pool
const QUIC_EP_MAX_GLOBAL_EVENTS:    i64 = 4096; // Hard bound on global endpoint event pool growth
const QUIC_EP_CRYPTO_ERROR_MAX:     u64 = 0x01FF; // RFC 9000 §20.1 TLS alert range 0x0100..0x01FF
const QUIC_EP_RETRY_TOKEN_VERSION:  u8  = 1;      // Stateless Retry token format version
const QUIC_EP_NEW_TOKEN_VERSION:    u8  = 2;      // Address validation NEW_TOKEN format version
const QUIC_EP_RETRY_MAX_AGE_NS:     u64 = 10000000000;   // RFC 9000 §8.1.3 bounded Retry token lifetime
const QUIC_EP_NEW_TOKEN_MAX_AGE_NS: u64 = 86400000000000; // 24h NEW_TOKEN lifetime
const QUIC_EP_CLOSE_MIN_RETRY_NS:   u64 = 5000000;    // Min Closing CONNECTION_CLOSE retransmit interval (5ms)

// QuicEndpointCredsKind selects the default server TLS credential format configured on
// QuicEndpointCreds. Default is None (no preconfigured credentials; per-SNI callback required).
enum QuicEndpointCredsKind {
    // No default credentials; incoming connections emit NeedCredentials for per-SNI setup.
    None,
    // PEM-encoded X.509 certificate chain and private key (cert_pem / key_pem).
    X509Pem,
    // Raw Public Key (Ed25519 SPKI DER + 32-byte priv_seed + optional client_auth policy).
    Rpk,
}

struct QuicEndpointCreds {
    kind:        QuicEndpointCredsKind   = QuicEndpointCredsKind.None,
    spki_der:    u8[..512]               = [],
    priv_seed:   u8[32]                  = [0; 32],
    client_auth: tls::QuicClientAuthMode = tls::QuicClientAuthMode.None,
    cert_pem:    u8[..8192]              = [],
    key_pem:     u8[..8192]              = [],
}

struct QuicEndpointConfig {
    accept_incoming:           bool              = true,
    enable_retry:              bool              = false,
    preferred_version:         u32               = rfc::QUIC_VERSION_1,
    max_conns:                 i32               = 64,
    idle_timeout_ms:           u64               = 30000,
    max_datagram_frame_size:   u64               = 0,
    enable_multipath:          bool              = false,
    initial_max_path_id:       u64               = 0,
    enable_address_discovery:  bool              = false,
    address_discovery_mode:    u64               = 0,
    nat_traversal_concurrency: u8                = 0,
    alpn_wire:                 u8[..255]         = [],
    default_creds:             QuicEndpointCreds = QuicEndpointCreds { .. },
}

// QuicEndpointEventKind classifies events delivered by quic_endpoint_poll_event for the
// bidirectional QuicEndpoint (client and server). Superset of QuicServerEventKind adding
// QAD, NAT traversal, migration, datagram, and multipath events. Default is None.
// Note: NeedCredentials, HandshakeComplete, StreamReadable, StreamReset, and ConnectionClosed
// are non-reclaimable under pool pressure; the remaining event kinds may be reclaimed.
enum QuicEndpointEventKind {
    // Empty/no-event sentinel value (default in QuicEndpointEvent).
    None,
    // Server TLS needs credentials for `sni` via quic_endpoint_set_credentials_{pem,rpk}.
    NeedCredentials,
    // Handshake reached Established state (emitted once per connection).
    HandshakeComplete,
    // Unread stream data or FIN is available on `stream_id`.
    StreamReadable,
    // Peer sent either RESET_STREAM or STOP_SENDING on `stream_id`; poll advances ResetRead.
    StreamReset,
    // Connection entered closing/draining/closed with `error_code` (and optional `tls_alert`).
    ConnectionClosed,
    // Peer sent QAD OBSERVED_ADDRESS; tail-coalesced per conn_id when consecutive.
    ObservedAddress,
    // Peer sent n0 ADD_ADDRESS advertising a candidate `(peer_ip, peer_port)` (seq in stream_id).
    NatAddAddress,
    // Peer sent n0 REACH_OUT requesting a hole-punch probe toward `(peer_ip, peer_port)`.
    NatReachOut,
    // Peer sent n0 REMOVE_ADDRESS withdrawing the sequence ID carried in `stream_id`.
    NatRemoveAddress,
    // Path 0 completed migration to `(peer_ip, peer_port)`; not counted in pending_addr_events.
    PathMigrated,
    // Peer sent an RFC 9221 DATAGRAM frame on `path_id` with bytes in `data`.
    DatagramReceived,
    // Multipath path_id > 0 completed PATH_CHALLENGE/RESPONSE validation and became Active.
    PathOpened,
    // Peer changed remote path status on `path_id` (new value in `path_status`).
    PathStatusChanged,
    // Peer sent PATH_ABANDON on `path_id` (error code in `error_code`).
    PathAbandoned,
}

struct QuicEndpointEvent {
    kind:          QuicEndpointEventKind = QuicEndpointEventKind.None,
    conn_id:       u64                   = 0,
    stream_id:     u64                   = 0,
    path_id:       u64                   = 0,
    path_status:   QuicPathStatus        = QuicPathStatus.Available,
    sni:           u8[..255]             = [],
    peer_ip:       u8[..64]              = [],
    peer_port:     u16                   = 0,
    is_client:     bool                  = false,
    error_code:    u64                   = 0,
    has_tls_alert: bool                  = false,
    tls_alert:     tls::Alert            = tls::Alert.InternalError,
    data:          u8[..1500]            = [],
}

struct QuicEndpoint {
    slot_idx:   i64 = -1,
    generation: u64 = 0,
}

// ---- Thread-Local Pools & Slot State ---------------------------------------

struct QuicEpEventNode {
    active:        bool                  = false,
    kind:          QuicEndpointEventKind = QuicEndpointEventKind.None,
    conn_id:       u64                   = 0,
    stream_id:     u64                   = 0,
    path_id:       u64                   = 0,
    path_status:   QuicPathStatus        = QuicPathStatus.Available,
    sni:           u8[..255]             = [],
    peer_ip:       u8[..64]              = [],
    peer_port:     u16                   = 0,
    is_client:     bool                  = false,
    error_code:    u64                   = 0,
    has_tls_alert: bool                  = false,
    tls_alert:     tls::Alert            = tls::Alert.InternalError,
    data:          u8[..1500]            = [],
}

struct QuicEndpointDropStats {
    addr_events:       u64 = 0,
    dgram_events:      u64 = 0,
    ep_quota_events:   u64 = 0,
    global_pool_full:  u64 = 0,
    reclaimed_by_peer: u64 = 0,
}

struct QuicEpPendingDgramTx {
    path_id: i64        = -1,
    data:    u8[..1500] = [],
}

struct QuicEpPendingNatTx {
    active:     bool     = false,
    in_flight:  bool     = false,
    retransmit: bool     = false,
    pn:         u64      = 0,
    path_id:    u64      = 0,
    ftype:      u64      = 0,
    seq_val:    u64      = 0,
    ip_bytes:   u8[..16] = [],
    port:       u16      = 0,
}

struct QuicEpPendingNewToken {
    active:    bool      = false,
    queued:    bool      = false,
    in_flight: bool      = false,
    id:        u64       = 0,
    pn:        u64       = 0,
    path_id:   u64       = 0,
    data:      u8[..128] = [],
}

struct QuicEpStatelessTx {
    pkt:       u8[..540] = [],
    peer_ip:   u8[..64]  = [],
    peer_port: u16       = 0,
}

struct QuicEpEndpointSlot {
    active:                    bool                   = false,
    generation:                u64                    = 0,
    accept_incoming:           bool                   = true,
    enable_retry:              bool                   = false,
    preferred_version:         u32                    = rfc::QUIC_VERSION_1,
    max_conns:                 i32                    = 64,
    active_conns:              u32                    = 0,
    idle_timeout_ms:           u64                    = 30000,
    max_datagram_frame_size:   u64                    = 0,
    enable_multipath:          bool                   = false,
    initial_max_path_id:       u64                    = 0,
    enable_address_discovery:  bool                   = false,
    address_discovery_mode:    u64                    = 0,
    nat_traversal_concurrency: u8                     = 0,
    alpn_wire:                 u8[..255]              = [],
    default_creds:             QuicEndpointCreds      = QuicEndpointCreds { .. },
    ev_fifo:                   core::NestFifo         = core::NestFifo { .. },
    pending_events:            u32                    = 0,
    drops:                     QuicEndpointDropStats  = QuicEndpointDropStats { .. },
    tx_rr_cursor:              i64                    = 0,
    stateless_tx:              QuicEpStatelessTx[..4] = [],
    reset_secret:              u8[32]                 = [0; 32],
    retry_secret:              u8[16]                 = [0; 16],
    retry_seen_hashes:         u64[..64]              = [],
    retry_seen_cursor:         u32                    = 0,
    stateless_reset_window_ns: u64                    = 0,
    stateless_reset_count:     u32                    = 0,
}

// Quirk(quic-bool-collapse-map): Resolved - 23 bool fields collapsed into 8 enum/mask fields
// (creds_state, hs_phase, close_state+close_kind, key_discard_mask, ack_pending_mask,
// path_probe_state, dplpmtud_state, flow_tx_mask); 13 orthogonal bool fields remain.
// QuicEpCredsState tracks per-connection server TLS credential provisioning inside QuicEpConnSlot.
// Collapsed from bool flags (see Quirk above). Default is None.
enum QuicEpCredsState {
    // TLS has not requested per-SNI credentials yet.
    None,
    // TLS returned NeedSniCredentials; NeedCredentials event still needs to be queued.
    Needed,
    // NeedCredentials event was queued; waiting for app to call set_credentials_{pem,rpk}.
    Emitted,
    // App supplied credentials (or alert error path triggered); no longer pending.
    Ready,
}

// QuicEpHandshakePhase encodes the combined state of handshake confirmation,
// HandshakeComplete event delivery, and server HANDSHAKE_DONE queueing.
// Default in QuicEpConnSlot is InProgress.
enum QuicEpHandshakePhase {
    // Handshake not yet confirmed; HandshakeComplete not emitted; HANDSHAKE_DONE not queued.
    InProgress,
    // HandshakeComplete emitted, but handshake is not yet marked confirmed.
    CompleteEmitted,
    // Confirmed; HandshakeComplete event pending emit; no HANDSHAKE_DONE queued.
    ConfirmedPendingEmit,
    // Server confirmed with HANDSHAKE_DONE queued; HandshakeComplete event pending emit.
    ConfirmedQueuedDone,
    // Confirmed and HandshakeComplete emitted; no HANDSHAKE_DONE currently queued.
    ConfirmedEmitted,
    // Server confirmed, HandshakeComplete emitted, and HANDSHAKE_DONE queued.
    ConfirmedEmittedDone,
}

// QuicEpCloseState tracks local close initiation, CONNECTION_CLOSE TX queueing,
// and ConnectionClosed event emission for a QuicEpConnSlot. Default is Open.
enum QuicEpCloseState {
    // Connection is not closing yet.
    Open,
    // Close initiated; neither CONNECTION_CLOSE TX nor ConnectionClosed event is pending.
    Initiated,
    // CONNECTION_CLOSE TX is pending; ConnectionClosed event has not been emitted yet.
    PendingTx,
    // ConnectionClosed event was emitted; no CONNECTION_CLOSE TX is currently pending.
    EventEmitted,
    // Both CONNECTION_CLOSE TX and ConnectionClosed event emission have occurred/are active.
    PendingTxAndEventEmitted,
}

// QuicEpCloseKind records whether a locally queued CONNECTION_CLOSE carries a transport
// error code (0x1c) or an application error code (0x1d). Default is Transport.
enum QuicEpCloseKind {
    // Transport error frame (0x1c, RFC 9000 Section 19.19).
    Transport,
    // Application error frame (0x1d); downgraded to QUIC_ERR_APPLICATION_ERROR pre-1-RTT.
    App,
}

// QuicEpPathProbeState tracks active path validation probe state for a QuicEpConnSlot.
// Default is Idle. Note: ChallengeActive is checked in encode_ep_path_frames and tests,
// but current production code only assigns ChallengeProbing, OverrideProbing, and Idle.
enum QuicEpPathProbeState {
    // No path probe is active or overriding the next TX target.
    Idle,
    // Legacy/guarded state for sending a PATH_CHALLENGE inside encode_ep_path_frames.
    ChallengeActive,
    // Probe packet needs to be built by try_emit_ep_probe_packet.
    ChallengeProbing,
    // Sealed probe packet is ready; directs try_poll_ep_conn_tx to use ProbePath target once.
    OverrideProbing,
}

// QuicEpDplpmtudState tracks endpoint-level scheduling of DPLPMTUD probe packets for a
// QuicEpConnSlot. Distinct from DplpmtudState (dplpmtud.goose), which models RFC 8899
// MTU discovery states (Base/Search/SearchComplete/Error). Default is Idle.
enum QuicEpDplpmtudState {
    // No DPLPMTUD probe is queued or awaiting ACK/loss.
    Idle,
    // A new probe should be emitted when a 1-RTT builder slot is free.
    ProbePending,
    // A DPLPMTUD probe packet is currently in flight.
    ProbeInFlight,
    // A probe is already in flight and another probe is queued behind it.
    PendingAndInFlight,
}

const QUIC_EP_KEY_DISCARD_INIT: u8 = 1 << 0;
const QUIC_EP_KEY_DISCARD_HS:   u8 = 1 << 1;

const QUIC_EP_ACK_PENDING_INITIAL: u8 = 1 << 0;
const QUIC_EP_ACK_PENDING_HS:      u8 = 1 << 1;
const QUIC_EP_ACK_PENDING_APP:     u8 = 1 << 2;

const QUIC_EP_FLOW_TX_MAX_DATA:         u8 = 1 << 0;
const QUIC_EP_FLOW_TX_MAX_STREAMS_BIDI: u8 = 1 << 1;
const QUIC_EP_FLOW_TX_MAX_STREAMS_UNI:  u8 = 1 << 2;

inline fn ep_creds_pending(s: QuicEpCredsState) -> bool {
    return s == QuicEpCredsState.Needed || s == QuicEpCredsState.Emitted;
}

inline fn ep_set_mask_bit(mask: u8&, bit: u8, on: bool) {
    if on { mask |= bit; } else { mask &= ~bit; }
}

inline fn ep_hs_is_confirmed(p: QuicEpHandshakePhase) -> bool {
    return p == QuicEpHandshakePhase.ConfirmedPendingEmit
        || p == QuicEpHandshakePhase.ConfirmedQueuedDone
        || p == QuicEpHandshakePhase.ConfirmedEmitted
        || p == QuicEpHandshakePhase.ConfirmedEmittedDone;
}

inline fn ep_hs_is_complete_emitted(p: QuicEpHandshakePhase) -> bool {
    return p == QuicEpHandshakePhase.CompleteEmitted
        || p == QuicEpHandshakePhase.ConfirmedEmitted
        || p == QuicEpHandshakePhase.ConfirmedEmittedDone;
}

inline fn ep_hs_is_done_queued(p: QuicEpHandshakePhase) -> bool {
    return p == QuicEpHandshakePhase.ConfirmedQueuedDone
        || p == QuicEpHandshakePhase.ConfirmedEmittedDone;
}

inline fn ep_hs_mark_server_established(p: QuicEpHandshakePhase&) {
    if p == QuicEpHandshakePhase.InProgress {
        p = QuicEpHandshakePhase.ConfirmedQueuedDone;
    } else if p == QuicEpHandshakePhase.CompleteEmitted {
        p = QuicEpHandshakePhase.ConfirmedEmittedDone;
    }
}

inline fn ep_hs_mark_client_confirmed(p: QuicEpHandshakePhase&) {
    if p == QuicEpHandshakePhase.InProgress {
        p = QuicEpHandshakePhase.ConfirmedPendingEmit;
    } else if p == QuicEpHandshakePhase.CompleteEmitted {
        p = QuicEpHandshakePhase.ConfirmedEmitted;
    }
}

inline fn ep_hs_mark_complete_emitted(p: QuicEpHandshakePhase&) {
    if p == QuicEpHandshakePhase.InProgress {
        p = QuicEpHandshakePhase.CompleteEmitted;
    } else if p == QuicEpHandshakePhase.ConfirmedPendingEmit {
        p = QuicEpHandshakePhase.ConfirmedEmitted;
    } else if p == QuicEpHandshakePhase.ConfirmedQueuedDone {
        p = QuicEpHandshakePhase.ConfirmedEmittedDone;
    }
}

inline fn ep_hs_clear_done_queued(p: QuicEpHandshakePhase&) {
    if p == QuicEpHandshakePhase.ConfirmedQueuedDone {
        p = QuicEpHandshakePhase.ConfirmedPendingEmit;
    } else if p == QuicEpHandshakePhase.ConfirmedEmittedDone {
        p = QuicEpHandshakePhase.ConfirmedEmitted;
    }
}

inline fn ep_close_event_emitted(s: QuicEpCloseState) -> bool {
    return s == QuicEpCloseState.EventEmitted
        || s == QuicEpCloseState.PendingTxAndEventEmitted;
}

inline fn ep_close_pending_tx(s: QuicEpCloseState) -> bool {
    return s == QuicEpCloseState.PendingTx
        || s == QuicEpCloseState.PendingTxAndEventEmitted;
}

inline fn ep_close_set_pending_tx(s: QuicEpCloseState&, on: bool) {
    let emitted = ep_close_event_emitted(s);
    if on {
        s = if emitted { QuicEpCloseState.PendingTxAndEventEmitted } else { QuicEpCloseState.PendingTx };
    } else if emitted {
        s = QuicEpCloseState.EventEmitted;
    } else if s != QuicEpCloseState.Open {
        s = QuicEpCloseState.Initiated;
    }
}

inline fn ep_close_mark_event_emitted(s: QuicEpCloseState&) {
    s = if ep_close_pending_tx(s) {
        QuicEpCloseState.PendingTxAndEventEmitted
    } else {
        QuicEpCloseState.EventEmitted
    };
}

inline fn ep_dpl_has_in_flight(s: QuicEpDplpmtudState) -> bool {
    return s == QuicEpDplpmtudState.ProbeInFlight || s == QuicEpDplpmtudState.PendingAndInFlight;
}

inline fn ep_dpl_is_pending(s: QuicEpDplpmtudState) -> bool {
    return s == QuicEpDplpmtudState.ProbePending || s == QuicEpDplpmtudState.PendingAndInFlight;
}

inline fn ep_dpl_set_pending(s: QuicEpDplpmtudState&) {
    s = if ep_dpl_has_in_flight(s) {
        QuicEpDplpmtudState.PendingAndInFlight
    } else {
        QuicEpDplpmtudState.ProbePending
    };
}

inline fn ep_dpl_clear_in_flight(s: QuicEpDplpmtudState&) {
    s = if ep_dpl_is_pending(s) { QuicEpDplpmtudState.ProbePending } else { QuicEpDplpmtudState.Idle };
}

struct QuicEpConnSlot {
    active:                      bool                       = false,
    ep_idx:                      i64                        = -1,
    ep_gen:                      u64                        = 0,
    conn_id:                     u64                        = 0,
    conn:                        QuicConnection             = QuicConnection { .. },
    tls_cli:                     tls::QuicTlsClient         = tls::QuicTlsClient { .. },
    tls_srv:                     tls::QuicTlsServer         = tls::QuicTlsServer { .. },
    peer_ip:                     u8[..64]                   = [],
    peer_port:                   u16                        = 0,
    retry_scid:                  u8[..20]                   = [],
    client_dcid_locked:          bool                       = false,
    peer_tp_applied:             bool                       = false,
    creds_state:                 QuicEpCredsState           = QuicEpCredsState.None,
    hs_phase:                    QuicEpHandshakePhase       = QuicEpHandshakePhase.InProgress,
    close_state:                 QuicEpCloseState           = QuicEpCloseState.Open,
    close_kind:                  QuicEpCloseKind            = QuicEpCloseKind.Transport,
    has_tls_alert:               bool                       = false,
    tls_alert:                   tls::Alert                 = tls::Alert.InternalError,
    new_cid_queued:              bool                       = false,
    pending_new_tokens:          QuicEpPendingNewToken[..8] = [],
    next_new_token_id:           u64                        = 0,
    scid_retired:                bool                       = false,
    issued_cid_max_seq:          u64                        = 0,
    key_discard_mask:            u8                         = 0,
    close_error:                 u64                        = 0,
    close_reason:                u8[..128]                  = [],
    last_close_tx_ns:            u64                        = 0,
    close_tx_count:              u32                        = 0,
    ack_pending_mask:            u8                         = 0,
    app_ack_el_rx_since_ack:     u64                        = 0,
    app_ack_deadline_ns:         u64                        = 0,
    has_path_resp:               bool                       = false,
    vn_processed:                bool                       = false,
    pending_path_resp:           u8[8]                      = [0; 8],
    path_resp_ip:                u8[..64]                   = [],
    path_resp_port:              u16                        = 0,
    path_resp_bytes_rx:          u64                        = 0,
    path_resp_bytes_tx:          u64                        = 0,
    path_probe_state:            QuicEpPathProbeState       = QuicEpPathProbeState.Idle,
    probe_deadline_ns:           u64                        = 0,
    dplpmtud_state:              QuicEpDplpmtudState        = QuicEpDplpmtudState.Idle,
    dplpmtud_probe_pn:           u64                        = 0,
    dplpmtud_probe_size:         u32                        = 0,
    tx_zero_rtt_keys:            QuicZeroRttKeys            = QuicZeroRttKeys { .. },
    zero_rtt_pn_next:            u64                        = 0,
    peer_has_address_discovery:  bool                       = false,
    peer_address_discovery_mode: u64                        = 0,
    peer_nat_concurrency:        u8                         = 0,
    pending_addr_events:         u16                        = 0,
    pending_dgram_events:        u16                        = 0,
    dropped_addr_events:         u64                        = 0,
    dropped_dgram_events:        u64                        = 0,
    pending_nat_tx:              QuicEpPendingNatTx[..8]    = [],
    pending_dgram_tx:            QuicEpPendingDgramTx[..16] = [],
    tx_override_path_id:         u64                        = 0,
    has_tx_override_path:        bool                       = false,
    stream_tx_rr:                i64                        = 0,
    ping_probe_pending:          bool                       = false,
    ping_probe_space:            PnSpaceId                  = PnSpaceId.Initial,
    next_tx_pn_init:             u64                        = 0,
    next_tx_pn_hs:               u64                        = 0,
    next_tx_pn_app:              u64                        = 0,
    pn_skip_rng:                 goose_core::WyRand         = goose_core::WyRand {},
    next_app_skip_pn:            u64                        = 0,
    pto_count:                   u32                        = 0,
    idle_timeout_ms:             u64                        = 30000,
    last_activity_ns:            u64                        = 0,
    ack_eliciting_sent_since_rx: bool                       = false,
    drain_deadline_ns:           u64                        = 0,
    peer_max_udp_payload:        u64                        = 1200,
    peer_active_cid_limit:       u64                        = 2,
    flow_tx_mask:                u8                         = 0,
    max_data_tx_val:             u64                        = 0,
    reclaimed_bidi_streams:      u64                        = 0,
    reclaimed_uni_streams:       u64                        = 0,
    max_streams_bidi_tx_val:     u64                        = 100,
    max_streams_uni_tx_val:      u64                        = 100,
    tx_init_crypto:              u8[..4096]                 = [],
    tx_init_crypto_sent:         u64                        = 0,
    tx_hs_crypto:                u8[..24576]                = [],
    tx_hs_crypto_sent:           u64                        = 0,
    sent_chunks:                 QuicSentChunk[..256]       = [],
    alt_cid:                     u8[..20]                   = [],
    alt_reset_token:             u8[16]                     = [0; 16],
    rx_saw_non_probing_path0:    bool                       = false,
}

var g_quic_ep_endpoints:    core::NestSlot<QuicEpEndpointSlot>[>..] = [];
var g_quic_ep_endpoints_fs: core::NestFreeState                     = core::NestFreeState { .. };
var g_quic_ep_conns:        core::NestSlot<QuicEpConnSlot>[>..]     = [];
var g_quic_ep_conns_fs:     core::NestFreeState                     = core::NestFreeState { .. };
var g_quic_ep_next_conn_id = 0 as u64;
var g_quic_ep_events:        core::NestSlot<QuicEpEventNode>[>..]   = [];
var g_quic_ep_events_fs:     core::NestFreeState                    = core::NestFreeState { .. };
var g_quic_ep_conn_id_map:   quic_internal::QuicConnIdMapEntry[>..] = [];
var g_quic_ep_conn_id_count: i64                                    = 0;
var g_quic_ep_cid_map:       quic_internal::QuicCidMapEntry[>..]    = [];
var g_quic_ep_cid_count:     i64                                    = 0;
var g_quic_ep_streams:       quic_internal::QuicEpStreamArena       = quic_internal::QuicEpStreamArena { .. };
var g_quic_ep_slabs:         quic_internal::QuicEpSlab[>..]         = [];
var g_quic_ep_free_slab:     i64                                    = -1;
// ---- Lookup, Event Queue & TLS Role-Dispatch Helpers ----------------------

fn lookup_live_ep_idx(ep: const QuicEndpoint&) -> i64 {
    return core::nest_lookup(
        g_quic_ep_endpoints[..],
        core::NestHandle { slot_idx: ep.slot_idx, generation: ep.generation },
    );
}

fn ep_index_extra_cids(cslot: const QuicEpConnSlot&, c_idx: i64) {
    for i in cslot.conn.alt_scids.len {
        guard i < cslot.conn.alt_scids.len else { break; }
        let alt .= cslot.conn.alt_scids[i];
        if alt.len > 0 {
            quic_internal::ep_cid_map_insert(
                g_quic_ep_cid_map, g_quic_ep_cid_count,
                cslot.ep_idx, cslot.ep_gen, alt[..], c_idx,
            );
        }
    }
    for i in cslot.conn.mp.paths.len {
        guard i < cslot.conn.mp.paths.len else { break; }
        let mp_p .= cslot.conn.mp.paths[i];
        if mp_p.active && mp_p.path_id > 0 && !mp_p.local_cid_retired && mp_p.local_cid.len > 0 {
            quic_internal::ep_cid_map_insert(
                g_quic_ep_cid_map, g_quic_ep_cid_count,
                cslot.ep_idx, cslot.ep_gen, mp_p.local_cid[..], c_idx,
            );
        }
    }
}

fn ep_index_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let slot .= g_quic_ep_conns[c_idx];
    guard slot.molt.phase == core::MoltPhase.Live && slot.value.active else { return; }
    let cslot .= slot.value;
    quic_internal::ep_conn_id_map_insert(
        g_quic_ep_conn_id_map, g_quic_ep_conn_id_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn_id, c_idx,
    );
    if !cslot.scid_retired {
        quic_internal::ep_cid_map_insert(
            g_quic_ep_cid_map, g_quic_ep_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.scid[..], c_idx,
        );
    }
    if cslot.conn.role == QuicRole.Server && cslot.conn.original_dcid.len > 0 {
        quic_internal::ep_cid_map_insert(
            g_quic_ep_cid_map, g_quic_ep_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.original_dcid[..], c_idx,
        );
    }
    ep_index_extra_cids(cslot, c_idx);
}

fn ep_unindex_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    quic_internal::ep_conn_id_map_remove(
        g_quic_ep_conn_id_map, g_quic_ep_conn_id_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn_id,
    );
    quic_internal::ep_cid_map_remove(
        g_quic_ep_cid_map, g_quic_ep_cid_count,
        cslot.ep_idx, cslot.ep_gen, cslot.conn.scid[..], c_idx,
    );
    if cslot.conn.original_dcid.len > 0 {
        quic_internal::ep_cid_map_remove(
            g_quic_ep_cid_map, g_quic_ep_cid_count,
            cslot.ep_idx, cslot.ep_gen, cslot.conn.original_dcid[..], c_idx,
        );
    }
    for &alt in cslot.conn.alt_scids {
        if alt.len > 0 {
            quic_internal::ep_cid_map_remove(
                g_quic_ep_cid_map, g_quic_ep_cid_count,
                cslot.ep_idx, cslot.ep_gen, alt[..], c_idx,
            );
        }
    }
    for &mp_p in cslot.conn.mp.paths {
        if mp_p.local_cid.len > 0 {
            quic_internal::ep_cid_map_remove(
                g_quic_ep_cid_map, g_quic_ep_cid_count,
                cslot.ep_idx, cslot.ep_gen, mp_p.local_cid[..], c_idx,
            );
        }
    }
}

fn find_live_ep_conn(ep: const QuicEndpoint&, conn_id: u64) -> i64 {
    let ep_idx = lookup_live_ep_idx(ep);
    guard ep_idx >= 0 && ep_idx < g_quic_ep_endpoints.len else { return -1; }
    return find_ep_conn_idx_by_id(ep_idx, g_quic_ep_endpoints[ep_idx].value.generation, conn_id);
}

fn find_ep_conn_idx_by_id(ep_idx: i64, ep_gen: u64, conn_id: u64) -> i64 {
    guard conn_id != 0 else { return -1; }
    let c_idx = quic_internal::ep_conn_id_map_find(g_quic_ep_conn_id_map, ep_idx, ep_gen, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return -1; }
    let slot .= g_quic_ep_conns[c_idx];
    let cslot .= slot.value;
    guard slot.molt.phase == core::MoltPhase.Live && cslot.active
        && cslot.ep_idx == ep_idx && cslot.ep_gen == ep_gen && cslot.conn_id == conn_id else {
        return -1;
    }
    return c_idx;
}

fn alloc_ep_event_node() -> core::NestHandle, bool {
    return core::nest_arena_acquire(
        g_quic_ep_events,
        g_quic_ep_events_fs,
        QUIC_EP_MAX_GLOBAL_EVENTS as! i32,
        QuicEpEventNode { active: true, .. },
    );
}

fn free_ep_event_node(ev_h: core::NestHandle) {
    let _ = core::nest_release(g_quic_ep_events[..], g_quic_ep_events_fs, ev_h);
}

fn clear_ep_event_queue(eslot: QuicEpEndpointSlot&) {
    var ev_h, ok = core::nest_fifo_pop(g_quic_ep_events[..], eslot.ev_fifo);
    while ok {
        free_ep_event_node(ev_h);
        ev_h, ok = core::nest_fifo_pop(g_quic_ep_events[..], eslot.ev_fifo);
    }
    eslot.pending_events = 0;
}

inline fn is_ep_event_reclaimable(kind: QuicEndpointEventKind) -> bool {
    // Defense(quic-close-delivery): ConnectionClosed, NeedCredentials, HandshakeComplete,
    // StreamReadable, and StreamReset are non-reclaimable so reactor/TLS/H3 state cannot leak.
    return kind == QuicEndpointEventKind.DatagramReceived
        || kind == QuicEndpointEventKind.ObservedAddress
        || kind == QuicEndpointEventKind.NatAddAddress
        || kind == QuicEndpointEventKind.NatReachOut
        || kind == QuicEndpointEventKind.NatRemoveAddress
        || kind == QuicEndpointEventKind.PathMigrated
        || kind == QuicEndpointEventKind.PathOpened
        || kind == QuicEndpointEventKind.PathStatusChanged
        || kind == QuicEndpointEventKind.PathAbandoned;
}

fn has_reclaimable_ep_event(cand: const QuicEpEndpointSlot&) -> bool {
    var cur = cand.ev_fifo.head as i64;
    var steps: i64 = 0;
    let ev_len = g_quic_ep_events.len;
    while cur >= 0 && cur < ev_len && steps < QUIC_EP_MAX_GLOBAL_EVENTS {
        let slot .= g_quic_ep_events[cur];
        if is_ep_event_reclaimable(slot.value.kind) {
            return true;
        }
        cur = slot.next_idx;
        steps += 1;
    }
    return false;
}

// Defense(quic-event-fairness): Reclaims only the oldest droppable event from another active
// endpoint strictly heavier than `eslot` when the global pool is full, preserving queued
// ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and StreamReset intact.
fn reclaim_ep_event_from_heaviest(eslot: const QuicEpEndpointSlot&) -> core::NestHandle, bool {
    var victim_idx: i64 = -1;
    var best = eslot.pending_events;
    for i in g_quic_ep_endpoints.len {
        let cand .= g_quic_ep_endpoints[i].value;
        if cand.active && cand.generation != eslot.generation
            && cand.ev_fifo.head >= 0 && cand.pending_events > best
            && has_reclaimable_ep_event(cand) {
            best = cand.pending_events;
            victim_idx = i;
        }
    }
    guard victim_idx >= 0 && victim_idx < g_quic_ep_endpoints.len else {
        return core::NestHandle { .. }, false;
    }
    let victim .= g_quic_ep_endpoints[victim_idx].value;
    let ev_h, ok_u = core::nest_fifo_unlink_if(g_quic_ep_events[..], victim.ev_fifo) { node =>
        is_ep_event_reclaimable(node.kind)
    };
    let ev_idx = ev_h.slot_idx;
    guard ok_u && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else {
        return core::NestHandle { .. }, false;
    }
    victim.pending_events = goose_core::sub_sat_u32(victim.pending_events, 1);
    victim.drops.reclaimed_by_peer = goose_core::add_sat_u64(victim.drops.reclaimed_by_peer, 1);
    let node = g_quic_ep_events[ev_idx].value;
    release_ep_addr_event_slot(victim, victim_idx, node);
    free_ep_event_node(ev_h);
    return alloc_ep_event_node();
}

fn acquire_ep_event_node(eslot: const QuicEpEndpointSlot&) -> core::NestHandle, bool {
    if g_quic_ep_events_fs.free_head >= 0 || g_quic_ep_events.len < QUIC_EP_MAX_GLOBAL_EVENTS {
        return alloc_ep_event_node();
    }
    return reclaim_ep_event_from_heaviest(eslot);
}

fn enqueue_ep_event(
    eslot:         QuicEpEndpointSlot&,
    kind:          QuicEndpointEventKind,
    conn_id:       u64,
    stream_id:     u64,
    sni:           const u8[:],
    is_client:     bool,
    error_code:    u64,
    has_tls_alert: bool,
    tls_alert:     tls::Alert,
) -> bool {
    guard eslot.pending_events < QUIC_EP_MAX_EP_EVENTS else {
        eslot.drops.ep_quota_events = goose_core::add_sat_u64(eslot.drops.ep_quota_events, 1);
        return false;
    }
    let ev_h, ok_ev = acquire_ep_event_node(eslot);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else {
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        return false;
    }
    let node .= g_quic_ep_events[ev_idx].value;
    node.kind = kind;
    node.conn_id = conn_id;
    node.stream_id = stream_id;
    node.is_client = is_client;
    node.error_code = error_code;
    node.has_tls_alert = has_tls_alert;
    node.tls_alert = tls_alert;
    quic_internal::quic_try_set_capped(node.sni, sni);
    guard core::nest_fifo_push(g_quic_ep_events[..], eslot.ev_fifo, ev_h) else {
        free_ep_event_node(ev_h);
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        return false;
    }
    eslot.pending_events = goose_core::add_sat_u32(eslot.pending_events, 1);
    return true;
}

fn enqueue_ep_dgram_event(
    eslot:   QuicEpEndpointSlot&,
    cslot:   QuicEpConnSlot&,
    path_id: u64,
    payload: const u8[:],
) {
    guard cslot.pending_dgram_events < QUIC_EP_MAX_CONN_DGRAM_EV else {
        eslot.drops.dgram_events = goose_core::add_sat_u64(eslot.drops.dgram_events, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    guard payload.len <= 1500 else {
        eslot.drops.dgram_events = goose_core::add_sat_u64(eslot.drops.dgram_events, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    guard eslot.pending_events < QUIC_EP_MAX_EP_EVENTS else {
        eslot.drops.ep_quota_events = goose_core::add_sat_u64(eslot.drops.ep_quota_events, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    let ev_h, ok_ev = acquire_ep_event_node(eslot);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else {
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    let node .= g_quic_ep_events[ev_idx].value;
    node = QuicEpEventNode {
        active:    true,
        kind:      QuicEndpointEventKind.DatagramReceived,
        conn_id:   cslot.conn_id,
        path_id:   path_id,
        is_client: cslot.conn.role == QuicRole.Client,
        ..
    };
    if !node.data.try_set(payload) {
        free_ep_event_node(ev_h);
        eslot.drops.dgram_events = goose_core::add_sat_u64(eslot.drops.dgram_events, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    guard core::nest_fifo_push(g_quic_ep_events[..], eslot.ev_fifo, ev_h) else {
        free_ep_event_node(ev_h);
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        cslot.dropped_dgram_events = goose_core::add_sat_u64(cslot.dropped_dgram_events, 1);
        return;
    }
    cslot.pending_dgram_events += 1;
    eslot.pending_events = goose_core::add_sat_u32(eslot.pending_events, 1);
}

fn enqueue_ep_mp_event(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    kind:      QuicEndpointEventKind,
    path_id:   u64,
    status:    QuicPathStatus,
    peer_ip:   const u8[:],
    peer_port: u16,
    err_code:  u64,
) {
    guard cslot.pending_addr_events < QUIC_EP_MAX_CONN_ADDR_EV else {
        eslot.drops.addr_events = goose_core::add_sat_u64(eslot.drops.addr_events, 1);
        cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        return;
    }
    guard eslot.pending_events < QUIC_EP_MAX_EP_EVENTS else {
        eslot.drops.ep_quota_events = goose_core::add_sat_u64(eslot.drops.ep_quota_events, 1);
        cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        return;
    }
    let ev_h, ok_ev = acquire_ep_event_node(eslot);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else {
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        return;
    }
    let node .= g_quic_ep_events[ev_idx].value;
    node = QuicEpEventNode {
        active:      true,
        kind:        kind,
        conn_id:     cslot.conn_id,
        path_id:     path_id,
        path_status: status,
        peer_port:   peer_port,
        is_client:   cslot.conn.role == QuicRole.Client,
        error_code:  err_code,
        ..
    };
    quic_internal::quic_try_set_capped(node.peer_ip, peer_ip);
    guard core::nest_fifo_push(g_quic_ep_events[..], eslot.ev_fifo, ev_h) else {
        free_ep_event_node(ev_h);
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        return;
    }
    cslot.pending_addr_events += 1;
    eslot.pending_events = goose_core::add_sat_u32(eslot.pending_events, 1);
}

fn try_coalesce_ep_addr_event(
    eslot:     const QuicEpEndpointSlot&,
    kind:      QuicEndpointEventKind,
    conn_id:   u64,
    seq_val:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
) -> bool {
    let tail_idx = eslot.ev_fifo.tail as i64;
    guard kind == QuicEndpointEventKind.ObservedAddress
        && tail_idx >= 0 && tail_idx < g_quic_ep_events.len else {
        return false;
    }
    let tail .= g_quic_ep_events[tail_idx].value;
    guard tail.active && tail.kind == kind && tail.conn_id == conn_id else { return false; }
    tail.stream_id = seq_val;
    tail.peer_port = peer_port;
    tail.peer_ip.clear();
    quic_internal::quic_try_set_capped(tail.peer_ip, peer_ip);
    return true;
}

fn enqueue_ep_addr_event(
    eslot:     QuicEpEndpointSlot&,
    cslot:     QuicEpConnSlot&,
    kind:      QuicEndpointEventKind,
    conn_id:   u64,
    seq_val:   u64,
    peer_ip:   const u8[:],
    peer_port: u16,
    is_capped: bool = false,
) {
    if try_coalesce_ep_addr_event(eslot, kind, conn_id, seq_val, peer_ip, peer_port) {
        return;
    }
    if is_capped && cslot.pending_addr_events >= QUIC_EP_MAX_CONN_ADDR_EV {
        eslot.drops.addr_events = goose_core::add_sat_u64(eslot.drops.addr_events, 1);
        cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        return;
    }
    guard eslot.pending_events < QUIC_EP_MAX_EP_EVENTS else {
        eslot.drops.ep_quota_events = goose_core::add_sat_u64(eslot.drops.ep_quota_events, 1);
        if is_capped {
            cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        }
        return;
    }
    let ev_h, ok_ev = acquire_ep_event_node(eslot);
    let ev_idx = ev_h.slot_idx;
    guard ok_ev && ev_idx >= 0 && ev_idx < g_quic_ep_events.len else {
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        if is_capped {
            cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        }
        return;
    }
    let node .= g_quic_ep_events[ev_idx].value;
    node = QuicEpEventNode {
        active:    true,
        kind:      kind,
        conn_id:   conn_id,
        stream_id: seq_val,
        peer_port: peer_port,
        ..
    };
    quic_internal::quic_try_set_capped(node.peer_ip, peer_ip);
    guard core::nest_fifo_push(g_quic_ep_events[..], eslot.ev_fifo, ev_h) else {
        free_ep_event_node(ev_h);
        eslot.drops.global_pool_full = goose_core::add_sat_u64(eslot.drops.global_pool_full, 1);
        if is_capped {
            cslot.dropped_addr_events = goose_core::add_sat_u64(cslot.dropped_addr_events, 1);
        }
        return;
    }
    if is_capped {
        cslot.pending_addr_events += 1;
    }
    eslot.pending_events = goose_core::add_sat_u32(eslot.pending_events, 1);
}

fn ep_tls_provide_crypto(
    cslot: QuicEpConnSlot&,
    level: tls::QuicTlsLevel,
    data:  const u8[:],
) -> tls::QuicTlsStatus {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_provide_crypto(cslot.tls_cli, level, data);
    }
    return tls::quic_tls_server_provide_crypto(cslot.tls_srv, level, data);
}

fn ep_tls_drain_crypto(cslot: QuicEpConnSlot&, level: tls::QuicTlsLevel, out: u8[>..]&) -> i64 {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_drain_crypto(cslot.tls_cli, level, out);
    }
    return tls::quic_tls_server_drain_crypto(cslot.tls_srv, level, out);
}

fn ep_tls_take_secrets(cslot: QuicEpConnSlot&, out_sec: tls::QuicTlsSecrets&) -> bool {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_take_secrets(cslot.tls_cli, out_sec);
    }
    return tls::quic_tls_server_take_secrets(cslot.tls_srv, out_sec);
}

fn ep_tls_last_alert(cslot: const QuicEpConnSlot&) -> tls::Alert {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_last_alert(cslot.tls_cli);
    }
    return tls::quic_tls_server_last_alert(cslot.tls_srv);
}

fn ep_tls_peer_tp(cslot: const QuicEpConnSlot&) -> u8[..2048] {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_peer_tp(cslot.tls_cli);
    }
    return tls::quic_tls_server_peer_tp(cslot.tls_srv);
}

fn ep_tls_peer_spki(cslot: const QuicEpConnSlot&) -> u8[..512] {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_peer_spki(cslot.tls_cli);
    }
    return tls::quic_tls_server_peer_spki(cslot.tls_srv);
}

fn ep_tls_negotiated_alpn(cslot: const QuicEpConnSlot&) -> u8[..255] {
    if cslot.conn.role == QuicRole.Client {
        return tls::quic_tls_client_negotiated_alpn(cslot.tls_cli);
    }
    return tls::quic_tls_server_negotiated_alpn(cslot.tls_srv);
}

fn ep_tls_close(cslot: QuicEpConnSlot&) {
    if cslot.conn.role == QuicRole.Client {
        tls::quic_tls_client_close(cslot.tls_cli);
        return;
    }
    tls::quic_tls_server_close(cslot.tls_srv);
}

fn zeroize_ep_creds(creds: QuicEndpointCreds&) {
    core::secure_zeroize_32(creds.priv_seed);
    core::secure_zeroize_slice(creds.spki_der[..]);
    core::secure_zeroize_slice(creds.cert_pem[..]);
    core::secure_zeroize_slice(creds.key_pem[..]);
    creds = QuicEndpointCreds { .. };
}

// Defense(secret-zeroize): Decrements active_conns, frees stream arena slabs, closes TLS state,
// and wipes connection secrets, tx_init_crypto, tx_hs_crypto, tx_zero_rtt_keys, alt_reset_token,
// pending_dgram_tx, and per-path tokens/challenges before resetting the slot.
fn zeroize_and_free_ep_conn_slot(c_idx: i64) {
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return; }
    let gen = g_quic_ep_conns[c_idx].molt.generation;
    let phase = g_quic_ep_conns[c_idx].molt.phase;
    guard phase == core::MoltPhase.Live && gen != 0 else { return; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    let ep_i = cslot.ep_idx;
    guard cslot.active && ep_i >= 0 && ep_i < g_quic_ep_endpoints.len else { return; }
    let eslot .= g_quic_ep_endpoints[ep_i].value;
    if eslot.active && eslot.generation == cslot.ep_gen && eslot.active_conns > 0 {
        eslot.active_conns = goose_core::sub_sat_u32(eslot.active_conns, 1);
    }
    ep_unindex_conn_slot(c_idx);
    quic_internal::ep_stream_free_conn(
        g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab, c_idx, cslot.conn_id,
    );
    ep_tls_close(cslot);
    zeroize_connection_secrets(cslot.conn);
    core::secure_zeroize_slice(cslot.tx_init_crypto[..]);
    core::secure_zeroize_slice(cslot.tx_hs_crypto[..]);
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.hp_key[..]);
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.aead_key[..]);
    core::secure_zeroize_slice(cslot.tx_zero_rtt_keys.aead_iv[..]);
    core::secure_zeroize_16(cslot.alt_reset_token);
    for &d in cslot.pending_dgram_tx {
        core::secure_zeroize_slice(d.data[..]);
    }
    for i in cslot.conn.mp.paths.len {
        core::secure_zeroize_16(cslot.conn.mp.paths[i].local_reset_token);
        core::secure_zeroize_16(cslot.conn.mp.paths[i].peer_reset_token);
        core::secure_zeroize_slice(cslot.conn.mp.paths[i].challenge_data[..]);
        core::secure_zeroize_slice(cslot.conn.mp.paths[i].resp_data[..]);
    }
    let c_h = core::NestHandle { slot_idx: c_idx, generation: gen };
    let _ = core::nest_release(g_quic_ep_conns[..], g_quic_ep_conns_fs, c_h);
}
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
    var buf: u8[8] = [0; 8];
    for _ in 16 {
        guard core::csprng_fill(buf[..]) else { return false; }
        if find_ep_conn_by_dcid(ep_idx, ep_gen, buf[..], QuicEpCidLookup.Any) < 0 {
            return out_cid.try_set(buf[..]);
        }
    }
    return false;
}

fn init_ep_skip_rng(now_ns: u64) -> goose_core::WyRand {
    var seed_bytes: u8[8] = [0; 8];
    if !core::csprng_fill(seed_bytes[..]) {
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
    var new_tok: u8[16]   = [0; 16];
    defer core::secure_zeroize_16(new_tok);
    guard generate_ep_unique_cid(cslot.ep_idx, cslot.ep_gen, new_cid) else { return; }
    var hmac = core::hmac_sha256(eslot.reset_secret[..], new_cid[..]);
    defer core::secure_zeroize_32(hmac);
    for k in 16 { new_tok[k] = hmac[k]; }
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
    var tok_buf: u8[16]   = [0; 16];
    defer core::secure_zeroize_16(tok_buf);
    guard generate_ep_unique_cid(cslot.ep_idx, cslot.ep_gen, cid_buf) else { return false; }
    var hmac = core::hmac_sha256(eslot.reset_secret[..], cid_buf[..]);
    defer core::secure_zeroize_32(hmac);
    for k in 16 { tok_buf[k] = hmac[k]; }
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
    let allow_deferred = st == tls::QuicTlsStatus.WantMore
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
        if cslot.path_resp_port != peer_port || !core::ct_eq_bytes(cslot.path_resp_ip[..], peer_ip) {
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
        if core::csprng_fill(slot.challenge_data[..]) {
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
            if cslot.path_resp_port != peer_port || !core::ct_eq_bytes(cslot.path_resp_ip[..], peer_ip) {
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
    return peer_port == cslot.peer_port && core::ct_eq_bytes(peer_ip, cslot.peer_ip[..]);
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
        let same_addr = slot.peer_port == peer_port
            && core::ct_eq_bytes(slot.peer_ip[..], peer_ip);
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
        && cslot.conn.migration.probing_path.remote_addr.port == port
        && core::ct_eq_bytes(cslot.conn.migration.probing_path.remote_addr.ip[..], ip);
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
    guard core::csprng_fill(tok[..]) else { return false; }
    // RFC 9000 Section 9.3: Validate new path via PATH_CHALLENGE/PATH_RESPONSE before switching peer_ip:peer_port.
    start_probing(cslot.conn.migration, new_addr, tok);
    // Defense(quic-anti-amplification): Share one 3x byte budget across PATH_RESPONSE and
    // PATH_CHALLENGE probes targeting the same unvalidated address.
    let match_resp = cslot.has_path_resp && cslot.path_resp_port == peer_port
        && core::ct_eq_bytes(cslot.path_resp_ip[..], peer_ip);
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
        let match_path_resp = cslot.has_path_resp && cslot.path_resp_port == peer_port
            && core::ct_eq_bytes(cslot.path_resp_ip[..], peer_ip);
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
        );
        return srv, srv.generation != 0;
    }
    var srv = tls::quic_tls_server_open(eslot.alpn_wire[..], local_tp[..], true);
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
    guard core::csprng_fill(nonce[..]) else { return false; }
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
    let tag, ok_seal = core::aes128_gcm_seal_inplace(eslot.retry_secret, nonce, plain[..], aad[..]);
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
    var _, ok_open = core::aes128_gcm_open_inplace(eslot.retry_secret, nonce, plain[..], aad[..], tag);
    if !ok_open {
        guard plain.try_set(enc_plain) else { return false; }
        let _, ok_open2 = core::aes128_gcm_open_inplace(eslot.retry_secret, nonce, plain[..], peer_ip, tag);
        ok_open = ok_open2;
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
    guard core::csprng_fill(rscid[..]) else { return false; }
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
    let tag, ok_tag = compute_retry_integrity_tag(hdr.dcid[..], tx.pkt[..], hdr.version);
    guard ok_tag && tx.pkt.try_append(tag[..]) else { return false; }
    return eslot.stateless_tx.try_push(tx);
}

inline fn derive_ep_reset_token(eslot: const QuicEpEndpointSlot&, scid: const u8[:]) -> u8[16] {
    var tok_hmac = core::hmac_sha256(eslot.reset_secret[..], scid);
    defer core::secure_zeroize_32(tok_hmac);
    var reset_tok: u8[16] = [0; 16];
    for i in 16 { reset_tok[i] = tok_hmac[i]; }
    return reset_tok;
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
    var reset_tok = derive_ep_reset_token(eslot, scid[..]);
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
    cslot.conn.bbr.strict_draft = true;
    cslot.conn.validated_address = retry_validated;
    cslot.conn.flow_ctrl = new_flow_control(
        quic_internal::QUIC_EP_DEFAULT_WINDOW, quic_internal::QUIC_EP_DEFAULT_WINDOW,
    );
    let _ = cslot.peer_ip.try_set(peer_ip);
    init_ep_conn_dgram_and_mp(eslot, cslot, peer_ip, peer_port);
    let _ = install_initial_keys(cslot.conn, hdr.dcid[..], hdr.version);
    cslot.pn_skip_rng = init_ep_skip_rng(now_ns);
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
    guard core::csprng_fill(rand_bytes[..]) else { return false; }

    var tok_hmac = core::hmac_sha256(eslot.reset_secret[..], dcid);
    defer core::secure_zeroize_32(tok_hmac);
    var tok: u8[16] = [0; 16];
    defer core::secure_zeroize_16(tok);
    for i in 16 { tok[i] = tok_hmac[i]; }
    var item = QuicEpStatelessTx { peer_port: peer_port, .. };
    guard item.peer_ip.try_set(peer_ip) && encode_stateless_reset_packet(rand_bytes[..], tok, item.pkt) else {
        return false;
    }
    guard item.pkt.len < pkt.len && eslot.stateless_tx.try_push(item) else { return false; }
    eslot.stateless_reset_count += 1;
    return true;
}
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

fn try_emit_ep_close_packet(
    cslot:   QuicEpConnSlot&,
    now_ns:  u64,
    now_us:  u64,
    out_pkt: u8[..1500]&,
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

fn seal_ep_crypto_packet(
    cslot:          QuicEpConnSlot&,
    is_initial:     bool,
    pn:             u64,
    hdr_overhead:   u64,
    pad_target_len: u64,
    budget:         u64,
    now_us:         u64,
    plain:          u8[..1500]&,
    out_ack_el:     bool,
    out_pkt:        u8[..1500]&,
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

fn emit_ep_crypto_space_packet(
    cslot:          QuicEpConnSlot&,
    is_initial:     bool,
    budget:         u64,
    now_us:         u64,
    out_pkt:        u8[..1500]&,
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
fn try_emit_ep_probe_packet(
    cslot:      QuicEpConnSlot&,
    budget:     u64,
    now_us:     u64,
    out_pkt:    u8[..1500]&,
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
        && core::ct_eq_bytes(cslot.path_resp_ip[..], paddr.ip[..]) {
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
fn try_emit_ep_unvalidated_path_resp_packet(
    cslot:      QuicEpConnSlot&,
    budget:     u64,
    now_us:     u64,
    out_pkt:    u8[..1500]&,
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
fn try_emit_ep_app_packet(
    cslot:        QuicEpConnSlot&,
    c_idx:        i64,
    budget:       u64,
    now_us:       u64,
    out_pkt:      u8[..1500]&,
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

fn try_emit_ep_single_mp_path_pkt(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    p_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    u8[..1500]&,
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

fn try_emit_ep_mp_path_packet(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    u8[..1500]&,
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

fn emit_ep_closing_datagram(cslot: QuicEpConnSlot&, now_ns: u64, now_us: u64, out_pkt: u8[..1500]&) -> bool {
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

fn emit_ep_app_or_mp_packet(
    cslot:        QuicEpConnSlot&,
    c_idx:        i64,
    rem_budget:   u64,
    now_us:       u64,
    out_pkt:      u8[..1500]&,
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

fn seal_ep_zero_rtt_bytes(
    cslot:       QuicEpConnSlot&,
    pn:          u64,
    pn_len:      u8,
    plain_slice: const u8[:],
    now_us:      u64,
    out_pkt:     u8[..1500]&,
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
        cipher_suite:   cslot.tx_zero_rtt_keys.cipher_suite,
        keys_installed: true,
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

fn emit_ep_zero_rtt_packet(
    cslot:      QuicEpConnSlot&,
    c_idx:      i64,
    budget:     u64,
    now_us:     u64,
    out_pkt:    u8[..1500]&,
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

fn try_build_ep_conn_datagram(c_idx: i64, now_ns: u64, out_pkt: u8[..1500]&) -> bool {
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

    let dgram_cap = min(
        max(quic_internal::QUIC_EP_MAX_DGRAM_OUT, cslot.conn.dplpmtud.current_pmtu),
        cslot.peer_max_udp_payload,
    );
    let probe_cap = min(
        max(dgram_cap, cslot.conn.dplpmtud.probed_size),
        min(cslot.peer_max_udp_payload, out_pkt.cap as u64),
    );
    var rem_budget = quic_internal::ep_calc_remaining_aa_budget(cslot.conn, dgram_cap);
    guard rem_budget > 32 else { return false; }

    var init_ack_el = false;
    let init_pad = calc_ep_initial_pad_target(cslot, rem_budget);
    let sent_init = emit_ep_crypto_space_packet(cslot, true, rem_budget, now_us, out_pkt, init_pad, init_ack_el);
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
        ..
    };
    guard eslot.alpn_wire.try_set(cfg.alpn_wire[..])
        && core::csprng_fill(eslot.reset_secret[..])
        && core::csprng_fill(eslot.retry_secret[..]) else {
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
    guard generate_ep_unique_cid(ep_idx, eslot.generation, scid) && core::csprng_fill(odcid[..]) else {
        return 0, false;
    }
    var local_tp: u8[..2048] = [];
    var zero_tok: u8[16]     = [0; 16];
    guard build_ep_local_tp(eslot, false, "", scid[..], zero_tok, local_tp) else {
        return 0, false;
    }
    var tls_cli = tls::quic_tls_client_open_with_config(tls_cfg, alpn_wire, local_tp[..]);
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
    cslot.pn_skip_rng = init_ep_skip_rng(now_ns);
    ep_index_conn_slot(c_idx);

    let st = tls::quic_tls_client_start(cslot.tls_cli);
    guard apply_ep_tls_status(eslot, cslot, st, now_ns) else { return 0, false; }
    committed = true;
    return cid, true;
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

fn poll_ep_stateless_tx(
    eslot:         QuicEpEndpointSlot&,
    out_pkt:       u8[..1500]&,
    out_peer_ip:   u8[..64]&,
    out_peer_port: u16&,
) -> bool {
    guard eslot.stateless_tx.len > 0 else { return false; }
    let item = eslot.stateless_tx[0];
    quic_internal::quic_shift_remove_at(eslot.stateless_tx, 0);
    guard out_pkt.try_set(item.pkt[..]) && out_peer_ip.try_set(item.peer_ip[..]) else {
        return false;
    }
    out_peer_port = item.peer_port;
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

fn try_poll_ep_conn_tx(
    eslot:         const QuicEpEndpointSlot&,
    ep_idx:        i64,
    c_idx:         i64,
    now_ns:        u64,
    out_pkt:       u8[..1500]&,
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
fn quic_endpoint_poll_transmit(
    ep:            QuicEndpoint&,
    now_ns:        u64,
    out_pkt:       u8[..1500]&,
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
fn quic_endpoint_stream_read(
    ep:        QuicEndpoint&,
    conn_id:   u64,
    stream_id: u64,
    out:       u8[>..]&,
    out_fin:   bool&,
) -> i64 {
    out_fin = false;
    let c_idx = find_live_ep_conn(ep, conn_id);
    guard c_idx >= 0 && c_idx < g_quic_ep_conns.len else { return -1; }
    let cslot .= g_quic_ep_conns[c_idx].value;
    guard !quic_internal::quic_conn_is_closing_or_closed(cslot.conn.state) else { return -1; }

    let n_read, need_md, new_md = quic_internal::ep_read_stream_bytes(
        cslot.conn, g_quic_ep_streams, g_quic_ep_slabs, g_quic_ep_free_slab,
        c_idx, conn_id, stream_id, out, out_fin,
    );
    guard n_read >= 0 else { return -1; }
    if need_md {
        cslot.flow_tx_mask |= QUIC_EP_FLOW_TX_MAX_DATA;
        cslot.max_data_tx_val = new_md;
    }
    try_reclaim_ep_single_stream(cslot, c_idx, stream_id);
    return n_read;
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
    guard core::csprng_fill(tok[..]) else { return false; }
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
    guard core::csprng_fill(tok[..]) else { return 0, false; }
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

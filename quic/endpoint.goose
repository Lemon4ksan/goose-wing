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
import .endpoint_conn;
import .endpoint_rx;
import .endpoint_tx;
import .endpoint_api;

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
    accept_incoming:           bool                = true,
    enable_retry:              bool                = false,
    preferred_version:         u32                 = rfc::QUIC_VERSION_1,
    max_conns:                 i32                 = 64,
    idle_timeout_ms:           u64                 = 30000,
    max_datagram_frame_size:   u64                 = 0,
    enable_multipath:          bool                = false,
    initial_max_path_id:       u64                 = 0,
    enable_address_discovery:  bool                = false,
    address_discovery_mode:    u64                 = 0,
    nat_traversal_concurrency: u8                  = 0,
    alpn_wire:                 u8[..255]           = [],
    default_creds:             QuicEndpointCreds   = QuicEndpointCreds { .. },
    tls_backend:               tls::TlsBackendKind = tls::TlsBackendKind.PureGoose,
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
    tls_backend:               tls::TlsBackendKind    = tls::TlsBackendKind.PureGoose,
    use_system_crypto:         bool                   = false,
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

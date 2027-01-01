# `quic`

Zero-allocation QUIC transport protocol engine (RFC 9000, RFC 9369), loss
recovery and congestion control (RFC 9002), DPLPMTUD (RFC 8899), and connection
migration manager.

All public transport types, packet/frame codecs, state machines, and controllers
live in `namespace wing_quic;`. Internal demuxers, sub-decoders, and arena
mechanics are isolated in `namespace wing_quic_internal;`. RFC 9000 Section 16
variable-length integer codecs (`encode_varint`, `decode_varint`,
`decode_varint_cursor`) live in `rfc/h3_quic.goose` (`namespace wing_rfc`).

## Public API

### Packet Encoding, Header Protection & Reassembly (`packet.goose`, RFC 9000 §17, RFC 9001 §5.4, RFC 9369)

```goose
enum QuicHeaderType {
    Initial, ZeroRtt, Handshake, Retry, OneRtt, VersionNegotiation,
}
struct QuicHeader
struct PathState
struct Interval
struct SegmentedArena
struct ReassemblyBuffer

fn is_client_stream(id: u64) -> bool
fn is_server_stream(id: u64) -> bool
fn is_bidi_stream(id: u64) -> bool
fn is_uni_stream(id: u64) -> bool
fn parse_header(src: const u8[:], dcid_len_short: u8 = 0) -> QuicHeader, bool
fn encode_header<B>(hdr: const QuicHeader&, pn_len: u8, out: B&) -> bool
fn encode_stateless_reset_packet<B>(rand_bytes: const u8[:], token: const u8[16]&, out: B&) -> bool
fn compute_hp_masks_batch(cipher_suite: u16, hp_key: const u8[:], samples: const u8[16][:], masks: u8[5][:]) -> i64
fn apply_header_protection(pkt: u8[:], pn_offset: u32, pn_len: u8, hp_mask: const u8[5]&)
fn remove_header_protection(pkt: u8[:], pn_offset: u32, hp_mask: const u8[5]&) -> u8, u64
fn decode_packet_number_checked(largest_acked_pn: u64, truncated_pn: u64, pn_len: u8) -> u64, bool
fn decode_packet_number(largest_acked_pn: u64, truncated_pn: u64, pn_len: u8) -> u64
fn new_path_state(ip: const u8[16]&, port: u16, validated: bool = false) -> PathState
fn can_send(path: const PathState&, packet_bytes: u64) -> bool
fn on_bytes_received(path: PathState&, bytes: u64)
fn on_bytes_sent(path: PathState&, bytes: u64)
fn validate(path: PathState&)
fn new_reassembly_buffer(max_flow_limit: u64 = 1048576) -> ReassemblyBuffer
fn insert_fragment(buf: ReassemblyBuffer&, offset: u64, payload: const u8[:], is_fin: bool) -> bool
fn read_contiguous<B>(buf: ReassemblyBuffer&, out: B&, max_bytes: i64 = -1) -> u64
```

`QuicHeader` holds parsed Long or Short header fields (`header_type`, `version`,
`dcid`, `scid`, `token`, `packet_number`, `header_len`, `payload_length`,
`pn_length`, `key_phase`). `decode_varint` decodes an RFC 9000 §16
variable-length integer (1, 2, 4, or 8 bytes) starting at `offset` and returns
`(value, next_offset, ok)`. `remove_header_protection` strips the 5-byte
`hp_mask` in-place (AES-128-ECB, AES-256-ECB, or ChaCha20 via
`compute_hp_masks_batch`) and returns `(pn_len, truncated_pn)`, which
`decode_packet_number` expands to the full 62-bit packet number (RFC 9000
Appendix A.3). `ReassemblyBuffer` reassembles out-of-order `STREAM` and `CRYPTO`
fragments in a 16 KB `SegmentedArena` with up to 64 interval descriptors
(`intervals: Interval[..64]`).

```goose
var conn = quic::new_client_connection(server_dcid, client_scid);
let ok = conn.install_initial_keys(server_dcid);
```

### Frame Codecs & Transport Parameters (`frames.goose`, RFC 9000 §18-19)

```goose
enum QuicFrameType {
    Padding, Ping, Ack, AckEcn, ResetStream, StopSending, Crypto, NewToken, Stream,
    MaxData, MaxStreamData, MaxStreamsBidi, MaxStreamsUni, DataBlocked,
    StreamDataBlocked, StreamsBlockedBidi, StreamsBlockedUni,
    NewConnectionId, RetireConnectionId, PathChallenge, PathResponse,
    HandshakeDone, ImmediateAck, ConnectionClose, ConnectionCloseApp,
    Datagram, AckFrequency, Unknown,
}
struct QuicFrame
struct QuicTransportParams
struct QuicAckFrequencyFrame
struct QuicStreamFlags

fn decode_frame_cursor(src: const u8[:], idx: i64&) -> QuicFrame, bool
fn decode_frame(src: const u8[:], offset: u64) -> QuicFrame, u64, bool
fn encode_padding_frame<B>(out: B&, count: u64 = 1) -> bool
fn encode_ping_frame<B>(out: B&) -> bool
fn encode_stream_frame<B>(stream_id: u64, offset: u64, data: const u8[:], out: B&, flags: QuicStreamFlags = QuicStreamFlags { .. }) -> bool
fn encode_crypto_frame<B>(offset: u64, data: const u8[:], out: B&) -> bool
fn encode_reset_stream_frame<B>(stream_id: u64, error_code: u64, final_size: u64, out: B&) -> bool
fn encode_stop_sending_frame<B>(stream_id: u64, error_code: u64, out: B&) -> bool
fn encode_max_data_frame<B>(max_data: u64, out: B&) -> bool
fn encode_max_stream_data_frame<B>(stream_id: u64, max_stream_data: u64, out: B&) -> bool
fn encode_max_streams_frame<B>(max_streams: u64, is_bidi: bool, out: B&) -> bool
fn encode_new_conn_id_frame<B>(seq: u64, retire_prior_to: u64, conn_id: const u8[:], stateless_reset_token: const u8[16]&, out: B&) -> bool
fn encode_retire_conn_id_frame<B>(seq: u64, out: B&) -> bool
fn encode_path_challenge_frame<B>(data: const u8[8]&, out: B&) -> bool
fn encode_path_response_frame<B>(data: const u8[8]&, out: B&) -> bool
fn encode_handshake_done_frame<B>(out: B&) -> bool
fn encode_ack_frequency_frame<B>(f: const QuicAckFrequencyFrame&, out: B&) -> bool
fn decode_ack_frequency_frame(c: core::ByteCursor&) -> QuicAckFrequencyFrame, bool
fn encode_connection_close_frame<B>(error_code: u64, frame_type: u64, reason: const u8[:], out: B&, is_app: bool = false) -> bool
fn encode_datagram_frame<B>(payload: const u8[:], out: B&, with_length: bool = true) -> bool
fn decode_datagram_frame(src: const u8[:], offset: u64, packet_end: u64 = 0) -> const u8[:], u64, bool
fn encode_transport_params<B>(tp: const QuicTransportParams&, is_server: bool, out: B&) -> bool
fn decode_transport_params(src: const u8[:], is_server: bool) -> QuicTransportParams, bool
```

`decode_frame_cursor` demultiplexes a single `QuicFrame` (`QuicFrameType` and
associated stream, flow-control, connection ID, path challenge,
`QuicAckFrequencyFrame`, or close fields) and advances `idx` on success.
`decode_frame` decodes at `offset` and returns `(frame, next_offset, ok)`.
`QuicTransportParams` models RFC 9000 §18 transport parameters including flow
limits, `max_idle_timeout`, `active_connection_id_limit`, `preferred_address`,
`version_information` (RFC 9368), `max_datagram_frame_size` (RFC 9221), and
`min_ack_delay`; `decode_transport_params` rejects duplicate parameters and
role-forbidden fields, returning `(QuicTransportParams, bool)`.

### ACK Framing, Loss Recovery & PTO Timers (`AckFrame.goose`, RFC 9000 §19.3 & RFC 9002)

```goose
enum PnSpaceId { Initial, Handshake, ApplicationData }
enum QuicEcnState { Testing, Unknown, Capable, Failed }
enum PtoTimerMode { None, LossTime, AntiAmplification, AntiDeadlock, StandardPto }
struct AckFrame
struct QuicZeroRttKeys
struct PnSpaceState
struct RttState
struct PtoTimerDecision
struct PtoContext

fn install_keys(space: PnSpaceState&, hp_key: const u8[:], aead_key: const u8[:], aead_iv: const u8[:], cipher_suite: u16 = 0x1301) -> bool
fn install_keys_with_secret(space: PnSpaceState&, hp_key: const u8[:], aead_key: const u8[:], aead_iv: const u8[:], traffic_secret: const u8[:], cipher_suite: u16 = 0x1301) -> bool
fn encode_ack_frame<B>(ack: const AckFrame&, out: B&) -> bool
fn decode_ack_frame(src: const u8[:], offset: u64) -> AckFrame, u64, bool
fn build_ack_frame(ranges: const AckInterval[..64]&, ack_delay: u64, is_ecn: bool = false) -> AckFrame, bool
fn parse_and_validate_ack<B>(space: const PnSpaceState&, ack: const AckFrame&, out: B&) -> bool
fn record_received_pn(ranges: AckInterval[..64]&, pn: u64) -> bool
fn update_rtt(rtt: RttState&, latest_rtt: u64, ack_delay: u64, handshake_confirmed: bool, now_us: u64)
fn validate_ecn(space: PnSpaceState&, ack: const AckFrame&, ecn_acked_pkts: u64) -> u64, bool
fn detect_lost_packets<B>(space: PnSpaceState&, rtt: const RttState&, now_us: u64, out: B&) -> bool
fn compute_pto_duration(rtt: const RttState&, pto_count: u32, is_app_data: bool) -> u64
fn evaluate_pto_timer(spaces: const PnSpaceState[3]&, rtt: const RttState&, pto_count: u32, now_us: u64, ctx: PtoContext) -> PtoTimerDecision
```

`AckFrame` stores largest acknowledged, ACK delay, first ACK range, up to 64 gap
ranges (`ranges: AckRange[..64]`), and ECN counters built from descending
`AckInterval[..64]` blocks. `PnSpaceState` tracks packet numbers, sent/received
packets, ECN state, and keys (`hp_key`, `aead_key`, `aead_iv`, `keys_installed`)
for each `PnSpaceId`. `RttState` maintains `smoothed_rtt_us`, `rttvar_us`,
`min_rtt_us`, and `max_ack_delay_us` (RFC 9002 §5). `space.detect_lost_packets`
applies the RFC 9002 §6.1 packet threshold (`kPacketThreshold = 3`) and time
threshold ($\frac{9}{8} \max(\text{smoothed\_rtt}, \text{latest\_rtt})$), while
`evaluate_pto_timer` computes Loss Time and Probe Timeout (PTO) deadlines across
all 3 packet number spaces (`PnSpaceState[3]`).

### Flow Control & Stream State (`flow_control.goose`, `stream.goose`)

```goose
enum QuicRole { Client, Server }
enum QuicSendState { Ready, Send, DataSent, DataRecvd, ResetSent, ResetRecvd }
enum QuicRecvState { Receive, SizeKnown, DataRecvd, DataRead, ResetRecvd, ResetRead }
struct FlowSendCheck
struct QuicFlowControl
struct QuicStream
struct QuicStreamTable

fn new_flow_control(initial_max_data_remote: u64, local_window: u64) -> QuicFlowControl
fn remaining_conn_credit(fc: const QuicFlowControl&) -> u64
fn remaining_stream_credit(s: const QuicStream&) -> u64
fn can_send(fc: const QuicFlowControl&, s: const QuicStream&, offset: u64, len: u64) -> FlowSendCheck
fn record_send(fc: QuicFlowControl&, s: QuicStream&, offset: u64, len: u64) -> bool
fn record_recv_stream(fc: QuicFlowControl&, s: QuicStream&, offset: u64, len: u64) -> u64, bool
fn record_recv_reset(fc: QuicFlowControl&, s: QuicStream&, final_size: u64) -> u64, bool
fn on_app_read(fc: QuicFlowControl&, s: QuicStream&, bytes_read: u64)
fn update_remote_max_data(fc: QuicFlowControl&, new_limit: u64) -> bool
fn update_send_max_data(s: QuicStream&, new_limit: u64) -> bool
fn check_conn_window_update(fc: QuicFlowControl&) -> u64, bool
fn check_stream_window_update(s: QuicStream&, stream_window_size: u64) -> u64, bool

fn new_stream(stream_id: u64, max_recv_flow: u64 = 65536) -> QuicStream
fn on_send_data(s: QuicStream&, offset: u64, len: u64, fin: bool) -> u64, bool
fn on_send_reset(s: QuicStream&, error_code: u64, final_size: u64) -> u64, bool
fn on_send_ack(s: QuicStream&, all_data_acked: bool) -> bool
fn on_recv_stream_frame(s: QuicStream&, offset: u64, len: u64, fin: bool) -> u64, bool
fn on_recv_reset(s: QuicStream&, error_code: u64, final_size: u64) -> u64, bool
fn on_recv_stop_sending(s: QuicStream&, error_code: u64, role: QuicRole) -> u64, bool
fn on_app_read(s: QuicStream&, bytes: u64) -> bool
fn on_app_read_reset(s: QuicStream&) -> bool
fn is_send_closed(s: const QuicStream&) -> bool
fn is_recv_closed(s: const QuicStream&) -> bool
fn is_terminal(s: const QuicStream&, role: QuicRole) -> bool
fn new_stream_table(role: QuicRole) -> QuicStreamTable
fn find_stream(tbl: const QuicStreamTable&, stream_id: u64) -> i32, bool
fn is_evicted_closed_stream(tbl: const QuicStreamTable&, stream_id: u64) -> bool
fn get_or_open_stream(tbl: QuicStreamTable&, stream_id: u64, default_recv_flow: u64 = 65536) -> i32, bool
fn open_local_stream(tbl: QuicStreamTable&, is_bidi: bool, default_recv_flow: u64 = 65536) -> u64, i32, bool
```

`QuicFlowControl` tracks connection-level send/receive credit, enforces
monotonic `MAX_DATA` updates, and triggers auto-tuning window renewals via
`fc.check_conn_window_update()`. `QuicStream` implements the RFC 9000 §3 stream
state machine (`QuicSendState`, `QuicRecvState`), and `QuicStreamTable`
multiplexes active streams with terminal slot reuse, concurrency bounds, and
evicted closed-stream tracking.

### Transport Coordination, Migration, DPLPMTUD & Congestion Control (`connection.goose`, `migration.goose`, `dplpmtud.goose`, `bbr.goose`)

```goose
// quic/connection.goose
enum QuicConnState { Initial, Handshake, Established, Closing, Draining, Closed }
struct ProcessResult
struct QuicConnection

fn new_client_connection(server_dcid: const u8[:], client_scid: const u8[:]) -> QuicConnection
fn new_server_connection(scid: const u8[:]) -> QuicConnection
fn can_send(conn: const QuicConnection&, bytes: u64) -> bool
fn advance_state(conn: QuicConnection&, new_state: QuicConnState)
fn close(conn: QuicConnection&, err_code: u64)
fn on_ack(conn: QuicConnection&, ack_frame: const AckFrame&, now_us: u64 = 100000, space_id: PnSpaceId = PnSpaceId.ApplicationData) -> bool
fn record_sent(conn: QuicConnection&, space_id: PnSpaceId, pn: u64, size_bytes: u64, ack_eliciting: bool, now_us: u64)
fn migrate(conn: QuicConnection&, new_addr: const QuicEndpointAddr&, token: const u8[8]&)
fn on_probe_acked(conn: QuicConnection&, acked_size: u32) -> bool
fn on_probe_lost(conn: QuicConnection&, lost_size: u32) -> bool
fn is_frame_allowed_in_packet(ftype: QuicFrameType, htype: QuicHeaderType) -> bool
fn process_payload(conn: QuicConnection&, payload: const u8[:], htype: QuicHeaderType = QuicHeaderType.OneRtt, now_us: u64 = 100000) -> ProcessResult
fn install_initial_keys(conn: QuicConnection&, dcid: const u8[:], version: u32 = rfc::QUIC_VERSION_1) -> bool
fn install_zero_rtt_keys(conn: QuicConnection&, hp_key: const u8[:], aead_key: const u8[:], aead_iv: const u8[:], cipher_suite: u16 = 0x1301) -> bool
fn compute_retry_integrity_tag(odcid: const u8[:], retry_without_tag: const u8[:], version: u32 = rfc::QUIC_VERSION_1) -> u8[16], bool
fn verify_retry_integrity_tag(odcid: const u8[:], retry_pkt: const u8[:], version: u32 = rfc::QUIC_VERSION_1) -> bool
fn initiate_key_update(space: PnSpaceState&, version: u32 = rfc::QUIC_VERSION_1) -> bool
fn seal_packet<B>(space: const PnSpaceState&, hdr: const QuicHeader&, pn_len: u8, plaintext: const u8[:], out: B&) -> bool
fn seal_packet_tracked<B>(space: PnSpaceState&, hdr: const QuicHeader&, pn_len: u8, plaintext: const u8[:], out: B&) -> bool
fn process_datagram(conn: QuicConnection&, dgram: const u8[:], now_us: u64, ack: AckFrame&) -> ProcessResult

// quic/migration.goose
// RFC 9000 Section 9
enum PathValidationState { Initiated, Validating, Validated, Failed }
struct QuicEndpointAddr
struct QuicPath
struct QuicMigrationManager
struct QuicPreferredAddress

fn new_endpoint_addr(ip: const u8[:], port: u16) -> QuicEndpointAddr
fn addr_eq(a: const QuicEndpointAddr&, b: const QuicEndpointAddr&) -> bool
fn decode_preferred_address(src: const u8[:]) -> QuicPreferredAddress, bool
fn new_migration_manager(initial_addr: const QuicEndpointAddr&) -> QuicMigrationManager
fn can_send(path: const QuicPath&, bytes_to_send: u64) -> bool
fn generate_path_challenge_token() -> u8[8], bool
fn verify_path_response_token(expected: const u8[8]&, received: const u8[:]) -> bool
fn start_probing(mgr: QuicMigrationManager&, new_addr: const QuicEndpointAddr&, token: const u8[8]&)
fn probe_preferred_address(mgr: QuicMigrationManager&, pref: const QuicPreferredAddress&, prefer_ipv6: bool, token: const u8[8]&) -> bool
fn on_path_response(mgr: QuicMigrationManager&, response_data: const u8[:]) -> bool
fn complete(mgr: QuicMigrationManager&) -> bool
fn fail_probing(mgr: QuicMigrationManager&)
fn retry_probe(mgr: QuicMigrationManager&) -> bool

// quic/dplpmtud.goose
// RFC 8899
enum DplpmtudState { Search, Base, SearchComplete, Error }
struct Dplpmtud

fn calc_dplpmtud_probe_payload_size(target_mtu: u32, overhead_bytes: u32) -> u32
fn generate_ping_probe<B>(target_size: u32, out: B&) -> bool
fn generate_path_challenge_probe<B>(data: const u8[8]&, target_size: u32, out: B&) -> bool
fn on_probe_acked(d: Dplpmtud&, acked_size: u32) -> bool
fn on_probe_lost(d: Dplpmtud&, lost_size: u32) -> bool
fn on_search_timer(d: Dplpmtud&, now_ms: u64)

// quic/bbr.goose
enum BbrMode { Startup, Drain, ProbeBwDown, ProbeBwCruise, ProbeBwRefill, ProbeBwUp, ProbeRtt }
struct Pacer
struct BbrState
struct CubicState

fn new_pacer(initial_rate_bps: u64 = 10000000) -> Pacer
fn can_send(pacer: Pacer&, now_us: u64, packet_bytes: u64) -> u64, bool
fn bbr_bdp(bw_bps: u64, min_rtt_us: u64) -> u64
fn check_probe_rtt(bbr: BbrState&, now_us: u64, rtt_sample_us: u64)
fn update_pacing_and_cwnd(bbr: BbrState&)
fn on_congestion_signal(bbr: BbrState&, bytes_in_flight: u64, loss_bytes: u64, total_acked_bytes: u64, ecn_ce_count: u64, new_acked_packets: u64)
fn advance_cycle(bbr: BbrState&, round_done: bool)
fn on_ack(cubic: CubicState&, now_us: u64, rtt_us: u64, bytes_in_flight: u64, mss_bytes: u64 = 1200) -> u64
fn on_loss(cubic: CubicState&, now_us: u64, pkt_sent_us: u64 = 0)
```

`QuicConnection` coordinates packet number spaces, encryption levels,
anti-amplification limits, stream multiplexing, and ingress datagram demuxing
(`conn.process_datagram(dgram, now_us, ack)`). `QuicMigrationManager` handles
RFC 9000 §9 path probing (`PATH_CHALLENGE` / `PATH_RESPONSE`),
`QuicEndpointAddr` validation, and `QuicPreferredAddress` migration. `Dplpmtud`
implements RFC 8899 Datagram Packetization Layer PMTUD probe generation, step
search, and blackhole recovery. `bbr.goose` provides a leaky-bucket `Pacer`, a
BBRv3 controller (`BbrState`) with bandwidth-delay product estimation and
ECN/loss response, and an RFC 9438 `CubicState` controller with
application-limited epoch freezing.

### Endpoint Telemetry & Arena Reclamation (`endpoint.goose`, `server_endpoint.goose`)

```goose
struct QuicEndpointDropStats {
    addr_events:       u64 = 0,
    dgram_events:      u64 = 0,
    ep_quota_events:   u64 = 0,
    global_pool_full:  u64 = 0,
    reclaimed_by_peer: u64 = 0,
}

struct QuicServerDropStats {
    global_pool_full: u64 = 0,
}

fn quic_endpoint_drop_stats(ep: const QuicEndpoint&) -> QuicEndpointDropStats
fn quic_endpoint_conn_drop_stats(ep: const QuicEndpoint&, conn_id: u64) -> QuicEndpointDropStats
fn quic_endpoint_trim_arenas() -> i64
fn quic_server_drop_stats(ep: const QuicServerEndpoint&) -> QuicServerDropStats
fn quic_server_trim_arenas() -> i64
```

Both endpoints store endpoint, connection, and event pools in
`core::NestSlot<T>` arenas with O(1) open-addressed `conn_id` and CID lookup
tables. Drop counters track every bounded-queue drop (`16` addr, `32` dgram,
`1024` per-endpoint, `4096` global) and peer fairness reclamation. The
`*_trim_arenas()` helpers shrink trailing free slots while preserving ABA
generation counters and clearing empty index maps.

### Binary Addresses and Slice-Output Endpoint I/O (`migration.goose`, `endpoint_api.goose`, `server_endpoint.goose`)

```goose
struct QuicWireAddr {
    bytes: u8[16] = [0; 16],
    len:   u8     = 0,
    port:  u16    = 0,
}

fn new_wire_addr(ip_bytes: const u8[:], port: u16) -> QuicWireAddr, bool
fn wire_addr_from_text(ip_text: const u8[:], port: u16) -> QuicWireAddr, bool
fn wire_addr_to_text(addr: const QuicWireAddr&, out: u8[..64]&) -> bool
fn wire_addr_eq(a: const QuicWireAddr&, b: const QuicWireAddr&) -> bool
fn wire_addr_text_eq(a_ip: const u8[:], a_port: u16, b_ip: const u8[:], b_port: u16) -> bool

fn quic_endpoint_feed_datagram_addr(ep: QuicEndpoint&, pkt: const u8[:], peer: const QuicWireAddr&, now_ns: u64) -> bool
fn quic_endpoint_feed_datagram_bin(ep: QuicEndpoint&, pkt: const u8[:], ip_bytes: const u8[:], peer_port: u16, now_ns: u64) -> bool
fn quic_endpoint_dial_addr(ep: QuicEndpoint&, peer: const QuicWireAddr&, alpn_wire: const u8[:], tls_cfg: const tls::ClientHandshakeConfig&, now_ns: u64) -> u64, bool
fn quic_endpoint_dial_bin(ep: QuicEndpoint&, ip_bytes: const u8[:], peer_port: u16, alpn_wire: const u8[:], tls_cfg: const tls::ClientHandshakeConfig&, now_ns: u64) -> u64, bool
fn quic_endpoint_poll_transmit_into(ep: QuicEndpoint&, now_ns: u64, out_pkt: u8[:], out_peer_ip: u8[..64]&, out_peer_port: u16&) -> i64
fn quic_endpoint_poll_transmit_into(ep: QuicEndpoint&, now_ns: u64, out_pkt: u8[:], out_len: i64&, out_peer_ip: u8[..64]&, out_peer_port: u16&) -> bool
fn quic_endpoint_poll_transmit_addr<B>(ep: QuicEndpoint&, now_ns: u64, out_pkt: B&, out_peer: QuicWireAddr&) -> bool
fn quic_endpoint_poll_transmit_addr_into(ep: QuicEndpoint&, now_ns: u64, out_pkt: u8[:], out_peer: QuicWireAddr&) -> i64
fn quic_endpoint_poll_transmit_addr_into(ep: QuicEndpoint&, now_ns: u64, out_pkt: u8[:], out_len: i64&, out_peer: QuicWireAddr&) -> bool
fn quic_endpoint_stream_read_into(ep: QuicEndpoint&, conn_id: u64, stream_id: u64, out: u8[:], out_fin: bool&) -> i64

fn quic_server_feed_datagram_addr(ep: QuicServerEndpoint&, pkt: const u8[:], peer: const QuicWireAddr&, now_ns: u64) -> bool
fn quic_server_feed_datagram_bin(ep: QuicServerEndpoint&, pkt: const u8[:], ip_bytes: const u8[:], peer_port: u16, now_ns: u64) -> bool
fn quic_server_poll_transmit_into(ep: QuicServerEndpoint&, now_ns: u64, out_pkt: u8[:], out_peer_ip: u8[..64]&, out_peer_port: u16&) -> i64
fn quic_server_poll_transmit_into(ep: QuicServerEndpoint&, now_ns: u64, out_pkt: u8[:], out_len: i64&, out_peer_ip: u8[..64]&, out_peer_port: u16&) -> bool
fn quic_server_poll_transmit_addr<B>(ep: QuicServerEndpoint&, now_ns: u64, out_pkt: B&, out_peer: QuicWireAddr&) -> bool
fn quic_server_poll_transmit_addr_into(ep: QuicServerEndpoint&, now_ns: u64, out_pkt: u8[:], out_peer: QuicWireAddr&) -> i64
fn quic_server_poll_transmit_addr_into(ep: QuicServerEndpoint&, now_ns: u64, out_pkt: u8[:], out_len: i64&, out_peer: QuicWireAddr&) -> bool
fn quic_server_stream_read_into(ep: QuicServerEndpoint&, conn_id: u64, stream_id: u64, out: u8[:], out_fin: bool&) -> i64
```

`QuicWireAddr` carries 4 raw IPv4 or 16 raw IPv6 octets in network order plus a
port, avoiding ASCII address strings at the datagram boundary. `new_wire_addr`
accepts 4 or 16 octets and a non-zero port; IPv4-mapped IPv6 input normalizes to
IPv4. `wire_addr_from_text` and `wire_addr_to_text` convert to and from
canonical IP literals.

The `_addr` and `_bin` feed, dial, and poll variants accept or return
`QuicWireAddr` instead of an IP string. The `*_into` poll variants write one
encrypted datagram of at most 1500 bytes into the caller-owned slice and either
return bytes written (`0` when no datagram is ready) or report the length and
success through `out_len: i64&`. `quic_endpoint_stream_read_into` and
`quic_server_stream_read_into` read contiguous received stream bytes directly
into `out`, returning bytes written, `0` for no data, or `-1` on error.

### Internal cross-file contracts

Cross-file helpers shared inside `quic/` (public `wing_quic` helpers not listed
above plus `wing_quic_internal` routines invoked by sibling files):

| Symbol | File | Namespace | Role |
| :--- | :--- | :--- | :--- |
| `decode_ack_body` | `quic/AckFrame.goose` | `wing_quic` | Decodes ACK or ACK_ECN body after frame type byte |
| `encode_ack_body` | `quic/AckFrame.goose` | `wing_quic` | Encodes ACK or ACK_ECN body without frame type |
| `parse_and_validate_ack_bounds` | `quic/AckFrame.goose` | `wing_quic` | Validates ACK range bounds and skipped-PN guard |
| `record_skipped_pn` | `quic/AckFrame.goose` | `wing_quic` | Records skipped PN in 16-entry OACK FIFO ring |
| `record_tracked_received_pn` | `quic/AckFrame.goose` | `wing_quic` | Inserts received PN and advances eviction floor |
| `record_bw_sample` | `quic/bbr.goose` | `wing_quic` | Adds delivery-rate sample to 10-round max-BW filter |
| `step_bbr_on_ack` | `quic/bbr.goose` | `wing_quic` | Advances BBR state machine on ACK delivery |
| `is_stateless_reset_datagram` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Checks trailing 16-byte stateless reset token |
| `parse_quic_packet_pre_hp` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Parses packet header fields before HP removal |
| `process_single_coalesced_packet` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Decrypts and processes one coalesced packet slice |
| `process_single_coalesced_packet_with_plain` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Processes one packet slice and returns plaintext |
| `quic_aead_confidentiality_limit` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Returns AEAD confidentiality limit per cipher suite |
| `quic_aead_seal_payload_inplace` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Seals packet payload AEAD in place with tag |
| `quic_compute_hp_mask` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Computes 5-byte header protection mask from sample |
| `quic_derive_and_install_keys` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Derives and installs TLS traffic keys into space |
| `quic_derive_initial_space_keys` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Derives Initial space keys from DCID and version |
| `quic_random_bytes` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Fills bytes from selected system or OS CSPRNG backend |
| `quic_ratchet_space_keys` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Advances 1-RTT traffic keys to next key phase |
| `quic_token_aead_open_inplace` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Opens AES-128-GCM address tokens through selected backend |
| `quic_token_aead_seal` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Seals AES-128-GCM address tokens through selected backend |
| `quic_token_hmac16` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Derives 16-byte reset-token HMAC through selected backend |
| `verify_closing_datagram_authentic` | `quic/conn_crypto_internal.goose` | `wing_quic_internal` | Verifies closing datagram authenticity read-only |
| `bind_initial_server_cids` | `quic/conn_internal.goose` | `wing_quic_internal` | Binds server initial DCID/SCID from client packet |
| `calc_amplification_limit` | `quic/conn_internal.goose` | `wing_quic_internal` | Computes 3x anti-amplification byte budget |
| `calc_encoded_ack_delay` | `quic/conn_internal.goose` | `wing_quic_internal` | Encodes ACK delay shifted by exponent |
| `dispatch_inbound_ack_frame` | `quic/conn_internal.goose` | `wing_quic_internal` | Dispatches decoded ACK frame to packet space |
| `dispatch_inbound_frame` | `quic/conn_internal.goose` | `wing_quic_internal` | Dispatches one decoded non-ACK inbound frame |
| `dispatch_inbound_path_ack_frame` | `quic/conn_internal.goose` | `wing_quic_internal` | Dispatches multipath `PATH_ACK` frame to path slot |
| `dispatch_packet_type` | `quic/conn_internal.goose` | `wing_quic_internal` | Routes decrypted packet payload by header type |
| `get_packet_payload` | `quic/conn_internal.goose` | `wing_quic_internal` | Extracts bounded payload slice from datagram |
| `header_type_to_space_id` | `quic/conn_internal.goose` | `wing_quic_internal` | Maps `QuicHeaderType` to `PnSpaceId` |
| `is_within_amplification_budget` | `quic/conn_internal.goose` | `wing_quic_internal` | Checks whether sent bytes stay under 3x budget |
| `process_space_ack` | `quic/conn_internal.goose` | `wing_quic_internal` | Applies ACK to space recovery, RTT, and BBR state |
| `push_peer_reset_token` | `quic/conn_internal.goose` | `wing_quic_internal` | Stores peer stateless reset token on connection |
| `resolve_quic_endpoint_backend` | `quic/connection.goose` | `wing_quic` | Resolves configured QUIC TLS backend and system-crypto flag |
| `quic_conn_is_closing_or_closed` | `quic/conn_internal.goose` | `wing_quic_internal` | Matches `Closing`, `Draining`, or `Closed` state |
| `record_space_sent_packet` | `quic/conn_internal.goose` | `wing_quic_internal` | Records sent packet metadata in packet space |
| `retire_peer_cid_seq` | `quic/conn_internal.goose` | `wing_quic_internal` | Retires peer connection ID by sequence number |
| `clear_space_keys` | `quic/connection.goose` | `wing_quic` | Zeroizes and clears keys for one packet space |
| `discard_expired_prev_keys` | `quic/connection.goose` | `wing_quic` | Drops previous 1-RTT keys after 3x PTO window |
| `initiate_connection_key_update` | `quic/connection.goose` | `wing_quic` | Starts connection 1-RTT key update when allowed |
| `install_tls_secret` | `quic/connection.goose` | `wing_quic` | Derives and installs TLS 1.3 secret for space |
| `is_valid_quic_cipher_key_lens` | `quic/connection.goose` | `wing_quic` | Checks HP, AEAD key, and IV lengths for suite |
| `process_coalesced_packet` | `quic/connection.goose` | `wing_quic` | Processes one coalesced packet slice on path 0 |
| `process_coalesced_packet_on_path` | `quic/connection.goose` | `wing_quic` | Processes one coalesced packet and returns path ID |
| `set_congestion_control` | `quic/connection.goose` | `wing_quic` | Selects BBR or CUBIC and resets initial cwnd |
| `zeroize_connection_secrets` | `quic/connection.goose` | `wing_quic` | Zeroizes keys, secrets, tokens, and CRYPTO buffers |
| `ep_advance_app_tx_pn` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Advances app-space TX PN skipping reserved values |
| `ep_apply_common_peer_tp` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Applies shared peer transport parameters to conn |
| `ep_apply_reset_stream_frame` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Applies inbound `RESET_STREAM` to stream slot |
| `ep_apply_stop_sending_frame` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Applies inbound `STOP_SENDING` to stream slot |
| `ep_calc_drain_duration_ns` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Computes 3x PTO drain duration in nanoseconds |
| `ep_calc_idle_deadline_ns` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Computes idle timeout deadline in nanoseconds |
| `ep_calc_pn_len` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Computes minimal packet-number wire byte length |
| `ep_calc_remaining_aa_budget` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Computes remaining anti-amplification TX bytes |
| `ep_calc_total_in_flight_bytes` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Sums in-flight bytes across all packet spaces |
| `ep_can_reclaim_stream_slot` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Reports whether a stream slot is safe to reclaim |
| `ep_cid_map_clear` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Clears open-addressed CID lookup table |
| `ep_cid_map_find` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Finds connection slot by DCID in O(1) map |
| `ep_cid_map_insert` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Inserts CID-to-slot entry into open-addressed map |
| `ep_cid_map_remove` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Removes CID entry from open-addressed lookup map |
| `ep_commit_retx_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Marks retransmission chunk committed to packet |
| `ep_commit_tracked_ctrl_frame` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Records sent control frame chunk for retransmit |
| `ep_conn_id_map_clear` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Clears open-addressed `conn_id` lookup table |
| `ep_conn_id_map_find` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Finds connection slot by `conn_id` in O(1) map |
| `ep_conn_id_map_insert` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Inserts `conn_id` entry into open-addressed map |
| `ep_conn_id_map_remove` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Removes `conn_id` entry from open-addressed map |
| `ep_encode_app_stream_resets` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Encodes pending `RESET_STREAM` frames into packet |
| `ep_encode_app_stream_stop_sendings` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Encodes pending `STOP_SENDING` frames into packet |
| `ep_encode_app_stream_window_updates` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Encodes pending `MAX_STREAM_DATA` frames |
| `ep_encode_app_unsent_stream_data` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Encodes queued unsent stream bytes into frames |
| `ep_encode_space_ack` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Encodes ACK frame for space when ack-needed |
| `ep_ensure_role_writable_stream` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Opens or verifies writable stream slot for role |
| `ep_eval_role_pto` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Evaluates PTO timer decision for endpoint role |
| `ep_find_pending_retx_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Finds next lost chunk waiting for retransmit |
| `ep_has_sent_chunk_room` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Checks whether sent-chunk queue has free slots |
| `ep_ingest_stream_bytes` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Merges inbound stream frame bytes into slab RX |
| `ep_is_pn_in_ack_ranges` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Checks whether PN falls inside ACK interval list |
| `ep_is_rx_stream_aborted` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Reports whether stream RX was reset or aborted |
| `ep_mark_lost_chunks_in_space` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Flags sent chunks on lost packets for retransmit |
| `ep_poll_rx_readable_signal` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Pops pending readable edge flag for stream RX |
| `ep_populate_crypto_space_frames` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Fills CRYPTO and ACK frames for Initial/HS packet |
| `ep_read_stream_bytes` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Reads contiguous RX stream bytes from slab arena |
| `ep_reclaim_stream_at_idx` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Reclaims finished stream slot and its slabs |
| `ep_replay_cache_check_and_insert` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Checks and records token hash in replay cache |
| `ep_requeue_drained_path_chunks` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Requeues in-flight chunks from abandoned path |
| `ep_reset_stream_tx` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Queues local `RESET_STREAM` on stream TX side |
| `ep_retire_acked_chunks_in_space` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retires sent chunks confirmed by inbound ACK |
| `ep_retire_local_cid_seq` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retires local connection ID sequence entry |
| `ep_retire_space_chunks` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retires all tracked chunks for a discarded space |
| `ep_rollback_app_tx_pn_chunks` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Rolls back stream TX chunks after seal failure |
| `ep_rotate_active_peer_cid` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Rotates active peer DCID to next available seq |
| `ep_run_loss_detection` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Runs loss detection and marks lost chunks |
| `ep_schedule_pto_probe` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Schedules PTO probe work for due packet space |
| `ep_seal_and_track_packet` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Seals packet and records sent metadata and chunks |
| `ep_slab_pool_trim` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Shrinks trailing free slabs and rebuilds freelist |
| `ep_stop_sending_stream_rx` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Queues local `STOP_SENDING` on stream RX side |
| `ep_stream_arena_trim` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Shrinks trailing inactive slots from stream arena |
| `ep_stream_find_or_alloc` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Finds existing stream slot or allocates a new one |
| `ep_stream_free_conn` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Frees all stream slots and slabs for a connection |
| `ep_try_emit_max_streams_kind` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Emits `MAX_STREAMS` frame when credit threshold hits |
| `ep_try_retx_max_streams_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retransmits lost `MAX_STREAMS` control chunk |
| `ep_try_retx_reset_stream_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retransmits lost `RESET_STREAM` control chunk |
| `ep_try_retx_stop_sending_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retransmits lost `STOP_SENDING` control chunk |
| `ep_try_retx_stream_data_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retransmits lost `STREAM` data chunk |
| `ep_try_retx_window_chunk` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Retransmits lost flow-control window update chunk |
| `ep_write_stream_bytes` | `quic/endpoint_core_internal.goose` | `wing_quic_internal` | Appends outbound stream bytes into slab TX queue |
| `encode_new_token_frame` | `quic/frames.goose` | `wing_quic` | Encodes non-empty `NEW_TOKEN` frame |
| `decode_nat_discovery_frame_cursor` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Decodes QAD or n0 NAT traversal frame at cursor |
| `demux_blocked_frame` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Decodes `DATA_BLOCKED` and `STREAM*_BLOCKED` frames |
| `demux_core_frame` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Dispatches core RFC 9000 transport frame types |
| `demux_multipath_frame` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Dispatches draft multipath frame types |
| `demux_session_frame` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Dispatches CID, path, close, and session frames |
| `demux_streams_limit_frame` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Decodes `MAX_STREAMS` bidi and uni frames |
| `is_multipath_frame_type` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Matches draft-ietf-quic-multipath-21 frame codes |
| `is_nat_discovery_frame_type` | `quic/frames_demux_internal.goose` | `wing_quic_internal` | Matches QAD and n0 NAT traversal frame codes |
| `decode_ack_frame_cursor` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes ACK or ACK_ECN frame advancing cursor |
| `decode_crypto_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `CRYPTO` frame offset and payload slice |
| `decode_max_data_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `MAX_DATA` VarInt limit |
| `decode_max_stream_data_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `MAX_STREAM_DATA` stream ID and limit |
| `decode_new_conn_id_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `NEW_CONNECTION_ID` fields and reset token |
| `decode_new_token_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `NEW_TOKEN` length-prefixed slice |
| `decode_reset_stream_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `RESET_STREAM` ID, error, and final size |
| `decode_retire_conn_id_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `RETIRE_CONNECTION_ID` sequence number |
| `decode_stop_sending_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `STOP_SENDING` stream ID and error code |
| `decode_stream_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `STREAM` frame flags, offset, and slice |
| `demux_ack_frequency_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes `ACK_FREQUENCY` frame into `QuicFrame` |
| `demux_datagram_frame` | `quic/frames_internal.goose` | `wing_quic_internal` | Decodes RFC 9221 `DATAGRAM` frame slice |
| `encode_stream_frame_explicit` | `quic/frames_internal.goose` | `wing_quic_internal` | Encodes `STREAM` frame with explicit OFF/LEN flags |
| `quic_valid_offset_len` | `quic/frames_internal.goose` | `wing_quic_internal` | Checks 62-bit VarInt offset + length sum bound |
| `advance_stream_counter` | `quic/internal.goose` | `wing_quic_internal` | Steps local stream ID counter by 4 |
| `calc_advertised_window_candidate` | `quic/internal.goose` | `wing_quic_internal` | Computes next window limit clamped to 2^62 - 1 |
| `calc_safe_accumulate_bytes` | `quic/internal.goose` | `wing_quic_internal` | Adds byte delta with u64 wrap protection |
| `calc_space_loss_delay` | `quic/internal.goose` | `wing_quic_internal` | Computes 9/8 max RTT loss-delay threshold |
| `calc_unspent_credit` | `quic/internal.goose` | `wing_quic_internal` | Computes remaining credit without underflow |
| `calc_window_renewal_threshold` | `quic/internal.goose` | `wing_quic_internal` | Computes flow-control window renewal threshold |
| `can_record_evicted_closed_stream` | `quic/internal.goose` | `wing_quic_internal` | Checks room to record an evicted closed stream ID |
| `compact_remaining_sent_packets` | `quic/internal.goose` | `wing_quic_internal` | Compacts surviving sent packets in space array |
| `count_in_flight_eliciting` | `quic/internal.goose` | `wing_quic_internal` | Counts ack-eliciting packets across all spaces |
| `cubic_compute_k` | `quic/internal.goose` | `wing_quic_internal` | Computes CUBIC `K` inflection interval in ms |
| `decode_ack_frame_ranges` | `quic/internal.goose` | `wing_quic_internal` | Decodes gap/range pairs from ACK frame wire bytes |
| `find_earliest_standard_pto` | `quic/internal.goose` | `wing_quic_internal` | Finds earliest standard PTO deadline across spaces |
| `get_candidate_pmtu` | `quic/internal.goose` | `wing_quic_internal` | Returns candidate PMTU size by probe step index |
| `get_earliest_loss_time` | `quic/internal.goose` | `wing_quic_internal` | Finds earliest loss timer across packet spaces |
| `is_peer_initiated_stream` | `quic/internal.goose` | `wing_quic_internal` | Reports whether stream ID was opened by peer |
| `is_sent_packet_lost` | `quic/internal.goose` | `wing_quic_internal` | Checks packet and time loss thresholds for packet |
| `is_within_limit` | `quic/internal.goose` | `wing_quic_internal` | Checks whether `offset + len` fits within limit |
| `pacer_set_rate` | `quic/internal.goose` | `wing_quic_internal` | Sets pacing rate with 64 kbps lower floor |
| `path_amplification_limit` | `quic/internal.goose` | `wing_quic_internal` | Computes 3x amplification limit for path bytes |
| `quic_stream_can_recv` | `quic/internal.goose` | `wing_quic_internal` | Reports whether role can receive on stream ID |
| `quic_stream_can_send` | `quic/internal.goose` | `wing_quic_internal` | Reports whether role can send on stream ID |
| `quic_stream_type` | `quic/internal.goose` | `wing_quic_internal` | Classifies stream ID directionality and initiator |
| `quic_table_insert_stream` | `quic/internal.goose` | `wing_quic_internal` | Inserts initialized stream into `QuicStreamTable` |
| `quic_table_new_stream_for_table` | `quic/internal.goose` | `wing_quic_internal` | Builds stream seeded with table peer send limits |
| `record_evicted_closed_stream` | `quic/internal.goose` | `wing_quic_internal` | Records evicted terminal ID to block reopening |
| `record_stream_recv_range` | `quic/internal.goose` | `wing_quic_internal` | Records received byte interval on stream state |
| `rtt_abs_diff` | `quic/internal.goose` | `wing_quic_internal` | Computes absolute difference between two u64 RTTs |
| `step_descending_ack_range` | `quic/internal.goose` | `wing_quic_internal` | Advances descending ACK interval checking underflow |
| `update_space_next_loss_time` | `quic/internal.goose` | `wing_quic_internal` | Updates earliest pending loss timer for space |
| `validate_peer_stream_limit` | `quic/internal.goose` | `wing_quic_internal` | Checks peer stream ordinal against max-streams cap |
| `validate_recv_final_size` | `quic/internal.goose` | `wing_quic_internal` | Enforces final-size rules on FIN or `RESET_STREAM` |
| `zeroize_clear_buf` | `quic/internal.goose` | `wing_quic_internal` | Wipes secret bytes in buffer before clearing length |
| `compute_multipath_nonce` | `quic/multipath.goose` | `wing_quic` | Computes 96-bit multipath AEAD nonce from path ID |
| `encode_max_path_id_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `MAX_PATH_ID` frame (`0x3e7a`) |
| `encode_path_abandon_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_ABANDON` frame (`0x3e75`) |
| `encode_path_ack_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_ACK` or `PATH_ACK_ECN` frame |
| `encode_path_cids_blocked_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_CIDS_BLOCKED` frame (`0x3e7c`) |
| `encode_path_new_conn_id_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_NEW_CONNECTION_ID` frame (`0x3e78`) |
| `encode_path_retire_conn_id_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_RETIRE_CONNECTION_ID` frame (`0x3e79`) |
| `encode_path_status_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATH_STATUS_AVAILABLE` or `BACKUP` frame |
| `encode_paths_blocked_frame` | `quic/multipath.goose` | `wing_quic` | Encodes `PATHS_BLOCKED` frame (`0x3e7b`) |
| `mp_apply_path_ack` | `quic/multipath.goose` | `wing_quic` | Applies `PATH_ACK` to multipath slot recovery state |
| `mp_apply_path_status` | `quic/multipath.goose` | `wing_quic` | Updates multipath slot status and backup priority |
| `mp_begin_slot_drain` | `quic/multipath.goose` | `wing_quic` | Transitions multipath slot into draining state |
| `mp_count_open_paths` | `quic/multipath.goose` | `wing_quic` | Counts active non-abandoned multipath slots |
| `mp_detect_lost_path_packets` | `quic/multipath.goose` | `wing_quic` | Detects lost packets on one multipath slot |
| `mp_ensure_path_slot` | `quic/multipath.goose` | `wing_quic` | Finds or allocates multipath slot for `path_id` |
| `mp_find_next_open_path_id` | `quic/multipath.goose` | `wing_quic` | Finds lowest open path ID in multipath state |
| `mp_find_path_slot` | `quic/multipath.goose` | `wing_quic` | Finds existing multipath slot index by `path_id` |
| `mp_is_path_abandoned` | `quic/multipath.goose` | `wing_quic` | Checks whether `path_id` is marked abandoned |
| `mp_is_slot_abandoned` | `quic/multipath.goose` | `wing_quic` | Reports whether a multipath slot is abandoned |
| `mp_mark_path_abandoned` | `quic/multipath.goose` | `wing_quic` | Marks `path_id` abandoned in compressed ranges |
| `mp_next_open_path_id` | `quic/multipath.goose` | `wing_quic` | Picks next open path ID skipping one candidate |
| `mp_record_path_rx_pn` | `quic/multipath.goose` | `wing_quic` | Records received packet number on multipath slot |
| `mp_record_path_tx_packet` | `quic/multipath.goose` | `wing_quic` | Records sent packet metadata on multipath slot |
| `encode_add_address_frame` | `quic/nat_discovery.goose` | `wing_quic` | Encodes n0 `ADD_ADDRESS` frame for IPv4 or IPv6 |
| `encode_observed_address_frame` | `quic/nat_discovery.goose` | `wing_quic` | Encodes QAD `OBSERVED_ADDRESS` frame |
| `encode_reach_out_frame` | `quic/nat_discovery.goose` | `wing_quic` | Encodes n0 `REACH_OUT` hole-punch frame |
| `encode_remove_address_frame` | `quic/nat_discovery.goose` | `wing_quic` | Encodes n0 `REMOVE_ADDRESS` sequence withdrawal |
| `aes128_header_protect_mask` | `quic/packet_internal.goose` | `wing_quic_internal` | Computes AES-128-ECB header protection mask |
| `aes256_header_protect_mask` | `quic/packet_internal.goose` | `wing_quic_internal` | Computes AES-256-ECB header protection mask |
| `arena_consume_front` | `quic/packet_internal.goose` | `wing_quic_internal` | Shifts consumed bytes off front of segmented arena |
| `arena_ensure_bytes` | `quic/packet_internal.goose` | `wing_quic_internal` | Reserves arena chunks up to 16 KiB limit |
| `arena_write_uncovered_gaps` | `quic/packet_internal.goose` | `wing_quic_internal` | Writes fragment bytes only into uncovered ranges |
| `chacha20_header_protect_mask` | `quic/packet_internal.goose` | `wing_quic_internal` | Computes ChaCha20 header protection mask |
| `compute_batch_aes128_masks` | `quic/packet_internal.goose` | `wing_quic_internal` | Computes batch of AES-128 header protection masks |
| `compute_batch_aes256_masks` | `quic/packet_internal.goose` | `wing_quic_internal` | Computes batch of AES-256 header protection masks |
| `encode_packet_number` | `quic/packet_internal.goose` | `wing_quic_internal` | Encodes truncated 1-to-4-byte big-endian PN |
| `encode_quic_long_header` | `quic/packet_internal.goose` | `wing_quic_internal` | Serializes QUIC long-header prefix and CIDs |
| `merge_reassembly_interval` | `quic/packet_internal.goose` | `wing_quic_internal` | Merges byte interval into sorted reassembly list |
| `parse_quic_long_header` | `quic/packet_internal.goose` | `wing_quic_internal` | Parses QUIC long-header fields and token slice |
| `parse_quic_short_header` | `quic/packet_internal.goose` | `wing_quic_internal` | Parses QUIC 1-RTT short-header DCID and flags |
| `quic_read_be_u32` | `quic/packet_internal.goose` | `wing_quic_internal` | Reads big-endian `u32` from packet slice |
| `quic_shift_remove_at` | `quic/packet_internal.goose` | `wing_quic_internal` | Shifts array left to drop element without keep BCE |
| `quic_try_set_capped` | `quic/packet_internal.goose` | `wing_quic_internal` | Copies up to `dst.cap` bytes without keep BCE |
| `toggle_first_byte_protection` | `quic/packet_internal.goose` | `wing_quic_internal` | Applies or strips HP mask bits on packet byte 0 |
| `validate_fin_constraints` | `quic/packet_internal.goose` | `wing_quic_internal` | Checks fragment end against known stream FIN size |
| `decode_single_tp` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Decodes one transport parameter checking duplicates |
| `encode_tp_bytes` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Appends raw byte-slice transport parameter |
| `encode_tp_cids_and_server` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Encodes CID and server-only transport parameters |
| `encode_tp_extensions` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Encodes extension transport parameters |
| `encode_tp_flow_data` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Encodes connection and stream data flow limits |
| `encode_tp_streams_and_ack` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Encodes stream-count and ACK timing parameters |
| `encode_tp_version_info` | `quic/transport_params_internal.goose` | `wing_quic_internal` | Encodes RFC 9368 `version_information` parameter |
| `clear_ep_event_queue` | `quic/server_endpoint.goose` | `wing_quic` | Internal helper clear_ep_event_queue |
| `enqueue_ep_addr_event` | `quic/endpoint.goose` | `wing_quic` | Internal helper enqueue_ep_addr_event |
| `enqueue_ep_dgram_event` | `quic/endpoint.goose` | `wing_quic` | Internal helper enqueue_ep_dgram_event |
| `enqueue_ep_event` | `quic/endpoint.goose` | `wing_quic` | Internal helper enqueue_ep_event |
| `enqueue_ep_mp_event` | `quic/endpoint.goose` | `wing_quic` | Internal helper enqueue_ep_mp_event |
| `ep_close_event_emitted` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_close_event_emitted |
| `ep_close_mark_event_emitted` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_close_mark_event_emitted |
| `ep_close_pending_tx` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_close_pending_tx |
| `ep_close_set_pending_tx` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_close_set_pending_tx |
| `ep_creds_pending` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_creds_pending |
| `ep_dpl_clear_in_flight` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_dpl_clear_in_flight |
| `ep_dpl_has_in_flight` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_dpl_has_in_flight |
| `ep_dpl_is_pending` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_dpl_is_pending |
| `ep_dpl_set_pending` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_dpl_set_pending |
| `ep_hs_clear_done_queued` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_clear_done_queued |
| `ep_hs_is_complete_emitted` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_is_complete_emitted |
| `ep_hs_is_confirmed` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_is_confirmed |
| `ep_hs_is_done_queued` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_is_done_queued |
| `ep_hs_mark_client_confirmed` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_mark_client_confirmed |
| `ep_hs_mark_complete_emitted` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_mark_complete_emitted |
| `ep_hs_mark_server_established` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_hs_mark_server_established |
| `ep_index_conn_slot` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_index_conn_slot |
| `ep_set_mask_bit` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_set_mask_bit |
| `ep_tls_drain_crypto` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_drain_crypto |
| `ep_tls_last_alert` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_last_alert |
| `ep_tls_negotiated_alpn` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_negotiated_alpn |
| `ep_tls_peer_spki` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_peer_spki |
| `ep_tls_peer_tp` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_peer_tp |
| `ep_tls_provide_crypto` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_provide_crypto |
| `ep_tls_take_secrets` | `quic/endpoint.goose` | `wing_quic` | Internal helper ep_tls_take_secrets |
| `find_ep_conn_idx_by_id` | `quic/endpoint.goose` | `wing_quic` | Internal helper find_ep_conn_idx_by_id |
| `find_live_ep_conn` | `quic/endpoint.goose` | `wing_quic` | Internal helper find_live_ep_conn |
| `free_ep_event_node` | `quic/endpoint.goose` | `wing_quic` | Internal helper free_ep_event_node |
| `lookup_live_ep_idx` | `quic/server_endpoint.goose` | `wing_quic` | Internal helper lookup_live_ep_idx |
| `zeroize_and_free_ep_conn_slot` | `quic/endpoint.goose` | `wing_quic` | Zeroizes connection secrets and buffers, then releases the connection slot |
| `zeroize_ep_creds` | `quic/endpoint.goose` | `wing_quic` | Internal helper zeroize_ep_creds |
| `release_ep_addr_event_slot` | `quic/endpoint_api.goose` | `wing_quic` | Internal helper release_ep_addr_event_slot |
| `alloc_ep_conn_slot` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper alloc_ep_conn_slot |
| `apply_ep_tls_status` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper apply_ep_tls_status |
| `build_ep_local_tp` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper build_ep_local_tp |
| `close_ep_conn_with_error` | `quic/endpoint_conn.goose` | `wing_quic` | Closes a connection once with an error; later errors keep the first reason and event |
| `discard_ep_handshake_keys_if_confirmed` | `quic/endpoint_conn.goose` | `wing_quic` | Discards Handshake keys once confirmed and all Handshake CRYPTO bytes are sent |
| `discard_ep_initial_keys` | `quic/endpoint_conn.goose` | `wing_quic` | Discards Initial keys and latches the transition on first Handshake TX or RX |
| `ep_retire_mp_path_cid` | `quic/endpoint_conn.goose` | `wing_quic` | Retires a multipath path CID and removes it from the CID map |
| `find_ep_conn_by_dcid` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper find_ep_conn_by_dcid |
| `generate_ep_unique_cid` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper generate_ep_unique_cid |
| `init_ep_conn_dgram_and_mp` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper init_ep_conn_dgram_and_mp |
| `init_ep_skip_rng` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper init_ep_skip_rng |
| `provision_ep_mp_local_cids` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper provision_ep_mp_local_cids |
| `provision_ep_single_mp_cid` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper provision_ep_single_mp_cid |
| `pump_ep_tls_crypto` | `quic/endpoint_conn.goose` | `wing_quic` | Internal helper pump_ep_tls_crypto |
| `ep_peer_addr_matches` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper ep_peer_addr_matches |
| `feed_ep_long_datagram` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper feed_ep_long_datagram |
| `matches_ep_unvalidated_probing` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper matches_ep_unvalidated_probing |
| `maybe_queue_ep_stateless_reset` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper maybe_queue_ep_stateless_reset |
| `process_ep_conn_datagram` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper process_ep_conn_datagram |
| `seal_ep_retry_token` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper seal_ep_retry_token |
| `try_reclaim_ep_single_stream` | `quic/endpoint_rx.goose` | `wing_quic` | Internal helper try_reclaim_ep_single_stream |
| `calc_ep_dgram_wire_len` | `quic/endpoint_tx.goose` | `wing_quic` | Internal helper calc_ep_dgram_wire_len |
| `process_ep_conn_timeout` | `quic/endpoint_tx.goose` | `wing_quic` | Internal helper process_ep_conn_timeout |
| `try_build_ep_conn_datagram` | `quic/endpoint_tx.goose` | `wing_quic` | Internal helper try_build_ep_conn_datagram |

# `http3`

Zero-allocation HTTP/3 protocol engine (RFC 9114), QPACK header compression (RFC
9204), and QUIC transport multiplexer in `namespace http3;` (internal helpers in
`namespace h3_internal;`).

## Public API

### HTTP/3 Binary Framing (`framing.goose`, RFC 9114 §7, RFC 9218, RFC 9412)

```goose
struct FrameHeader {
    frame_type:  u64 = 0,
    payload_len: u64 = 0,
    header_len:  u64 = 0,
}

fn parse_frame_header(src: const u8[:], offset: u64) -> FrameHeader, bool
fn encode_frame_header<B>(out: B&, frame_type: u64, payload_len: u64) -> bool
fn encode_frame_header_into(out: u8[:], frame_type: u64, payload_len: u64) -> i64
fn encode_data_frame<B>(out: B&, data: const u8[:]) -> bool
fn encode_data_frame_into(out: u8[:], data: const u8[:]) -> i64
fn encode_headers_frame<B>(out: B&, qpack_field_section: const u8[:]) -> bool
fn encode_push_promise<B>(out: B&, push_id: u64, qpack_field_section: const u8[:]) -> bool
fn encode_settings_frame<B>(out: B&, settings: const fingerprint::H3Settings&) -> bool
fn parse_settings_frame(payload: const u8[:]) -> fingerprint::H3Settings, u64
fn encode_goaway_frame<B>(out: B&, stream_id: u64) -> bool
fn parse_goaway_frame(payload: const u8[:]) -> u64, bool
fn encode_cancel_push<B>(out: B&, push_id: u64) -> bool
fn parse_cancel_push(payload: const u8[:]) -> u64, bool
fn encode_max_push_id<B>(out: B&, push_id: u64) -> bool
fn parse_max_push_id(payload: const u8[:]) -> u64, bool
fn encode_priority_update_request<B>(out: B&, stream_id: u64, prio: const wing::PriorityParam&) -> bool
fn parse_priority_update_request(payload: const u8[:], default_incremental: bool = false) -> u64, wing::PriorityParam, bool
fn encode_priority_update_push<B>(out: B&, push_id: u64, prio: const wing::PriorityParam&) -> bool
fn parse_priority_update_push(payload: const u8[:], default_incremental: bool = false) -> u64, wing::PriorityParam, bool
fn encode_origin_frame<B>(out: B&, origins: const (const u8[:])[:]) -> bool
fn parse_origin_frame(payload: const u8[:], out_origins: u8[..128][..16]&) -> bool
```

`FrameHeader` decodes RFC 9000 variable-length integer frame types and payload
lengths starting at `offset`, reporting the consumed prefix size in
`header_len`. `parse_settings_frame` returns `(H3Settings, u64)` and validates
peer `SETTINGS` parameters (QPACK table capacity, blocked streams, Extended
CONNECT, WebTransport, and H3 datagrams) while rejecting reserved HTTP/2 setting
identifiers per RFC 9114 §7.2.4.1. `parse_origin_frame` unpacks up to 16 ASCII
origins of up to 128 bytes each (`u8[..128][..16]`) per RFC 9412.

| Category | Constants |
| :--- | :--- |
| Frame Types | `rfc::H3_FRAME_DATA` (`0x00`), `rfc::H3_FRAME_HEADERS` (`0x01`), `rfc::H3_FRAME_CANCEL_PUSH` (`0x03`), `rfc::H3_FRAME_SETTINGS` (`0x04`), `rfc::H3_FRAME_PUSH_PROMISE` (`0x05`), `rfc::H3_FRAME_GOAWAY` (`0x07`), `rfc::H3_FRAME_ORIGIN` (`0x0C`), `rfc::H3_FRAME_MAX_PUSH_ID` (`0x0D`), `rfc::H3_FRAME_PRIORITY_UPDATE_REQUEST` (`0xF0700`), `rfc::H3_FRAME_PRIORITY_UPDATE_PUSH` (`0xF0701`) |
| Unidirectional Stream Types | `rfc::H3_STREAM_CONTROL` (`0x00`), `rfc::H3_STREAM_PUSH` (`0x01`), `rfc::H3_STREAM_QPACK_ENCODER` (`0x02`), `rfc::H3_STREAM_QPACK_DECODER` (`0x03`) |

```goose
let settings = fingerprint::H3Settings { .. };
var conn = http3::new_client_connection(settings);
let stream_id, ok = conn.open_request_stream();
```

### QPACK Compression & Dynamic Table (`qpack.goose`, `qpack_codec.goose`, RFC 9204)

```goose
struct PseudoHeaders
struct HeaderField
struct QpackTable
enum QpackError {
    None, StreamBlocked, DecompressionFailed, EncoderStreamError,
    DecoderStreamError, HeaderListTooLarge, BlockedStreamsExhausted,
    ClosedCriticalStream, StreamCreationError, FrameEncodingError,
    MessageError,
}
enum QpackIndexingPolicy { Default, NeverIndex }

fn new_qpack_table(max_capacity: u64 = 4096, max_blocked: u32 = 16, initial_capacity: u64 = 4096) -> QpackTable
fn qpack_set_capacity(tbl: QpackTable&, new_cap: u64) -> bool
fn qpack_lookup_absolute(tbl: const QpackTable&, abs_idx: u64) -> const u8[:], const u8[:], bool
fn qpack_process_encoder_instruction(tbl: QpackTable&, src: const u8[:], offset: u64) -> u64, QpackError
fn qpack_process_decoder_instruction(tbl: QpackTable&, src: const u8[:], offset: u64) -> u64, QpackError
fn decode_qpack_to_map(tbl: const QpackTable&, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: wing::HeaderMap&, max_field_section: u64 = 16384) -> QpackError
fn decode_or_block_qpack_to_map(tbl: QpackTable&, stream_id: u64, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: wing::HeaderMap&, max_field_section: u64 = 16384) -> QpackError
fn decode_or_track_blocked_qpack_to_map(tbl: QpackTable&, stream_id: u64, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: http::HeaderMap&, max_field_section: u64 = 16384) -> QpackError
fn decode_or_track_blocked_qpack_to_map_spill(tbl: QpackTable&, stream_id: u64, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: http::HeaderMap&, out_arena: http::OverflowArena&, max_field_section: u64 = 65535) -> QpackError
fn decode_qpack_section<F>(tbl: const QpackTable&, src: const u8[:], out_fields: F&, max_field_section: u64 = 16384) -> QpackError
fn decode_or_block_qpack_section<F>(tbl: QpackTable&, stream_id: u64, src: const u8[:], out_fields: F&, max_field_section: u64 = 16384, is_push_promise: bool = false, push_id: u64 = 0) -> QpackError
fn encode_qpack_field<B>(out: B&, name: const u8[:], val: const u8[:], use_huffman: bool = true, indexing: QpackIndexingPolicy = QpackIndexingPolicy.Default) -> bool
fn encode_qpack_field_dynamic<B1, B2>(tbl: QpackTable&, stream_id: u64, base: u64, name: const u8[:], val: const u8[:], out_section: B1&, out_enc_stream: B2&, max_dyn_abs_used: u64&, used_any_dyn: bool&, use_huffman: bool = true) -> bool
```

`QpackTable` manages dynamic table insertions, evictions, pinned unacknowledged
stream references, and blocked stream queues (`max_blocked`).
`qpack_lookup_absolute` returns zero-copy slices directly into `tbl.arena`.
`HeaderField` holds a decompressed field (`name: u8[..256]`, `value:
u8[..4096]`, `never_index: bool`), while `decode_qpack_to_map` and
`decode_or_block_qpack_to_map` decode field sections directly into
`PseudoHeaders` (`:method`, `:scheme`, `:authority`, `:path`, `:protocol`,
`:status`, and `content_length`) and `wing::HeaderMap`. When a section's
Required Insert Count exceeds the current Insert Count (RFC 9204 §2.1.2), the
`_or_block_` functions queue `stream_id` in `blocked_streams` and return
`QpackError.StreamBlocked`. `qpack_process_encoder_instruction` and
`qpack_process_decoder_instruction` return the next byte offset and a
`QpackError` status.

### Connection State & Stream Multiplexing (`connection.goose`)

```goose
enum ConnRole { Client, Server }
enum ConnState { Connecting, Active, Draining, Closed }
enum StreamKind { Request, Control, QpackEncoder, QpackDecoder, Push, UnknownUni }
enum StreamState { Idle, Open, HalfClosedLocal, HalfClosedRemote, Closed }
struct Connection
struct StreamEntry

fn new_client_connection(settings: const fingerprint::H3Settings&) -> Connection
fn new_server_connection(settings: const fingerprint::H3Settings&) -> Connection
fn encode_client_preambles<B1, B2, B3>(conn: Connection&, out_ctrl: B1&, out_qpack_enc: B2&, out_qpack_dec: B3&) -> bool
fn handle_stream_data(conn: Connection&, stream_id: u64, is_bidi: bool, data: const u8[:], fin: bool) -> u64
fn open_request_stream(conn: Connection&) -> u64, bool
fn send_request_headers<B>(conn: Connection&, stream_id: u64, method: const u8[:], scheme: const u8[:], authority: const u8[:], path: const u8[:], extra_headers: const wing::HeaderMap&, end_stream: bool, out: B&) -> bool
fn send_request_data<B>(conn: Connection&, stream_id: u64, data: const u8[:], end_stream: bool, out: B&) -> bool
fn send_response_headers_body_and_trailers<B>(conn: Connection&, stream_id: u64, status_code: i32, extra_headers: const wing::HeaderMap&, body: const u8[:], trailers: const wing::HeaderMap&, out: B&) -> bool
fn apply_stream_priority(conn: Connection&, stream_id: u64, prio: const wing::PriorityParam&) -> bool
fn select_next_tx_stream(conn: Connection&) -> u64, bool
```

`Connection` coordinates unidirectional control streams, QPACK encoder and
decoder streams, push streams, and bidirectional request streams (`StreamEntry`,
RFC 9114 §4.1). `handle_stream_data` demultiplexes incoming stream slices and
unblocks waiting QPACK streams as encoder instructions arrive.
`apply_stream_priority` and `select_next_tx_stream` schedule outbound request
streams according to RFC 9218 urgency and incremental parameters.

### Edge Server Session (`server_session.goose`)

```goose
struct H3EdgeEvent { .. }
struct H3EdgeEventView { .. }

fn h3_edge_poll_event(sess: H3EdgeSession&, out_ev: H3EdgeEvent&) -> bool
fn h3_edge_poll_event_spill(sess: H3EdgeSession&, out_ev: H3EdgeEvent&, out_arena: http::OverflowArena&) -> bool
fn h3_edge_poll_event_view(sess: H3EdgeSession&, out_ev: H3EdgeEventView&) -> bool
fn h3_edge_encode_response_headers(sess: H3EdgeSession&, status_code: i32, headers: const http::HeaderMap&, out_wire: u8[>..]&) -> bool
fn h3_edge_encode_response_headers_into(sess: H3EdgeSession&, status_code: i32, headers: const http::HeaderMap&, out_wire: u8[:]) -> i64
fn h3_edge_encode_response_headers_spill(sess: H3EdgeSession&, status_code: i32, headers: const http::HeaderMap&, arena: const http::OverflowArena&, out_wire: u8[>..]&) -> bool
fn h3_edge_encode_response_headers_spill_into(sess: H3EdgeSession&, status_code: i32, headers: const http::HeaderMap&, arena: const http::OverflowArena&, out_wire: u8[:]) -> i64
fn h3_edge_encode_data_frame_header(payload_len: u64, out: u8[:]) -> i64, bool
fn h3_edge_encode_data_frame_into(data: const u8[:], out_wire: u8[:]) -> i64
fn h3_edge_encode_uni_preambles_into(sess: const H3EdgeSession&, out_ctrl: u8[:], out_qenc: u8[:], out_qdec: u8[:]) -> i64, i64, i64, bool
fn h3_edge_drain_qpack_decoder_into(sess: H3EdgeSession&, out: u8[:]) -> i64
```

`H3EdgeSession` decodes up to 64 KiB / 512-entry field sections into pooled
storage reclaimed on poll, reset, or close. `h3_edge_poll_event_spill` populates
`http::OverflowArena`, `h3_edge_poll_event_view` yields zero-copy
`http::HeaderView` slices backed by slot staging buffers, and
`h3_edge_encode_response_headers_spill` encodes up to 64 KiB response headers.
The `*_into` encoders write into caller-owned `u8[:]` buffers and return bytes
written. `h3_edge_encode_data_frame_header` emits only the DATA frame prefix for
scatter-gather body sends, and `h3_edge_drain_qpack_decoder_into` drains queued
QPACK decoder instructions into a fixed slice without dropping bytes when the
slice is too small.

### Internal cross-file contracts

`scripts/check_module_isolation.py` treats this table and the blocks above as
the visibility boundary for cross-file calls inside `http3/`.

| Function | File | Description |
| :--- | :--- | :--- |
| `encode_h3_preambles_with_settings` | `connection.goose` | Encodes control, QPACK encoder, and decoder stream preambles |
| `find_stream_idx` | `connection.goose` | Finds an active `StreamEntry` slot by QUIC `stream_id` |
| `handle_peer_control_frame` | `connection.goose` | Processes one frame from the peer HTTP/3 control stream |
| `validate_h3_headers` | `connection.goose` | Validates decoded HTTP/3 pseudo and regular headers |
| `check_bidi_stream_fin_complete` | `connection_internal.goose` | Checks bidirectional stream framing completion on FIN |
| `handle_peer_extended_control_frame` | `connection_internal.goose` | Processes `ORIGIN`, `PRIORITY_UPDATE`, and extension frames |
| `handle_uni_stream_data` | `connection_internal.goose` | Advances control, push, and QPACK unidirectional streams |
| `has_promised_push_id` | `connection_internal.goose` | Checks whether `push_id` has been promised on the connection |
| `is_qpack_dec_instr_incomplete` | `connection_internal.goose` | Detects truncated QPACK decoder-stream instructions |
| `is_qpack_enc_instr_incomplete` | `connection_internal.goose` | Detects truncated QPACK encoder-stream instructions |
| `pop_ready_blocked_qpack_stream` | `connection_internal.goose` | Pops one blocked stream whose RIC is now satisfied |
| `decode_wt_bidi_stream_header` | `framing.goose` | Decodes WebTransport bidi stream header (`0x41` + session ID) |
| `encode_wt_bidi_stream_header` | `framing.goose` | Encodes WebTransport bidi stream header (`0x41` + session ID) |
| `encode_wt_uni_stream_header` | `framing.goose` | Encodes WebTransport uni stream preamble (`0x54` + session ID) |
| `append_h3_frame_parts` | `internal.goose` | Appends HTTP/3 frame header and payload bytes atomically |
| `apply_parsed_h3_setting` | `internal.goose` | Applies one validated HTTP/3 setting ID/value pair |
| `encode_qpack_dyn_index_line` | `internal.goose` | Encodes a QPACK dynamic-indexed field line |
| `has_blocked_stream_before` | `internal.goose` | Checks earlier blocked entries for the same `stream_id` |
| `has_ctl_chars` | `internal.goose` | Rejects prohibited control characters in field values |
| `is_forbidden_connection_header` | `internal.goose` | Rejects forbidden connection-specific HTTP/3 headers |
| `is_qpack_token_char` | `internal.goose` | Matches RFC 9110 `tchar` bytes for QPACK names |
| `is_valid_ascii_origin` | `internal.goose` | Validates ASCII origin strings in `ORIGIN` frames |
| `is_valid_authority_or_host` | `internal.goose` | Validates `:authority` and `host` header syntax |
| `is_valid_h3_path_bytes` | `internal.goose` | Validates `:path` byte constraints for HTTP/3 |
| `is_valid_http_method_token` | `internal.goose` | Validates `:method` token characters |
| `is_valid_uri_scheme` | `internal.goose` | Validates `:scheme` RFC 3986 syntax |
| `parse_h3_priority_field_value` | `internal.goose` | Parses RFC 9218 `Priority` Structured Field value |
| `qpack_alloc_blocked_buf` | `internal.goose` | Allocates a pooled buffer slot for a blocked field section |
| `qpack_blocked_entry_data` | `internal.goose` | Returns the borrowed bytes slice for a blocked entry |
| `qpack_entry_cost` | `internal.goose` | Computes RFC 9204 entry size (`name_len + val_len + 32`) |
| `qpack_free_blocked_buf` | `internal.goose` | Returns a blocked-stream buffer slot to the pool |
| `record_dynamic_abs_used` | `internal.goose` | Tracks highest dynamic table absolute index referenced |
| `record_setting_identifier` | `internal.goose` | Records seen `SETTINGS` IDs and rejects duplicates |
| `decode_or_track_blocked_qpack_to_map_with_scratch` | `qpack.goose` | Decodes a field section with caller value scratch or tracks blocked stream RIC |
| `decode_qpack_section_ric` | `qpack.goose` | Decodes Required Insert Count prefix from a field section |
| `encode_qpack_insert_count_inc` | `qpack.goose` | Encodes QPACK Insert Count Increment instruction |
| `encode_qpack_section_ack` | `qpack.goose` | Encodes QPACK Section Acknowledgment instruction |
| `encode_qpack_set_capacity` | `qpack.goose` | Encodes Set Dynamic Table Capacity and updates table limit |
| `encode_qpack_stream_cancel` | `qpack.goose` | Encodes QPACK Stream Cancellation instruction |
| `prepend_qpack_section_prefix` | `qpack.goose` | Prepends `RIC`, `S`, and `DeltaBase` and tracks unacked refs |
| `qpack_is_stream_blocked` | `qpack.goose` | Checks whether `stream_id` has a queued blocked section |
| `qpack_release_all_blocked` | `qpack.goose` | Frees all pooled blocked-stream buffers on a `QpackTable` |
| `qpack_unblock_stream` | `qpack.goose` | Removes and frees all blocked entries for `stream_id` |
| `qpack_unpin_entry` | `qpack.goose` | Decrements pin count for a referenced dynamic entry |
| `reset_qpack_table_inplace` | `qpack.goose` | Resets `QpackTable` in place without zeroing the 16 KiB dynamic arena |
| `decode_base` | `qpack_codec.goose` | Decodes QPACK `Base` index from sign bit, delta, and RIC |
| `decode_qpack_string` | `qpack_codec.goose` | Decodes raw or Huffman QPACK string literal |
| `decode_ric` | `qpack_codec.goose` | Decodes QPACK Required Insert Count per RFC 9204 §4.5.1 |
| `emit_field_checked` | `qpack_codec.goose` | Emits one decoded field while enforcing section byte budget |
| `encode_base` | `qpack_codec.goose` | Encodes QPACK `Base` relative to RIC as sign and delta |
| `encode_ric` | `qpack_codec.goose` | Encodes QPACK Required Insert Count per RFC 9204 §4.5.1.1 |
| `find_qpack_static_field` | `qpack_codec.goose` | Finds QPACK static table index by name and optional value |
| `find_qpack_static_field_info` | `qpack_codec.goose` | Finds QPACK static index, exact-value match, and name presence via O(1) MPH |
| `get_qpack_static_field` | `qpack_codec.goose` | Returns a QPACK static table entry at index `0..98` |
| `qpack_decode_int` | `qpack_codec.goose` | Decodes RFC 9204 prefix-coded integer |
| `validate_qpack_field_name` | `qpack_codec.goose` | Validates lowercase HTTP/3 field name bytes |
| `validate_qpack_field_val` | `qpack_codec.goose` | Validates HTTP/3 field value bytes |
| `clear_h3_pseudo_headers` | `qpack_internal.goose` | Resets `PseudoHeaders` fields between sections |
| `copy_to_arena` | `qpack_internal.goose` | Copies name and value bytes into the dynamic table arena |
| `decode_qpack_field_line` | `qpack_internal.goose` | Decodes one QPACK field line into a generic sink |
| `decode_qpack_field_line_to_map` | `qpack_internal.goose` | Decodes one QPACK field line into `PseudoHeaders`/`HeaderMap` |
| `find_unacked_stream_idx` | `qpack_internal.goose` | Finds unacknowledged section tracking entry by `stream_id` |
| `prepare_table_for_entry` | `qpack_internal.goose` | Evicts and checks arena room before dynamic insertion |
| `qpack_count_blocked_streams` | `qpack_internal.goose` | Counts distinct streams queued as QPACK-blocked |
| `qpack_evict_until` | `qpack_internal.goose` | Evicts oldest unpinned entries until `target_bytes` fits |
| `qpack_lookup_name_absolute` | `qpack_internal.goose` | Reads only the name slice for an absolute dynamic entry |
| `release_and_remove_unacked` | `qpack_internal.goose` | Unpins dynamic refs and removes unacked tracking for a stream |
| `release_section_refs` | `qpack_internal.goose` | Decrements pin counts for a section's referenced entries |
| `reset_qpack_arena` | `qpack_internal.goose` | Resets overflow arena when spill mode is active |
| `validate_literal_inputs` | `qpack_internal.goose` | Validates name and value before dynamic table insertion |
| `drain_stream_body_slice` | `stream_internal.goose` | Copies and drains buffered request/response body bytes |
| `emit_or_queue_qpack_section_ack` | `stream_internal.goose` | Emits or queues a QPACK Section Acknowledgment |
| `encode_h3_extra_headers` | `stream_internal.goose` | Encodes non-pseudo headers into a QPACK field section |
| `fail_h3_conn` | `stream_internal.goose` | Marks an HTTP/3 `Connection` failed and returns error code |
| `fail_h3_stream_or_conn` | `stream_internal.goose` | Maps message errors to stream or connection error codes |
| `get_stream_body_slice` | `stream_internal.goose` | Returns a borrowed slice of buffered stream body bytes |
| `handle_bidi_headers` | `stream_internal.goose` | Decodes and validates a `HEADERS` frame on a bidi stream |
| `handle_bidi_stream_frames` | `stream_internal.goose` | Parses and dispatches framed data on a bidi stream |
| `handle_server_wt_bidi_stream` | `stream_internal.goose` | Handles server-side WebTransport bidi stream preambles |
| `is_better_h3_tx_candidate` | `stream_internal.goose` | Compares two streams by RFC 9218 send priority |
| `mark_connect_tunnel_response` | `stream_internal.goose` | Transitions a stream into tunnel mode on 2xx `CONNECT` |
| `prepend_partial_wire` | `stream_internal.goose` | Prepends residual partial frame bytes ahead of incoming data |
| `read_h3_varint_hdr_step` | `stream_internal.goose` | Reads an incremental varint frame header across chunks |
| `record_or_verify_promised_push` | `stream_internal.goose` | Records a `PUSH_PROMISE` or checks duplicate equality |
| `release_stream_large_bufs` | `stream_internal.goose` | Returns pooled large body buffers owned by a `StreamEntry` |
| `validate_h3_pseudo_headers` | `stream_internal.goose` | Validates HTTP/3 request/response/CONNECT pseudo-headers |
| `validate_h3_push_promise_fields` | `stream_internal.goose` | Validates required pseudo-headers on `PUSH_PROMISE` |
| `validate_single_h3_header` | `stream_internal.goose` | Validates one regular or pseudo field line against RFC 9114 |
| `maybe_activate_edge_qpack_enc` | `edge_session_response.goose` | Internal helper maybe_activate_edge_qpack_enc |
| `add_ignored_uni_stream` | `edge_session_state.goose` | Internal helper add_ignored_uni_stream |
| `alloc_h3_chunk` | `edge_session_state.goose` | Internal helper alloc_h3_chunk |
| `alloc_h3_hdr_accum` | `edge_session_state.goose` | Internal helper alloc_h3_hdr_accum |
| `alloc_h3_hdr_buf` | `edge_session_state.goose` | Internal helper alloc_h3_hdr_buf |
| `check_h3_tiny_data_budget` | `edge_session_state.goose` | Internal helper check_h3_tiny_data_budget |
| `cleanup_h3_stream_resources` | `edge_session_state.goose` | Internal helper cleanup_h3_stream_resources |
| `decode_uni_stream_type_step` | `edge_session_state.goose` | Decodes a uni stream type varint, buffering partial bytes across QUIC reads. |
| `emit_h3_protocol_error` | `edge_session_state.goose` | Internal helper emit_h3_protocol_error |
| `emit_h3_stream_reset` | `edge_session_state.goose` | Internal helper emit_h3_stream_reset |
| `enqueue_h3_event` | `edge_session_state.goose` | Internal helper enqueue_h3_event |
| `ensure_h3_uni_bufs` | `edge_session_state.goose` | Internal helper ensure_h3_uni_bufs |
| `feed_h3_control_bytes` | `edge_session_state.goose` | Internal helper feed_h3_control_bytes |
| `find_h3_stream` | `edge_session_state.goose` | Internal helper find_h3_stream |
| `find_or_create_h3_stream` | `edge_session_state.goose` | Internal helper find_or_create_h3_stream |
| `find_pending_uni_idx` | `edge_session_state.goose` | Internal helper find_pending_uni_idx |
| `free_h3_chunk` | `edge_session_state.goose` | Internal helper free_h3_chunk |
| `free_h3_chunk_chain` | `edge_session_state.goose` | Internal helper free_h3_chunk_chain |
| `free_h3_event_node` | `edge_session_state.goose` | Internal helper free_h3_event_node |
| `free_h3_hdr_accum` | `edge_session_state.goose` | Internal helper free_h3_hdr_accum |
| `free_h3_hdr_buf` | `edge_session_state.goose` | Internal helper free_h3_hdr_buf |
| `is_ignored_uni_stream` | `edge_session_state.goose` | Internal helper is_ignored_uni_stream |
| `is_reset_bidi_stream` | `edge_session_state.goose` | Internal helper is_reset_bidi_stream |
| `read_varint_frame_hdr_step` | `edge_session_state.goose` | Reads or buffers a variable-length HTTP/3 frame header across QUIC chunks. |
| `record_reset_bidi_stream` | `edge_session_state.goose` | Internal helper record_reset_bidi_stream |
| `release_h3_slot_ev_data` | `edge_session_state.goose` | Internal helper release_h3_slot_ev_data |
| `release_h3_slot_ev_hdr` | `edge_session_state.goose` | Internal helper release_h3_slot_ev_hdr |
| `remove_ignored_uni_stream` | `edge_session_state.goose` | Internal helper remove_ignored_uni_stream |
| `resolve_h3_edge_slot` | `edge_session_state.goose` | Internal helper resolve_h3_edge_slot |
| `unlink_h3_stream_node` | `edge_session_state.goose` | Internal helper unlink_h3_stream_node |
| `update_h3_empty_streak` | `edge_session_state.goose` | Internal helper update_h3_empty_streak |
| `zero_clear` | `edge_session_state.goose` | Internal helper zero_clear |
| `feed_bidi_stream_bytes` | `edge_session_streams.goose` | Internal helper feed_bidi_stream_bytes |
| `replay_unblocked_stream` | `edge_session_streams.goose` | Internal helper replay_unblocked_stream |

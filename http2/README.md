# `http2`

Zero-allocation HTTP/2 protocol engine (RFC 9113), HPACK header compression (RFC
7541), and extensible priority scheduler (RFC 9218).

Public types and codecs live in `namespace http2`; internal static tables and
low-level helpers live in `namespace h2_internal`.

## Public API

### Frame Definition & Binary Framing (`framing.goose`, RFC 9113 §4)

```goose
struct FrameHeader {
    length:     u32,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
}

fn parse_frame_header(buf: const u8[:], max_frame_size: u32 = 16384) -> FrameHeader, u32
fn encode_frame_header(hdr: const FrameHeader&, out: u8[9]&)
fn encode_frame_header_to<B>(hdr: const FrameHeader&, out: B&)
fn encode_data_frame_header(stream_id: u32, payload_len: u32, end_stream: bool, out: u8[9]&) -> bool
fn encode_data_frame_header_into(out: u8[:], stream_id: u32, payload_len: u32, end_stream: bool) -> i64
fn encode_data_frame_iov(stream_id: u32, payload: const u8[:], end_stream: bool, header_buf: u8[9]&, out_iov: core::IoVecArray&) -> bool
fn validate_frame_header_rules(hdr: const FrameHeader&, max_frame_size: u32 = 16384) -> u32
fn extract_padded_frame_payload(hdr: const FrameHeader&, payload: const u8[:]) -> const u8[:], u32
fn extract_headers_frame_payload(hdr: const FrameHeader&, payload: const u8[:], no_rfc7540_priorities: bool = true) -> const u8[:], u32
fn validate_settings_parameter(param_id: u16, val: u32, receiver_is_client: bool = false) -> u32
fn parse_priority_update_payload(payload: const u8[:], default_incremental: bool = false) -> u32, wing::PriorityParam, u32
fn encode_priority_update_payload<B>(prioritized_stream_id: u32, prio: const wing::PriorityParam&, out: B&)
```

`FrameHeader` represents the 9-byte binary HTTP/2 frame prefix.
`parse_frame_header` and `validate_frame_header_rules` mask the reserved stream
ID bit, check `max_frame_size`, and enforce per-frame stream association rules
per RFC 9113 §6, returning `rfc::H2_ERR_NO_ERROR` (`0x00`) or an HTTP/2 error
code. `encode_data_frame_header`, `encode_data_frame_header_into`, and
`encode_data_frame_iov` expose the DATA frame prefix without copying payload
bytes; callers pair the header slice and payload slab for zero-copy sends
through `net::tcp_sendv` or another scatter/gather transport.
`extract_padded_frame_payload` strips optional `rfc::H2_FLAG_PADDED` bytes from
`DATA`, `HEADERS`, or `PUSH_PROMISE` frames, and `extract_headers_frame_payload`
strips legacy RFC 7540 priority fields while rejecting self-dependent stream IDs
(RFC 9113 §5.3.1).

| Category | Constants |
| :--- | :--- |
| Frame Types | `rfc::H2_FRAME_DATA` (`0x00`), `rfc::H2_FRAME_HEADERS` (`0x01`), `rfc::H2_FRAME_PRIORITY` (`0x02`), `rfc::H2_FRAME_RST_STREAM` (`0x03`), `rfc::H2_FRAME_SETTINGS` (`0x04`), `rfc::H2_FRAME_PUSH_PROMISE` (`0x05`), `rfc::H2_FRAME_PING` (`0x06`), `rfc::H2_FRAME_GOAWAY` (`0x07`), `rfc::H2_FRAME_WINDOW_UPDATE` (`0x08`), `rfc::H2_FRAME_CONTINUATION` (`0x09`), `rfc::H2_FRAME_PRIORITY_UPDATE` (`0x10`, RFC 9218) |
| Frame Flags | `rfc::H2_FLAG_END_STREAM` (`0x01`), `rfc::H2_FLAG_ACK` (`0x01`), `rfc::H2_FLAG_END_HEADERS` (`0x04`), `rfc::H2_FLAG_PADDED` (`0x08`), `rfc::H2_FLAG_PRIORITY` (`0x20`) |
| Error Codes | `rfc::H2_ERR_NO_ERROR` (`0x00`), `rfc::H2_ERR_PROTOCOL_ERROR` (`0x01`), `rfc::H2_ERR_INTERNAL_ERROR` (`0x02`), `rfc::H2_ERR_FLOW_CONTROL_ERROR` (`0x03`), `rfc::H2_ERR_SETTINGS_TIMEOUT` (`0x04`), `rfc::H2_ERR_STREAM_CLOSED` (`0x05`), `rfc::H2_ERR_FRAME_SIZE_ERROR` (`0x06`), `rfc::H2_ERR_REFUSED_STREAM` (`0x07`), `rfc::H2_ERR_CANCEL` (`0x08`), `rfc::H2_ERR_COMPRESSION_ERROR` (`0x09`), `rfc::H2_ERR_CONNECT_ERROR` (`0x0A`), `rfc::H2_ERR_ENHANCE_YOUR_CALM` (`0x0B`) |
| Settings | `rfc::H2_SETTING_HEADER_TABLE_SIZE` (`0x01`), `rfc::H2_SETTING_ENABLE_PUSH` (`0x02`), `rfc::H2_SETTING_MAX_CONCURRENT_STREAMS` (`0x03`), `rfc::H2_SETTING_INITIAL_WINDOW_SIZE` (`0x04`), `rfc::H2_SETTING_MAX_FRAME_SIZE` (`0x05`), `rfc::H2_SETTING_MAX_HEADER_LIST_SIZE` (`0x06`), `rfc::H2_SETTING_ENABLE_CONNECT_PROTO` (`0x08`) |

```goose
let hdr, err = http2::parse_frame_header(wire_buf);
if err == 0 {
    var conn = http2::new_h2_connection();
    let status = conn.on_ingress_frame_header(hdr, 1000);
}
```

### HTTP/2 Extension Frames (`frames.goose`, RFC 8336, RFC 7838)

```goose
struct AltSvcFrame

fn parse_origin_frame(payload: const u8[:], stream_id: u32, out_entries: const u8[:][..16]&, flags: u8 = 0) -> u32, u32
fn encode_origin_frame<B>(out: B&, origins: const u8[:][..16]&) -> bool
fn parse_altsvc_frame(payload: const u8[:], stream_id: u32) -> AltSvcFrame, u32
fn encode_altsvc_frame<B>(out: B&, origin: const u8[:], alt_svc_val: const u8[:], stream_id: u32) -> bool
```

Encodes and decodes RFC 8336 `ORIGIN` (`0x0C`) frames on stream 0 (up to 16
entries in `const u8[:][..16]`) and RFC 7838 `ALTSVC` (`0x0A`) frames
(`AltSvcFrame` holding `origin` and `alt_svc_value` slices).

### HPACK Compression & Canonical Dynamic Table (`hpack.goose`, RFC 7541)

```goose
struct DynamicTable
struct HpackHeaderField
struct PseudoHeaders
enum HpackIndexing { Incremental, None, NeverIndexed }

fn new_dynamic_table(max_allowed: u64 = 4096) -> DynamicTable
fn insert_header(dt: DynamicTable&, name: const u8[:], val: const u8[:], never_index: bool = false)
fn update_dynamic_table_max_size(dt: DynamicTable&, new_max: u64) -> bool
fn clear_pseudo_headers(p: PseudoHeaders&, keep_trailer_flag: bool = true)
fn decode_hpack_field_step_to_map(dt: DynamicTable&, src: const u8[:], offset: u64, updates_allowed: bool&, update_count: u32&, out_pseudo: PseudoHeaders&, out_headers: wing::HeaderMap&, max_header_list_size: u32, validate_http2_rules: bool) -> u64, u32
fn decode_hpack_to_map(dt: DynamicTable&, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: wing::HeaderMap&, max_header_list_size: u32 = 8192, validate_http2_rules: bool = true) -> u32
fn decode_hpack_to_map_spill(dt: DynamicTable&, src: const u8[:], out_pseudo: PseudoHeaders&, out_headers: http::HeaderMap&, out_arena: http::OverflowArena&, max_header_list_size: u32 = 65535, validate_http2_rules: bool = true) -> u32
fn encode_hpack_field<B>(dt: DynamicTable&, out: B&, name: const u8[:], val: const u8[:], indexing: HpackIndexing = HpackIndexing.Incremental, use_huffman: bool = true) -> bool
fn select_hpack_indexing(name: const u8[:], val: const u8[:], max_table_size: i64) -> HpackIndexing
```

`DynamicTable` manages HPACK dynamic entries (`HpackHeaderField`) in a circular
ring buffer and 4 KB arena with O(1) generation-stamped hash lookups.
`decode_hpack_to_map` and `decode_hpack_field_step_to_map` decode HPACK blocks
directly into `PseudoHeaders` (`:method`, `:scheme`, `:authority`, `:path`,
`:protocol`, `:status`) and `wing::HeaderMap` while enforcing RFC 9113 §8.2
pseudo-header ordering and `max_header_list_size` limits.
`select_hpack_indexing` chooses `NeverIndexed` or `None` for sensitive,
volatile, or oversized header fields.

### Connection State & Stream Multiplexing (`connection.goose`)

```goose
enum StreamState { Idle, ReservedLocal, ReservedRemote, Open, HalfClosedLocal, HalfClosedRemote, Closed }
struct Stream
struct Connection

fn new_h2_connection(now_ms: u64 = 0, max_header_list: u32 = 8192, behind_proxy: bool = false) -> Connection
fn find_stream_idx(s: const Connection&, stream_id: u32) -> i32, bool
fn find_closed_stream_idx(s: const Connection&, stream_id: u32) -> i32, bool
fn open_stream(s: Connection&, stream_id: u32, end_stream: bool)
fn close_local_stream(s: Connection&, stream_id: u32)
fn reset_stream(s: Connection&, stream_id: u32)
fn on_ingress_frame_header(s: Connection&, hdr: const FrameHeader&, now_ms: u64) -> u32
fn on_data_frame_received(s: Connection&, hdr: const FrameHeader&, payload_len: u32) -> u32
fn apply_peer_initial_window_size_delta(s: Connection&, new_init_win: u32) -> u32
fn apply_window_update(s: Connection&, stream_id: u32, increment: u32) -> u32
fn apply_goaway(s: Connection&, last_stream_id: u32, error_code: u32) -> u32
fn apply_priority_update(s: Connection&, prioritized_stream_id: u32, prio: wing::PriorityParam) -> u32
fn enqueue_stream_send_bytes(s: Connection&, stream_id: u32, bytes: u32) -> bool
fn schedule_next_write(s: Connection&, max_frame_len: u32) -> u32, u32, bool
```

`Connection` coordinates stream lifecycles (`Stream`, `StreamState`), connection
and stream flow-control windows, and rate limiting via `core::TokenBucket`
(defending against CVE-2023-44487 Rapid Reset, `CONTINUATION` floods,
`PING`/`SETTINGS` floods, and empty-frame streaks). `schedule_next_write`
implements an RFC 9218 stream scheduler across urgency buckets `0..7` with
incremental round-robin sharing and anti-starvation yielding.

### Edge Server Session (`server_session.goose`)

```goose
struct H2EdgeEvent { .. }
struct H2EdgeEventView { .. }
struct H2EdgeSession { .. }

fn h2_edge_poll_event(sess: H2EdgeSession&, out_ev: H2EdgeEvent&) -> bool
fn h2_edge_poll_event_spill(sess: H2EdgeSession&, out_ev: H2EdgeEvent&, out_arena: http::OverflowArena&) -> bool
fn h2_edge_poll_event_view(sess: H2EdgeSession&, out_ev: H2EdgeEventView&) -> bool
fn h2_edge_send_headers(sess: H2EdgeSession&, stream_id: u32, status_code: i32, headers: const http::HeaderMap&, end_stream: bool) -> bool
fn h2_edge_send_headers_spill(sess: H2EdgeSession&, stream_id: u32, status_code: i32, headers: const http::HeaderMap&, arena: const http::OverflowArena&, end_stream: bool) -> bool
```

`H2EdgeSession` accepts up to 65535-byte / 512-entry request header blocks using
pooled storage reclaimed on poll, reset, or close. `h2_edge_poll_event` copies
events fitting in `http::HeaderMap` (8 KiB / 128 entries),
`h2_edge_poll_event_spill` populates `out_ev.headers` plus `http::OverflowArena`
for up to 64 KiB sections, and `h2_edge_poll_event_view` yields zero-copy
`http::HeaderView` slices into the session staging buffer valid until the next
poll, feed, or close. `h2_edge_send_headers_spill` serializes up to 64 KiB
response headers across `HEADERS` and `CONTINUATION` frames.

### Internal cross-file contracts

Cross-file helpers shared inside `http2/` (between `connection`, `frames`,
`framing`, `hpack`, `server_session`, and `*_internal.goose`):

| Symbol | File | Namespace | Role |
| :--- | :--- | :--- | :--- |
| `ack_control_frame_flushed` | `http2/connection.goose` | `wing_http2` | Decrements pending queued control frame counter |
| `compute_stream_send_quota` | `http2/connection.goose` | `wing_http2` | Computes effective min(conn, stream) send quota |
| `is_conn_error_on_window_update` | `http2/connection.goose` | `wing_http2` | Flags connection-level `WINDOW_UPDATE` errors |
| `release_active_stream_slot` | `http2/connection.goose` | `wing_http2` | Moves active stream slot to closed history |
| `sync_stream_urgency_node` | `http2/connection.goose` | `wing_http2` | Keeps stream linked in RFC 9218 urgency bucket |
| `try_open_stream` | `http2/connection.goose` | `wing_http2` | Allocates and initializes a new stream slot |
| `calc_altsvc_payload_len` | `http2/frames_internal.goose` | `wing_h2_internal` | Computes validated `ALTSVC` frame payload size |
| `decode_origin_slice` | `http2/frames_internal.goose` | `wing_h2_internal` | Reads length-prefixed `ORIGIN` entry slice |
| `encode_altsvc_payload` | `http2/frames_internal.goose` | `wing_h2_internal` | Writes `ALTSVC` frame payload bytes |
| `encode_origin_entry` | `http2/frames_internal.goose` | `wing_h2_internal` | Writes length-prefixed `ORIGIN` entry bytes |
| `h2_read_be_u16` | `http2/frames_internal.goose` | `wing_h2_internal` | Reads big-endian `u16` from frame slice |
| `h2_read_be_u24` | `http2/frames_internal.goose` | `wing_h2_internal` | Reads big-endian 24-bit frame length |
| `h2_read_be_u32` | `http2/frames_internal.goose` | `wing_h2_internal` | Reads big-endian `u32` from frame slice |
| `is_valid_h2_origin_entry` | `http2/frames_internal.goose` | `wing_h2_internal` | Validates RFC 8336 `ORIGIN` entry syntax |
| `sum_origins_payload_len` | `http2/frames_internal.goose` | `wing_h2_internal` | Sums length-prefixed `ORIGIN` payload bytes |
| `validate_frame_type_length` | `http2/frames_internal.goose` | `wing_h2_internal` | Checks RFC 9113 frame length constraints |
| `decode_hpack_to_map_with_scratch` | `http2/hpack.goose` | `wing_http2` | Decodes HPACK block using caller-provided scratch buffers |
| `decode_literal_field_slices` | `http2/hpack.goose` | `wing_http2` | Decodes HPACK literal name/value slices |
| `encode_hpack_field_logged` | `http2/hpack.goose` | `wing_http2` | Encodes HPACK field while logging undoable dynamic inserts |
| `evict_until` | `http2/hpack.goose` | `wing_http2` | Evicts dynamic table entries down to target |
| `get_indexed_header_slices` | `http2/hpack.goose` | `wing_http2` | Resolves static/dynamic index to `(name, val)` |
| `hpack_undo_begin` | `http2/hpack.goose` | `wing_http2` | Captures O(1) rollback checkpoint for `DynamicTable` |
| `hpack_undo_rollback` | `http2/hpack.goose` | `wing_http2` | Restores `DynamicTable` to a prior `HpackUndoLog` state |
| `is_valid_path` | `http2/hpack.goose` | `wing_http2` | Validates `:path` pseudo-header bytes |
| `reset_dynamic_table_inplace` | `http2/hpack.goose` | `wing_http2` | Resets `DynamicTable` in O(live) without zeroing 115 KiB |
| `validate_and_record_pseudo_header` | `http2/hpack.goose` | `wing_http2` | Validates and stores one pseudo-header field |
| `validate_field_syntax` | `http2/hpack.goose` | `wing_http2` | Validates header field name and value syntax |
| `validate_header_ordering_impl` | `http2/hpack.goose` | `wing_http2` | Enforces pseudo-before-regular header ordering |
| `append_decoded_header_impl` | `http2/hpack_internal.goose` | `wing_h2_internal` | Accounts field size and validates one decoded HPACK field |
| `append_hpack_regular_entry` | `http2/hpack_internal.goose` | `wing_h2_internal` | Appends a validated regular header to stack or spill arena |
| `compact_hpack_arena` | `http2/hpack_internal.goose` | `wing_h2_internal` | Compacts live dynamic table bytes in arena |
| `compute_hpack_hash_slot` | `http2/hpack_internal.goose` | `wing_h2_internal` | Computes 8-bit hash slot for `(name, val)` |
| `compute_hpack_pair_slot` | `http2/hpack_internal.goose` | `wing_h2_internal` | Computes 8-bit hash slot from name digest and value |
| `decode_hpack_field_step_impl` | `http2/hpack_internal.goose` | `wing_h2_internal` | Decodes one HPACK field representation |
| `decode_hpack_field_step_with_scratch` | `http2/hpack_internal.goose` | `wing_h2_internal` | Decodes one HPACK field using caller scratch |
| `evict_oldest_entry` | `http2/hpack_internal.goose` | `wing_h2_internal` | Pops oldest entry from dynamic table ring |
| `find_hpack_dynamic_field` | `http2/hpack_internal.goose` | `wing_h2_internal` | Scans dynamic table for matching `(name, val)` |
| `fold_hpack_hash8` | `http2/hpack_internal.goose` | `wing_h2_internal` | Folds 64-bit HPACK digest into 8-bit bucket index |
| `get_indexed_header_name_slice` | `http2/hpack_internal.goose` | `wing_h2_internal` | Resolves static/dynamic index to name slice |
| `hpack_fast_hash64` | `http2/hpack_internal.goose` | `wing_h2_internal` | Computes 8-byte word-at-a-time 64-bit HPACK hash |
| `hpack_hash_lookup` | `http2/hpack_internal.goose` | `wing_h2_internal` | Probes generation-stamped HPACK hash table |
| `hpack_hash_lookup_slot` | `http2/hpack_internal.goose` | `wing_h2_internal` | Probes precomputed HPACK hash bucket with CT check |
| `hpack_spill_slices` | `http2/hpack_internal.goose` | `wing_h2_internal` | Projects spill entry/raw slices for stack or overflow arena |
| `is_forbidden_authority_byte` | `http2/hpack_internal.goose` | `wing_h2_internal` | Flags invalid bytes in `:authority` values |
| `is_forbidden_h2_trailer` | `http2/hpack_internal.goose` | `wing_h2_internal` | Rejects RFC 9113 forbidden trailer field names |
| `is_forbidden_path_byte` | `http2/hpack_internal.goose` | `wing_h2_internal` | Flags invalid bytes in `:path` values |
| `is_hpack_volatile_header` | `http2/hpack_internal.goose` | `wing_h2_internal` | Flags volatile headers excluded from indexing |
| `is_valid_connect_authority` | `http2/hpack_internal.goose` | `wing_h2_internal` | Validates `host:port` for CONNECT `:authority` |
| `is_valid_h2_token` | `http2/hpack_internal.goose` | `wing_h2_internal` | Checks RFC 9110 token character rules |
| `join_existing_cookie_impl` | `http2/hpack_internal.goose` | `wing_h2_internal` | Concatenates duplicate `cookie` values with `; ` |
| `lookup_dynamic_index` | `http2/hpack_internal.goose` | `wing_h2_internal` | Maps HPACK external index to dynamic entry |
| `next_hpack_generation` | `http2/hpack_internal.goose` | `wing_h2_internal` | Advances hash generation skipping zero |
| `pack_header_into_arena` | `http2/hpack_internal.goose` | `wing_h2_internal` | Copies `(name, val)` into dynamic table arena |
| `reset_hpack_arena` | `http2/hpack_internal.goose` | `wing_h2_internal` | Resets overflow arena when spill mode is active |
| `validate_h2_field_by_origin` | `http2/hpack_internal.goose` | `wing_h2_internal` | Validates pseudo/regular header by origin kind |
| `validate_h2_field_name` | `http2/hpack_internal.goose` | `wing_h2_internal` | Checks lowercase HTTP/2 field name rules |
| `validate_h2_field_value` | `http2/hpack_internal.goose` | `wing_h2_internal` | Checks HTTP/2 field value byte rules |
| `validate_pseudo_path` | `http2/hpack_internal.goose` | `wing_h2_internal` | Validates `:path` form against `:method` |
| `validate_pseudo_status_code` | `http2/hpack_internal.goose` | `wing_h2_internal` | Parses and validates 3-digit `:status` code |
| `validate_regular_header_slices` | `http2/hpack_internal.goose` | `wing_h2_internal` | Validates non-pseudo request/response headers |
| `find_hpack_static_field` | `http2/hpack_tables_internal.goose` | `wing_h2_internal` | Finds exact/name index in RFC 7541 static table |
| `get_hpack_static_field` | `http2/hpack_tables_internal.goose` | `wing_h2_internal` | Returns RFC 7541 static table entry by index |
| `apply_stream_end_remote` | `http2/internal.goose` | `wing_h2_internal` | Transitions stream on inbound `END_STREAM` |
| `apply_urgency_anti_starvation` | `http2/internal.goose` | `wing_h2_internal` | Yields high-urgency streak to lower buckets |
| `check_h2_control_frame_flood` | `http2/internal.goose` | `wing_h2_internal` | Enforces `PING`/`SETTINGS` flood token buckets |
| `handle_h2_headers_frame_header` | `http2/internal.goose` | `wing_h2_internal` | Opens/updates stream state on `HEADERS` frame |
| `handle_h2_push_promise_frame_header` | `http2/internal.goose` | `wing_h2_internal` | Validates inbound `PUSH_PROMISE` frame header |
| `handle_h2_rst_stream_header` | `http2/internal.goose` | `wing_h2_internal` | Enforces Rapid Reset bucket and closes stream |
| `is_closed_stream_id` | `http2/internal.goose` | `wing_h2_internal` | Checks whether `stream_id` is already closed |
| `link_stream_to_urgency_bucket` | `http2/internal.goose` | `wing_h2_internal` | Inserts stream index into urgency bucket list |
| `record_idle_stream_priority` | `http2/internal.goose` | `wing_h2_internal` | Caches RFC 9218 priority for an idle stream |
| `refresh_active_urgency_buckets` | `http2/internal.goose` | `wing_h2_internal` | Recomputes active urgency bitmask from streams |
| `scan_urgency_mask_for_write` | `http2/internal.goose` | `wing_h2_internal` | Picks next writable stream in urgency bitmask |
| `take_idle_stream_priority` | `http2/internal.goose` | `wing_h2_internal` | Pops cached priority when an idle stream opens |
| `unlink_stream_from_urgency_bucket` | `http2/internal.goose` | `wing_h2_internal` | Removes stream index from urgency bucket list |
| `validate_h2_continuation_state` | `http2/internal.goose` | `wing_h2_internal` | Enforces `CONTINUATION` frame sequencing rules |
| `validate_h2_empty_frame_streak` | `http2/internal.goose` | `wing_h2_internal` | Bounds consecutive empty `DATA`/`HEADERS` frames |
| `append_edge_frame` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper append_edge_frame |
| `emit_edge_goaway` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_edge_goaway |
| `emit_edge_goaway_with_id` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_edge_goaway_with_id |
| `emit_edge_ping` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_edge_ping |
| `emit_edge_rst_stream` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_edge_rst_stream |
| `emit_edge_window_update` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_edge_window_update |
| `emit_server_initial_settings` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper emit_server_initial_settings |
| `encode_and_emit_edge_headers` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper encode_and_emit_edge_headers |
| `encode_and_emit_edge_trailers` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper encode_and_emit_edge_trailers |
| `fail_edge_connection` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper fail_edge_connection |
| `ingest_edge_headers_or_continuation` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper ingest_edge_headers_or_continuation |
| `is_forbidden_h2_field` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper is_forbidden_h2_field |
| `normalize_edge_host_slice` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper normalize_edge_host_slice |
| `reject_edge_stream` | `http2/edge_session_frames.goose` | `wing_http2` | Internal helper reject_edge_stream |
| `apply_local_initial_window_size` | `http2/edge_session_ingress.goose` | `wing_http2` | Internal helper apply_local_initial_window_size |
| `consume_edge_preface` | `http2/edge_session_ingress.goose` | `wing_http2` | Incrementally matches and consumes the 24-byte client connection preface (RFC 9113 Section 3.4). |
| `flush_deferred_edge_recv_windows` | `http2/edge_session_ingress.goose` | `wing_http2` | Internal helper flush_deferred_edge_recv_windows |
| `process_buffered_wire_in_frame` | `http2/edge_session_ingress.goose` | `wing_http2` | Reassembles one split frame inside the lazy `wire_in` slab and dispatches it when complete. |
| `process_direct_chunk_frame` | `http2/edge_session_ingress.goose` | `wing_http2` | Processes a complete frame directly from `chunk[pos..]` or stages a partial frame into `wire_in`. |
| `emit_edge_header_fragments` | `http2/edge_session_outbound.goose` | `wing_http2` | Internal helper emit_edge_header_fragments |
| `encode_edge_response_hpack_logged` | `http2/edge_session_outbound.goose` | `wing_http2` | Fast-path response HPACK encoder using 352 B `HpackUndoLog` instead of 230 KiB `DynamicTable` copies. |
| `encode_edge_response_hpack_slices` | `http2/edge_session_outbound.goose` | `wing_http2` | Encodes HTTP/2 response `:status` (or trailers when `is_trailer`) and headers into `out`. |
| `alloc_edge_hdr_buf` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper alloc_edge_hdr_buf |
| `alloc_edge_tx_chunk` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper alloc_edge_tx_chunk |
| `clear_all_tx_queues` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper clear_all_tx_queues |
| `clear_slot_ev_hdr` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper clear_slot_ev_hdr |
| `clear_slot_event_queue` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper clear_slot_event_queue |
| `clear_stream_tx_queue` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper clear_stream_tx_queue |
| `edge_wire_in_len` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper edge_wire_in_len |
| `edge_wire_out_len` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper edge_wire_out_len |
| `enqueue_edge_event` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper enqueue_edge_event |
| `enqueue_edge_request_data` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper enqueue_edge_request_data |
| `ensure_edge_hdr_accum` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper ensure_edge_hdr_accum |
| `ensure_edge_wire_in` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper ensure_edge_wire_in |
| `ensure_edge_wire_out` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper ensure_edge_wire_out |
| `free_edge_event_node` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper free_edge_event_node |
| `free_edge_hdr_buf` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper free_edge_hdr_buf |
| `free_edge_tx_chunk` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper free_edge_tx_chunk |
| `h2_edge_trim_pools_keep` | `http2/edge_session_state.goose` | `wing_http2` | Reclaims HTTP/2 edge arena backing storage for empty non-event-view pools down to `min_keep` |
| `lookup_live_edge_slot_idx` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper lookup_live_edge_slot_idx |
| `release_edge_hdr_accum` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper release_edge_hdr_accum |
| `release_edge_wire_in` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper release_edge_wire_in |
| `release_edge_wire_out` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper release_edge_wire_out |
| `release_staged_edge_data_chunk` | `http2/edge_session_state.goose` | `wing_http2` | Internal helper release_staged_edge_data_chunk |
| `current_edge_ms` | `http2/server_session.goose` | `wing_http2` | Internal helper current_edge_ms |

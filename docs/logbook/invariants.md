# Wing logbook: invariants

Generated from `// Invariant(...):` tags by `scripts/gen_encyclopedia_docs.py`.
Do not edit manually.

## Determinism

- [spar/tunnel.goose:73](../../spar/tunnel.goose#L73) (`Tunnel`):
  all randomness derives from `rng` (WyRand) and all timing derives from
  `now_ns`; zero globals or OS clocks are touched.

## GCRA Burst

- [core/time/gcra.goose:29](../../core/time/gcra.goose#L29) (`GcraRule`):
  max_cells = max_burst + 1, so set max_burst = N - 1 to allow exactly N
  instantaneous events (e.g. rate = 100, burst = 99 permits 100, then paces 1
  per 10 ms).
- [spar/airbrake.goose:45](../../spar/airbrake.goose#L45) (`SPAR_AIRBRAKE_POLICY`):
  literals precompute `new_gcra_rule(rate, burst)` so `SPAR_AIRBRAKE_POLICY`
  stays pure compile-time const without calling extern `mulhi_u64` during init.

## HPACK Dynamic Table

- [spar/hpack.goose:61](../../spar/hpack.goose#L61) (`HpackDynTable`):
  count <= 128, head < 128, write_pos <= 4096, used_bytes <= current_max <=
  max_allowed <= 4096; count == 0 implies head, write_pos, and used_bytes are
  all 0. size_upd_pend implies min_pending <= max_allowed <= 4096.

## Lifetime

- [spar/effect.goose:92](../../spar/effect.goose#L92) (`Input`):
  `Bytes.data`, `SendData.data`, and `SendHead.view` must remain valid for the
  duration of a single `step()` call. `out: u8[:]` is caller-owned scratch
  written only up to `Effect.Send.data.len`.
- [spar/effect.goose:105](../../spar/effect.goose#L105) (`HttpEvent`):
  Slices inside `HttpEvent` (`head`, `chunk`, `trailers`) borrow `input.data` or
  codec-internal `quill.entries`/`scratch` and expire on the next `step()` call
  on that codec; consume or transcode immediately.
- [spar/h1.goose:68](../../spar/h1.goose#L68) (`H1Conn`):
  Delivered QuillView slices borrow caller input.data and s.quill.entries; both
  expire on the next h1_step() call on the same H1Conn.
- [spar/h2.goose:131](../../spar/h2.goose#L131) (`H2Conn`):
  `H2Conn` owns fixed-size stream slots, HPACK tables, `hdr_accum`, `quill`, and
  `scratch`. Delivered `QuillView` slices expire on the next `h2_step()` call on
  this connection.
- [spar/proxy.goose:68](../../spar/proxy.goose#L68) (`ProxyBridge`):
  `ProxyBridge` owns `h2` (Server), `h1` (Client), and the FIFO stream-ID queue.
  Delivered `QuillView` slices never escape the step call.
- [spar/quill.goose:146](../../spar/quill.goose#L146) (`QuillView`):
  wire, scratch, and entries slices borrow caller/codec storage and remain valid
  only until the next step() call or quill_reset() on that codec.

## No Window Edge

- [core/time/airbrake.goose:44](../../core/time/airbrake.goose#L44) (`Airbrake`):
  All flood checks use continuous GCRA TATs rather than tumbling counters,
  preventing 2x burst spikes across second boundaries.

## RFC 7541 Section 4.4

- [spar/hpack.goose:216](../../spar/hpack.goose#L216):
  An entry larger than current_max empties the table instead of failing, keeping
  encoder and decoder indices aligned.

## RFC 7541 Section 4.4 / 6.2.1

- [spar/hpack.goose:945](../../spar/hpack.goose#L945):
  Insert right after emitting 01xxxxxx so later fields in the same block resolve
  shifted or evicted dynamic table indices identically.

## RFC 9113 Section 6.9.1

- [spar/h2.goose:657](../../spar/h2.goose#L657):
  Flow control counts full DATA payload incl. padding.

## async-conn-close-gate

- [server/reactor_async_internal.goose:88](../../server/reactor_async_internal.goose#L88) (`AsyncHttpConn`):
  close_after_tx defers teardown while tx_len > 0, pending_h1_sync is true, or
  parked_count > 0. req_seq distinguishes recycled connection slots when
  matching delayed WakeToken deliveries.
- [server/reactor_async_internal.goose:613](../../server/reactor_async_internal.goose#L613) (`mark_async_conn_close_after_tx`):
  Sets close_after_tx and calls close_async_http_conn immediately only when
  tx_len == 0 && !pending_h1_sync && parked_count == 0, letting queued replies
  and parked handlers finish cleanly.
- [server/reactor_async_internal.goose:1400](../../server/reactor_async_internal.goose#L1400) (`handle_http_eof_event`):
  Sets close_after_tx on EOF while pending_h1_sync || tx_len > 0 || parked_count
  > 0, closing immediately only when no response bytes or parked async work
  remain.

## async-conn-teardown

- [server/reactor_async_internal.goose:253](../../server/reactor_async_internal.goose#L253) (`close_async_http_conn`):
  Clears link_to_conn[lslot] only if it still points to conn_idx, frees RX/TX
  pooled slices, resets the conn slot, reclaims matching parked slots, releases
  H2/WS sessions, pushes conn_idx to free_conns, and calls core::host_close last
  so no reverse-map entry or session slot leaks.

## blake3-cv-stack

- [core/crypto/blake3.goose:58](../../core/crypto/blake3.goose#L58) (`Blake3Hasher`):
  `cv_stack` holds 54 chaining values (432 `u32` words) to cover trees up to
  2^54 chunks (2^64 bytes); removing the `BLAKE3_MAX_DEPTH` bound risks
  overflow.

## blake3-lazy-merge

- [core/crypto/blake3.goose:365](../../core/crypto/blake3.goose#L365):
  Merge only while trailing zero bits exist in `total_chunks` so unmerged
  subtrees remain on `cv_stack` and only `blake3_finalize_xof` sets
  `BLAKE3_ROOT`.

## blake3-xof-counter

- [core/crypto/blake3.goose:167](../../core/crypto/blake3.goose#L167):
  Each 64-byte root output block passes its block index `blk` with `BLAKE3_ROOT`
  set; reusing counter 0 would repeat the first 64 bytes across XOF output.

## brotli-stream-cap

- [core/compress/stream.goose:47](../../core/compress/stream.goose#L47) (`ZSTREAM_MAX_IN_BUF_BYTES`):
  Caps buffered Brotli source bytes so level-0 output fits the 16 MiB reader
  cap; removing this lets writes succeed and fail only on `FlushMode.Finish`.

## closing-cancel-ops

- [net/io_host_internal.goose:603](../../net/io_host_internal.goose#L603) (`cancel_closing_uring_ops`):
  Cancels SEND (when tx_inflight || tx_notif_pending), ACCEPT, CONNECT, and
  POLL_W (guarded by poll_w_canceling); RECV is canceled via
  sync_uring_slot_interest(..., 0) so quarantined Closing slots drain and
  finalize.

## deflate-fast-table

- [core/compress/deflate.goose:479](../../core/compress/deflate.goose#L479) (`HuffmanTable`):
  `fast` holds 512 entries indexed by 9 LSB-first bits; bit 31
  (`FAST_ENTRY_SLOW`) forces codes >9 bits or unassigned entries onto
  `decode_canonical_slow`.

## deflate-rollback

- [core/compress/deflate.goose:1408](../../core/compress/deflate.goose#L1408):
  Save block boundary only when byte-aligned so truncated input rolls back just
  the partial block while hard errors revert to `out_start_pos`.

## expect-100-dedup

- [server/reactor_async_internal.goose:1012](../../server/reactor_async_internal.goose#L1012) (`maybe_send_async_prebody_100`):
  Sends HTTP/1.1 100 Continue at most once per request via sent_100_continue,
  skips emission if the full request is already buffered, and returns 417
  Expectation Failed when inspect_h1_expect_100_prebody rejects headers.

## grpc-deadline-pre-dispatch

- [grpc/server_dispatch_internal.goose:1968](../../grpc/server_dispatch_internal.goose#L1968) (`step_ready_mux_streams_fn`):
  Checks slot.ctx.is_deadline_exceeded(now_ns) before invoking any bidi,
  built-in, or unary handler (mirrored in step_ready_mux_streams_stage).

## grpc-h2-pseudo-rules

- [grpc/server_dispatch_internal.goose:1391](../../grpc/server_dispatch_internal.goose#L1391) (`finish_mux_header_block`):
  Trailing blocks forbid :method and :path. Initial blocks require :method,
  :scheme (http or https), and :path, and forbid :status and :protocol; any
  violation sends GOAWAY(PROTOCOL_ERROR).

## grpc-lpm-truncation

- [grpc/server_dispatch_internal.goose:1762](../../grpc/server_dispatch_internal.goose#L1762) (`finalize_mux_bidi_turn`):
  When END_STREAM arrives with no complete LPM message and unread bytes remain
  (mux_slot_rx_len > 0), ends the stream with InvalidArgument instead of
  dropping the trailing fragment.

## gzip-trailer

- [core/compress/stream.goose:580](../../core/compress/stream.goose#L580):
  Compares ISIZE against bytes emitted since `member_start_out` mod 2^32 so
  concatenated multi-member Gzip streams do not fail on prior member output.

## h1-deadline-split

- [server/reactor_async_internal.goose:815](../../server/reactor_async_internal.goose#L815) (`acquire_ready_async_h1_slot`):
  Leaves header framing under header_deadline_ns until CRLFCRLF arrives (sending
  431 on oversize headers), then switches to body_deadline_ns once headers
  complete while request body bytes are still missing.

## h1-hol-rx-pause

- [server/reactor_async_internal.goose:951](../../server/reactor_async_internal.goose#L951) (`step_async_h1_request`):
  Sets pending_h1_sync and pauses socket RX via host_set_rx_paused when an H1
  request parks, preserving head-of-line order until run_h1_wake_egress clears
  pending_h1_sync and resumes RX.

## h2-conn-wu-refund

- [grpc/server_dispatch_internal.goose:1495](../../grpc/server_dispatch_internal.goose#L1495) (`fail_mux_data_overflow`):
  Adds hdr.length to mux.pending_conn_wu and flushes before failing an
  overflowed stream. Emits RST_STREAM(CANCEL) if END_STREAM has not arrived and
  the slot closed immediately, keeping the connection receive window accurate.
- [grpc/server_dispatch_internal.goose:1518](../../grpc/server_dispatch_internal.goose#L1518) (`handle_mux_data_frame`):
  Refunds hdr.length to mux.pending_conn_wu and flushes on every non-fatal
  dropped DATA path (H2_ERR_STREAM_CLOSED, missing slot, stream overflow) and on
  normal ingest. Stream-level pending_wu is skipped once END_STREAM is set (RFC
  9113 Section 6.9).

## h2-data-tx-rollback

- [client/session/h1_h2_internal.goose:1506](../../client/session/h1_h2_internal.goose#L1506) (`process_h2_data_frame_tx`):
  Snapshots resp.body.len, state.pending_conn_wu, state.pending_stream_wu,
  out_ctrl.len, and g_h2_mux_pending_conn_wu[hidx] so Error or BodyTooLarge
  restores body and flow-control state unchanged.

## h2-flow-control

- [client/session/h1_h2_internal.goose:1344](../../client/session/h1_h2_internal.goose#L1344) (`credit_h2_data_window`):
  Batches connection and stream WINDOW_UPDATE credits up to half the window
  (capped at H2_WU_BATCH_THRESHOLD_MAX, 512 KiB) and flushes early before
  exceeding the 31-bit H2_MAX_WINDOW_SIZE ceiling (RFC 9113 Section 6.9).

## h2-goaway-retry

- [client/session/h1_h2_internal.goose:2191](../../client/session/h1_h2_internal.goose#L2191) (`mux_apply_goaway_frame`):
  Latches goaway_last_id = min(goaway_last_id, last_sid), marks
  conn.no_new_exchanges = true, and transitions Pending or stream_id >
  goaway_last_id live slots to Retryable so they replay on a new connection.

## h2-hpack-sync-discard

- [client/session/h1_h2_internal.goose:2291](../../client/session/h1_h2_internal.goose#L2291) (`mux_finish_header_block`):
  Decodes HEADERS blocks targeting unknown or non-live slots into temporary maps
  through hpack_dec so the connection-level HPACK dynamic table stays in sync.

## h2-mux-conn-wu-first

- [client/session/h1_h2_internal.goose:2408](../../client/session/h1_h2_internal.goose#L2408) (`mux_handle_data_frame`):
  Credits g_h2_mux_pending_conn_wu via credit_h2_slot_conn_window before
  checking whether the target stream slot exists or is live, preventing closed
  or unknown streams from stalling the connection receive window.

## h2-mux-queue-cap

- [client/session/h1_h2_internal.goose:125](../../client/session/h1_h2_internal.goose#L125) (`mux_compact_frame_storage`):
  Queued cross-stream frames live in g_h2_mux_frame_bytes under
  MAX_H2_MUX_QUEUE_BYTES (32 MiB global) and MAX_H2_MUX_SLOT_QUEUE_BYTES (5 MiB
  per slot). Compaction rebuilds dense slices and clears both vectors once
  active_cnt reaches 0.

## h2-preface-latch

- [server/reactor_async_internal.goose:1113](../../server/reactor_async_internal.goose#L1113) (`detect_h2_preface_pending`):
  Arms header_deadline_ns during a partial 24-byte H2 client preface, promotes
  is_h2 and clears H1 deadlines on an exact match, and latches h2_init once
  CRLFCRLF confirms HTTP/1.1 traffic.

## h2-preface-strip

- [grpc/server_dispatch_internal.goose:2111](../../grpc/server_dispatch_internal.goose#L2111) (`serve_h2_mux_transport_fn`):
  Strips the 24-byte client connection preface from initial_buf before queuing
  frames and skips the 50 ms recv_slice wait whenever
  mux_has_pending_bidi_messages is true (mirrored in
  serve_h2_mux_transport_stage).

## h2-residual-demux

- [client/session/h1_h2_internal.goose:1713](../../client/session/h1_h2_internal.goose#L1713) (`recv_h2_response_loop_with_state`):
  When trailing rx_accum exceeds conn.rx_buf.cap after a stream finishes, parses
  complete frames with local_max_frame_size and demuxes them into
  g_h2_mux_frames before storing any partial tail in conn.rx_buf.

## h2-response-head

- [client/session/h1_h2_internal.goose:1181](../../client/session/h1_h2_internal.goose#L1181) (`apply_initial_h2_response_headers`):
  Rejects 101 Switching Protocols, rejects 1xx with END_STREAM, and checks
  Content-Length against state.max_body_bytes before setting got_hdrs = true.

## h2-stream-id-sentinel

- [client/session/h1_h2_internal.goose:1904](../../client/session/h1_h2_internal.goose#L1904) (`dispatch_pooled_h2_hop`):
  Advances next_h2_stream_id by 2; past H2_MAX_STREAM_ID (0x7FFFFFFF), writes
  sentinel 0x80000001 and sets no_new_exchanges = true so stream IDs are never
  reused (same sentinel in mux_open_pending_streams).

## h2-trailers-and-retire

- [client/session/h1_h2_internal.goose:1221](../../client/session/h1_h2_internal.goose#L1221) (`finish_h2_response_header_block`):
  Trailing HEADERS require END_STREAM and forbid :status. When completion is
  inferred without END_STREAM (HEAD, empty-body status, or extended CONNECT
  2xx), state.retire_conn = true prevents pooling the socket with unread stream
  state.

## half-close-preservation

- [net/io_host_loop_internal.goose:442](../../net/io_host_loop_internal.goose#L442) (`handle_readiness_slot_event`):
  Preserves slots on POLL_HANGUP while POLL_WRITE is active or unread bytes
  remain (!rx_paused && !eof_received); closes only on POLL_ERROR when
  paused/EOF or POLL_HANGUP without POLL_WRITE after EOF.

## host-quarantine-flags

- [net/io_host_internal.goose:595](../../net/io_host_internal.goose#L595) (`host_slot_has_inflight_ops`):
  Aggregates all 7 kernel-visible inflight flags (rx_inflight, rx_armed,
  tx_inflight, tx_notif_pending, accept_armed, connect_armed, poll_w_armed). A
  Closing slot stays quarantined until every flag is false.

## hpack-connect-pseudo

- [http2/hpack.goose:538](../../http2/hpack.goose#L538) (`validate_header_ordering_impl`):
  Rejects :path and :scheme on standard CONNECT requests (!has_protocol),
  allowing them only on RFC 8441 extended CONNECT when :protocol is present.

## hpack-index-bounds

- [http2/hpack.goose:174](../../http2/hpack.goose#L174) (`get_indexed_header_slices`):
  Rejects index 0 (RFC 7541 Section 6.1), routes 1..61 to the static table, and
  bounds-checks n_off <= n_end <= arena.len and v_off <= v_end <= arena.len
  before slicing dynamic entries.

## hpack-literal-rollback

- [http2/hpack.goose:614](../../http2/hpack.goose#L614) (`decode_literal_field_slices`):
  Restores name_buf and val_buf to name_mark/val_mark on error and caps
  val_buf.len <= 65536. Static-name indices 1..61 return a static-table slice
  directly without copying into name_buf.

## hpack-mandatory-pseudo

- [http2/hpack.goose:696](../../http2/hpack.goose#L696) (`validate_mandatory_pseudo_headers`):
  Enforces disjoint request/response pseudos, requires host:port :authority with
  no :scheme/:path for standard CONNECT, requires :scheme/:path/ :authority for
  extended CONNECT, and restricts :path == "*" to OPTIONS.

## hpack-pool-lifetime

- [http2/hpack.goose:1041](../../http2/hpack.goose#L1041) (`MAX_POOLED_HPACK_SLOTS`):
  g_hpack_slots is grow-only up to MAX_POOLED_HPACK_SLOTS (4096) so
  DynamicTable& references returned by hpack_enc_slot and hpack_dec_slot remain
  valid across pushes. client/session/h1_h2_internal.goose caps its sidecar
  tables at 64 slots.

## hpack-ring-fifo

- [http2/hpack.goose:71](../../http2/hpack.goose#L71) (`DynamicTable`):
  entries is a 2048-slot ring indexed by (head + k) & 2047. In
  http2/hpack_internal.goose, hpack_arena_shift_left requires dst_off < src_off,
  which holds because compact_hpack_arena iterates strictly from oldest (head)
  to newest.

## hpack-size-handshake

- [client/session/h1_h2_internal.goose:785](../../client/session/h1_h2_internal.goose#L785) (`emit_pending_hpack_table_updates`):
  When SETTINGS_HEADER_TABLE_SIZE shrinks below current_max_size, the next
  HEADERS block emits pending_min_table_size first (if lower) and then
  current_max_size before clearing pending_size_update_req (RFC 7541 Section
  4.2).

## hpack-size-update-gate

- [http2/hpack.goose:735](../../http2/hpack.goose#L735) (`decode_hpack_to_map_loop`):
  decode_hpack_table_size_update permits at most 16 size updates at block start.
  Non-compression/non-calm errors latch in first_err so dt updates keep
  decoding, and pending shrunk table acks are checked before returning.

## idle-skip-parked

- [server/reactor_async_internal.goose:1220](../../server/reactor_async_internal.goose#L1220) (`is_async_conn_idle_expired`):
  Skips idle eviction while pending_h1_sync is true or parked_count > 0 so
  timeout sweeps do not close connections awaiting async wakes.

## lz77-block-cap

- [core/compress/deflate.goose:2936](../../core/compress/deflate.goose#L2936) (`DEFLATE_MAX_LZ77_BLOCK_BYTES`):
  Bounds single-block LZ77/Huffman emission to 16 MiB so `i32` frequencies
  (`lit_count`/`dist_count` < 2^31) never wrap and token scratch stays bounded.

## molt-non-zero-gen-u16

- [core/io/molt.goose:75](../../core/io/molt.goose#L75) (`molt_next_gen_u16`):
  Wraps 65535 -> 1 so 0 never identifies a live slot or late kernel completion
  across SoA link tables and parked wake tokens.

## nest-arena-local

- [core/io/nest.goose:66](../../core/io/nest.goose#L66) (`NestArena`):
  Caller-owned local container only; never place a `root struct` in globals
  because `thread_fn` forbids copying root structs across threads.

## non-zero-link-gen

- [net/io_host_internal.goose:673](../../net/io_host_internal.goose#L673) (`finalize_host_slot`):
  Bumps gen via next_link_gen (wrapping 65535 -> 1, never 0) before pushing slot
  onto free_link_head so prior IoLink handles and late CQEs fail generation
  checks.

## parked-conn-identity

- [server/reactor_async_internal.goose:210](../../server/reactor_async_internal.goose#L210) (`parked_matches_conn`):
  Requires in_use, conn_idx, link.raw, and conn_seq to match so link/stream
  reclamation cannot release a newer connection's slots.

## parked-slot-release

- [server/reactor_async_internal.goose:371](../../server/reactor_async_internal.goose#L371) (`release_parked_http_slot`):
  Decrements conn.parked_count only when the owning connection still matches
  (link.raw, req_seq), then advances parked.gen via next_non_zero_gen_u16 before
  returning slot to free_parked so stale tokens fail.

## quic-client-dcid-vn

- [quic/endpoint.goose:1904](../../quic/endpoint.goose#L1904) (`handle_ep_post_packet_transition`):
  On clients, Retry latches vn_processed = true and resets Initial TX state,
  while client_dcid_locked locks the server SCID from the first valid Initial
  packet only (RFC 9000 Section 7.2).

## quic-close-latch

- [quic/endpoint.goose:785](../../quic/endpoint.goose#L785) (`close_ep_conn_with_error`):
  close_initiated and close_event_emitted are one-way latches so repeated errors
  do not overwrite close_reason or emit duplicate ConnectionClosed events.
  Entering from Draining or Closed suppresses pending_close_tx.

## quic-hs-done-latch

- [quic/endpoint.goose:1037](../../quic/endpoint.goose#L1037) (`on_ep_tls_handshake_established`):
  Servers set handshake_confirmed immediately and latch
  handshake_done_sent_or_queued so HANDSHAKE_DONE queues once. Clients keep
  handshake_confirmed false until HANDSHAKE_DONE arrives.

## quic-hs-key-discard

- [quic/endpoint.goose:1144](../../quic/endpoint.goose#L1144) (`discard_ep_handshake_keys_if_confirmed`):
  One-way latch (hs_keys_discarded) requires handshake_confirmed &&
  !needs_ack_hs && tx_hs_crypto_sent >= tx_hs_crypto.len so Handshake keys drop
  only after pending ACKs and CRYPTO bytes flush (RFC 9001 §4.9.2).

## quic-key-discard-latch

- [quic/endpoint.goose:1127](../../quic/endpoint.goose#L1127) (`discard_ep_initial_keys`):
  One-way latch (init_keys_discarded) wipes Initial keys and tx_init_crypto,
  latches vn_processed = true, clears needs_ack_initial, and retires Initial
  chunks. Clients trigger on first Handshake TX; servers on first Handshake RX
  (RFC 9001 §4.9.1).

## quic-ttl-and-alert-bounds

- [quic/endpoint.goose:66](../../quic/endpoint.goose#L66) (`QUIC_EP_CID_LEN`):
  Bounds decoded peer TLS alerts to 0x0100..0x01FF (QUIC_EP_CRYPTO_ERROR_MAX),
  Retry token age to 10 s, NEW_TOKEN age to 24 h, and minimum Closing
  CONNECTION_CLOSE retry spacing to 5 ms.

## quic-tx-rollback

- [quic/endpoint.goose:3793](../../quic/endpoint.goose#L3793) (`try_emit_ep_app_packet`):
  Snapshots 24 connection, probe, DPLPMTUD, and multipath flags plus
  chunk/flow/stream tables before assembling a 1-RTT packet, restoring all of
  them via defer if !committed when encoding or sealing fails.

## quic-vn-oneshot

- [quic/endpoint.goose:2473](../../quic/endpoint.goose#L2473) (`handle_ep_client_vn`):
  Accepts Version Negotiation only when role == Client, !vn_processed,
  packets_rx == 0, and hdr.scid matches conn.dcid; then latches vn_processed =
  true and resets Initial TX state (RFC 9000 Section 6.2).

## rfc-9000-stream-demux

- [server/reactor_accel_internal.goose:1721](../../server/reactor_accel_internal.goose#L1721) (`h3_dispatch_quic_event`):
  Demuxes StreamReadable events by stream ID low bits (& 0x03): 2 routes
  client-initiated unidirectional streams to h3_edge_feed_uni_stream, 0 routes
  client-initiated bidirectional streams to h3_edge_feed_bidi_stream (RFC 9000
  Section 2.1).

## rfc-9204-qpack-order

- [server/reactor_accel_internal.goose:1437](../../server/reactor_accel_internal.goose#L1437) (`h3_drain_one_qpack_stream`):
  Peeks QPACK instructions via h3_peek_qpack_kind and consumes only bytes
  written to QUIC or queued into state.tx_streams, keeping strict in-order
  delivery on encoder/decoder unidirectional streams (RFC 9204).
- [server/reactor_accel_internal.goose:2009](../../server/reactor_accel_internal.goose#L2009) (`h3_small_drain_one_qpack_stream`):
  Mirrors peek-then-consume ordering on H3EdgeSmallState, draining queued QPACK
  bytes ahead of new direct writes.

## rfc1951-stored

- [core/compress/deflate.goose:1193](../../core/compress/deflate.goose#L1193):
  Stored block header requires `NLEN == ~LEN`; skipping this check accepts
  desynchronized streams and advances `r.pos` past arbitrary lengths.

## rio-batch-order

- [server/reactor_accel_internal.goose:363](../../server/reactor_accel_internal.goose#L363) (`reactor_dispatch_rio_batch`):
  Runs multi-result RIO batches in two passes, dispatching TX completions (pass
  0) before RX completions (pass 1) so TX pool buffers free before RX handlers
  serialize replies. Retries queued writes if rio_tx_pool_starved and
  tx_small_free_len > 0 afterward.

## rio-completion-drain

- [server/reactor_accel_internal.goose:132](../../server/reactor_accel_internal.goose#L132) (`reactor_dispatch_single_rio_result`):
  Matches socket_context with reactor_accel_match_any_token so quarantined slots
  still drain with matching non-zero slot_gen. When rio_tx_cq == 0, releases the
  TX pool bid from bits 8..23 of request_context and decrements
  slot_rio_tx_inflight before close/finalize. RX slab stride is 4 KiB (slot <<
  12) when rio_tx_cq == 0, else 8 KiB (slot << 13).

## rollback

- [core/compress/stream.goose:226](../../core/compress/stream.goose#L226):
  Restores `out`, `pending`, counters, flags, and `dict` if appending or frame
  emission fails so callers do not keep a partially written Zstd stream.
- [core/compress/stream.goose:262](../../core/compress/stream.goose#L262):
  Restores `out`, `pending`, counters, and flags if appending or
  `brotli_compress` fails so callers do not keep a partially written Brotli
  stream.
- [core/compress/stream.goose:300](../../core/compress/stream.goose#L300):
  Restores `out`, `BitWriter`, window, checksums, and flags if any write/flush
  fails so callers do not keep a partially framed DEFLATE stream.

## uring-accept-rearm

- [net/io_host_loop_internal.goose:1014](../../net/io_host_loop_internal.goose#L1014) (`is_transient_uring_accept_err`):
  Treats Linux -4 (EINTR), -11 (EAGAIN), -71 (EPROTO), and -103 (ECONNABORTED)
  as transient so dispatch_uring_accept_cqe re-arms multishot accept when F_MORE
  == 0 instead of dropping the listener.

## uring-cancel-sentinel

- [net/io_host_internal.goose:403](../../net/io_host_internal.goose#L403) (`cancel_uring_op_tag`):
  Reserves HOST_URING_CANCEL_TAG (0xFFFFFFFFFFFFFFFF) for async cancel SQEs so
  cancel completions never match any encoded (op, gen, slot) tag in
  host_match_any_uring_tag.

## uring-cqe-priority

- [server/reactor_accel_internal.goose:1074](../../server/reactor_accel_internal.goose#L1074) (`reactor_step_uring_completions`):
  Dispatches CQEs in two passes, handling SEND and EPOLL tags (pass 0) before
  ACCEPT, POLL, and RECV (pass 1) so completed TX slabs return to the pool
  before incoming requests allocate new send buffers.

## uring-multishot-accept

- [server/reactor_accel_internal.goose:655](../../server/reactor_accel_internal.goose#L655) (`reactor_dispatch_uring_accept_cqe`):
  Re-arms multishot accept only when URING_CQE_F_MORE == 0 && !draining &&
  listener_fd > 0 so kernel termination of the multishot SQE does not stop
  accepting new connections.

## uring-multishot-rearm

- [net/io_host_loop_internal.goose:932](../../net/io_host_loop_internal.goose#L932) (`dispatch_uring_recv_cqe`):
  Clears rx_armed/rx_canceling and re-arms via sync_slot_interest only when
  URING_CQE_F_MORE == 0 on valid, unpaused, non-EOF slots, preventing duplicate
  SQEs and silent read stalls.
- [server/reactor_accel_internal.goose:578](../../server/reactor_accel_internal.goose#L578) (`reactor_dispatch_uring_recv_cqe`):
  Clears slot_rx_armed/slot_rx_canceling and re-arms multishot RX only when
  URING_CQE_F_MORE == 0 (including ENOBUFS/ECANCELED) on active non-closing
  slots. Re-arming while F_MORE is set duplicates SQEs; omitting re-arm when
  F_MORE == 0 stops reads on the socket.

## uring-short-tx-compact

- [server/reactor_accel_internal.goose:694](../../server/reactor_accel_internal.goose#L694) (`requeue_uring_short_tx_span`):
  Bounds partial-TX compaction with sub_sat_i64/add_sat_i64 and explicit checks
  against accel.slab.len, copies unsent bytes to base_off, and re-queues
  URING_OP_SEND before updating rem_len. Shifts unsent io_uring TX slab bytes to
  `base_off` and re-queues `URING_OP_SEND` for a partial CQE.

## virtual-link-snapshot

- [net/io_host_loop_internal.goose:223](../../net/io_host_loop_internal.goose#L223) (`dispatch_virtual_links`):
  Snapshots the virt_head intrusive list into batch before dispatch so callbacks
  adding or removing virtual links during event delivery do not corrupt
  traversal.

## wake-token-gen

- [server/reactor_async_internal.goose:302](../../server/reactor_async_internal.goose#L302) (`reserve_parked_http_slot`):
  Advances parked.gen with next_non_zero_gen_u16 (never 0), binds the 4-tuple
  into parked and WakeToken, and increments conn.parked_count with saturating
  arithmetic so close teardown waits for the parked request.

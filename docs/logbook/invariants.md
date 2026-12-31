# Wing logbook: invariants

Generated from `// Invariant(...):` tags by `goose-dev logbook`. Do not edit
manually.

## Determinism

- [spar/tunnel.goose:71](../../spar/tunnel.goose#L71) (`Tunnel`):
  all randomness derives from `rng` (WyRand) and all timing derives from
  `now_ns`; zero globals or OS clocks are touched.

## GCRA Burst

- [core/time/gcra.goose:28](../../core/time/gcra.goose#L28) (`GcraRule`):
  max_cells = max_burst + 1, so set max_burst = N - 1 to allow exactly N
  instantaneous events (e.g. rate = 100, burst = 99 permits 100, then paces 1
  per 10 ms).
- [spar/airbrake.goose:45](../../spar/airbrake.goose#L45) (`SPAR_AIRBRAKE_POLICY`):
  literals precompute `new_gcra_rule(rate, burst)` so `SPAR_AIRBRAKE_POLICY`
  stays pure compile-time const without calling extern `mulhi_u64` during init.

## HPACK Dynamic Table

- [spar/hpack.goose:58](../../spar/hpack.goose#L58) (`HpackDynTable`):
  count <= 128, head < 128, write_pos <= 4096, used_bytes <= current_max <=
  max_allowed <= 4096; count == 0 implies head, write_pos, and used_bytes are
  all 0. size_upd_pend implies min_pending <= max_allowed <= 4096.

## Lifetime

- [spar/effect.goose:75](../../spar/effect.goose#L75) (`Input`):
  `Bytes.data`, `SendData.data`, and `SendHead.view` must remain valid for the
  duration of a single `step()` call. `out: u8[:]` is caller-owned scratch
  written only up to `Effect.Send.data.len`.
- [spar/effect.goose:102](../../spar/effect.goose#L102) (`HttpEvent`):
  Slices inside `HttpEvent` (`head`, `chunk`, `trailers`) borrow `input.data` or
  codec-internal `quill.entries`/`scratch` and expire on the next `step()` call
  on that codec; consume or transcode immediately.
- [spar/h1.goose:83](../../spar/h1.goose#L83) (`H1SendMode`):
  Delivered QuillView slices borrow caller input.data and s.quill.entries; both
  expire on the next h1_step() call on the same H1Conn.
- [spar/h2.goose:149](../../spar/h2.goose#L149) (`H2Conn`):
  `H2Conn` owns fixed-size stream slots, HPACK tables, `hdr_accum`, `quill`, and
  `scratch`. Delivered `QuillView` slices expire on the next `h2_step()` call on
  this connection.
- [spar/proxy.goose:78](../../spar/proxy.goose#L78) (`ProxyBridge`):
  `ProxyBridge` owns `h2` (Server), `h1` (Client), and the FIFO stream-ID queue.
  Delivered `QuillView` slices never escape the step call.
- [spar/quill.goose:439](../../spar/quill.goose#L439) (`QuillView`):
  wire, scratch, and entries slices borrow caller/codec storage and remain valid
  only until the next step() call or quill_reset() on that codec.

## No Window Edge

- [core/time/airbrake.goose:44](../../core/time/airbrake.goose#L44) (`Airbrake`):
  All flood checks use continuous GCRA TATs rather than tumbling counters,
  preventing 2x burst spikes across second boundaries.

## RFC 7541 Section 4.4

- [spar/hpack.goose:218](../../spar/hpack.goose#L218):
  An entry larger than current_max empties the table instead of failing, keeping
  encoder and decoder indices aligned.

## RFC 7541 Section 4.4 / 6.2.1

- [spar/hpack.goose:956](../../spar/hpack.goose#L956):
  Insert right after emitting 01xxxxxx so later fields in the same block resolve
  shifted or evicted dynamic table indices identically.

## RFC 9113 Section 6.9.1

- [spar/h2.goose:703](../../spar/h2.goose#L703):
  Flow control counts full DATA payload incl. padding.

## antipa-strict-8l

- [core/crypto/fe25519_internal.goose:914](../../core/crypto/fe25519_internal.goose#L914) (`sc_half_gcd_mod_8l`):
  Reducing modulo 8L with odd u guarantees gcd(u, 8L) = 1 so [u](s*B - h*A - R)
  == O <=> s*B - h*A - R == O on all points including mixed-order A.

## async-clock-consistency

- [server/reactor_async_internal.goose:507](../../server/reactor_async_internal.goose#L507):
  Uses reactor.cur_now_ns (not monotonic_now) so tx_stall_deadline_ns shares one
  clock with header/body/idle deadlines and sweep_async_reactor_timeouts.

## async-conn-close-gate

- [server/reactor_async_internal.goose:97](../../server/reactor_async_internal.goose#L97) (`AsyncHttpConn`):
  close_after_tx defers teardown while tx_len > 0, pending_h1_sync is true, or
  parked_count > 0. req_seq distinguishes recycled connection slots when
  matching delayed WakeToken deliveries.
- [server/reactor_async_internal.goose:796](../../server/reactor_async_internal.goose#L796) (`mark_async_conn_close_after_tx`):
  Sets close_after_tx and calls close_async_http_conn immediately only when
  tx_len == 0 && !pending_h1_sync && parked_count == 0, letting queued replies
  and parked handlers finish cleanly.
- [server/reactor_async_internal.goose:2010](../../server/reactor_async_internal.goose#L2010) (`handle_http_eof_event`):
  Sets close_after_tx on EOF while pending_h1_sync || tx_len > 0 || parked_count
  > 0, closing immediately only when no response bytes or parked async work
  remain.

## async-conn-teardown

- [server/reactor_async_internal.goose:264](../../server/reactor_async_internal.goose#L264) (`close_async_http_conn`):
  Clears link_to_conn[lslot] only if it still points to conn_idx, frees RX/TX
  pooled slices, resets the conn slot, reclaims matching parked slots, releases
  H2/WS sessions, pushes conn_idx to free_conns, and calls core::host_close last
  so no reverse-map entry or session slot leaks.

## aux-reset-on-release

- [tls/session_internal.goose:149](../../tls/session_internal.goose#L149):
  `release_cipher_slot_aux_locked` calls `reset_cipher_slot_aux_locked` before
  setting `in_use = false`, keeping `release_rsa_key_slot_locked`
  (`nest_arena_trim`) out of `tls_unseal_records_direct`.

## blake3-8chunk-root

- [core/crypto/blake3.goose:548](../../core/crypto/blake3.goose#L548):
  Strictly `>` 8192 so chunk `base_ctr + 7` is never the final root chunk (a
  final chunk must defer `BLAKE3_ROOT` until `blake3_finalize_xof`).

## blake3-cv-stack

- [core/crypto/blake3.goose:59](../../core/crypto/blake3.goose#L59) (`Blake3Hasher`):
  `cv_stack` holds 54 chaining values (432 `u32` words) to cover trees up to
  2^54 chunks (2^64 bytes); removing the `BLAKE3_MAX_DEPTH` bound risks
  overflow.

## blake3-lazy-merge

- [core/crypto/blake3.goose:366](../../core/crypto/blake3.goose#L366):
  Merge only while trailing zero bits exist in `total_chunks` so unmerged
  subtrees remain on `cv_stack` and only `blake3_finalize_xof` sets
  `BLAKE3_ROOT`.

## blake3-xof-counter

- [core/crypto/blake3.goose:168](../../core/crypto/blake3.goose#L168):
  Each 64-byte root output block passes its block index `blk` with `BLAKE3_ROOT`
  set; reusing counter 0 would repeat the first 64 bytes across XOF output.

## brotli-stream-cap

- [core/compress/stream.goose:70](../../core/compress/stream.goose#L70) (`ZSTREAM_MAX_IN_BUF_BYTES`):
  Caps buffered Brotli source bytes so level-0 output fits the 16 MiB reader
  cap; removing this lets writes succeed and fail only on `FlushMode.Finish`.

## cache-stale-nonneg

- [http/cache/internal.goose:1282](../../http/cache/internal.goose#L1282) (`evaluate_stale_allowance`):
  Requires current_age >= lifetime before checking max-stale,
  stale-while-revalidate, or stale-if-error so fresh entries stay bound.

## closing-cancel-ops

- [net/io_host_internal.goose:678](../../net/io_host_internal.goose#L678) (`cancel_closing_uring_ops`):
  Cancels SEND (when tx_inflight || tx_notif_pending), ACCEPT, CONNECT, and
  POLL_W (guarded by poll_w_canceling); RECV is canceled via
  sync_uring_slot_interest(..., 0) so quarantined Closing slots drain and
  finalize.

## csrf-exempt-boundary

- [security/fetch_policy_internal.goose:257](../../security/fetch_policy_internal.goose#L257) (`is_path_exempt`):
  Matches exempt path prefixes only at '/' segment boundaries so subpaths match
  while sibling prefixes like /api-evil do not.

## csrf-trusted-first

- [security/fetch_policy_internal.goose:331](../../security/fetch_policy_internal.goose#L331) (`evaluate_crosssite_fetch`):
  Checks trusted_origins before method and destination checks so allowed
  cross-site requests from trusted origins are not rejected.

## deflate-fast-table

- [core/compress/deflate.goose:567](../../core/compress/deflate.goose#L567) (`FIXED_LIT_FAST`):
  Root entries cover 9 bits (LitLen, 512 slots) or 7 bits (Dist, 128 slots); bit
  31 (`FAST_ENTRY_SUB`) points to a subtable within the flat array so all RFC
  1951 1..15-bit codes resolve in <= 2 table loads without bit-by-bit fallback.

## deflate-rollback

- [core/compress/deflate.goose:1527](../../core/compress/deflate.goose#L1527):
  Save block boundary only when byte-aligned so truncated input rolls back just
  the partial block while hard errors revert to `out_start_pos`.

## dict-decompress-preserve-out

- [http/compression_dict.goose:594](../../http/compression_dict.goose#L594) (`decompress_dict_payload`):
  Stages decompression in a temp buffer when out_buf is non-empty so corrupted
  DCZ/DCB input never clears caller-owned data.

## expect-100-dedup

- [server/reactor_async_internal.goose:1067](../../server/reactor_async_internal.goose#L1067) (`acquire_ready_async_h1_slot`):
  Sends HTTP/1.1 100 Continue at most once per request via sent_100_continue,
  skips emission if the full request is already buffered, and returns 417
  Expectation Failed when inspect_h1_expect_100_prebody rejects headers.

## fe9-mul-bounds

- [core/crypto/fe25519_internal.goose:260](../../core/crypto/fe25519_internal.goose#L260) (`fe9_mul`):
  Inputs <= 2.1 * 2^{29/28} keep all intermediates <= 63 bits (< 2^64).

## gcra-shard-alloc-order

- [security/rate_limit_internal.goose:256](../../security/rate_limit_internal.goose#L256) (`allocate_shard_slot`):
  Reuses inactive slots and grows to capacity before evicting expired active
  entries so idle clients are not prematurely displaced.

## grpc-deadline-pre-dispatch

- [grpc/server_dispatch_internal.goose:2208](../../grpc/server_dispatch_internal.goose#L2208) (`step_ready_mux_streams_fn`):
  Checks slot.ctx.is_deadline_exceeded(now_ns) before invoking any bidi,
  built-in, or unary handler (mirrored in step_ready_mux_streams_stage).

## grpc-h2-pseudo-rules

- [grpc/server_dispatch_internal.goose:1582](../../grpc/server_dispatch_internal.goose#L1582) (`finish_mux_header_block`):
  Trailing blocks forbid :method and :path. Initial blocks require :method,
  :scheme (http or https), and :path, and forbid :status and :protocol; any
  violation sends GOAWAY(PROTOCOL_ERROR).

## grpc-idle-keepalive

- [grpc/client.goose:1433](../../grpc/client.goose#L1433):
  Return IdleTimeout even when deadline_mono_ns == 0 so long-lived streams
  without a deadline stay open across idle read slices.

## grpc-lpm-transactional

- [grpc/framing.goose:39](../../grpc/framing.goose#L39) (`try_encode_lpm`):
  Validates LPM/frame bounds and out.try_set before mutating flags or cursors,
  and includes the 5-byte LPM header in StreamParser::feed limits.

## grpc-lpm-truncation

- [grpc/server_dispatch_internal.goose:1982](../../grpc/server_dispatch_internal.goose#L1982) (`finalize_mux_bidi_turn`):
  When END_STREAM arrives with no complete LPM message and unread bytes remain
  (mux_slot_rx_len > 0), ends the stream with InvalidArgument instead of
  dropping the trailing fragment.

## grpc-mux-drain-order

- [grpc/client.goose:1253](../../grpc/client.goose#L1253):
  Pop and process older complete queued frames before taking any handed-off raw
  tail into rx_buf so a partial frame cannot eat another frame's bytes.

## grpc-mux-drain-siblings

- [grpc/client.goose:1226](../../grpc/client.goose#L1226):
  After END_STREAM closes this stream, keep draining trailing sibling-stream and
  control frames out of rx_buf so they are not stranded; credit any skipped
  same-stream DATA bytes toward the connection-level receive window.

## grpc-mux-tx-release

- [grpc/server_dispatch_internal.goose:585](../../grpc/server_dispatch_internal.goose#L585):
  Remaining slab chain length equals tx_total_len - (out_cursor - tx_slab_off),
  and is 0 when tx_head_slab < 0.

## grpc-status-parse

- [grpc/client.goose:322](../../grpc/client.goose#L322) (`parse_status_code`):
  Returns 2 (Unknown) on empty or non-numeric grpc-status strings so malformed
  error statuses cannot masquerade as 0 (Ok).

## grpc-timeout-bounds

- [grpc/status.goose:103](../../grpc/status.goose#L103) (`encode_timeout`):
  Coarsens non-round timeouts above 99999999 ms to S/M/H so encoded values never
  exceed 8 digits; compute_safe_deadline maps 0 ms to non-zero expired.

## grpc-web-text-chunks

- [grpc/framing.goose:399](../../grpc/framing.goose#L399) (`decode_web_text`):
  Splits Base64 decoding on 4-byte quantum boundaries carrying '=' padding so
  concatenated gRPC-Web-Text frames decode strictly.

## gzip-trailer

- [core/compress/stream.goose:614](../../core/compress/stream.goose#L614):
  Compares ISIZE against bytes emitted since `member_start_out` mod 2^32 so
  concatenated multi-member Gzip streams do not fail on prior member output.

## h1-deadline-split

- [server/reactor_async_internal.goose:1064](../../server/reactor_async_internal.goose#L1064) (`acquire_ready_async_h1_slot`):
  Leaves header framing under header_deadline_ns until CRLFCRLF arrives (sending
  431 on oversize headers), then switches to body_deadline_ns once headers
  complete while request body bytes are still missing.

## h1-head-meta-sync

- [wire/h1.goose:530](../../wire/h1.goose#L530) (`decode_h1_response_head`):
  Resets out_status/out_headers on failure and populates
  status_code/http_major/http_minor on all success exits; removing leaves stale
  metadata on HeaderMap.

## h1-hol-rx-pause

- [server/reactor_async_internal.goose:1222](../../server/reactor_async_internal.goose#L1222) (`try_step_async_h1_fast_slice`):
  Sets pending_h1_sync and pauses socket RX via host_set_rx_paused when an H1
  request parks, preserving head-of-line order until run_h1_wake_egress clears
  pending_h1_sync and resumes RX.

## h2-conn-wu-refund

- [grpc/server_dispatch_internal.goose:1690](../../grpc/server_dispatch_internal.goose#L1690) (`fail_mux_data_overflow`):
  Adds hdr.length to mux.pending_conn_wu and flushes before failing an
  overflowed stream. Emits RST_STREAM(CANCEL) if END_STREAM has not arrived and
  the slot closed immediately, keeping the connection receive window accurate.
- [grpc/server_dispatch_internal.goose:1713](../../grpc/server_dispatch_internal.goose#L1713) (`handle_mux_data_frame`):
  Refunds hdr.length to mux.pending_conn_wu and flushes on every non-fatal
  dropped DATA path (H2_ERR_STREAM_CLOSED, missing slot, stream overflow) and on
  normal ingest. Stream-level pending_wu is skipped once END_STREAM is set (RFC
  9113 Section 6.9).

## h2-data-tx-rollback

- [client/session/h1_h2_internal.goose:1667](../../client/session/h1_h2_internal.goose#L1667) (`process_h2_data_frame_tx`):
  Snapshots resp.body.len, state.pending_conn_wu, state.pending_stream_wu,
  out_ctrl.len, and g_h2_mux_pending_conn_wu[hidx] so Error or BodyTooLarge
  restores body and flow-control state unchanged.

## h2-flow-control

- [client/session/h1_h2_internal.goose:1502](../../client/session/h1_h2_internal.goose#L1502) (`credit_h2_data_window`):
  Batches connection and stream WINDOW_UPDATE credits up to half the window
  (capped at H2_WU_BATCH_THRESHOLD_MAX, 512 KiB) and flushes early before
  exceeding the 31-bit H2_MAX_WINDOW_SIZE ceiling (RFC 9113 Section 6.9).

## h2-goaway-retry

- [client/session/h1_h2_internal.goose:2457](../../client/session/h1_h2_internal.goose#L2457) (`mux_apply_goaway_frame`):
  Latches goaway_last_id = min(goaway_last_id, last_sid), marks
  conn.no_new_exchanges = true, and transitions Pending or stream_id >
  goaway_last_id live slots to Retryable so they replay on a new connection.

## h2-hpack-sync-discard

- [client/session/h1_h2_internal.goose:2561](../../client/session/h1_h2_internal.goose#L2561) (`mux_finish_header_block`):
  Decodes HEADERS blocks targeting unknown or non-live slots into temporary maps
  through hpack_dec so the connection-level HPACK dynamic table stays in sync.

## h2-mux-conn-wu-first

- [client/session/h1_h2_internal.goose:2678](../../client/session/h1_h2_internal.goose#L2678) (`mux_handle_data_frame`):
  Credits g_h2_mux_pending_conn_wu via credit_h2_slot_conn_window before
  checking whether the target stream slot exists or is live, preventing closed
  or unknown streams from stalling the connection receive window.

## h2-mux-queue-cap

- [client/session/h1_h2_internal.goose:228](../../client/session/h1_h2_internal.goose#L228) (`mux_compact_frame_storage`):
  Queued cross-stream frames live in g_h2_mux_frame_bytes under
  MAX_H2_MUX_QUEUE_BYTES (32 MiB global) and MAX_H2_MUX_SLOT_QUEUE_BYTES (5 MiB
  per slot). Compaction rebuilds dense slices and clears both vectors once
  active_cnt reaches 0.

## h2-mux-slot-cap

- [client/session/h1_h2_internal.goose:119](../../client/session/h1_h2_internal.goose#L119) (`ensure_h2_mux_slot`):
  Sidecar vectors g_h2_mux_* grow lazily up to http2::MAX_POOLED_HPACK_SLOTS
  (4096) so slots 64+ stay tracked without silent bypass. Note: net/pool.goose
  currently caps acquire_hpack_slot_id at 64; bumping it unlocks all 4096.

## h2-preface-latch

- [server/reactor_async_internal.goose:1434](../../server/reactor_async_internal.goose#L1434) (`detect_h2_preface_pending`):
  Arms header_deadline_ns during a partial 24-byte H2 client preface, promotes
  is_h2 and clears H1 deadlines on an exact match, and latches h2_init once
  CRLFCRLF confirms HTTP/1.1 traffic.

## h2-preface-strip

- [grpc/server_dispatch_internal.goose:2374](../../grpc/server_dispatch_internal.goose#L2374) (`serve_h2_mux_transport_fn`):
  Strips the 24-byte client connection preface from initial_buf before queuing
  frames and skips the 50 ms recv_slice wait whenever
  mux_has_pending_bidi_messages is true (mirrored in
  serve_h2_mux_transport_stage).

## h2-residual-demux

- [client/session/h1_h2_internal.goose:1912](../../client/session/h1_h2_internal.goose#L1912) (`recv_h2_response_loop_with_state`):
  When trailing rx_accum exceeds conn.rx_buf.cap after a stream finishes, parses
  complete frames with local_max_frame_size and demuxes them into
  g_h2_mux_frames; any tail exceeding conn.rx_buf.cap (e.g. starting at a
  stream-0 frame) is routed to mux_raw_rx_append so a completed response is
  never rolled back.

## h2-response-head

- [client/session/h1_h2_internal.goose:1327](../../client/session/h1_h2_internal.goose#L1327) (`apply_initial_h2_response_headers`):
  Rejects 101 Switching Protocols, rejects 1xx with END_STREAM, and checks
  Content-Length against state.max_body_bytes before setting got_hdrs = true.

## h2-stream-id-sentinel

- [client/session/h1_h2_internal.goose:2147](../../client/session/h1_h2_internal.goose#L2147) (`dispatch_pooled_h2_hop`):
  Advances next_h2_stream_id by 2; past H2_MAX_STREAM_ID (0x7FFFFFFF), writes
  sentinel 0x80000001 and sets no_new_exchanges = true so stream IDs are never
  reused (same sentinel in mux_open_pending_streams).

## h2-trailers-and-retire

- [client/session/h1_h2_internal.goose:1372](../../client/session/h1_h2_internal.goose#L1372) (`finish_h2_response_header_block`):
  Trailing HEADERS require END_STREAM and forbid :status. When completion is
  inferred without END_STREAM (HEAD, empty-body status, or extended CONNECT
  2xx), state.retire_conn = true prevents pooling the socket with unread stream
  state.

## half-close-preservation

- [net/io_host_loop_internal.goose:467](../../net/io_host_loop_internal.goose#L467) (`handle_readiness_slot_event`):
  Preserves slots on POLL_HANGUP while POLL_WRITE is active or unread bytes
  remain (!rx_paused && !eof_received); closes only on POLL_ERROR when
  paused/EOF or POLL_HANGUP without POLL_WRITE after EOF.

## header-304-merge-rollback

- [http/headers.goose:2687](../../http/headers.goose#L2687) (`try_merge_with_headers_304`):
  Snapshots cached_headers and restores it if any replacement append fails
  capacity, so callers see the complete merged cache or the original. The first
  pass removes cached headers only for names supplied by mergeable 304 entries;
  the second appends fresh values. Removing either pass or the rollback leaves
  duplicate or partially merged cache state.

## header-bloom-membership

- [http/headers.goose:247](../../http/headers.goose#L247) (`HeaderBloomFilter`):
  Every live header name in both map.entries and arena.spill_entries must be
  added at parse/append time and re-added after compaction; a missing add makes
  might_have_header false-negative and hides a stored header. A true result is
  only a hint because lookups still compare name_hash and folded names; stale
  bits are safe but defeat fast rejection, so reset and compaction clear and
  rebuild.

## header-map-index-sync

- [http/headers.goose:694](../../http/headers.goose#L694) (`HeaderMap`):
  `inline_slots` maps each well-known slot to the first index in `entries` (0xFF
  = absent) and `next_idx` links duplicates. `header_contains_comma` mirrors
  CONTAINS_COMMA per entry and must stay parallel on push, overwrite, and
  compaction. `bloom` must include every live name from `entries` and
  `arena.spill_entries`; a missing bit hides a header, while stale slot/chain
  indices after compaction read the wrong entry or loop. `valid` is cleared
  before parsing and set only on full success so callers discard partial maps.

## header-raw-shift-offsets

- [http/headers.goose:1795](../../http/headers.goose#L1795) (`shift_raw_buf_left`):
  Shifts values_begin/values_end independently of name_begin so obs-folded
  values relocated past from_offset stay in bounds after compaction.

## hiss-pure-kernel

- [core/crypto/ct.goose:102](../../core/crypto/ct.goose#L102) (`ct_is_zero_bit`):
  Kept pure without FFI barriers so hiss v0.7.0 translates and proves
  `lean/WingProofs/Gen/CoreCryptoCt.lean` and `CoreCryptoCtProps.lean`. Secret
  callers must wrap the return value in `ct_barrier_u8` or `ct_declassify_u8`.
- [quic/migration.goose:190](../../quic/migration.goose#L190) (`verify_path_response_token`):
  Single-word 64-bit XOR has no loop or byte-by-byte short-circuit and keeps
  `WingProofs.Gen.QuicMigration` free of extern FFI barriers for hiss v0.7.0.
- [tls/handshake.goose:116](../../tls/handshake.goose#L116) (`is_hello_retry_request`):
  Both operands are public RFC 8446 §4.1.3 values; pure 4x u64 XOR-OR keeps
  `WingProofs.Gen.TlsHandshake` free of extern FFI barriers for hiss v0.7.0.

## host-quarantine-flags

- [net/io_host_internal.goose:670](../../net/io_host_internal.goose#L670) (`host_slot_has_inflight_ops`):
  Aggregates all 7 kernel-visible inflight flags (rx_inflight, rx_armed,
  tx_inflight, tx_notif_pending, accept_armed, connect_armed, poll_w_armed). A
  Closing slot stays quarantined until every flag is false.

## hpack-connect-pseudo

- [http2/hpack.goose:776](../../http2/hpack.goose#L776) (`validate_header_ordering_impl`):
  Rejects :path and :scheme on standard CONNECT requests (!has_protocol),
  allowing them only on RFC 8441 extended CONNECT when :protocol is present.

## hpack-dt-error-rollback

- [http2/hpack.goose:1532](../../http2/hpack.goose#L1532) (`decode_hpack_to_map_impl`):
  Logs non-evicting dynamic inserts in a 208 B HpackUndoLog and falls back to a
  full dt snapshot only on eviction/compaction/size-update, restoring dt on
  COMPRESSION_ERROR / ENHANCE_YOUR_CALM while keeping dt synced on stream-level
  PROTOCOL_ERROR per Section 4.3 of RFC 9113.

## hpack-index-bounds

- [http2/hpack.goose:423](../../http2/hpack.goose#L423) (`get_indexed_header_slices`):
  Rejects index 0 (RFC 7541 Section 6.1), routes 1..61 to the static table, and
  bounds-checks n_off <= n_end <= arena.len and v_off <= v_end <= arena.len
  before slicing dynamic entries.

## hpack-literal-rollback

- [http2/hpack.goose:852](../../http2/hpack.goose#L852) (`decode_literal_field_slices`):
  Restores name_buf and val_buf to name_mark/val_mark on error and caps
  val_buf.len <= 65536. Static-name indices 1..61 return a static-table slice
  directly without copying into name_buf.

## hpack-mandatory-pseudo

- [http2/hpack.goose:944](../../http2/hpack.goose#L944) (`validate_mandatory_pseudo_headers`):
  Enforces disjoint request/response pseudos, requires host:port :authority with
  no :scheme/:path for standard CONNECT, requires :scheme/:path/ :authority for
  extended CONNECT, and restricts :path == "*" to OPTIONS.

## hpack-min-size-update

- [server/h2_mux_frames_internal.goose:126](../../server/h2_mux_frames_internal.goose#L126) (`apply_header_table_size_setting`):
  Records the minimum SETTINGS_HEADER_TABLE_SIZE seen before the next HEADERS so
  emit_pending_dyn_size_updates emits min then final; removing desyncs peer
  eviction (RFC 7541 Section 4.2).

## hpack-nest-pool

- [http2/hpack.goose:1899](../../http2/hpack.goose#L1899) (`ensure_and_get_hpack_slot`):
  Uses core::NestSlot + core::NestFreeState without a global busy latch;
  direct-index callers (reset_hpack_slot) unlink/arm skipped slots so
  alloc_hpack_slot stays O(1) and never aliases a live slot.

## hpack-pool-lifetime

- [http2/hpack.goose:1857](../../http2/hpack.goose#L1857) (`MAX_POOLED_HPACK_SLOTS`):
  g_hpack_slots is grow-only up to MAX_POOLED_HPACK_SLOTS (4096) so
  DynamicTable& references returned by hpack_enc_slot and hpack_dec_slot remain
  valid across pushes. client/session/h1_h2_internal.goose caps its sidecar
  tables at 64 slots.

## hpack-ring-cap-evict

- [http2/hpack.goose:353](../../http2/hpack.goose#L353) (`insert_header`):
  Evicts oldest entries while dt.count >= HPACK_MAX_RING_ENTRIES (2048);
  removing overwrites live ring slots when max_allowed_size permits > 2048
  minimal entries.

## hpack-ring-fifo

- [http2/hpack.goose:83](../../http2/hpack.goose#L83) (`DynamicTable`):
  entries is a 2048-slot ring indexed by (head + k) & 2047. In
  http2/hpack_internal.goose, hpack_arena_shift_left requires dst_off < src_off,
  which holds because compact_hpack_arena iterates strictly from oldest (head)
  to newest.

## hpack-size-handshake

- [client/session/h1_h2_internal.goose:921](../../client/session/h1_h2_internal.goose#L921) (`emit_pending_hpack_table_updates`):
  When SETTINGS_HEADER_TABLE_SIZE shrinks below current_max_size, the next
  HEADERS block emits pending_min_table_size first (if lower) and then
  current_max_size before clearing pending_size_update_req (RFC 7541 Section
  4.2).

## hpack-size-update-gate

- [http2/hpack.goose:1470](../../http2/hpack.goose#L1470) (`decode_hpack_to_map_loop`):
  decode_hpack_table_size_update permits at most 16 size updates at block start.
  Non-compression/non-calm errors latch in first_err so dt updates keep
  decoding, and pending shrunk table acks are checked before returning.
- [wire/hpack.goose:446](../../wire/hpack.goose#L446) (`decode_hpack_to_map`):
  Rejects pending or oversized dynamic table size updates after loop exit so
  empty or update-only blocks cannot bypass RFC 7541 Section 4.2.

## idle-skip-parked

- [server/reactor_async_internal.goose:1791](../../server/reactor_async_internal.goose#L1791) (`is_async_conn_idle_expired`):
  Skips idle eviction while pending_h1_sync is true or parked_count > 0 so
  timeout sweeps do not close connections awaiting async wakes.

## jar-timestamp-u64

- [security/crypto_jar.goose:128](../../security/crypto_jar.goose#L128) (`is_cookie_timestamp_valid`):
  Keeps wire timestamps as u64 end-to-end and guards now_sec > 0 before casting
  to u64; rejects zero/negative clocks or non-positive max_age_sec.

## jwks-skip-unusable

- [auth/jwks_internal.goose:196](../../auth/jwks_internal.goose#L196) (`parse_single_jwk_element`):
  Individual weak or unsupported keys failing finalize_jwk_key are skipped per
  RFC 7517 Section 5 so one unusable key does not break rotation; private-key
  fields and malformed types set has_invalid_type and fail the entire JWKS
  parse.

## lz77-block-cap

- [core/compress/deflate.goose:3225](../../core/compress/deflate.goose#L3225) (`DEFLATE_MAX_LZ77_BLOCK_BYTES`):
  Bounds single-block LZ77/Huffman emission to 16 MiB so `i32` frequencies
  (`lit_count`/`dist_count` < 2^31) never wrap and token scratch stays bounded.

## molt-non-zero-gen-u16

- [core/io/molt.goose:84](../../core/io/molt.goose#L84) (`molt_next_gen_u16`):
  Wraps 65535 -> 1 so 0 never identifies a live slot or late kernel completion
  across SoA link tables and parked wake tokens.

## nest-arena-local

- [core/io/nest.goose:72](../../core/io/nest.goose#L72) (`NestArena`):
  Caller-owned local container only; never place a `root struct` in globals
  because `thread_fn` forbids copying root structs across threads.

## non-zero-link-gen

- [net/io_host_internal.goose:751](../../net/io_host_internal.goose#L751) (`finalize_host_slot`):
  Bumps gen via next_link_gen (wrapping 65535 -> 1, never 0) before pushing slot
  onto free_link_head so prior IoLink handles and late CQEs fail generation
  checks.

## ossl-set-groups-pre-publish

- [tls/backend.goose:534](../../tls/backend.goose#L534):
  Configure groups before any endpoint publishes `sctx`.

## overflow-arena-reset

- [http/headers.goose:328](../../http/headers.goose#L328) (`reset_overflow_arena`):
  the live spill_raw and spill_url slices are secure-zeroized before clear;
  spill_entries is dropped because its name/value bytes live in spill_raw.
  parse_url_with_overflow also zeroizes the live spill_url slice before its
  clear so a rejected oversized parse cannot expose the prior URL.

## parked-conn-identity

- [server/reactor_async_internal.goose:221](../../server/reactor_async_internal.goose#L221) (`parked_matches_conn`):
  Requires in_use, conn_idx, link.raw, and conn_seq to match so link/stream
  reclamation cannot release a newer connection's slots.

## parked-slot-release

- [server/reactor_async_internal.goose:398](../../server/reactor_async_internal.goose#L398) (`release_parked_http_slot`):
  Decrements conn.parked_count only when the owning connection still matches
  (link.raw, req_seq), then advances parked.gen via next_non_zero_gen_u16 before
  returning slot to free_parked so stale tokens fail.

## pgcra-single-cost-admit

- [security/rate_limiter.goose:298](../../security/rate_limiter.goose#L298) (`check_rate_limit`):
  Checks single-request cost_n against limit_window before scaling TAT by
  sample_rate and enforces tat_curr on unsampled requests.

## pipeline-stage-dedup

- [wire/pipeline.goose:335](../../wire/pipeline.goose#L335) (`add_ingress_stage`):
  Skips try_push when stage_id is already present; removing appends duplicate
  stage entries and exhausts the 64-slot array.
- [wire/pipeline.goose:347](../../wire/pipeline.goose#L347) (`add_egress_stage`):
  Skips try_push when stage_id is already present; removing appends duplicate
  stage entries and exhausts the 64-slot array.

## privacypass-key-cap

- [security/privacypass.goose:211](../../security/privacypass.goose#L211) (`parse_private_token_challenge`):
  Sizes token-key buffers to u8[..1024] and checks can_fit on generic out so
  2048-bit RSA SPKI keys (342 B) are not rejected or truncated.

## privacypass-perpetual-evict

- [security/privacypass_internal.goose:391](../../security/privacypass_internal.goose#L391) (`find_free_token_slot`):
  Skips expires_at_sec == 0 when selecting expired or earliest-expiring slots so
  perpetual tokens are not evicted early.

## pubsub-batch-fifo

- [realtime/pubsub_wt_internal.goose:754](../../realtime/pubsub_wt_internal.goose#L754) (`queue_subscriber_batch`):
  Routes all batch indices for a subscriber fd onto its existing drainable node
  via find_drainable_node_for_fd; removing splits queues across wildcard nodes
  and breaks FIFO order.

## pubsub-unsub-migrate

- [realtime/pubsub_wt_internal.goose:392](../../realtime/pubsub_wt_internal.goose#L392) (`release_subscription_node`):
  Calls migrate_drainable_queue_if_subscribed before clearing a node; removing
  silently drops queued messages on partial wildcard unsubscribe.

## query-rollback

- [client/session/hop_context_internal.goose:170](../../client/session/hop_context_internal.goose#L170):
  Only shrink back to base_len (never grow via resize), then restore hash_buf.

## quic-client-dcid-vn

- [quic/endpoint_rx.goose:845](../../quic/endpoint_rx.goose#L845) (`handle_ep_post_packet_transition`):
  On clients, Retry latches vn_processed = true and resets Initial TX state,
  while client_dcid_locked locks the server SCID from the first valid Initial
  packet only (RFC 9000 Section 7.2).

## quic-close-latch

- [quic/endpoint_conn.goose:178](../../quic/endpoint_conn.goose#L178) (`close_ep_conn_with_error`):
  close_initiated and close_event_emitted are one-way latches so repeated errors
  do not overwrite close_reason or emit duplicate ConnectionClosed events.
  Entering from Draining or Closed suppresses pending_close_tx.

## quic-hs-done-latch

- [quic/endpoint_conn.goose:462](../../quic/endpoint_conn.goose#L462) (`on_ep_tls_handshake_established`):
  Servers set handshake_confirmed immediately and latch
  handshake_done_sent_or_queued so HANDSHAKE_DONE queues once. Clients keep
  handshake_confirmed false until HANDSHAKE_DONE arrives.

## quic-hs-key-discard

- [quic/endpoint_conn.goose:567](../../quic/endpoint_conn.goose#L567) (`discard_ep_handshake_keys_if_confirmed`):
  One-way latch (hs_keys_discarded) requires handshake_confirmed &&
  !needs_ack_hs && tx_hs_crypto_sent >= tx_hs_crypto.len so Handshake keys drop
  only after pending ACKs and CRYPTO bytes flush (RFC 9001 §4.9.2).

## quic-key-discard-latch

- [quic/endpoint_conn.goose:550](../../quic/endpoint_conn.goose#L550) (`discard_ep_initial_keys`):
  One-way latch (init_keys_discarded) wipes Initial keys and tx_init_crypto,
  latches vn_processed = true, clears needs_ack_initial, and retires Initial
  chunks. Clients trigger on first Handshake TX; servers on first Handshake RX
  (RFC 9001 §4.9.1).

## quic-stream-evict-retire

- [quic/stream.goose:458](../../quic/stream.goose#L458) (`get_or_open_stream`):
  Appends before reusing terminal slots, tracks evicted IDs in
  evicted_closed_ids/retired_contiguous_ord, and rolls back counters on error.

## quic-ttl-and-alert-bounds

- [quic/endpoint.goose:76](../../quic/endpoint.goose#L76) (`QUIC_EP_CID_LEN`):
  Bounds decoded peer TLS alerts to 0x0100..0x01FF (QUIC_EP_CRYPTO_ERROR_MAX),
  Retry token age to 10 s, NEW_TOKEN age to 24 h, and minimum Closing
  CONNECTION_CLOSE retry spacing to 5 ms.

## quic-tx-rollback

- [quic/endpoint_tx.goose:1255](../../quic/endpoint_tx.goose#L1255) (`try_emit_ep_app_packet`):
  Snapshots 24 connection, probe, DPLPMTUD, and multipath flags plus
  chunk/flow/stream tables before assembling a 1-RTT packet, restoring all of
  them via defer if !committed when encoding or sealing fails.

## quic-vn-oneshot

- [quic/endpoint_rx.goose:1437](../../quic/endpoint_rx.goose#L1437) (`handle_ep_client_vn`):
  Accepts Version Negotiation only when role == Client, !vn_processed,
  packets_rx == 0, and hdr.scid matches conn.dcid; then latches vn_processed =
  true and resets Initial TX state (RFC 9000 Section 6.2).

## replay-cache

- [auth/types.goose:386](../../auth/types.goose#L386) (`DPoPReplayCache`):
  Tracks replay order solely via entries and monotonic next_seq without a
  separate head cursor that can drift out of sync during compaction.

## rfc-9000-stream-demux

- [server/reactor_accel_internal.goose:1669](../../server/reactor_accel_internal.goose#L1669) (`h3_dispatch_quic_event`):
  Demuxes StreamReadable events by stream ID low bits (& 0x03): 2 routes
  client-initiated unidirectional streams to h3_edge_feed_uni_stream, 0 routes
  client-initiated bidirectional streams to h3_edge_feed_bidi_stream (RFC 9000
  Section 2.1).

## rfc-9204-qpack-order

- [server/reactor_accel_internal.goose:1298](../../server/reactor_accel_internal.goose#L1298) (`h3_drain_one_qpack_stream`):
  Peeks QPACK instructions via h3_peek_qpack_kind and consumes only bytes
  written to QUIC or queued into state.tx_streams, keeping strict in-order
  delivery on encoder/decoder unidirectional streams (RFC 9204).
- [server/reactor_accel_internal.goose:1957](../../server/reactor_accel_internal.goose#L1957) (`h3_small_drain_one_qpack_stream`):
  Mirrors peek-then-consume ordering on H3EdgeSmallState, draining queued QPACK
  bytes ahead of new direct writes.

## rfc1951-stored

- [core/compress/deflate.goose:1312](../../core/compress/deflate.goose#L1312):
  Stored block header requires `NLEN == ~LEN`; skipping this check accepts
  desynchronized streams and advances `r.pos` past arbitrary lengths.

## rfc9110-method-case

- [rfc/http.goose:362](../../rfc/http.goose#L362) (`is_safe_for_early_data`):
  Matches HTTP method tokens case-sensitively per RFC 9110 Section 9.1 so
  non-standard lowercase variants (e.g. "query") fail closed for 0-RTT early
  data.

## rfc9218-prio-header

- [server/h2_mux_frames_internal.goose:264](../../server/h2_mux_frames_internal.goose#L264) (`apply_request_priority_header`):
  Applies Priority request header only when no explicit PRIORITY_UPDATE arrived;
  removing drops initial priority or overrides a newer PRIORITY_UPDATE (RFC 9218
  Section 5).

## rio-batch-order

- [server/reactor_accel_internal.goose:355](../../server/reactor_accel_internal.goose#L355) (`reactor_dispatch_rio_batch`):
  Runs multi-result RIO batches in two passes, dispatching TX completions (pass
  0) before RX completions (pass 1) so TX pool buffers free before RX handlers
  serialize replies. Retries queued writes if rio_tx_pool_starved and
  tx_small_free_len > 0 afterward.

## rio-completion-drain

- [server/reactor_accel_internal.goose:120](../../server/reactor_accel_internal.goose#L120) (`reactor_dispatch_single_rio_result`):
  Matches socket_context with reactor_accel_match_any_token so quarantined slots
  still drain with matching non-zero slot_gen. When rio_tx_cq == 0, releases the
  TX pool bid from bits 8..23 of request_context and decrements
  slot_rio_tx_inflight before close/finalize. RX slab stride is 4 KiB (slot <<
  12) when rio_tx_cq == 0, else 8 KiB (slot << 13).

## rollback

- [core/compress/stream.goose:252](../../core/compress/stream.goose#L252):
  Restores `out`, `pending`, counters, flags, and `dict` if appending or frame
  emission fails so callers do not keep a partially written Zstd stream.
- [core/compress/stream.goose:288](../../core/compress/stream.goose#L288):
  Restores `out`, `pending`, counters, and flags if appending or
  `brotli_compress` fails so callers do not keep a partially written Brotli
  stream.
- [core/compress/stream.goose:328](../../core/compress/stream.goose#L328):
  Restores `out`, `BitWriter`, window, checksums, and flags if any write/flush
  fails so callers do not keep a partially framed DEFLATE stream.

## soa-column-lockstep

- [server/soa_timer.goose:82](../../server/soa_timer.goose#L82) (`SoAConnTable`):
  All 6 per-slot columns (fds, timeout_ticks, tx_stall_deadlines_ms,
  timer_links, meta, peers) grow and reset in exact lockstep via
  push_inactive_soa_slot and reset_soa_slot_fields (verified by
  soa_table_columns_aligned). Sparse sidecar tls_snis is indexed by
  meta[slot].tls_sni_idx, and free_l0/free_l1/ wheel_heads/wheel_mask store
  allocator and wheel metadata.

## sse-pending-id-commit

- [realtime/pubsub_wt_internal.goose:57](../../realtime/pubsub_wt_internal.goose#L57) (`sse_process_field`):
  Stages id: into pending_id (rejecting NUL) and commits to last_event_id only
  in sse_dispatch_event; removing persists IDs from discarded EOF events.

## uring-accept-rearm

- [net/io_host_loop_internal.goose:1053](../../net/io_host_loop_internal.goose#L1053) (`is_transient_uring_accept_err`):
  Treats Linux -4 (EINTR), -11 (EAGAIN), -71 (EPROTO), and -103 (ECONNABORTED)
  as transient so dispatch_uring_accept_cqe re-arms multishot accept when F_MORE
  == 0 instead of dropping the listener.

## uring-cancel-sentinel

- [net/io_host_internal.goose:483](../../net/io_host_internal.goose#L483) (`cancel_uring_op_tag`):
  Reserves HOST_URING_CANCEL_TAG (0xFFFFFFFFFFFFFFFF) for async cancel SQEs so
  cancel completions never match any encoded (op, gen, slot) tag in
  host_match_any_uring_tag.

## uring-cqe-priority

- [server/reactor_accel_internal.goose:928](../../server/reactor_accel_internal.goose#L928) (`reactor_step_uring_completions`):
  Dispatches CQEs in two passes, handling SEND and EPOLL tags (pass 0) before
  ACCEPT, POLL, and RECV (pass 1) so completed TX slabs return to the pool
  before incoming requests allocate new send buffers.

## uring-multishot-accept

- [server/reactor_accel_internal.goose:609](../../server/reactor_accel_internal.goose#L609) (`reactor_dispatch_uring_accept_cqe`):
  Re-arms multishot accept only when URING_CQE_F_MORE == 0 && !draining &&
  listener_fd > 0 so kernel termination of the multishot SQE does not stop
  accepting new connections.

## uring-multishot-rearm

- [net/io_host_loop_internal.goose:973](../../net/io_host_loop_internal.goose#L973) (`dispatch_uring_recv_cqe`):
  Clears rx_armed/rx_canceling and re-arms via sync_slot_interest only when
  URING_CQE_F_MORE == 0 on valid, unpaused, non-EOF slots, preventing duplicate
  SQEs and silent read stalls.
- [server/reactor_accel_internal.goose:537](../../server/reactor_accel_internal.goose#L537) (`reactor_dispatch_uring_recv_cqe`):
  Clears slot_rx_armed/slot_rx_canceling and re-arms multishot RX only when
  URING_CQE_F_MORE == 0 (including ENOBUFS/ECANCELED) on active non-closing
  slots. Re-arming while F_MORE is set duplicates SQEs; omitting re-arm when
  F_MORE == 0 stops reads on the socket.

## uring-short-tx-compact

- [server/reactor_accel_internal.goose:647](../../server/reactor_accel_internal.goose#L647) (`requeue_uring_short_tx_span`):
  Bounds partial-TX compaction with sub_sat_i64/add_sat_i64 and explicit checks
  against accel.slab.len, copies unsent bytes to base_off, and re-queues
  URING_OP_SEND before updating rem_len. Shifts unsent io_uring TX slab bytes to
  `base_off` and re-queues `URING_OP_SEND` for a partial CQE.

## virtual-link-snapshot

- [net/io_host_loop_internal.goose:257](../../net/io_host_loop_internal.goose#L257) (`dispatch_virtual_links`):
  Snapshots the virt_head intrusive list into host.virt_batch before dispatch so
  callbacks adding or removing virtual links during event delivery do not
  corrupt traversal and polls allocate zero memory.

## wake-token-gen

- [server/reactor_async_internal.goose:318](../../server/reactor_async_internal.goose#L318) (`reserve_parked_http_slot`):
  Advances parked.gen with next_non_zero_gen_u16 (never 0), binds the 4-tuple
  into parked and WakeToken, and increments conn.parked_count with saturating
  arithmetic so close teardown waits for the parked request.

## wire-table-tx

- [wire/h2.goose:349](../../wire/h2.goose#L349) (`encode_h2_headers_frame_from_map`):
  Snapshots dt alongside output length and restores both on !committed; removing
  desynchronizes peer HPACK dynamic tables after overflow (RFC 7541 Section 4).
- [wire/h2.goose:390](../../wire/h2.goose#L390) (`encode_h2_headers_frame_from_map`):
  Snapshots state alongside output length and restores both on !committed;
  removing desynchronizes peer HPACK dynamic tables after overflow (RFC 7541
  Section 4).
- [wire/hpack.goose:374](../../wire/hpack.goose#L374) (`encode_hpack_from_map`):
  Snapshots dt alongside output length and restores both on !committed; removing
  desynchronizes peer HPACK dynamic tables after overflow (RFC 7541 Section 4).

## wt-response-reset

- [realtime/webtransport.goose:248](../../realtime/webtransport.goose#L248) (`handle_webtransport_response`):
  Resets is_draining, close_code, and close_reason on accepted 2xx response and
  rejects body-bearing headers; removing leaves reopened sessions stuck
  draining.

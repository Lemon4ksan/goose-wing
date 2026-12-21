# Wing logbook: defenses

Generated from `// Defense(...):` tags by `scripts/gen_encyclopedia_docs.py`. Do
not edit manually.

## 1xx Desync

- [spar/h1.goose:405](../../spar/h1.goose#L405):
  RFC 9110 Section 15.2 & RFC 9112 Section 6.3 forbid bodies and 101 on
  H2-forwarded interim 1xx; keep_alive and active stream must stay intact.

## Active Stream Wedge

- [spar/proxy.goose:460](../../spar/proxy.goose#L460):
  h2_step emits Effect.Send(RST_STREAM) directly on framing violations instead
  of Deliver(StreamReset); release the proxy slot and reset H1.

## Authority/Host Confusion

- [spar/proxy.goose:160](../../spar/proxy.goose#L160):
  RFC 9113 Section 8.3.1 requires valid authority syntax on :authority and Host,
  and ASCII case-insensitive equality when both exist.

## Boundary Burst

- [core/time/gcra.goose:85](../../core/time/gcra.goose#L85) (`gcra_eval`):
  evaluates one GCRA admission without mutating caller state, returning
  `(decision, next_tat_ns)`. Unlike tumbling windows, idle expiry cannot permit
  2x.

## CL+TE Smuggling

- [spar/proxy.goose:141](../../spar/proxy.goose#L141) (`proxy_check_fwd_headers`):
  re-checks forwarded QuillView headers before transcoding.
- [spar/quill.goose:513](../../spar/quill.goose#L513):
  reject conflicting Transfer-Encoding and Content-Length in H1, and reject RFC
  9113 Section 8.2.2 connection-specific headers in H2.

## CONTINUATION Flood

- [core/time/airbrake.goose:88](../../core/time/airbrake.goose#L88) (`airbrake_note_cont`):
  increments `cont_count`; returns false once `max_cont` is reached.
- [spar/h2.goose:613](../../spar/h2.goose#L613):
  cap consecutive CONTINUATION frames per header block.

## CRIME/BREACH Compression Side Channel

- [spar/hpack.goose:930](../../spar/hpack.goose#L930):
  Disable Huffman on NeverIndexed fields.

## CVE-2019-9512 Ping Flood

- [core/time/airbrake.goose:113](../../core/time/airbrake.goose#L113) (`airbrake_check_ping`):
  charges one inbound non-ACK PING against `pol.ping_rule`.
- [spar/h2.goose:803](../../spar/h2.goose#L803):
  GCRA rate/burst cap on inbound non-ACK PING frames.

## CVE-2019-9515 Settings Flood

- [core/time/airbrake.goose:118](../../core/time/airbrake.goose#L118) (`airbrake_check_settings`):
  charges one inbound non-ACK SETTINGS against `pol.settings_rule`. Avoids
  monotonic pending-control counters that lock out long connections.
- [spar/h2.goose:430](../../spar/h2.goose#L430):
  GCRA cap on inbound non-ACK SETTINGS frames.

## CVE-2019-9518 Empty Frames

- [core/time/airbrake.goose:95](../../core/time/airbrake.goose#L95) (`airbrake_note_empty`):
  caps consecutive empty non-FIN DATA frames; resets the streak on any non-empty
  frame.
- [spar/h2.goose:675](../../spar/h2.goose#L675):
  cap consecutive empty non-FIN DATA frames.

## CVE-2023-44487 Rapid Reset

- [spar/h2.goose:732](../../spar/h2.goose#L732):
  continuous GCRA cap on inbound RST_STREAM frames.

## CVE-2023-44487 Rapid Reset / CVE-2025-8671 MadeYouReset

- [core/time/airbrake.goose:107](../../core/time/airbrake.goose#L107) (`airbrake_check_rst`):
  charges both inbound RST_STREAM frames and server-initiated stream rejects
  against one shared GCRA budget.

## CVE-2025-8671 MadeYouReset

- [spar/h2.goose:323](../../spar/h2.goose#L323) (`h2_reject_stream`):
  peer-triggered stream rejects share `rst_rule` with inbound RST_STREAM so
  forced server resets cannot bypass the Rapid Reset GCRA budget.

## Clock Drift

- [core/time/gcra.goose:62](../../core/time/gcra.goose#L62) (`gcra_clamp_drift`):
  clamps `tat_old` down if the clock stepped backward past `limit_window +
  GCRA_MAX_CLOCK_DRIFT_NS`, without dropping below an explicit `floor_tat`.

## Credential Remanence

- [spar/quill.goose:291](../../spar/quill.goose#L291) (`quill_reset`):
  wipes decoded scratch before reuse when any header carried
  QUILL_FLAG_NEVER_INDEX (authorization, cookie, set-cookie, or HPACK 0001xxxx).

## Error-Then-Close

- [spar/effect.goose:95](../../spar/effect.goose#L95) (`Effect`):
  Codecs never drop a connection before emitting their diagnostic reply. Store
  `pending_close` + `pending_wire_code`, return `Effect.Send`, and emit
  `Effect.Close` via `effect_close_pending()` next.
- [spar/h1.goose:199](../../spar/h1.goose#L199) (`h1_fail`):
  On Role.Server, writes an HTTP/1.1 4xx/5xx diagnostic reply and latches
  pending_close so Effect.Close fires on the next Flush/step. Drops directly if
  Client or if `out` cannot hold the full error reply without truncation.

## FlowControl/Truncation

- [spar/proxy.goose:493](../../spar/proxy.goose#L493):
  cap H1 body emission inside h1_step across phase transitions (ChunkSize ->
  ChunkData) without slicing data or falsifying eof.

## Integer Shift Overflow / FIND-401

- [spar/hpack.goose:328](../../spar/hpack.goose#L328):
  Reject continuation bytes past shift 28 or payload > 0x0F at shift 28 before
  shifting or adding.

## PRIORITY Flood

- [core/time/airbrake.goose:142](../../core/time/airbrake.goose#L142) (`airbrake_check_prio_update`):
  charges one inbound PRIORITY or PRIORITY_UPDATE frame.
- [spar/h2.goose:828](../../spar/h2.goose#L828):
  GCRA rate/burst cap on inbound PRIORITY frames.

## RFC 7541 Section 5.2 EOS & Padding

- [spar/hpack.goose:417](../../spar/hpack.goose#L417):
  Final state must accept EOS-prefix padding and last symbol must finish in the
  final byte (strictly <= 7 padding bits).

## Slowloris

- [core/time/airbrake.goose:83](../../core/time/airbrake.goose#L83) (`airbrake_header_expired`):
  returns true when an armed header/trailer deadline has elapsed.
- [spar/h1.goose:222](../../spar/h1.goose#L222) (`h1_wait_head_bytes`):
  Arms airbrake.header_deadline_ns once on byte 1 of an incomplete head or
  trailer block, emitting Effect.Timer; later partial reads check timeout and
  return NeedBytes.

## Stream Serialization

- [spar/proxy.goose:226](../../spar/proxy.goose#L226):
  Defer non-active streams even when p.queue is full so queue overflow never
  bypasses serialization or jumps ahead of queued FIFO entries.
- [spar/proxy.goose:282](../../spar/proxy.goose#L282):
  Never overwrite an active H2 stream ID.

## Tiny-DATA Flood

- [core/time/airbrake.goose:128](../../core/time/airbrake.goose#L128) (`airbrake_check_tiny_data`):
  charges non-FIN DATA payloads smaller than `pol.tiny_data_threshold`.
- [spar/h2.goose:681](../../spar/h2.goose#L681):
  GCRA cap on non-FIN DATA frames smaller than threshold.

## aba-uring-tag

- [net/io_host_internal.goose:204](../../net/io_host_internal.goose#L204) (`host_match_any_uring_tag`):
  Unpacks (op << 48) | (gen << 32) | slot, rejects HOST_URING_CANCEL_TAG and gen
  == 0, accepts in_use or Closing slots, and requires links[slot].gen == gen.
  Removing this check lets stale CQEs hijack recycled slots or drop Closing
  completions needed to leave quarantine.
- [net/io_host_loop_internal.goose:1088](../../net/io_host_loop_internal.goose#L1088) (`dispatch_uring_cqe`):
  Matches CQEs via host_match_any_uring_tag (rejecting CANCEL_TAG and gen == 0),
  routes Closing slots to handle_closing_uring_cqe, and recycles any attached
  pbuf bid on unmatched, Closing, or non-RECV completions.

## aba-wake-routing

- [server/reactor_async_internal.goose:139](../../server/reactor_async_internal.goose#L139) (`ParkedHttpRequest`):
  Identifies parked async work with the 4-tuple (conn_idx, link.raw, conn_seq,
  gen) where gen is non-zero and advances on reserve and release. Dropping any
  component allows stale wakes to hit a recycled slot.

## bidi-turn-budget

- [grpc/server_dispatch_internal.goose:1806](../../grpc/server_dispatch_internal.goose#L1806) (`step_mux_stream_bidi_fn`):
  Caps per-turn bidi dispatch at 64 LPM messages before compacting consumed RX
  slabs (mirrored in step_mux_stream_bidi_stage).

## closing-cqe-fd-leak

- [net/io_host_loop_internal.goose:798](../../net/io_host_loop_internal.goose#L798) (`handle_closing_uring_cqe`):
  Drains late CQEs for Closing slots across RECV, SEND, ACCEPT, CONNECT, and
  POLL_W, sets tx_notif_pending on F_MORE, closes any stray accepted fd (cqe.res
  > 0 on ACCEPT), and calls finalize_closing_host_slot so the slot is recycled
  only once all 7 inflight flags clear.

## conn-retire-on-recv-err

- [grpc/client.goose:924](../../grpc/client.goose#L924):
  Any receive failure (EOF, socket error, CONTINUATION or framing error,
  control/window-update failure, or HPACK desync) can leave the connection
  closed, desynchronized, or with await_cont set on the shared hpack_idx slot.
  Setting recv_closed = true would otherwise let close_client_stream release a
  half-closed stream.

## continuation-flood

- [client/session/h1_h2_internal.goose:1277](../../client/session/h1_h2_internal.goose#L1277) (`process_h2_continuation_frame`):
  While state.await_cont is set, accepts only CONTINUATION frames for the
  matching stream_id and bounds accumulated bytes to state.cont_buf (64 KiB).
- [grpc/server_dispatch_internal.goose:1631](../../grpc/server_dispatch_internal.goose#L1631) (`process_one_mux_frame`):
  While mux.await_cont is true, accepts only CONTINUATION frames for
  mux.cont_stream_id and caps mux.cont_buf at 64 KiB, sending
  GOAWAY(COMPRESSION_ERROR) if exceeded.

## decomp-bomb-4gib

- [grpc/server_dispatch_internal.goose:275](../../grpc/server_dispatch_internal.goose#L275) (`append_decompressed_stream_span`):
  Rejects byte offsets above 0xFFFFFFFF (4 GiB) before narrowing to
  MessageSpan.offset: u32, caps stream entries via MessageSpan[..32], and bounds
  gzip expansion with calc_grpc_gzip_limit.

## decompression-bomb

- [core/compress/stream.goose:45](../../core/compress/stream.goose#L45) (`ZSTREAM_MAX_IN_BUF_BYTES`):
  Caps buffered compressed bytes in `ZStreamDecompressor.in_buf` when callers
  feed incomplete frames without reaching a terminal trailer or error.
- [core/compress/stream.goose:493](../../core/compress/stream.goose#L493) (`calc_stream_step_limit`):
  Intersects remaining `max_output_bytes` quota with caller fixed buffer
  headroom before decoding so neither counter overflow nor silent truncation can
  occur.

## dos-calm-abort

- [wire/hpack.goose:451](../../wire/hpack.goose#L451):
  Stop on ENHANCE_YOUR_CALM like http2::decode_hpack_to_map_loop so oversized
  blocks cannot force post-limit Huffman decoding or dynamic table inserts.

## empty-gzip-flood

- [core/compress/stream.goose:601](../../core/compress/stream.goose#L601) (`MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS`):
  Bounds chained zero-output Gzip members inside one input buffer so crafted
  streams of empty headers/trailers cannot spin the decompression loop
  indefinitely.

## fast-loop-guard

- [core/compress/deflate.goose:1035](../../core/compress/deflate.goose#L1035):
  Requires >=16 input bytes and >=260 output/quota bytes so each
  `step_inflate_fast` emits at most 2 literals or 1 literal + 258 B match
  without overflow.

## gcra-sat-bypass

- [core/time/gcra.goose:114](../../core/time/gcra.goose#L114):
  compare owed <= headroom instead of sub_sat(add_sat(tat_base, delta), win) so
  saturating tat_new or limit_window_ns at U64_MAX cannot collapse t_allow to 0
  and fail open.

## grpc-encoding-mismatch

- [grpc/server_dispatch_internal.goose:325](../../grpc/server_dispatch_internal.goose#L325) (`validate_and_decompress_client_stream`):
  Rejects unsupported grpc-encoding values with gRPC status 12 and rejects
  frames carrying the compressed flag when encoding is identity.

## grpc-h2-stream-admission

- [grpc/server_dispatch_internal.goose:1456](../../grpc/server_dispatch_internal.goose#L1456) (`handle_mux_headers_frame`):
  Rejects trailing HEADERS without END_STREAM and rejects new streams that are
  even or follow mux.goaway_sent. Exceeding GRPC_H2_MAX_STREAMS (16) answers
  with RST_STREAM(REFUSED_STREAM) without closing the connection.

## h2-frame-validation

- [client/session/h1_h2_internal.goose:1433](../../client/session/h1_h2_internal.goose#L1433) (`process_h2_non_stream_frame`):
  Rejects PUSH_PROMISE, validates stream-ID frame association, checks GOAWAY
  last_stream_id >= stream_id on the active stream, guards WINDOW_UPDATE against
  zero and 31-bit overflow, and queues frames only for odd stream IDs <
  conn.next_h2_stream_id.

## h2-server-push-reject

- [client/session/h1_h2_internal.goose:1061](../../client/session/h1_h2_internal.goose#L1061) (`apply_h2_server_setting`):
  Rejects ENABLE_PUSH != 0 (client disables push in preface), bounds
  INITIAL_WINDOW_SIZE <= H2_MAX_WINDOW_SIZE and MAX_FRAME_SIZE to [16384,
  16777215], clamps MAX_CONCURRENT_STREAMS to 100 (retiring on 0), and records
  shrunk HEADER_TABLE_SIZE.

## h3-sni-coalescing

- [server/reactor_accel_internal.goose:1533](../../server/reactor_accel_internal.goose#L1533) (`h3_dispatch_edge_pipeline`):
  Rejects requests whose :authority or Host conflicts with tls_sni (or resolves
  to a configured vhost when tls_sni is empty) with 421 Misdirected Request (RFC
  9110, RFC 9114), blocking cross-vhost coalescing.
- [server/reactor_accel_internal.goose:2082](../../server/reactor_accel_internal.goose#L2082) (`h3_small_send_response`):
  Applies the same 421 Misdirected Request SNI/vhost conflict guard on the
  small-footprint HTTP/3 state path before execute_pipeline.

## header-cap-rollback

- [http/cache/internal.goose:681](../../http/cache/internal.goose#L681) (`try_set_range_headers`):
  stage framing headers in a copied HeaderMap before mutating resp so a full
  HeaderMap cannot drop Content-Length or overwrite a prior Content-Range.

## hpack-cookie-zeroize

- [http2/hpack.goose:486](../../http2/hpack.goose#L486) (`record_validated_regular_field`):
  Rolls back has_regular_header, has_content_length, and content_length_val on
  error. Duplicate cookie fields join via join_existing_cookie_impl, which
  propagates HEADER_FLAG_SENSITIVE and wipes cookie_buf via secure_zeroize_slice
  (unindexed literal decoding also wipes val_buf).

## hpack-int-overflow

- [http2/hpack.goose:278](../../http2/hpack.goose#L278) (`decode_hpack_string`):
  Guards offset, next_off, and str_len against 0x7FFFFFFFFFFFFFFF before casting
  u64 to i64, caps str_len at HPACK_MAX_HUFF_OUT_BYTES, and uses add_sat_i64.

## hpack-never-index-huff

- [http2/hpack.goose:941](../../http2/hpack.goose#L941) (`encode_hpack_field`):
  Disables Huffman encoding (eff_huffman = false) whenever indexing is
  NeverIndexed and rolls back out to start_len on failure.

## hpack-sensitive-policy

- [http2/hpack.goose:1015](../../http2/hpack.goose#L1015) (`select_hpack_indexing`):
  Classifies authorization, proxy-authorization, cookie, and set-cookie as
  NeverIndexed (RFC 7541 Section 7.1.3), and marks volatile headers or entries
  above 3/4 of max_table_size as None.

## huffman-bounds

- [core/compress/deflate.goose:759](../../core/compress/deflate.goose#L759):
  Negative `left` flags oversubscribed Kraft code lengths before populating
  `symbol`/`fast`, preventing prefix collisions or invalid symbol dispatch.

## huffman-code-limit

- [core/compress/deflate.goose:1585](../../core/compress/deflate.goose#L1585) (`enforce_max_code_size`):
  Folds depths > `max_code_size` and rebalances the Kraft sum to
  `2^max_code_size`; without this, emitted codes exceed RFC 1951's 15-bit
  ceiling.

## lpm-pre-decomp-check

- [grpc/server_dispatch_internal.goose:1733](../../grpc/server_dispatch_internal.goose#L1733) (`next_mux_lpm_message`):
  Checks the 5-byte LPM length against max_message_size and validates
  compression headers before waiting for the remaining bytes or decompressing.

## lz77-distance

- [core/compress/deflate.goose:1167](../../core/compress/deflate.goose#L1167):
  Blocks back-references exceeding `max_window_dist` or reaching before the
  combined output and preset dictionary history.

## molt-mask-reclaim

- [core/io/molt.goose:114](../../core/io/molt.goose#L114) (`molt_can_reclaim_mask`):
  True only when phase is Ready and every drain bit is clear.

## molt-use-after-drain

- [core/io/molt.goose:190](../../core/io/molt.goose#L190) (`molt_can_reclaim`):
  True only after quarantine drains every op and bit flag.

## nest-fifo-freelist-alias

- [core/io/nest.goose:204](../../core/io/nest.goose#L204) (`nest_reclaim_with`):
  Reclaims a Ready slot matching `h`, invokes `F(&slot.value)` so callers can
  zeroize secrets without importing `core.crypto.ct`, and pushes `h.slot_idx`
  onto `fs.free_head` in O(1). Rejects any node still linked in a FIFO
  (`next_idx != -1`, incl. tail).

## pbuf-leak-enobufs

- [net/io_host_loop_internal.goose:928](../../net/io_host_loop_internal.goose#L928) (`dispatch_uring_recv_cqe`):
  Recycles bid via uring_recycle_pbuf on every exit (out-of-range slot,
  ENOBUFS/ECANCELED, EOF, error, and post-copy). Skipping any branch permanently
  leaks provided buffers until reads fail with ENOBUFS.
- [server/reactor_accel_internal.goose:573](../../server/reactor_accel_internal.goose#L573) (`reactor_dispatch_uring_recv_cqe`):
  Arms defer uring_recycle_pbuf right after extracting bid and clears
  pbuf_pending only immediately before TLS/plain helpers that recycle bid
  unconditionally on every branch. Any missed recycle permanently exhausts
  provided buffers until recv fails with ENOBUFS.

## pool-poisoning

- [client/session/h1_h2_internal.goose:635](../../client/session/h1_h2_internal.goose#L635) (`dispatch_pooled_h1_hop`):
  Returns an HTTP/1.x socket to the pool only when keep_alive holds, http1_0 is
  off, the response is HTTP/1.x and not 101 Switching Protocols, rx_buf is
  empty, and source_exhausted is false. Otherwise defer closes the socket so
  leftover bytes cannot bleed.

## pre-1970-date

- [http/cache/internal.goose:631](../../http/cache/internal.goose#L631):
  start at I64_MIN instead of -1 so valid pre-1970 HTTP-dates (negative Unix
  seconds) are not dropped as cache misses.

## quic-alert-bound

- [quic/endpoint.goose:1985](../../quic/endpoint.goose#L1985) (`maybe_decode_ep_peer_tls_alert`):
  Decodes peer TLS alerts only when Draining && !handshake_confirmed and
  close_code is inside QUIC_CRYPTO_ERROR_BASE..QUIC_EP_CRYPTO_ERROR_MAX
  (0x0100..0x01FF).

## quic-anti-amplification

- [quic/endpoint.goose:2244](../../quic/endpoint.goose#L2244):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.
- [quic/endpoint.goose:3793](../../quic/endpoint.goose#L3793):
  Enforce 3x budget on server probes even before the first byte is sent, and
  clear pending probe flags when the unvalidated AA budget is exhausted.
- [quic/endpoint.goose:3843](../../quic/endpoint.goose#L3843) (`try_emit_ep_unvalidated_path_resp_packet`):
  Clamps PATH_RESPONSE datagrams to calc_amplification_limit(path_resp_bytes_rx)
  - path_resp_bytes_tx and skips padding to 1200 B when the remaining 3x budget
  is smaller.
- [quic/server_endpoint.goose:1372](../../quic/server_endpoint.goose#L1372):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.

## quic-close-backoff

- [quic/endpoint.goose:2263](../../quic/endpoint.goose#L2263) (`maybe_schedule_ep_closing_close_tx`):
  Throttles Closing CONNECTION_CLOSE retransmits with exponential backoff
  starting at QUIC_EP_CLOSE_MIN_RETRY_NS (5 ms) up to shift 6 (320 ms).

## quic-close-delivery

- [quic/endpoint.goose:405](../../quic/endpoint.goose#L405):
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset are non-reclaimable so reactor/TLS/H3 state cannot leak.
- [quic/server_endpoint.goose:250](../../quic/server_endpoint.goose#L250) (`enqueue_srv_event`):
  Preserve all accepted ConnectionClosed, NeedSniCredentials, HandshakeComplete,
  StreamReadable, and StreamReset events in g_quic_srv_events so H3 reactor
  cleanup, TLS credential prompts, and stream notifications are never silently
  dropped.

## quic-event-fairness

- [quic/endpoint.goose:460](../../quic/endpoint.goose#L460) (`reclaim_ep_event_from_heaviest`):
  Reclaims only the oldest droppable event from another active endpoint strictly
  heavier than `eslot` when the global pool is full, preserving queued
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset intact.

## quic-token-replay

- [quic/endpoint.goose:2429](../../quic/endpoint.goose#L2429) (`open_ep_retry_token`):
  Verifies AES-128-GCM tag (AAD (peer_ip, peer_port, hdr.dcid) with peer_ip-only
  fallback), enforces 10 s Retry / 24 h NEW_TOKEN TTL, bounds odcid_len, and
  inserts into the 64-entry single-use retry_seen_hashes ring buffer.

## reentrant-slot-reuse

- [net/io_host_loop_internal.goose:155](../../net/io_host_loop_internal.goose#L155) (`drain_virtual_slot`):
  Captures gen before emitting Writable and re-checks
  host_slot_still_valid(host, slot, gen) immediately after so a callback closing
  or recycling the slot cannot cause RX drain against the wrong link.

## reentrant-wake-loss

- [net/io_host_loop_internal.goose:68](../../net/io_host_loop_internal.goose#L68) (`dispatch_host_wakes`):
  Snapshots pending = host.wake_queue.len before dispatch and shifts
  [pending..len] down afterward instead of calling clear(). Unconditional clear
  drops wakes enqueued re-entrantly by event callbacks.

## rfc1951-eob

- [core/compress/deflate.goose:1366](../../core/compress/deflate.goose#L1366):
  Without symbol 256, a crafted dynamic block cannot terminate normally.

## rfc9110-range-syntax

- [http/cache/internal.goose:642](../../http/cache/internal.goose#L642):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.
- [http/cache/internal.goose:665](../../http/cache/internal.goose#L665):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.

## rio-cq-teardown

- [net/io_host_loop_internal.goose:722](../../net/io_host_loop_internal.goose#L722) (`close_corrupt_rio_links`):
  Releases all active RIO link slots before calling
  native_rio_close_cq(host.rio_cq) and zeroing rio_cq so corrupt-CQ recovery
  leaves no live link referencing a closed completion queue.
- [server/reactor_accel_internal.goose:321](../../server/reactor_accel_internal.goose#L321) (`reactor_handle_corrupt_rio_cq`):
  Closes active slots with slot_rio_rq != 0 and resets quarantined slots before
  deregistering the slab buffer and closing RIO CQs. Reversing this order leaves
  live request queues pointing at deregistered memory.

## secret-zeroize

- [quic/endpoint.goose:711](../../quic/endpoint.goose#L711) (`zeroize_and_free_ep_conn_slot`):
  Decrements active_conns, frees stream arena slabs, closes TLS state, and wipes
  connection secrets, tx_init_crypto, tx_hs_crypto, tx_zero_rtt_keys,
  alt_reset_token, pending_dgram_tx, and per-path tokens/challenges before
  resetting the slot.

## slowloris-spill-slab

- [server/reactor_async_internal.goose:1171](../../server/reactor_async_internal.goose#L1171) (`evict_expired_h2_slab_stream`):
  Emits RST_STREAM CANCEL (H2_ERR_CANCEL), reclaims parked slots for sid, and
  terminates streams whose spill slab exceeds slab_lease_deadline_ns so stalled
  peers cannot pin pooled spill slabs.

## stack-scrub

- [core/crypto/blake3.goose:398](../../core/crypto/blake3.goose#L398):
  Scrub caller stack frames only in keyed/KDF modes so secret chaining words do
  not linger after returning without penalizing unkeyed hashing throughput.

## stale-tx-gen

- [server/reactor_accel_internal.goose:776](../../server/reactor_accel_internal.goose#L776) (`try_handle_uring_short_tx_cqe`):
  Requires !slot_tx_notif_pending and a non-zero g_uring_tx_gen[slot] matching
  slot_gen[slot] before re-sending rem_len - sent. Without the generation check,
  a recycled slot can re-send a closed conn's slab.
- [server/reactor_accel_internal.goose:880](../../server/reactor_accel_internal.goose#L880) (`try_handle_wk_uring_short_tx_cqe`):
  Worker-local short-TX check requiring !slot_tx_notif_pending and
  wk.accel.slot_uring_tx_gen[slot] != 0 matching wk.accel.slot_gen[slot] before
  compacting and re-queuing unsent bytes.

## stale-wake-cleanup

- [server/reactor_async_internal.goose:1361](../../server/reactor_async_internal.goose#L1361) (`handle_http_wake_event`):
  Validates (parked.in_use, parked.gen == token.gen) and (conn.in_use,
  conn.link.raw == parked.link.raw, conn.req_seq == parked.conn_seq). Stale
  wakes still invoke ResumeHandler via dispatch_stale_resume so callers can
  release app handles instead of leaking them.

## timer-double-fire

- [net/io_host_loop_internal.goose:124](../../net/io_host_loop_internal.goose#L124) (`dispatch_host_timers`):
  Reschedules interval timers or retires one-shot timers onto free_timer_head
  before invoking emit_host_event so callbacks cannot re-fire the same timer or
  observe an inconsistent active timer entry.

## transactional-out

- [wire/hpack.goose:63](../../wire/hpack.goose#L63):
  Stage continuation bytes in tmp so bounded out stays untouched on overflow.

## uaf-quarantine

- [net/io_host_internal.goose:696](../../net/io_host_internal.goose#L696) (`release_host_slot`):
  Marks non-virtual slots Closing with in_use = false, cancels backend ops,
  closes fd, and calls finalize_host_slot only when no io_uring/RIO inflight
  flags remain. Recycling an inflight slot causes ABA CQE hijack and
  cross-socket corruption.
- [server/reactor_accel_internal.goose:108](../../server/reactor_accel_internal.goose#L108) (`reactor_finalize_quarantined`):
  Frees the reactor slot only after net::reactor_finalize_quarantined_slot
  verifies slot_rx_inflight, slot_rx_armed, slot_tx_inflight, and
  slot_tx_notif_pending are all false and bumps slot_gen. Freeing earlier lets
  in-flight RIO/io_uring DMA or late CQEs hit a recycled slot.

## umem-leak

- [server/reactor_accel_internal.goose:2401](../../server/reactor_accel_internal.goose#L2401) (`serve_h3_af_xdp`):
  Returns desc.addr via af_xdp_fill_push on every drop, failed decode/write, or
  failed af_xdp_tx_submit branch, and drains completed TX frames in
  recycle_af_xdp_completions. Missing any return path permanently leaks UMEM
  frames.

## upgrade-smuggling

- [server/reactor_async_internal.goose:864](../../server/reactor_async_internal.goose#L864) (`try_upgrade_async_h1_conn`):
  Blocks h2c upgrades on HTTP/1.0 and CONNECT, requires Upgrade: h2c,
  Connection: upgrade, and non-empty HTTP2-Settings, and releases the temporary
  H2 session slot if try_upgrade_h1_to_h2c fails before WS fallback.

## window-clamp

- [core/compress/deflate.goose:3014](../../core/compress/deflate.goose#L3014):
  Clamps caller window distance into `[256, 32768]` so match emission never
  exceeds RFC 1951's 32 KiB limit or produces degenerate non-positive windows.

## ws-callback-reentrancy

- [server/reactor_async_internal.goose:690](../../server/reactor_async_internal.goose#L690) (`process_async_ws_conn`):
  Copies up to 65600 RX bytes onto the stack before calling
  consume_frame_view_into and on_ws_message so pooled buffer growth or
  consumption inside callbacks cannot invalidate the active frame slice. Yields
  after 64 frames via ws_pending_conns when another complete frame stays
  buffered.

## zerocopy-notif-lifetime

- [net/io_host_loop_internal.goose:876](../../net/io_host_loop_internal.goose#L876) (`dispatch_uring_send_cqe`):
  Sets tx_notif_pending on URING_CQE_F_MORE until the matching URING_CQE_F_NOTIF
  arrives. Partial-TX re-arm and Writable signaling both wait for !tx_inflight
  && !tx_notif_pending so slab bytes stay intact while pinned by the kernel.
- [server/reactor_accel_internal.goose:831](../../server/reactor_accel_internal.goose#L831) (`reactor_dispatch_uring_send_cqe`):
  Legacy g_reactor_accel SEND handler sets slot_tx_notif_pending on
  URING_CQE_F_MORE and holds release_uring_tx_buf, short-TX state reset, and
  close teardown until !slot_tx_inflight && !slot_tx_notif_pending after the
  matching URING_CQE_F_NOTIF. Early release causes DMA UAF or data leaks.
- [server/reactor_accel_internal.goose:911](../../server/reactor_accel_internal.goose#L911) (`reactor_dispatch_uring_send_cqe`):
  Worker-local SEND handler keeps the TX slab, pending flushes, and
  close_after_tx teardown pinned until both slot_tx_inflight and
  slot_tx_notif_pending clear after URING_CQE_F_NOTIF, preventing buffer reuse
  while zero-copy send pages are still referenced by the kernel.

## zerocopy-slab-overwrite

- [net/io_host_internal.goose:797](../../net/io_host_internal.goose#L797) (`send_accel_slab_tx`):
  Returns WouldBlock while tx_inflight, tx_notif_pending, or tx_pending_len > 0
  is set so new writes never overwrite the 4 KiB slot TX slab while kernel send
  or zero-copy notification is pending.

## zeroization

- [core/crypto/blake3.goose:347](../../core/crypto/blake3.goose#L347):
  Erase popped subtree chaining values immediately so keyed or derived
  intermediate states do not persist inside `h.cv_stack` across later chunk
  rollovers.

## zlib-header

- [core/compress/stream.goose:439](../../core/compress/stream.goose#L439):
  Validates RFC 1950 CMF/FLG mod-31 check, CM=8, and CINFO<=7 before shifting
  `256 << cinfo`; skipping this allows invalid `max_window_dist` values over 32
  KiB.

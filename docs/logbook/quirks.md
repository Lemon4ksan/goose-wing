# Wing logbook: quirks

Generated from `// Quirk(...):` tags by `scripts/gen_encyclopedia_docs.py`. Do
not edit manually.

## HPACK Static Table

- [spar/hpack.goose:646](../../spar/hpack.goose#L646):
  Indices 1..61 stay zero-copy in QuillView via QUILL_SRC_STATIC_BOTH; dynamic
  entries copy into scratch so later 01xxxxxx evictions cannot invalidate
  emitted slices.
- [spar/quill.goose:62](../../spar/quill.goose#L62) (`HPACK_STATIC_NAMES`):
  index 0 is unused so RFC 7541 1-based indices map directly. Both quill.goose
  and hpack.goose share this single source of truth.

## HPACK Trailer Decode

- [spar/h2.goose:458](../../spar/h2.goose#L458):
  spar/hpack.goose `hpack_decode_block` currently enforces mandatory
  request/response pseudos; incoming trailer blocks stay synced through
  `hpack_dec` and reset the stream cleanly until a trailer helper is added.

## Quill Scratch

- [spar/h1.goose:65](../../spar/h1.goose#L65) (`H1Conn`):
  quill_reset() requires u8[..16384]&, so H1Conn clears s.quill fields directly
  instead of embedding an unused 16 KiB scratch buffer.

## Quill Wire Pseudo

- [spar/h1.goose:255](../../spar/h1.goose#L255) (`parse_h1_request_line`):
  QUILL_SRC_STATIC_NAME reads val from scratch, not wire, so H1 pushes `:method`
  and `:path`/`:authority` with QUILL_SRC_WIRE and name_len = 0 (quill_find_id
  works; quill_name returns ""). Uses is_h2=true solely for those two start-line
  slots.
- [spar/proxy.goose:134](../../spar/proxy.goose#L134) (`proxy_check_fwd_headers`):
  spar/h1.goose stores start-line :method/:path/:authority slots with name_len =
  0, so header presence checks use quill_find_id, never quill_name.

## dup-headers-slice

- [grpc/server_dispatch_internal.goose:379](../../grpc/server_dispatch_internal.goose#L379) (`slice_h2_headers_fragment`):
  Duplicates http2::extract_headers_frame_payload (used by
  handle_mux_headers_frame) with padding bounds (pad_len < payload.len) and
  self-dependency rejection (dep_id != stream_id).

## grpc-tx-frame-cap

- [grpc/server_dispatch_internal.goose:1144](../../grpc/server_dispatch_internal.goose#L1144) (`mux_tx_slice_and_consume`):
  Caps outbound DATA payloads at min(peer_max_frame_size, 16384) so encoded
  frames fit wire_chunk: u8[..16400] even when the peer negotiates larger
  frames.

## h2-1xx-unbounded

- [client/session/h1_h2_internal.goose:1183](../../client/session/h1_h2_internal.goose#L1183) (`apply_initial_h2_response_headers`):
  Interim 1xx responses clear headers and out_arena and return Continue with no
  count cap, so repeated 1xx blocks continue until the read deadline expires.

## h2-data-frame-65520

- [client/session/h1_h2_internal.goose:1839](../../client/session/h1_h2_internal.goose#L1839) (`send_h2_chunked_request_body`):
  Caps outbound DATA payload at 65520 B (below H2_MAX_FRAME_SIZE_LIMIT) to leave
  16 B headroom in data_frame: u8[..65536] for the 9-byte H2 frame header.
  mux_queue_sending_bodies applies the same 65520 B cap.

## h2-mux-slot-cap

- [client/session/h1_h2_internal.goose:114](../../client/session/h1_h2_internal.goose#L114) (`get_h2_local_max_frame`):
  Sidecar arrays g_h2_mux_* hold exactly 64 entries (hpack_idx < 64), whereas
  http2/hpack.goose allows MAX_POOLED_HPACK_SLOTS = 4096. Calls in
  dispatch_pooled_h2_hop and run_h2_mux_attempt reject slot 64+, while
  recv_h2_response_loop_with_state only guards hpack_idx >= 0 and bypasses
  sidecar tracking on slot 64+.

## h2-outbound-frame-cap

- [client/session/h1_h2_internal.goose:996](../../client/session/h1_h2_internal.goose#L996) (`encode_h2_request`):
  Ignores max_send_window and splits outbound DATA and trailers at
  rfc::H2_DEFAULT_MAX_FRAME_SIZE (16384 B) instead of the peer
  SETTINGS_MAX_FRAME_SIZE. On any error, defer clears out and restores saved_dt.

## h2-rst-trailer-channel

- [client/session/h1_h2_internal.goose:1620](../../client/session/h1_h2_internal.goose#L1620) (`reset_h2_response_preserving_rst`):
  Preserves the peer RST_STREAM error code across http::reset_response by
  copying synthetic trailer x-wing-h2-rst-code back into resp.trailers.

## h3-uni-stream-ids

- [server/reactor_accel_internal.goose:1475](../../server/reactor_accel_internal.goose#L1475) (`h3_drain_qpack_streams`):
  Hardcodes server-initiated QUIC unidirectional stream IDs 3 (control in
  h3_send_uni_preambles), 7 (QPACK encoder), and 11 (QPACK decoder), relying on
  opening those three streams in fixed order (RFC 9000 Section 2.1).

## hpack-arena-floor

- [http2/hpack.goose:113](../../http2/hpack.goose#L113) (`insert_header`):
  arena_limit floors at 4096 B even when dt.max_allowed_size < 4096, while
  eviction uses dt.current_max_size. Entries exceeding current_max_size empty
  the table instead of failing (RFC 7541 Section 4.4).

## hpack-dt-non-rollback

- [http2/hpack.goose:794](../../http2/hpack.goose#L794) (`decode_hpack_to_map_impl`):
  defer if !committed clears out_pseudo, out_headers, and out_arena on failure,
  but does not roll back dt after h2_internal::insert_header runs in
  http2/hpack_internal.goose:687. Callers continuing after errors must snapshot
  copy(dt).

## hpack-gen-wrap

- [http2/hpack.goose:74](../../http2/hpack.goose#L74) (`DynamicTable`):
  next_hpack_generation in http2/hpack_internal.goose skips 0 and wraps 255 ->
  1. A u8 generation can repeat after 255 inserts; hpack_hash_lookup guards
  against stale hits with entry_ref, dist < dt.count, !entry.never_index, and
  core::ct_eq_bytes.

## hpack-non-reentrant-latch

- [http2/hpack.goose:1050](../../http2/hpack.goose#L1050) (`ensure_and_get_hpack_slot`):
  g_hpack_slots_busy guards pool operations without recursion:
  ensure_and_get_hpack_slot aborts via assert(!g_hpack_slots_busy),
  alloc_hpack_slot returns (-1, false), and free_hpack_slot returns without
  freeing the slot.

## legacy-shutdown-route

- [grpc/server_dispatch_internal.goose:2354](../../grpc/server_dispatch_internal.goose#L2354) (`try_dispatch_connection_turn`):
  Matches literal "GET /shutdown " on H1 input when server.allow_shutdown_route
  is enabled and sets server.is_running = false on HTTP 200 before falling
  through to serve_web_http1.

## multi-shard-poll

- [net/io_host_loop_internal.goose:531](../../net/io_host_loop_internal.goose#L531) (`poll_multi_epoll_shards`):
  Drains every non-empty shard with timeout 0 first, then sleeps at most 5 ms on
  the first non-empty shard only if all shards returned 0. Prevents a blocking
  wait on shard 0 from starving sockets on higher shards.

## quic-bool-collapse-map

- [quic/endpoint.goose:236](../../quic/endpoint.goose#L236) (`QuicEpConnSlot`):
  Contains 36 bool fields; 23 map to 8 enum/mask fields (13 bools remain) for
  future refactoring (fields intentionally unchanged here): - CredsState { None,
  Needed, Emitted, Ready }: need_creds, creds_event_emitted - HandshakePhase:
  hs_complete_emitted, handshake_done_sent_or_queued, handshake_confirmed,
  handshake_done_queued (clients emit hs_complete_emitted before HANDSHAKE_DONE
  confirms) - CloseState { Open, Initiated, PendingTx, EventEmitted } +
  CloseKind { Transport, App }: close_initiated, close_event_emitted,
  pending_close_tx, close_is_app - KeyDiscardMask (u8): init_keys_discarded,
  hs_keys_discarded - AckPendingMask (u8): needs_ack_initial, needs_ack_hs,
  needs_ack_app - PathProbeState: has_path_challenge, probe_uses_probing_addr,
  tx_override_probing - DplpmtudState: dplpmtud_probe_pending,
  has_dplpmtud_probe - FlowTxMask (u8): need_max_data_tx,
  need_max_streams_bidi_tx, need_max_streams_uni_tx

## quic-event-drops

- [quic/endpoint.goose:63](../../quic/endpoint.goose#L63) (`QUIC_EP_CID_LEN`):
  Unpolled events drop silently once pending_addr_events >= 16 or
  pending_dgram_events >= 32 per connection, or once g_quic_ep_events.len >=
  4096 with no free event nodes (see QUIC_EP_MAX_CONN_ADDR_EV,
  QUIC_EP_MAX_CONN_DGRAM_EV, QUIC_EP_MAX_GLOBAL_EVENTS).

## quic-probe-flag-handoff

- [quic/endpoint.goose:3643](../../quic/endpoint.goose#L3643) (`try_emit_ep_probe_packet`):
  Clears has_path_challenge and probe_uses_probing_addr and sets
  tx_override_probing = true after sealing a probing PATH_CHALLENGE;
  dplpmtud_probe_pending and has_dplpmtud_probe share the same 1-RTT
  packet-building path.

## stage-pipeline-bypass

- [grpc/server_dispatch_internal.goose:2220](../../grpc/server_dispatch_internal.goose#L2220) (`serve_web_http1_transport_stage`):
  Unlike serve_web_http1_transport (which runs execute_server_unary and
  run_server_pipeline_admission), this Stage overload calls
  grpc::dispatch_unary_stage directly when is_request(req) without running
  execute_pipeline.

## uring-tx-split-brain

- [server/reactor_accel_internal.goose:101](../../server/reactor_accel_internal.goose#L101):
  These globals hardcode 2048 elements separately from
  wk.accel.slot_uring_tx_rem_len/gen in net/accel.goose (also 2048). Legacy
  server::g_reactor_accel short-TX handlers read these arrays while worker
  handlers read wk.accel.slot_uring_tx_*; keep both sizes aligned with
  REACTOR_ACCEL_SLOTS.

## wsapoll-sharding

- [net/io_host_internal.goose:489](../../net/io_host_internal.goose#L489) (`host_epoll_shard_cap`):
  Returns HOST_EPFD_SHARD_CAP (4096) on non-Linux hosts (NET_HOST_MAX_LINKS on
  Linux). On Windows, shim/tcp.c allocates a dynamic WSAPoll array per handle
  inside g_win_poll_table (WING_POLL_MAX_HANDLES = 4096 handles); the inline
  comment on HOST_EPFD_SHARD_CAP names an older macro.

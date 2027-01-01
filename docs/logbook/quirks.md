# Wing logbook: quirks

Generated from `// Quirk(...):` tags by `goose-dev logbook`. Do not edit
manually.

## HPACK Static Table

- [spar/hpack.goose:703](../../spar/hpack.goose#L703):
  Indices 1..61 stay zero-copy in QuillView via QUILL_SRC_STATIC_BOTH; dynamic
  entries copy into scratch so later 01xxxxxx evictions cannot invalidate
  emitted slices.
- [spar/quill.goose:235](../../spar/quill.goose#L235) (`HPACK_STATIC_NAMES`):
  index 0 is unused so RFC 7541 1-based indices map directly. Both quill.goose
  and hpack.goose share this single source of truth.

## Quill Scratch

- [spar/h1.goose:85](../../spar/h1.goose#L85) (`H1SendMode`):
  quill_reset() requires u8[..16384]&, so H1Conn clears s.quill fields directly
  instead of embedding an unused 16 KiB scratch buffer.

## Quill Wire Pseudo

- [spar/h1.goose:416](../../spar/h1.goose#L416) (`parse_h1_request_line`):
  QUILL_SRC_STATIC_NAME reads val from scratch, not wire, so H1 pushes `:method`
  and `:path`/`:authority` with QUILL_SRC_WIRE and name_len = 0 (quill_find_id
  works; quill_name returns "").
- [spar/proxy.goose:240](../../spar/proxy.goose#L240) (`proxy_check_fwd_headers`):
  spar/h1.goose stores start-line :method/:path/:authority slots with name_len =
  0, so header presence checks use quill_find_id, never quill_name.

## goose-v2026.5-reflection

- [http/secret.goose:25](../../http/secret.goose#L25) (`zeroize_if_secret`):
  Goose v2026.5 has no type_is_struct guard (`fields<T>` errors on u8[..N],
  u8[>..], and enums) and ranks `E[..N]&` equal to `T&` (ambiguous overload).
  Nested structs containing Secret fields must define: fn zeroize_if_secret(s:
  MyStruct&) { http::zeroize_struct_secrets(s); }

## grpc-tx-frame-cap

- [grpc/server_dispatch_internal.goose:1276](../../grpc/server_dispatch_internal.goose#L1276) (`mux_tx_slice_and_consume`):
  Caps outbound DATA payloads at min(peer_max_frame_size, 16384) so encoded
  frames fit wire_chunk: u8[..16400] even when the peer negotiates larger
  frames.

## h2-data-frame-65520

- [client/session/h1_h2_internal.goose:2075](../../client/session/h1_h2_internal.goose#L2075) (`send_h2_chunked_request_body`):
  Caps outbound DATA payload at 65520 B (below H2_MAX_FRAME_SIZE_LIMIT) to leave
  16 B headroom in data_frame: u8[..65536] for the 9-byte H2 frame header.
  mux_queue_sending_bodies applies the same 65520 B cap.

## h2-outbound-frame-cap

- [client/session/h1_h2_internal.goose:1142](../../client/session/h1_h2_internal.goose#L1142) (`encode_h2_request`):
  Ignores max_send_window and splits outbound DATA and trailers at
  rfc::H2_DEFAULT_MAX_FRAME_SIZE (16384 B) instead of the peer
  SETTINGS_MAX_FRAME_SIZE. On any error, defer clears out and restores saved_dt.

## h2-rst-trailer-channel

- [client/session/h1_h2_internal.goose:1786](../../client/session/h1_h2_internal.goose#L1786) (`reset_h2_response_preserving_rst`):
  Preserves the peer RST_STREAM error code across http::reset_response by
  copying synthetic trailer x-wing-h2-rst-code back into resp.trailers.

## h3-uni-stream-ids

- [server/reactor_accel_internal.goose:1336](../../server/reactor_accel_internal.goose#L1336) (`h3_drain_qpack_streams`):
  Hardcodes server-initiated QUIC unidirectional stream IDs 3 (control in
  h3_send_uni_preambles), 7 (QPACK encoder), and 11 (QPACK decoder), relying on
  opening those three streams in fixed order (RFC 9000 Section 2.1).

## hpack-arena-floor

- [http2/hpack.goose:350](../../http2/hpack.goose#L350) (`insert_header`):
  arena_limit floors at 4096 B even when dt.max_allowed_size < 4096, while
  eviction uses dt.current_max_size. Entries exceeding current_max_size empty
  the table instead of failing (RFC 7541 Section 4.4).

## hpack-gen-wrap

- [http2/hpack.goose:86](../../http2/hpack.goose#L86) (`DynamicTable`):
  next_hpack_generation in http2/hpack_internal.goose skips 0 and wraps 255 ->
  1. A u8 generation can repeat after 255 inserts; hpack_hash_lookup guards
  against stale hits with entry_ref, dist < dt.count, !entry.never_index, and
  core::ct_eq_bytes.

## legacy-shutdown-route

- [grpc/server_dispatch_internal.goose:2613](../../grpc/server_dispatch_internal.goose#L2613) (`try_dispatch_connection_turn`):
  Matches literal "GET /shutdown " on H1 input when server.allow_shutdown_route
  is enabled and sets server.is_running = false on HTTP 200 before falling
  through to serve_web_http1.

## localhost-secure-cookie

- [cookie/engine.goose:448](../../cookie/engine.goose#L448) (`set_cookie_header`):
  Treats http://localhost as potentially trustworthy for Secure cookies and
  rejects unterminated DQUOTE values (RFC 6265).

## multi-shard-poll

- [net/io_host_loop_internal.goose:554](../../net/io_host_loop_internal.goose#L554) (`poll_multi_epoll_shards`):
  Drains every non-empty shard with timeout 0 first, then sleeps at most 5 ms on
  the first non-empty shard only if all shards returned 0. Prevents a blocking
  wait on shard 0 from starving sockets on higher shards.

## quic-bool-collapse-map

- [quic/endpoint.goose:283](../../quic/endpoint.goose#L283) (`QuicEpCredsState`):
  Resolved - 23 bool fields collapsed into 8 enum/mask fields (creds_state,
  hs_phase, close_state+close_kind, key_discard_mask, ack_pending_mask,
  path_probe_state, dplpmtud_state, flow_tx_mask); 13 orthogonal bool fields
  remain. QuicEpCredsState tracks per-connection server TLS credential
  provisioning inside QuicEpConnSlot. Collapsed from bool flags (see Quirk
  above). Default is None.

## quic-event-drops

- [quic/endpoint.goose:72](../../quic/endpoint.goose#L72) (`QUIC_EP_CID_LEN`):
  Unpolled events drop once pending_addr_events >= 16 or pending_dgram_events >=
  32 per connection, pending_events >= 1024 per endpoint, or
  g_quic_ep_events.len >= 4096 with no free/reclaimable nodes. Drops increment
  explicit counters in QuicEndpointDropStats (quic_endpoint_drop_stats /
  quic_endpoint_conn_drop_stats).

## quic-probe-flag-handoff

- [quic/endpoint_tx.goose:1083](../../quic/endpoint_tx.goose#L1083) (`try_emit_ep_probe_packet`):
  Transitions path_probe_state ChallengeProbing -> OverrideProbing after sealing
  a probing PATH_CHALLENGE; dplpmtud_state transitions share the same 1-RTT
  builder.

## uring-defer-taskrun-batch-cap

- [net/poller.goose:576](../../net/poller.goose#L576) (`uring_poll_open`):
  Linux io_uring DEFER_TASKRUN caps io_run_local_work() to ~20-40 items when
  min_complete <= 1, stranding remaining IORING_POLL_ADD_MULTI completions until
  extra io_uring_enter calls. SINGLE_ISSUER | COOP_TASKRUN | TASKRUN_FLAG |
  SUBMIT_ALL suppresses IPIs while draining the full ready batch in a single
  io_uring_enter.

## wsapoll-sharding

- [net/io_host_internal.goose:564](../../net/io_host_internal.goose#L564) (`host_epoll_shard_cap`):
  Returns HOST_EPFD_SHARD_CAP (4096) on non-Linux hosts (NET_HOST_MAX_LINKS on
  Linux). On Windows, shim/tcp.c allocates a dynamic WSAPoll array per handle
  inside g_win_poll_table (WING_POLL_MAX_HANDLES = 4096 handles); the inline
  comment on HOST_EPFD_SHARD_CAP names an older macro.

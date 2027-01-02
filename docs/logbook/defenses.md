# Wing logbook: defenses

Generated from `// Defense(...):` tags by `goose-dev logbook`. Do not edit
manually.

## 1xx Desync

- [spar/h1.goose:798](../../spar/h1.goose#L798):
  RFC 9110 Section 15.2 & RFC 9112 Section 6.3 forbid bodies and 101 on
  H2-forwarded interim 1xx; keep_alive and active stream must stay intact.

## Active Stream Wedge

- [spar/proxy.goose:579](../../spar/proxy.goose#L579):
  h2_step emits Effect.Send(RST_STREAM) directly on framing violations instead
  of Deliver(StreamReset); release the proxy slot and reset H1.

## Authority/Host Confusion

- [spar/proxy.goose:213](../../spar/proxy.goose#L213) (`proxy_check_req_authority`):
  RFC 9113 Section 8.3.1 requires valid authority syntax on :authority and Host,
  and ASCII case-insensitive equality when both exist.

## Boundary Burst

- [core/time/gcra.goose:85](../../core/time/gcra.goose#L85) (`gcra_eval`):
  evaluates one GCRA admission without mutating caller state, returning
  `(decision, next_tat_ns)`. Unlike tumbling windows, idle expiry cannot permit
  2x.

## CL+TE Smuggling

- [spar/proxy.goose:239](../../spar/proxy.goose#L239) (`proxy_check_fwd_headers`):
  re-checks forwarded QuillView headers before transcoding.
- [spar/quill.goose:845](../../spar/quill.goose#L845):
  reject conflicting Transfer-Encoding and Content-Length in H1, and reject RFC
  9113 Section 8.2.2 connection-specific headers in H2.

## CONTINUATION Flood

- [core/time/airbrake.goose:88](../../core/time/airbrake.goose#L88) (`airbrake_note_cont`):
  increments `cont_count`; returns false once `max_cont` is reached.
- [spar/h2.goose:662](../../spar/h2.goose#L662):
  cap consecutive CONTINUATION frames per header block.

## CRIME/BREACH Compression Side Channel

- [spar/hpack.goose:941](../../spar/hpack.goose#L941):
  Disable Huffman on NeverIndexed fields.

## CVE-2019-9512 Ping Flood

- [core/time/airbrake.goose:113](../../core/time/airbrake.goose#L113) (`airbrake_check_ping`):
  charges one inbound non-ACK PING against `pol.ping_rule`.
- [spar/h2.goose:852](../../spar/h2.goose#L852):
  GCRA rate/burst cap on inbound non-ACK PING frames.

## CVE-2019-9515 Settings Flood

- [core/time/airbrake.goose:118](../../core/time/airbrake.goose#L118) (`airbrake_check_settings`):
  charges one inbound non-ACK SETTINGS against `pol.settings_rule`. Avoids
  monotonic pending-control counters that lock out long connections.
- [spar/h2.goose:448](../../spar/h2.goose#L448):
  GCRA cap on inbound non-ACK SETTINGS frames.

## CVE-2019-9518 Empty Frames

- [core/time/airbrake.goose:95](../../core/time/airbrake.goose#L95) (`airbrake_note_empty`):
  caps consecutive empty non-FIN DATA frames; resets the streak on any non-empty
  frame.
- [spar/h2.goose:724](../../spar/h2.goose#L724):
  cap consecutive empty non-FIN DATA frames.

## CVE-2023-44487 Rapid Reset

- [spar/h2.goose:781](../../spar/h2.goose#L781):
  continuous GCRA cap on inbound RST_STREAM frames.

## CVE-2023-44487 Rapid Reset / CVE-2025-8671 MadeYouReset

- [core/time/airbrake.goose:107](../../core/time/airbrake.goose#L107) (`airbrake_check_rst`):
  charges both inbound RST_STREAM frames and server-initiated stream rejects
  against one shared GCRA budget.

## CVE-2025-8671 MadeYouReset

- [spar/h2.goose:341](../../spar/h2.goose#L341) (`h2_reject_stream`):
  peer-triggered stream rejects share `rst_rule` with inbound RST_STREAM so
  forced server resets cannot bypass the Rapid Reset GCRA budget.

## Clock Drift

- [core/time/gcra.goose:61](../../core/time/gcra.goose#L61) (`gcra_clamp_drift`):
  clamps `tat_old` down if the clock stepped backward past `limit_window +
  GCRA_MAX_CLOCK_DRIFT_NS`, without dropping below an explicit `floor_tat`.

## Credential Remanence

- [spar/quill.goose:542](../../spar/quill.goose#L542) (`quill_reset`):
  wipes decoded scratch before reuse when any header carried
  QUILL_FLAG_NEVER_INDEX (authorization, cookie, set-cookie, or HPACK 0001xxxx).

## Error-Then-Close

- [spar/effect.goose:122](../../spar/effect.goose#L122) (`Effect`):
  Codecs never drop a connection before emitting their diagnostic reply. Store
  `pending_close` + `pending_wire_code`, return `Effect.Send`, and emit
  `Effect.Close` via `effect_close_pending()` next.
- [spar/h1.goose:286](../../spar/h1.goose#L286) (`h1_fail`):
  On Role.Server, writes an HTTP/1.1 4xx/5xx diagnostic reply and latches
  pending_close so Effect.Close fires on the next Flush/step. Drops directly if
  Client or if `out` cannot hold the full error reply without truncation.

## FastHookJwtGate

- [server/server_fast_l0_internal.goose:884](../../server/server_fast_l0_internal.goose#L884):
  Fall back to the full pipeline when the route requires JWT auth.

## FastReplyPrevalidate

- [server/server_fast_l0_internal.goose:682](../../server/server_fast_l0_internal.goose#L682):
  Validate fallible reply fields before emitting any bytes, because
  wire_buf_rollback is a no-op for grow-only `u8[>..]` output buffers.

## FlowControl/Truncation

- [spar/proxy.goose:612](../../spar/proxy.goose#L612):
  cap H1 body emission inside h1_step across phase transitions (ChunkSize ->
  ChunkData) without slicing data or falsifying eof.

## HandlerFail500

- [h1/fast.goose:1118](../../h1/fast.goose#L1118):
  Non-overflow handler errors emit 500 + close instead of growing TX to 16 MB.

## Integer Shift Overflow / FIND-401

- [spar/hpack.goose:330](../../spar/hpack.goose#L330):
  Reject continuation bytes past shift 28 or payload > 0x0F at shift 28 before
  shifting or adding.

## MemoSmuggle

- [h1/fast.goose:116](../../h1/fast.goose#L116) (`H1FieldsMemo`):
  Never stores CL or TE blocks; matches exact bytes plus trailing CRLF; always
  re-parses the request line and re-checks HTTP/1.1 Host and max_head_bytes.

## PRIORITY Flood

- [core/time/airbrake.goose:142](../../core/time/airbrake.goose#L142) (`airbrake_check_prio_update`):
  charges one inbound PRIORITY or PRIORITY_UPDATE frame.
- [spar/h2.goose:877](../../spar/h2.goose#L877):
  GCRA rate/burst cap on inbound PRIORITY frames.

## PartialBatch

- [h1/fast.goose:1241](../../h1/fast.goose#L1241) (`fast_serve_batch`):
  When a reply overflows the remaining `tx` slice, `H1Reply.spill` captures the
  full wire bytes into `ctx.pending_reply` so the handler executes once and is
  never replayed across flushes or `tx_over` growth.

## RFC 7541 Section 5.2 EOS & Padding

- [spar/hpack.goose:419](../../spar/hpack.goose#L419):
  Final state must accept EOS-prefix padding and last symbol must finish in the
  final byte (strictly <= 7 padding bits).

## RouteCacheDoubleFree

- [server/cache.goose:279](../../server/cache.goose#L279):
  Clear generation before recycling so copied HttpRouteCache handles fail
  ownership validation instead of double-freeing.

## Slowloris

- [core/time/airbrake.goose:83](../../core/time/airbrake.goose#L83) (`airbrake_header_expired`):
  returns true when an armed header/trailer deadline has elapsed.
- [spar/h1.goose:309](../../spar/h1.goose#L309) (`h1_wait_head_bytes`):
  Arms airbrake.header_deadline_ns once on byte 1 of an incomplete head or
  trailer block, emitting Effect.Timer; later partial reads check timeout and
  return NeedBytes.

## Stream Serialization

- [spar/proxy.goose:303](../../spar/proxy.goose#L303):
  Defer non-active streams even when p.queue is full so queue overflow never
  bypasses serialization or jumps ahead of queued FIFO entries.
- [spar/proxy.goose:359](../../spar/proxy.goose#L359):
  Never overwrite an active H2 stream ID.

## Tiny-DATA Flood

- [core/time/airbrake.goose:128](../../core/time/airbrake.goose#L128) (`airbrake_check_tiny_data`):
  charges non-FIN DATA payloads smaller than `pol.tiny_data_threshold`.
- [spar/h2.goose:730](../../spar/h2.goose#L730):
  GCRA cap on non-FIN DATA frames smaller than threshold.

## WsUpgradeOrigin

- [server/reactor_plaintext.goose:213](../../server/reactor_plaintext.goose#L213):
  Rebase `chunk` with `raw_off` so preliminary upgrade parsing and WS/h2c
  promotion apply suffix-relative `consumed` counts past drained GET requests.

## aba-uring-tag

- [net/io_host_internal.goose:237](../../net/io_host_internal.goose#L237) (`host_match_any_uring_tag`):
  Unpacks (op << 48) | (gen << 32) | slot, rejects HOST_URING_CANCEL_TAG and gen
  == 0, accepts in_use or Closing slots, and requires links[slot].gen == gen.
  Removing this check lets stale CQEs hijack recycled slots or drop Closing
  completions needed to leave quarantine.
- [net/io_host_loop_internal.goose:1127](../../net/io_host_loop_internal.goose#L1127) (`dispatch_uring_cqe`):
  Matches CQEs via host_match_any_uring_tag (rejecting CANCEL_TAG and gen == 0),
  routes Closing slots to handle_closing_uring_cqe, and recycles any attached
  pbuf bid on unmatched, Closing, or non-RECV completions.

## aba-wake-routing

- [server/reactor_async_internal.goose:152](../../server/reactor_async_internal.goose#L152) (`ParkedHttpRequest`):
  Identifies parked async work with the 4-tuple (conn_idx, link.raw, conn_seq,
  gen) where gen is non-zero and advances on reserve and release. Dropping any
  component allows stale wakes to hit a recycled slot.

## acme-https-default

- [client/acme.goose:111](../../client/acme.goose#L111):
  RFC 8555 Section 6.1 requires HTTPS. Plaintext HTTP is allowed only when both
  `https_only` and `ssrf_guard` are explicitly disabled and the session origin
  URL already uses `http://` (preventing https->http downgrade by default).

## acme-no-redirect

- [client/acme.goose:132](../../client/acme.goose#L132):
  RFC 8555 Section 6.1 / 6.2 - disable automatic redirect following on
  directory, nonce, and signed JWS requests to block downgrade/SSRF pivots.

## acme-slot-binding

- [auth/acme.goose:87](../../auth/acme.goose#L87) (`find_acme_challenge`):
  Verifies key_auth matches token + '.' + valid 43-char thumbprint before
  serving a slot; removing this lets a corrupt slot shadow a valid HTTP-01 entry
  (RFC 8555 Section 8.1).

## alg-confusion

- [auth/jwt.goose:518](../../auth/jwt.goose#L518) (`verify_jwt_hmac`):
  Rejects non-HMAC header.alg with AlgorithmMismatch before MAC verification;
  removing this obscures asymmetric-token confusion as SignatureInvalid (RFC
  8725 Section 3.1).

## alg-downgrade

- [auth/digest_internal.goose:233](../../auth/digest_internal.goose#L233) (`resolve_stale_digest_algo`):
  Keeps stored_algo when stale=true omits algorithm and rejects explicit non-MD5
  to MD5 downgrade; otherwise defaults silently downgrade SHA-256 to MD5 (RFC
  7616 Section 3.3).

## alpn-nul-empty

- [tls/handshake_internal.goose:285](../../tls/handshake_internal.goose#L285) (`is_valid_alpn_proto`):
  Rejects empty ALPN lists and protocol names containing NUL bytes (RFC 7301
  Section 3.1).

## altsvc-h3-ssrf

- [client/session/h3_internal.goose:121](../../client/session/h3_internal.goose#L121) (`resolve_h3_target_ip`):
  Validates Alt-Svc target host, port, and resolved IPs against
  session.ssrf_guard before opening UDP/QUIC; removing lets Alt-Svc headers
  reach loopback or metadata IPs.

## async-tx-stall

- [server/reactor_async_internal.goose:1842](../../server/reactor_async_internal.goose#L1842):
  Enforces TX-stall deadlines even when Slowloris phase limits are disabled.

## auth-retry-cookie-refresh

- [client/session/hop_auth_internal.goose:444](../../client/session/hop_auth_internal.goose#L444) (`prepare_auth_retry_hop`):
  Removes existing Cookie header before reloading jar after 401 Set-Cookie
  ingestion; removing keeps stale cookies when a 401 expires them.

## auto-short-raw

- [core/compress/stream.goose:435](../../core/compress/stream.goose#L435) (`try_resolve_auto_stream_format`):
  Delays past 2 bytes only for Zstd/Gzip/Zlib magic prefixes so valid <10-byte
  raw DEFLATE streams are not stalled waiting for extra header bytes.

## b64-canonical

- [core/crypto/base64.goose:444](../../core/crypto/base64.goose#L444) (`base64url_decode`):
  Rejects non-zero padding bits, len%4==1, malformed padding, and trailing bytes
  to prevent malleable encodings (RFC 4648 Section 3.5).

## b64-decode-zeroize

- [core/crypto/base64.goose:305](../../core/crypto/base64.goose#L305):
  Wipe SIMD decode scratch on every exit path.

## b64-rollback-zeroize

- [core/crypto/base64.goose:176](../../core/crypto/base64.goose#L176):
  Clear partial encoded bytes in slack capacity on overflow.

## basic-auth-bounds-reset

- [client/session/hop_auth_internal.goose:270](../../client/session/hop_auth_internal.goose#L270) (`compute_401_basic_header`):
  Sizes buffers for 128+1+128B credentials (zeroized on exit), checks
  auth-scheme delimiter boundaries, and resets auth_retried across redirects;
  removing truncates valid creds.

## bbr-ecn-alpha-bounds

- [quic/bbr.goose:203](../../quic/bbr.goose#L203) (`on_congestion_signal`):
  Clamps ecn_ce_count to new_acked_packets, uses mul_sat_u64, and caps
  ecn_alpha_scaled at 1024 to prevent u64 wrap and invalid ECN cuts.

## bhttp-decode-strict

- [http/bhttp.goose:178](../../http/bhttp.goose#L178) (`bhttp_decode_request`):
  Enforces lowercase field names via is_valid_header_name_h2, decodes leading
  1xx sections on known-length responses, and resets out on request error.

## bhttp-host-authority

- [http/codec_internal.goose:621](../../http/codec_internal.goose#L621) (`validate_bhttp_host_matches_authority`):
  Rejects duplicate Host headers or Host disagreeing with :authority per RFC
  9292 Section 3.4 / RFC 9113 Section 8.3.1, normalizing default ports.

## bidi-turn-budget

- [grpc/server_dispatch_internal.goose:2015](../../grpc/server_dispatch_internal.goose#L2015) (`step_mux_stream_bidi_fn`):
  Caps per-turn bidi dispatch at 64 LPM messages before compacting consumed RX
  slabs (mirrored in step_mux_stream_bidi_stage).

## bind-cookie-fold

- [http/bind.goose:668](../../http/bind.goose#L668):
  Joins multiple Cookie entries with "; " per RFC 9113 Section 8.2.3 and rejects
  overflow.

## bind-header-fold

- [http/bind.goose:180](../../http/bind.goose#L180) (`bind_single_header_field`):
  Combines repeated foldable headers per RFC 9110 Section 5.3 and fails closed
  on overflow or HEADER_FLAG_NO_COMMA_FOLD headers falling back to single-value
  lookup.

## bytebuilder-prefix-pop

- [core/io/cursor.goose:391](../../core/io/cursor.goose#L391) (`finish_prefix_be`):
  Pops b.offsets before bounds and max_body checks and resizes b.buf to start on
  overflow so rejected frames cannot leak entries in the 8-slot offset stack.

## cache-304-etag-match

- [http/cache/store_internal.goose:607](../../http/cache/store_internal.goose#L607):
  Rejects 304 responses whose ETag conflicts with the stored entry per RFC 9111
  Section 4.3.4 before mutating cached metadata or pairing bodies.

## cache-304-target-suffix

- [http/cache/store_internal.goose:658](../../http/cache/store_internal.goose#L658):
  Matches and strips stale bare/suffixed target headers.

## cache-dup-cc-directive

- [http/cache/internal.goose:119](../../http/cache/internal.goose#L119) (`apply_cache_control_numeric`):
  Marks freshness invalid when repeated max-age, s-maxage, or min-fresh
  directives disagree so a later laxer value cannot override an earlier stricter
  limit.

## cache-reval-valid-check

- [http/cache/internal.goose:822](../../http/cache/internal.goose#L822) (`matches_revalidated_entry`):
  Requires entry.is_valid && !entry.security_zeroed so invalidated slots cannot
  resurrect on 304; sibling guards check Cache-Group origin and 5xx codes.

## cache-strip-vary-304

- [http/cache/internal.goose:1404](../../http/cache/internal.goose#L1404) (`should_strip_from_cache`):
  Strips only listed private/no-cache fields, fails closed on >512 B combined
  Vary values, and merges multi-line 304 headers in two passes with rollback.

## cache-vary-hop-headers

- [client/session/stage_bricks_internal.goose:71](../../client/session/stage_bricks_internal.goose#L71) (`stage_cache_lookup`):
  Evaluates Vary against effective hop headers (including jar cookies) and
  rebuilds presence_mask on hits/304; removing serves cross-user Vary: Cookie
  hits.

## cache-writer-hash64

- [http/cache/internal.goose:413](../../http/cache/internal.goose#L413) (`cache_writer_lock_hash`):
  Derives a 64-bit SHA-256 prefix for single-flight WriterSlot matching so
  colliding 32-bit FNV-1a URLs cannot alias or release another URL's write lock.

## cancel-cqe-short-return

- [net/poller.goose:689](../../net/poller.goose#L689):
  If every reaped CQE was a stale or canceled POLL_REMOVE completion, keep
  waiting for the remaining timeout budget.

## casper-pad-ones

- [http/early_hints.goose:179](../../http/early_hints.goose#L179):
  Pad final partial byte with 1 bits so Golomb-Rice decoding sees an incomplete
  unary prefix at EOF instead of decoding trailing 0 bits as delta=0 duplicates.

## chacha-poly-boundary

- [core/crypto/chacha.goose:78](../../core/crypto/chacha.goose#L78) (`poly1305_mac`):
  Enforces 2^128 Poly1305 padding and AAD length binding across 16-byte
  boundaries (RFC 8439 Sections 2.5 and 2.8).

## chunk-ext-cap

- [http/headers/chunked.goose:365](../../http/headers/chunked.goose#L365) (`decode_chunked_body`):
  Rejects chunk extension lines over 1024 bytes with InvalidChunkExtension (RFC
  9112 Section 7.1.1).

## chunk-fsm-split-crlf

- [http/headers/chunked_fsm.goose:565](../../http/headers/chunked_fsm.goose#L565) (`chunk_fsm_feed`):
  Enforces CR then LF across chunk boundaries and latches sticky Error on bare
  LF/NUL/non-CR (RFC 9112 Section 7.1).

## chunk-overhead-ratio

- [http/headers/chunked.goose:65](../../http/headers/chunked.goose#L65) (`is_chunk_overhead_excessive`):
  Aborts chunked streams once framing overhead hits >=100 KiB and >75% of wire
  bytes to block micro-chunk/extension CPU DoS.

## chunk-size-trailer-strict

- [http/headers/chunked.goose:206](../../http/headers/chunked.goose#L206) (`parse_chunked_trailers_with_out`):
  Rejects space-before-colon in trailers and 64-bit chunk size overflow with
  ChunkSizeOverflow (RFC 9112 Section 7.1).

## chunked-ext-te-strict

- [http/headers/chunked_fsm.goose:196](../../http/headers/chunked_fsm.goose#L196) (`feed_chunk_hex_char`):
  Counts every chunk-size/BWS byte against ext_bytes, allows BWS before '=' in
  chunk-ext, and validates Transfer-Encoding params during tracking.

## chunked-premature-eof

- [client/stream_facade_internal.goose:173](../../client/stream_facade_internal.goose#L173) (`read_chunk_chunked`):
  Marks decoder Error and reader.finished on 0-byte incomplete reads (and
  read_all rolls back partial out); removing loops infinitely and emits
  truncated payloads.

## chunked-trailers-leftover

- [wire/h1_exchange.goose:464](../../wire/h1_exchange.goose#L464) (`feed_chunk_slice`):
  Fails closed on trailer buffer overflow (>4096B) or
  parse_chunked_trailers_with_out errors, preserving leftover bytes in
  conn.rx_buf; removing allows trailer smuggling.

## cl-comma-canonicalize

- [http/headers/internal.goose:129](../../http/headers/internal.goose#L129) (`canonical_content_length_value`):
  Replaces a validated identical comma-separated Content-Length list with its
  first decimal value so forwarding never emits the invalid list form (RFC 9110
  §8.6).

## client-cert-der-bounds

- [proxy/reverse_proxy.goose:157](../../proxy/reverse_proxy.goose#L157) (`append_proxy_client_cert_spill`):
  Clamps client_cert_der_len to client_cert_der.len before slicing; mismatched
  length metadata otherwise triggers a slice bounds abort.

## client-cert-nonempty

- [http/client_cert.goose:88](../../http/client_cert.goose#L88) (`parse_client_cert_chain`):
  Rejects empty or whitespace-only Client-Cert-Chain values before returning ok
  = true.

## client-egress-complete

- [client/session/pipeline_internal.goose:432](../../client/session/pipeline_internal.goose#L432) (`dispatch_client_egress_stage`):
  Dispatches both STAGE_ID_CLI_OUT_ALT_SVC and STAGE_ID_CLI_OUT_DECOMPRESS
  registered in DEFAULT_CLI_OUT_STAGES; omitting either silently skips
  HSTS/Alt-Svc/dict or decompression.

## closing-cqe-fd-leak

- [net/io_host_loop_internal.goose:829](../../net/io_host_loop_internal.goose#L829) (`handle_closing_uring_cqe`):
  Drains late CQEs for Closing slots across RECV, SEND, ACCEPT, CONNECT, and
  POLL_W, sets tx_notif_pending on F_MORE, closes any stray accepted fd (cqe.res
  > 0 on ACCEPT), and calls finalize_closing_host_slot so the slot is recycled
  only once all 7 inflight flags clear.

## comp-dict-match-bounds

- [http/codec_internal.goose:850](../../http/codec_internal.goose#L850) (`find_matching_dict_entry_index`):
  Requires non-empty id on id-match, picks longest match_pattern, enforces SFV
  types for match/ttl/type, and checks output cap in DCZ/DCB codecs.

## compress-hdr-atomic

- [server/pipeline_egress_internal.goose:183](../../server/pipeline_egress_internal.goose#L183) (`try_commit_compressed_response`):
  Records Vary, Content-Encoding, Content-Length removal, and ETag suffix before
  mutating res.body; rolls back all header edits if any step fails so a
  compressed body is never emitted without Content-Encoding or Vary:
  Accept-Encoding.

## compress-header-strict

- [core/compress/gzip.goose:238](../../core/compress/gzip.goose#L238) (`gzip_decompress`):
  Rejects reserved gzip FLG bits 0xE0, zlib CINFO>7, and trailing garbage.

## conn-retire-on-recv-err

- [grpc/client.goose:1114](../../grpc/client.goose#L1114):
  Any receive failure (EOF, socket error, CONTINUATION or framing error,
  control/window-update failure, or HPACK desync) can leave the connection
  closed, desynchronized, or with await_cont set on the shared hpack_idx slot.
  Setting recv_closed = true would otherwise let close_client_stream release a
  half-closed stream.

## connect-endstream-cursor

- [grpc/connect.goose:184](../../grpc/connect.goose#L184) (`parse_connect_end_stream`):
  Advances past metadata without jumping to EOF so trailing error objects cannot
  collapse to OK.

## connect-err-poison

- [net/http_connect.goose:162](../../net/http_connect.goose#L162) (`should_close_connection_on_connect_error`):
  Marks failed or 407 CONNECT sockets for closure so untrusted proxy state
  cannot return to pool.

## connect-header-snapshot

- [net/http_connect.goose:88](../../net/http_connect.goose#L88) (`sanitize_tunnel_headers_for_origin`):
  Checks Connection nominations against an immutable copy and zeroizes
  scratch/raw_buf on compaction; in-place writes corrupt Connection values and
  leak Proxy-Authorization.

## connect-prefix-smuggle

- [net/http_connect.goose:119](../../net/http_connect.goose#L119) (`verify_connect_tunnel_response`):
  Fails closed with TunnelBufferedTooManyBytes on trailing bytes after CONNECT
  200 CRLFCRLF and rejects non-200 replies.

## connect-tunnel-handoff

- [wire/h1_stream_transport.goose:456](../../wire/h1_stream_transport.goose#L456):
  RFC 9110 Section 9.3.6 bytes arriving after a 2xx CONNECT head belong to the
  tunnel, never res.body; keep them for subsequent recv_slice.

## content-encoding-digest-order

- [http/message_internal.goose:484](../../http/message_internal.goose#L484) (`decode_single_standard_encoding`):
  Fails closed on unknown Content-Encoding and verifies RFC 9530 Content-Digest
  before decompression.

## continuation-flood

- [client/session/h1_h2_internal.goose:1428](../../client/session/h1_h2_internal.goose#L1428) (`process_h2_continuation_frame`):
  While state.await_cont is set, accepts only CONTINUATION frames for the
  matching stream_id and bounds accumulated bytes to state.cont_buf (64 KiB).
- [grpc/server_dispatch_internal.goose:1826](../../grpc/server_dispatch_internal.goose#L1826) (`process_one_mux_frame`):
  While mux.await_cont is true, accepts only CONTINUATION frames for
  mux.cont_stream_id and caps mux.cont_buf at 64 KiB, sending
  GOAWAY(COMPRESSION_ERROR) if exceeded.

## cookie-count-cap

- [cookie/store.goose:273](../../cookie/store.goose#L273) (`parse_server_cookie_header`):
  Caps server-side parsed Cookie pairs at 100 to prevent flood amplification.

## cookie-fqdn-dot

- [cookie/canonical.goose:275](../../cookie/canonical.goose#L275) (`matches_domain`):
  Does not fold trailing-dot FQDNs in host-only matching to prevent cross-origin
  leakage (RFC 6055).

## cookie-import-psl-ctl

- [cookie/store.goose:459](../../cookie/store.goose#L459) (`import_netscape`):
  Rejects public-suffix supercookies and CTL bytes during Netscape jar import.

## cookie-jar-disabled

- [client/session/hop_context_internal.goose:595](../../client/session/hop_context_internal.goose#L595) (`ingest_hop_response_cookies`):
  Enforces session.enable_cookie_jar across all callers including
  streaming/upload hops.

## cookie-psl-party

- [cookie/policy.goose:257](../../cookie/policy.goose#L257) (`site_for_cookies_from_url`):
  Rejects empty/dot/bare-PSL hosts and uppercase opaque schemes in first-party
  checks.

## cookie-url-norm

- [cookie/parser.goose:306](../../cookie/parser.goose#L306) (`parse_canonical_cookie_url`):
  Strips userinfo/fragment from cookie URLs, normalizes dot-segments, and orders
  query before fragment.

## cork-chunk-partial

- [server/cork.goose:198](../../server/cork.goose#L198):
  Buffers unsent chunk tail when it fits in sc.buffer so retries never desync
  the HTTP/1.1 chunk stream; returns -1 on unrecoverable partial overflow.

## cork-vfd-err

- [server/cork.goose:80](../../server/cork.goose#L80):
  Propagates virtual-pipe body errors instead of returning partial w1 as
  success.

## corrupt-rio-quarantine-leak

- [net/io_host_loop_internal.goose:754](../../net/io_host_loop_internal.goose#L754):
  Clear inflight RIO flags before release/finalize because host.rio_cq is
  corrupt and closed right after this loop, so no future completion can drain
  quarantined Closing slots.

## corrupt-rio-quarantine-retire

- [server/reactor_accel_internal.goose:324](../../server/reactor_accel_internal.goose#L324):
  Clear stale RIO inflight flags so reactor_reset_accel_slot clears quarantine
  before returning slot to pool.

## cors-wildcard-lws

- [security/cors.goose:71](../../security/cors.goose#L71) (`add_allowed_origin`):
  Trims LWS before storing and matching '*' / 'null' origin patterns and rejects
  empty patterns so slots are not wasted or bypassed.

## creds-wipe-on-rotate

- [client/client.goose:788](../../client/client.goose#L788):
  Zeroize prior credentials and Digest challenge state before writing new values
  so stale secrets or nonces never persist across rotation.

## critical-ext-truncation

- [tls/pki_x509_ext_internal.goose:662](../../tls/pki_x509_ext_internal.goose#L662) (`read_cert_extensions`):
  Returns false on malformed extension elements instead of breaking; silent
  break skips subsequent critical extensions (RFC 5280 Section 4.2).

## csrf-fetch-metadata

- [security/csrf.goose:179](../../security/csrf.goose#L179) (`parse_sec_fetch_site`):
  Maps empty Sec-Fetch-Site to Unknown and gates same-site GET/iframe access on
  allow_same_site.

## csrf-nonempty-rules

- [security/csrf.goose:249](../../security/csrf.goose#L249) (`add_trusted_origin`):
  Rejects empty trusted origins and empty or non-'/'-prefixed exempt paths so
  misconfiguration cannot exempt all routes.

## csrf-path-canon

- [security/csrf.goose:455](../../security/csrf.goose#L455) (`extract_fetch_context`):
  Canonicalizes extracted paths through server::canonicalize_route_path
  (clearing ctx.path on failure) to match RadixTree routing.

## ct-compare-barrier

- [core/crypto/ct.goose:75](../../core/crypto/ct.goose#L75):
  Barrier both the OR-reduced accumulator and final decision bit so -O2/-O3/LTO
  cannot fold XOR/OR reductions into early-exit branches on secret bytes.

## cve-2019-9512

- [server/h2_mux_streams_internal.goose:123](../../server/h2_mux_streams_internal.goose#L123):
  Cap un-drained PING ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES. Counter
  is already incremented in http2::on_ingress_frame_header; do not double-count.

## cve-2019-9515

- [server/h2_mux_frames_internal.goose:255](../../server/h2_mux_frames_internal.goose#L255):
  Cap un-drained SETTINGS ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES.
  Counter is already incremented in http2::on_ingress_frame_header; do not
  double-count.

## decomp-bomb-4gib

- [grpc/server_dispatch_internal.goose:279](../../grpc/server_dispatch_internal.goose#L279) (`append_decompressed_stream_span`):
  Rejects byte offsets above 0xFFFFFFFF (4 GiB) before narrowing to
  MessageSpan.offset: u32, caps stream entries via MessageSpan[..32], and bounds
  gzip expansion with calc_grpc_gzip_limit.

## decompression-bomb

- [core/compress/stream.goose:68](../../core/compress/stream.goose#L68) (`ZSTREAM_MAX_IN_BUF_BYTES`):
  Caps buffered compressed bytes in `ZStreamDecompressor.in_buf` when callers
  feed incomplete frames without reaching a terminal trailer or error.
- [core/compress/stream.goose:525](../../core/compress/stream.goose#L525) (`calc_stream_step_limit`):
  Intersects remaining `max_output_bytes` quota with caller fixed buffer
  headroom before decoding so neither counter overflow nor silent truncation can
  occur.

## deferred-task-reentrancy

- [net/event_loop.goose:366](../../net/event_loop.goose#L366):
  Snapshot pending tasks and reset deferred_count before invoking TaskFn so
  full-queue callbacks can defer new tasks immediately and reentrant drains
  cannot drop queued tasks.

## diag-crlf-escape

- [http/headers.goose:225](../../http/headers.goose#L225) (`escape_diagnostic_control_chars`):
  Escapes CR, LF, NUL, and control bytes in untrusted tokens so diagnostic logs
  cannot forge entries.

## dict-decode-before-store

- [client/session/hop_auth_internal.goose:648](../../client/session/hop_auth_internal.goose#L648) (`process_dictionary_response`):
  Decompresses dcz/dcb and verifies magic/hash before inserting out[prev_len..]
  into dict_cache; inserting raw_body poisons the cache on decode failure.

## dict-id-sfv-escape

- [http/compression_dict.goose:175](../../http/compression_dict.goose#L175) (`format_dictionary_id_header`):
  Enforces ASCII printable bytes, escapes backslash and quote, and rolls back
  out on overflow (RFC 9842 Section 2.1, RFC 9651 Section 3.3.3).

## dict-origin-port0

- [http/compression_dict.goose:430](../../http/compression_dict.goose#L430):
  Use url::serialize_origin so explicit :0 is preserved while default ports
  (:443/:80) are stripped and IPv6/zone IDs are canonicalized.

## dict-origin-scheme

- [http/message_internal.goose:564](../../http/message_internal.goose#L564):
  Require scheme-qualified entry.origin to prevent http/https aliasing on the
  same host and port (RFC 9842 Section 6.1).

## dict-stage-order

- [client/session/stage_bricks_internal.goose:306](../../client/session/stage_bricks_internal.goose#L306) (`stage_client_dict_negotiate`):
  Emits or clears Dictionary-ID per active cache entry so delta updates do not
  desync from body decompression (RFC 9842 Section 2.1).
- [wire/pipeline.goose:295](../../wire/pipeline.goose#L295) (`DEFAULT_CLI_OUT_STAGES`):
  Runs STAGE_ID_CLI_OUT_DECOMPRESS before STAGE_ID_CLI_OUT_ALT_SVC so
  Use-As-Dictionary updates cannot overwrite the active dictionary before
  decompression (RFC 9842 Section 2.1).

## digest-combined-and-cap

- [http/digest_fields.goose:138](../../http/digest_fields.goose#L138) (`verify_request_content_digest`):
  Combines all Digest field lines up to 4096 B before verification and routes
  Want-*-Digest through a capacity-guarded 4096 B buffer.

## digest-no-basic-downgrade

- [client/session/hop_auth_internal.goose:433](../../client/session/hop_auth_internal.goose#L433):
  Refuse cleartext Basic fallback when the caller requested Digest-only auth
  (--digest) or when the server offered a Digest challenge that failed.

## digest-wipe-atomic

- [auth/digest.goose:187](../../auth/digest.goose#L187) (`compute_digest_response`):
  Clears out_header on failure and zeroizes HA1/A3 intermediates before return.

## disposition-crlf

- [http/multipart.goose:179](../../http/multipart.goose#L179) (`format_content_disposition`):
  Rejects CR, LF, and NUL bytes in name and filename before quoting to stop
  header injection.

## dns-cache-clock-skew

- [dns/internal.goose:141](../../dns/internal.goose#L141) (`eval_cache_entry_status`):
  Rejects backward clock skew and saturates ttl + stale_ttl_sec in u64; removing
  either returns Fresh for future timestamps or wraps large TTLs past expiry.

## dns-nxdomain-quota

- [dns/cache.goose:260](../../dns/cache.goose#L260) (`AddrCache`):
  Caps negative entries at `max_negative_entries` and prevents negative inserts
  from evicting fresh unrelated positive entries so NXDOMAIN floods cannot flush
  hot positive entries.

## dns-ttl-msb-clamp

- [dns/internal.goose:1096](../../dns/internal.goose#L1096) (`process_answer_rr`):
  Clamps TTLs with bit 31 set to 0 before caching; keeping the raw u32 turns
  invalid negative TTLs into ~68-year cache lifetimes.

## doh-query-sep

- [dns/doh.goose:94](../../dns/doh.goose#L94) (`build_doh_get_url`):
  Selects ?dns=, dns=, or &dns= based on base_url query state; unconditionally
  appending ?dns= produces malformed duplicate '?' delimiters.

## doh-response-verify

- [client/stream_facade_internal.goose:547](../../client/stream_facade_internal.goose#L547) (`doh_query`):
  Validates NOERROR, question match, and tx_id (tx_id on POST, 0 on GET) and
  clones trust_store/insecure_skip_verify; removing allows SERVFAIL acceptance
  or TLS policy drift.

## dos-calm-abort

- [wire/hpack.goose:475](../../wire/hpack.goose#L475):
  Stop on ENHANCE_YOUR_CALM to block post-limit decoding; RFC 9113 Section 4.3
  requires COMPRESSION_ERROR when aborting before end of src.

## dpop-alg-jwk-binding

- [auth/dpop_claims.goose:153](../../auth/dpop_claims.goose#L153) (`parse_dpop_header_jwk_info`):
  Enforces is_dpop_alg_jwk_compatible and public-only JWK checks; removing this
  allows alg/kty mismatches, use=enc, or off-curve EC points (RFC 9449 Section
  4.3).

## dpop-attach-vchar-rollback

- [auth/dpop.goose:275](../../auth/dpop.goose#L275) (`try_attach_dpop`):
  Requires strict VCHAR (0x21..0x7E) on proof and token, rejecting spaces and
  non-ASCII bytes, and restores/removes DPoP if setting Authorization fails.

## dpop-htu-authority

- [auth/dpop_claims.goose:35](../../auth/dpop_claims.goose#L35) (`normalize_dpop_target_uri`):
  Requires ASCII VCHAR bytes and non-empty parsed host before normalizing htu;
  otherwise empty hosts, invalid ports, or spaces bypass URI matching (RFC 9449
  Section 4.2).

## dpop-jti-iat-strict

- [auth/dpop.goose:159](../../auth/dpop.goose#L159) (`verify_dpop_proof`):
  Rejects missing/empty jti, non-positive iat, symmetric algs, and private-seed
  keys (RFC 9449 Section 4.3).

## dpop-jwk-reset

- [auth/dpop_leaf_internal.goose:165](../../auth/dpop_leaf_internal.goose#L165) (`verify_dpop_jwk`):
  Resets info.valid=false before parsing non-object or duplicate jwk members.

## dpop-uniq-and-htu

- [server/pipeline_internal.goose:244](../../server/pipeline_internal.goose#L244) (`evaluate_server_dpop_auth`):
  Rejects duplicate DPoP headers (RFC 9449 Section 4.3) and reconstructs
  absolute http(s)://host+path htu from origin-form req.url.

## driver-int-format

- [net/driver/manager.goose:283](../../net/driver/manager.goose#L283) (`format_driver_summary`):
  Delegates integer formatting to core::format_i64_dec; custom while v > 0 loops
  drop negative values and emit empty strings.

## dup-auth-header

- [http/request.goose:473](../../http/request.goose#L473) (`bearer_token`):
  Rejects duplicate Authorization headers so proxies cannot disagree.

## duration-ms-precision

- [core/time/duration.goose:102](../../core/time/duration.goose#L102) (`format_subsecond_duration`):
  Passes full nanosecond remainder with width 6 when formatting milliseconds so
  sub-microsecond digits are not silently truncated.

## ec-stack-scrub

- [core/crypto/ecdsa.goose:25](../../core/crypto/ecdsa.goose#L25) (`EC_SCRUB_SCALAR_BYTES`):
  Bounded volatile stack scrubs sized above measured GCC -O2/-O3 peak frame
  depths (scalar 176B, native P-256 <=2.6 KiB, bignum pubkey <=16.3 KiB, bignum
  ECDH/ECDSA <=50.8 KiB) so secret limbs are wiped without paying 128 KiB memset
  on shallow EC paths.

## ecdsa-der-range

- [core/crypto/ecdsa.goose:236](../../core/crypto/ecdsa.goose#L236) (`ecdsa_p256_decode_der_sig`):
  Rejects r or s outside [1, P256_ORDER - 1] before copying into out_raw,
  preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.
- [core/crypto/ecdsa.goose:493](../../core/crypto/ecdsa.goose#L493) (`ecdsa_p384_decode_der_sig`):
  Rejects r or s outside [1, P384_ORDER - 1] before copying into out_raw,
  preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.

## ech-alpn-isolation

- [tls/ech.goose:191](../../tls/ech.goose#L191) (`validate_ech_alpn_negotiation`):
  Restricts accepted ECH to inner ALPN and rejected ECH to outer ALPN to prevent
  cross-hello ALPN leakage.

## ech-fresh-only

- [client/client.goose:1279](../../client/client.goose#L1279) (`resolve_ech_config`):
  Queries dns_cache with now_sec and accepts only Fresh entries into a clean
  try_set buffer; passing 0 or accepting Stale serves expired ECH configs
  indefinitely.

## ech-slot-reset

- [tls/ech_internal.goose:526](../../tls/ech_internal.goose#L526) (`zeroize_ech_client_state`):
  Wipes HPKE and inner transcript secrets and resets all EchClientState fields
  so pooled PureTlsHsExt reuse cannot leak prior ECH mode, SNI, or transcript
  state.

## ed25519-ct-table-scan

- [core/crypto/fe25519_internal.goose:661](../../core/crypto/fe25519_internal.goose#L661) (`ge_select_base_ct`):
  Scans all 8 entries unconditionally via ct_barrier_u32 so cache lines and
  branches are independent of the secret scalar nibble.

## edge-head-matches-get

- [server/edge_filter.goose:93](../../server/edge_filter.goose#L93):
  Applies GET-scoped rules to HEAD because match_route falls back HEAD -> GET
  (RFC 9110 Section 9.3.2).

## edge-prefix-boundary

- [server/edge_filter.goose:84](../../server/edge_filter.goose#L84) (`edge_rule_scope_matches`):
  Strips trailing slash on rule.path_prefix and requires end-of-path or '/'
  boundary after canonicalization; removing lets '/admin' match
  '/administrator'.

## edge-rl-preserve-freelist

- [security/rate_limit_internal.goose:644](../../security/rate_limit_internal.goose#L644):
  Temporarily clear free_head around nest_arena_acquire so pushing a new larger
  slot never pops and orphans a smaller free slot's sub-arena spans.

## edge-unreported-ready

- [net/poller_internal.goose:136](../../net/poller_internal.goose#L136) (`apply_trigger_clear_mask`):
  Clears only the reported triggered mask in Edge mode; clearing all ready bits
  drops unpolled write/error readiness.

## egress-compress-vary-etag

- [server/pipeline.goose:698](../../server/pipeline.goose#L698) (`client_accepts_encoding`):
  Tokenizes Accept-Encoding strictly and checks q=0 via is_zero_qvalue; removing
  falsely matches zstd;q=0 or x-br (RFC 9110 Section 12.5.3).
- [server/pipeline_egress_internal.goose:706](../../server/pipeline_egress_internal.goose#L706) (`dispatch_egress_pipeline`):
  Compresses and appends Accept-Encoding to existing Vary before computing ETag;
  removing drops Vary: Origin and miscomputes ETags.

## empty-gzip-flood

- [core/compress/stream.goose:636](../../core/compress/stream.goose#L636) (`MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS`):
  Bounds chained zero-output Gzip members inside one input buffer so crafted
  streams of empty headers/trailers cannot spin the decompression loop
  indefinitely.

## err-token-sanitize

- [http/headers.goose:411](../../http/headers.goose#L411) (`sanitize_untrusted_for_error`):
  Replaces CTL, CR, LF, DEL, and non-printable bytes with '?' in untrusted error
  text.

## expect-100-no-dup

- [server/reactor_async_internal.goose:1333](../../server/reactor_async_internal.goose#L1333):
  Keep sent_100_continue latched until emit_h1_response_and_check_close consumes
  it (or WS upgrade clears it) so split header/body requests never emit 100
  Continue twice.

## ext-header-quote-strict

- [http/ext_internal.goose:82](../../http/ext_internal.goose#L82) (`parse_altsvc_params`):
  Scans Alt-Svc and Link delimiters outside escaped quotes, validates proto/host
  syntax, keeps first rel/as, and rejects trailing tokens in Incremental.

## ext-placement

- [tls/handshake_internal.goose:422](../../tls/handshake_internal.goose#L422) (`validate_sh_or_hrr_extensions`):
  Rejects extensions disallowed by RFC 8446 Section 4.2 Table 2 in ServerHello
  or HRR; omitting lets peers smuggle EncryptedExtensions-only extensions before
  encryption.

## fail-open-sig

- [tls/pki_crl_internal.goose:98](../../tls/pki_crl_internal.goose#L98) (`x509_crl_read_outer_sig`):
  Requires unused_bits == 0 and non-empty CRL signature BIT STRING; removing
  admits empty outer CRL signatures (RFC 5280 Section 5.1).
- [tls/pki_ocsp_internal.goose:361](../../tls/pki_ocsp_internal.goose#L361) (`x509_ocsp_read_basic_sig`):
  Requires unused_bits == 0 and non-empty OCSP signature BIT STRING; removing
  admits empty BasicOCSPResponse signatures (RFC 6960 Section 4.2.1).
- [tls/pki_x509_ext_internal.goose:801](../../tls/pki_x509_ext_internal.goose#L801) (`x509_read_outer_signature`):
  Requires unused_bits == 0 and non-empty signature BIT STRING; removing lets
  empty or padded outer signatures pass X.509 parsing (RFC 5280 Section
  4.1.1.3).
- [tls/x509_san.goose:364](../../tls/x509_san.goose#L364) (`x509_verify_cert_signature`):
  Returns Alert.BadCertificate when signature_value or tbs_cert is empty;
  returning CloseNotify treats unsigned certificates as valid (RFC 5280 Section
  4.1.1.3).

## fast-loop-guard

- [core/compress/deflate.goose:1164](../../core/compress/deflate.goose#L1164):
  Requires >=8 input bytes (64-bit refill -> >=56 valid bits, covering max
  48-bit match+dist) and >=260 output/quota bytes per iteration.

## fe9-ct-reduce

- [core/crypto/fe25519_internal.goose:428](../../core/crypto/fe25519_internal.goose#L428) (`fe9_tobytes`):
  Conditional subtraction of p uses carry-out q in {0,1} with zero branches.

## forwarded-rtl-unbounded

- [server/pipeline.goose:538](../../server/pipeline.goose#L538) (`step_forwarded_header_rtl`):
  Walks RFC 7239 Forwarded right-to-left with quote-aware comma splitting
  instead of a 32-element cap so leading entries cannot hide the real client IP.

## forwarded-strict-unique

- [http/meta_internal.goose:178](../../http/meta_internal.goose#L178) (`apply_forwarded_param`):
  Rejects duplicate RFC 7239 parameters within an element and fails closed on
  malformed elements so forwarding parsers cannot disagree.

## frame-chop-zero-consume

- [http3/framing.goose:40](../../http3/framing.goose#L40) (`parse_frame_header`):
  Rejects truncated H3 frame varints without advancing cursor (RFC 9114 Section
  7.1).

## gcra-floor-clamp

- [core/time/gcra.goose:72](../../core/time/gcra.goose#L72):
  Never drop a penalized peer below floor_tat on backward clock steps.

## gcra-oversized-fallback

- [security/gcra.goose:144](../../security/gcra.goose#L144) (`check_gateway_rate_limit`):
  Routes client_id > 64B and saturated table misses to persistent
  limiter.fallback_cell; a per-call stack cell resets TAT and bypasses rate
  limiting.

## gcra-sat-bypass

- [core/time/gcra.goose:114](../../core/time/gcra.goose#L114):
  compare owed <= headroom instead of sub_sat(add_sat(tat_base, delta), win) so
  saturating tat_new or limit_window_ns at U64_MAX cannot collapse t_allow to 0
  and fail open.

## gcra-slot-reuse-reset

- [security/rate_limit_internal.goose:160](../../security/rate_limit_internal.goose#L160) (`allocate_client_entry`):
  Reuses deactivated !in_use slots before growing limiter.entries, clears
  entries on reset, and allocates a slot when penalizing unseen clients.

## grpc-cget-unary-only

- [grpc/server_dispatch_internal.goose:1571](../../grpc/server_dispatch_internal.goose#L1571):
  Connect GET omits POST/Content-Type checks and is restricted to NoSideEffects
  unary RPCs; non-NoSideEffects unary GET returns HTTP 405 with Allow: POST.

## grpc-encoding-mismatch

- [grpc/server_dispatch_internal.goose:329](../../grpc/server_dispatch_internal.goose#L329) (`validate_and_decompress_client_stream`):
  Rejects unsupported grpc-encoding values with gRPC status 12 and rejects
  frames carrying the compressed flag when encoding is identity.

## grpc-h2-stream-admission

- [grpc/server_dispatch_internal.goose:1640](../../grpc/server_dispatch_internal.goose#L1640) (`handle_mux_headers_frame`):
  Rejects trailing HEADERS without END_STREAM and rejects new streams that are
  even or follow mux.goaway_sent. Exceeding GRPC_H2_MAX_STREAMS (16) answers
  with RST_STREAM(REFUSED_STREAM) without closing the connection.

## grpc-ka-nonblocking-poll

- [grpc/client.goose:1394](../../grpc/client.goose#L1394):
  Never return 0 to recv_slice because blocking TCP sockets treat timeout_ms ==
  0 as an unbounded recv(); 1 ms polls buffered PING ACKs first.

## grpc-lpm-min-len

- [grpc/server_internal.goose:649](../../grpc/server_internal.goose#L649) (`decode_and_validate_single_lpm`):
  Rejects request bodies shorter than the 5-byte LPM header with InvalidArgument
  so empty RPC bodies are not accepted as valid frames.

## grpc-message-cap

- [grpc/status.goose:78](../../grpc/status.goose#L78) (`decode_message`):
  Stops decoding at 256 bytes and uses try_push so oversized grpc-message
  headers cannot abort bounded output buffers.

## grpc-message-encode-cap

- [grpc/status.goose:56](../../grpc/status.goose#L56) (`encode_message`):
  Reserves 3 bytes per %XX escape against max_out_len and uses
  try_push/try_append so encoding cannot overflow or split escapes.

## grpc-meta-crlf

- [grpc/internal.goose:92](../../grpc/internal.goose#L92) (`is_valid_custom_metadata`):
  Rejects reserved keys, non-[a-z0-9._-] key bytes, and CR/LF/CTL/NUL values so
  custom metadata cannot inject gRPC-Web trailers or spoof grpc-status.

## grpc-mux-lpm-peek

- [grpc/server_dispatch_internal.goose:667](../../grpc/server_dispatch_internal.goose#L667) (`peek_mux_rx_bytes`):
  Reads a bounded byte range directly from rx_body or the slab chain so header
  checks and LPM extraction avoid copying the full remaining chain (O(N^2) DoS).

## grpc-mux-method-ct

- [grpc/server_dispatch_internal.goose:1518](../../grpc/server_dispatch_internal.goose#L1518):
  Rejects non-POST (except Connect unary GET) and missing/unsupported
  content-type before routing built-in Health/Reflection or streaming handlers.

## grpc-mux-sibling-iso

- [grpc/client.goose:2013](../../grpc/client.goose#L2013):
  Mark retiring connections no_new_exchanges and release this stream slot so
  active sibling streams keep their socket and queued mux headers.

## grpc-mux-slot-drain

- [grpc/server_dispatch_internal.goose:1748](../../grpc/server_dispatch_internal.goose#L1748):
  Response already ended before client END_STREAM; drop post-response DATA,
  refund conn and stream WU, and release the slot on END_STREAM.

## grpc-mux-tx-cap

- [grpc/server_dispatch_internal.goose:767](../../grpc/server_dispatch_internal.goose#L767):
  Caps queued outbound slab bytes at GRPC_H2_MAX_CONN_TX_BYTES so
  INITIAL_WINDOW_SIZE=0 peers cannot grow tx_slabs without bound.

## grpc-no-path-fallback

- [grpc/server.goose:1693](../../grpc/server.goose#L1693) (`decode_hpack_request_into_pending`):
  Clears pending.url when :path is missing so requests without :path fail path
  validation instead of routing to a fabricated service.

## grpc-path-cap

- [grpc/client.goose:134](../../grpc/client.goose#L134) (`build_request_headers`):
  Sizes path_buf to u8[..288] (max 258 bytes for two 128-byte segments plus
  slashes) so oversized names cannot abort.

## grpc-path-traversal

- [grpc/internal.goose:78](../../grpc/internal.goose#L78) (`is_valid_path_segment`):
  Backslash and percent can alter URL path splitting or encode dot segments.

## grpc-pseudo-status

- [grpc/internal.goose:272](../../grpc/internal.goose#L272) (`resolve_effective_http_status`):
  Reads :status when headers.status_code is 0 or 200 and rejects negative codes
  before u16 cast.

## grpc-server-path-cap

- [grpc/server_internal.goose:59](../../grpc/server_internal.goose#L59) (`register_method`):
  Guards service/method <= 128 bytes via try_set before assembling full_path in
  u8[..260], preventing registration aborts.

## grpc-stage-pipeline-admission

- [grpc/server_dispatch_internal.goose:2487](../../grpc/server_dispatch_internal.goose#L2487) (`serve_web_http1_transport_stage`):
  Match serve_web_http1_transport via execute_server_unary so Stage HTTP/1.1
  gRPC/Connect requests cannot bypass pipeline middleware.

## grpc-status-neg-code

- [grpc/status.goose:234](../../grpc/status.goose#L234) (`build_status_details`):
  Rejects negative i32 status codes before casting to u64 to prevent debug
  range-check aborts.

## grpc-web-framing

- [grpc/internal.goose:454](../../grpc/internal.goose#L454) (`parse_status_proto_field`):
  Rejects duplicate/reordered trailer frames, rolls back out on LPM overflow,
  and rejects >u32 status varints.

## grpc-web-strict

- [grpc/framing.goose:91](../../grpc/framing.goose#L91) (`decode_lpm_slice`):
  Rejects truncated 5-byte LPM prefixes, bad base64 padding, and missing/empty
  grpc-status without failing open to Ok.

## h1-101-no-body

- [wire/h1_exchange.goose:874](../../wire/h1_exchange.goose#L874) (`pump_empty_or_upgrade_response`):
  Ends HTTP/1.1 framing for 101/CONNECT-2xx, preserves tunnel bytes in
  conn.rx_buf, and disables keep-alive; removing hangs on EOF or leaks tunnel
  bytes into the pool.

## h1-1xx-cap

- [client/session/response_stream_internal.goose:431](../../client/session/response_stream_internal.goose#L431):
  Cap consecutive interim 1xx responses at 5 (RFC 9110 Section 15.2).
- [wire/h1_exchange.goose:1114](../../wire/h1_exchange.goose#L1114) (`execute_h1_exchange`):
  Bounds consecutive interim 1xx responses to 5 (6 iterations) and forbids TE/CL
  on 1xx; removing allows endless 1xx streams to hang clients or desync framing.

## h1-chunked-cumul-limit

- [server/h1_codec_internal.goose:931](../../server/h1_codec_internal.goose#L931) (`classify_partial_chunked_status`):
  Sums partial/complete chunk sizes against eff_body on UnexpectedEof so
  multi-chunk floods return ContentTooLarge before buffering up to 10 MiB;
  rejects ChunkSizeOverflow as BadRequest per RFC 9112 Section 7.1.

## h1-chunked-ready-and-hdr-cap

- [server/server.goose:1316](../../server/server.goose#L1316) (`is_chunked_body_ready`):
  Walks chunk lengths and validates trailers via parse_chunked_trailers;
  removing misfires on embedded 0\r\n\r\n sequences inside chunk payloads.
- [server/server_h1_internal.goose:962](../../server/server_h1_internal.goose#L962) (`handle_pipelined_parse_failure`):
  Bounds hdr_end + 4 <= 8192 via add_sat_i64; removing aborts or misclassifies
  >8 KB partial bodies.

## h1-cl-te-smuggle

- [wire/h1.goose:132](../../wire/h1.goose#L132) (`record_h1_framing_header`):
  Rejects duplicate Content-Length, duplicate/invalid Transfer-Encoding, and
  Content-Length+Transfer-Encoding co-presence on encode; removing enables
  request/response smuggling or chunk-framed desync (RFC 9112 §6.1, §6.2).

## h1-encode-atomic

- [wire/h1.goose:264](../../wire/h1.goose#L264) (`encode_h1_request_slices`):
  Uses try_append and rolls back out.resize(start_len) on overflow or validation
  failure; removing emits truncated HTTP/1.1 requests without terminating
  CRLFCRLF.

## h1-fast-ct-and-bounds

- [server/h1_codec.goose:250](../../server/h1_codec.goose#L250) (`parse_http1_wire_response`):
  Guards hdr_end + 4 <= 8192 before slicing header end; removing accepts
  oversized response headers.
- [server/h1_serialize_internal.goose:410](../../server/h1_serialize_internal.goose#L410) (`try_serialize_http1_fast_single_ct`):
  Verifies entry 0 is Content-Type before fast-path emission; removing emits
  wrong header names when another header occupies slot 0.

## h1-head-no-body

- [spar/h1.goose:824](../../spar/h1.goose#L824):
  RFC 9112 Section 6.3 rule 1 forbids response bodies for HEAD; consuming
  Content-Length or chunk bytes would desync the next keep-alive response.

## h1-header-strict

- [wire/h1_exchange.goose:232](../../wire/h1_exchange.goose#L232) (`parse_h1_header_block`):
  Rejects bare CR/LF, missing ':', invalid field names/values, and conflicting
  Content-Length headers; removing enables HTTP/1.1 response smuggling and pool
  desync.

## h1-host-chars

- [wire/h1.goose:72](../../wire/h1.goose#L72) (`is_valid_h1_host_value`):
  Rejects CTL, SP, DEL, and URI/header delimiters in Host; removing permits
  malformed or injected HTTP/1.1 Host lines on the wire.

## h1-incr-crlfcrlf

- [server/h1_codec_internal.goose:866](../../server/h1_codec_internal.goose#L866) (`scan_crlfcrlf_incremental`):
  Resumes CRLFCRLF scans from max(hdr_scan_cursor - 3, 0) instead of rescanning
  from offset 0 on fragmented reads.

## h1-iov-consume

- [server/h1_codec.goose:429](../../server/h1_codec.goose#L429) (`send_iovec_array_all`):
  Lets net::tcp_sendv consume cur in place (no double-skip) and tracks
  total_sent as i64.

## h1-iov-framing

- [server/h1_codec.goose:453](../../server/h1_codec.goose#L453):
  Rejects Transfer-Encoding/trailers and mismatched preset Content-Length before
  emitting raw unchunked iovec bytes (RFC 9112 Section 6.3).

## h1-request-line-syntax

- [http/headers.goose:1091](../../http/headers.goose#L1091) (`is_valid_request_line`):
  Validates request-line = method SP request-target SP HTTP-version and requires
  CRLF so malformed request lines cannot reach body framing (RFC 9112 §3, §3.1,
  §2.3).

## h1-stream-req-framing

- [wire/h1_stream_transport.goose:423](../../wire/h1_stream_transport.goose#L423) (`validate_h1_stream_request_framing`):
  Rejects outbound Transfer-Encoding and requires Content-Length to match
  req.body.len even for empty bodies before single-shot encode_h1_request.

## h1-stream-resp-framing

- [wire/h1_stream_transport.goose:139](../../wire/h1_stream_transport.goose#L139) (`read_h1_stream_final_head`):
  Rejects Transfer-Encoding/Content-Length on interim 1xx responses and
  Transfer-Encoding on HTTP/1.0 (RFC 9112 Sections 6.1 and 6.3).

## h1-swar-tchar

- [http/headers/lexical.goose:566](../../http/headers/lexical.goose#L566) (`scan_header_field_name_swar`):
  Validates every header-name byte against RFC 9110 Section 5.6.2 tchar classes
  so non-tchar delimiters cannot bypass header parsing.

## h1-te-cl-limits

- [server/h1_codec_internal.goose:520](../../server/h1_codec_internal.goose#L520) (`parse_http1_request_headers_fixed`):
  Validates Transfer-Encoding to reject HTTP/1.0 TE and non-chunked-final TE;
  removing hangs TE:gzip or permits smuggling (RFC 9112 Section 6.1).
- [server/stream_consumer.goose:103](../../server/stream_consumer.goose#L103) (`feed_http_stream_chunk`):
  Completes CL:0 immediately and enforces MAX_SERVER_BODY_LIMIT in stream
  entrypoints; removing fails empty streams or bypasses body caps.

## h1-te-close-delim

- [server/server_h1_internal.goose:221](../../server/server_h1_internal.goose#L221):
  Closes pipelined connection when non-chunked Transfer-Encoding forces
  close-delimited framing (RFC 9112 Section 6.3).

## h1-te-single-chunked

- [wire/h1_exchange.goose:71](../../wire/h1_exchange.goose#L71) (`validate_h1_outbound_te`):
  Rejects duplicate Transfer-Encoding entries and non-chunked final codings
  before serialization/send to prevent H1 request framing desync (RFC 9112
  Section 6.1).

## h2-1xx-cap

- [client/session/h1_h2_internal.goose:1329](../../client/session/h1_h2_internal.goose#L1329) (`apply_initial_h2_response_headers`):
  Bounds consecutive interim 1xx responses to 5 via
  http::validate_informational_response_count; without it a peer can stream
  unlimited 1xx header blocks until the read deadline expires (RFC 9110 Section
  15.2, Go #65035).

## h2-batch-auth-iso

- [client/session/h1_h2_internal.goose:3346](../../client/session/h1_h2_internal.goose#L3346):
  Partition batch multiplexing by socket_auth_binding so differing
  Authorization/Proxy-Authorization headers never share one H2 socket.

## h2-body-spill-isolation

- [server/h2_mux_streams_internal.goose:359](../../server/h2_mux_streams_internal.goose#L359) (`stash_pending_response_body`):
  Spills >8 KiB response tails into SpillSlabPool and resets stream on
  exhaustion; removing drops or corrupts unsent HTTP/2 response bodies.
- [server/h2_mux_streams_internal.goose:527](../../server/h2_mux_streams_internal.goose#L527) (`load_h2_stream_body`):
  Clears st.body after copying into out_req.body and releases spill slabs;
  removing leaks client request bytes into response DATA on partial send.

## h2-bodyless-data

- [http2/connection.goose:635](../../http2/connection.goose#L635) (`validate_data_stream_state`):
  Rejects non-empty DATA frames on 205 and any DATA on 204/304/1xx responses
  (RFC 9113 §8.1.1, RFC 9110 §15.3.6); empty 205 completion DATA stays valid.
- [proxy/h2_upstream.goose:1919](../../proxy/h2_upstream.goose#L1919) (`validate_up_data_stream_state`):
  Rejects upstream DATA frames on 204/205/304/1xx responses before queuing body
  events so the proxy cannot forward content for bodyless statuses.

## h2-cl-path-and-txn

- [http2/hpack.goose:1615](../../http2/hpack.goose#L1615) (`decode_hpack_to_map`):
  Rejects >19-digit Content-Length, empty/absolute :path (RFC 9113 Section
  8.3.1), and rolls back partial headers on decode error.

## h2-coalesce-and-san

- [net/pool.goose:488](../../net/pool.goose#L488) (`matches_san_pattern`):
  Rejects trailing-dot, IPv4/numeric-TLD, and public-suffix wildcards; omitting
  enables overly broad wildcard matches (RFC 6125 Section 6.4.3).
- [net/pool.goose:534](../../net/pool.goose#L534) (`can_coalesce_h2_connection`):
  Requires matching origin port and rejects mTLS/custom-CA coalescing; omitting
  enables cross-port or cross-origin TLS session hijacking (RFC 9113 Section
  9.1.1).

## h2-conn-window-leak

- [server/h2_mux_frames_internal.goose:637](../../server/h2_mux_frames_internal.goose#L637) (`replenish_conn_window_direct`):
  Replenishes connection receive window on stream-level DATA errors and resets;
  removing wedges the connection after 65,535 B (RFC 9113 Section 6.9).

## h2-ctrl-flood

- [http2/internal.goose:416](../../http2/internal.goose#L416) (`check_h2_control_frame_flood`):
  Enforces both a millisecond TokenBucket and un-flushed pending ACK cap on
  non-ACK PING/SETTINGS frames so drained floods still emit
  GOAWAY(ENHANCE_YOUR_CALM) (CVE-2019-9512 / CVE-2019-9515).

## h2-fc-buffered-first

- [client/session/h1_h2_internal.goose:2035](../../client/session/h1_h2_internal.goose#L2035):
  Drain already-buffered frames in rx_accum before blocking on recv_slice so an
  early END_STREAM or WINDOW_UPDATE already read cannot stall until timeout.

## h2-frame-rules

- [wire/h2.goose:429](../../wire/h2.goose#L429) (`decode_h2_frame_header`):
  Validates frame size, stream-ID association, and frame-type length via
  http2::validate_frame_header_rules; removing accepts illegal frames such as
  PING on stream 1 (RFC 9113 Section 4.2).

## h2-frame-validation

- [client/session/h1_h2_internal.goose:1593](../../client/session/h1_h2_internal.goose#L1593) (`process_h2_non_stream_frame`):
  Rejects PUSH_PROMISE, validates stream-ID frame association, checks GOAWAY
  last_stream_id >= stream_id on the active stream, guards WINDOW_UPDATE against
  zero and 31-bit overflow, and queues frames only for odd stream IDs <
  conn.next_h2_stream_id.

## h2-goaway-parity

- [rfc/h2.goose:124](../../rfc/h2.goose#L124) (`validate_goaway_last_stream_id`):
  Enforces peer-initiated stream parity on GOAWAY Last-Stream-ID so peers cannot
  acknowledge self-initiated streams (RFC 9113 Section 6.8).

## h2-head-no-body

- [spar/h2.goose:486](../../spar/h2.goose#L486) (`h2_validate_headers_body_state`):
  RFC 9113 Section 8.1 and RFC 9112 Section 6.3 rule 1 forbid a response body
  for HEAD/204/205/304/1xx; keep Content-Length metadata but expect zero bytes.

## h2-header-name-cap

- [server/h2_mux_types_internal.goose:538](../../server/h2_mux_types_internal.goose#L538) (`encode_h2_response_headers_block`):
  Sizes lower_name to 256 B and guards name_slice.len <= lower_name.cap before
  lowercasing; removing aborts on response header names > 64 B.
- [server/h2_mux_types_internal.goose:760](../../server/h2_mux_types_internal.goose#L760) (`encode_h2_response_trailers_block`):
  Sizes lower_name to 256 B and guards name_slice.len <= lower_name.cap before
  lowercasing; removing aborts on trailer header names > 64 B.

## h2-headers-bounds

- [grpc/server.goose:1742](../../grpc/server.goose#L1742):
  Passes no_rfc7540_priorities=false so RFC 9113 Section 6.2 padding bounds (1 +
  prio + pad_len <= payload.len) and self-dependency rejection (stream_dep !=
  hdr.stream_id) are both enforced by the shared http2 helper.

## h2-https-transport

- [server/h2_mux_streams_internal.goose:595](../../server/h2_mux_streams_internal.goose#L595):
  Derive is_https from actual TLS transport (not peer-forged :scheme on h2c).

## h2-max-header-list-size

- [server/h2_mux_frames_internal.goose:452](../../server/h2_mux_frames_internal.goose#L452) (`commit_decoded_h2_header_block`):
  Passes sess.conn.max_header_list_size to decode_hpack_to_map instead of a
  literal 16384; removing ignores server max_header_bytes settings.

## h2-mux-win-cap

- [client/session/h1_h2_internal.goose:573](../../client/session/h1_h2_internal.goose#L573) (`H2_MUX_MAX_WIN_ENTRIES_PER_SLOT`):
  Bounds retained per-slot WINDOW_UPDATE entries so a peer cycling stream IDs
  cannot grow g_h2_mux_wins without bound while existing entries still update in
  place.

## h2-no-end-stream-wu

- [server/h2_mux_frames_internal.goose:662](../../server/h2_mux_frames_internal.goose#L662) (`replenish_ingress_data_windows`):
  Skips stream window updates when is_end_stream is set and checks
  !st.body_received before deferred flush; removing sends redundant
  WINDOW_UPDATE on half-closed streams (RFC 9113 Section 6.9).

## h2-partial-no-spin

- [server/server_transport_internal.goose:260](../../server/server_transport_internal.goose#L260):
  Returns handled=0 when no bytes were consumed or emitted so loops wait in
  recv.

## h2-pseudo-validate

- [client/session/h1_h2_internal.goose:942](../../client/session/h1_h2_internal.goose#L942):
  Enforce RFC 9113 Section 8.3.1 / RFC 8441 Section 4 validation on custom
  pseudo_header_order presets matching wire::encode_hpack_pseudo_fields.

## h2-rejected-continuation

- [server/h2_mux_streams_internal.goose:864](../../server/h2_mux_streams_internal.goose#L864) (`accumulate_rejected_headers_block`):
  Retains continuation_stream_id until END_HEADERS on stream-level rejections
  and decompresses rejected HEADERS; removing causes false GOAWAY and HPACK
  desync (RFC 9113 Section 4.3).

## h2-rst-conn-window

- [http2/connection.goose:470](../../http2/connection.goose#L470) (`on_ingress_frame_header`):
  Charges DATA on reset streams to conn_recv_window and fails with
  FLOW_CONTROL_ERROR on underflow (RFC 9113 Section 6.9).

## h2-rt-flow-ctrl

- [client/session/realtime_internal.goose:1031](../../client/session/realtime_internal.goose#L1031) (`send_h2_realtime_data_frames`):
  Sends DATA in chunks bounded by peer send windows and live
  g_h2_mux_peer_max_frame (capped at 65520 B), pumping incoming H2 frames when
  either window <= 0 while preserving received peer DATA bytes into rx_data_out.

## h2-rt-partial-tx

- [client/session/realtime_internal.goose:1016](../../client/session/realtime_internal.goose#L1016) (`fail_h2_rt_partial_tx`):
  Aborts a truncated H2 WS/MASQUE message permanently once any chunk has already
  hit the wire (off > 0); failures at off == 0 stay retryable.

## h2-rt-win-sync

- [client/session/realtime_internal.goose:894](../../client/session/realtime_internal.goose#L894) (`apply_h2_rt_initial_window_delta`):
  Applies SETTINGS_INITIAL_WINDOW_SIZE delta to active stream once and to
  sibling WS/MASQUE H2 slots sharing both conn_id and global hpack_idx (RFC 9113
  §6.9.2).

## h2-rx-prepend

- [client/session/h1_h2_internal.goose:1880](../../client/session/h1_h2_internal.goose#L1880) (`prepend_h2_buffered_rx`):
  Prepends earlier queued/raw/residual bytes ahead of newly read socket bytes so
  frame order stays intact across flow-control waits and recv entry.

## h2-server-push-reject

- [client/session/h1_h2_internal.goose:1207](../../client/session/h1_h2_internal.goose#L1207) (`apply_h2_server_setting`):
  Rejects ENABLE_PUSH != 0 (client disables push in preface), bounds
  INITIAL_WINDOW_SIZE <= H2_MAX_WINDOW_SIZE and MAX_FRAME_SIZE to [16384,
  16777215], clamps MAX_CONCURRENT_STREAMS to 100 (retiring on 0), and records
  shrunk HEADER_TABLE_SIZE.

## h2-settings-bounds

- [wire/h2.goose:69](../../wire/h2.goose#L69) (`is_valid_wire_setting`):
  Rejects out-of-range HTTP/2 SETTINGS values before emitting the frame;
  removing emits invalid settings (RFC 9113 Section 6.5.2, RFC 8441 Section 3,
  RFC 9218 Section 5.1).

## h2-settings-server-push

- [http2/edge_session_outbound.goose:639](../../http2/edge_session_outbound.goose#L639) (`is_supported_edge_send_setting`):
  Validates outbound SETTINGS as receiver-is-client so a server never emits
  SETTINGS_ENABLE_PUSH=1 (RFC 9113 §6.5.2); removing causes peer GOAWAY.

## h2-slab-reclaim-err

- [server/h2_mux_streams_internal.goose:1080](../../server/h2_mux_streams_internal.goose#L1080) (`ingest_h2_server_frames`):
  Reclaims 64 KiB SpillSlabs via cleanup_h2_server_session on fatal ingress
  errors.

## h2-spanned-tx-txn

- [http2/edge_session_outbound.goose:427](../../http2/edge_session_outbound.goose#L427) (`emit_spanned_tx_chunks`):
  Gathers bytes non-destructively before `append_edge_frame` and pops/advances
  FIFO chunks only on success so a wire-out failure never drops queued body
  bytes.

## h2-spill-owner

- [client/session/response_stream_internal.goose:104](../../client/session/response_stream_internal.goose#L104):
  Match session_tag so one session closing (conn_id=1, stream_id=1) cannot drop
  another session's undrained H2 spill bytes.

## h2-spill-reclaim

- [client/response_stream.goose:65](../../client/response_stream.goose#L65):
  Reclaim only this session's global H2 spill bytes on every close path,
  including early aborts and connections already evicted from pool.

## h2-stream-err-boundary

- [server/h2_mux_streams_internal.goose:921](../../server/h2_mux_streams_internal.goose#L921) (`is_h2_stream_level_header_error`):
  Routes PROTOCOL_ERROR on an active stream HEADERS frame (except 0-byte
  non-END_HEADERS) to RST_STREAM instead of GOAWAY so one bad trailer cannot
  kill the connection (RFC 9113 Section 8.1).

## h2-stream-slot-rollback

- [http2/connection.goose:330](../../http2/connection.goose#L330):
  Roll back only the uncommitted slot/bitmap; release_active_stream_slot would
  decrement active_stream_count and evict existing SWAR keys.

## h2-trailer-allowlist

- [http2/hpack_internal.goose:623](../../http2/hpack_internal.goose#L623) (`is_forbidden_h2_trailer`):
  Rejects connection-specific and rfc::is_disallowed_trailer_field names when
  pseudo.is_trailer is set; removing accepts framing/auth headers in trailers
  (RFC 9110 Section 6.5.1).

## h2-tx-cleanup-o1

- [http2/edge_session_ingress.goose:566](../../http2/edge_session_ingress.goose#L566) (`cleanup_inactive_stream_tx_queues`):
  Skips scanning all 128 stream TX queues when no stream closed during the
  frame; visits only newly cleared bits of active_stream_bitmap via ctz.

## h2-up-ev-slice-lifetime

- [proxy/h2_upstream.goose:335](../../proxy/h2_upstream.goose#L335) (`h2_upstream_trim_pools_locked`):
  Keeps `g_h2_up_slots` arena backing alive across close because
  `h2_upstream_poll_event` returns `ev.data` slices into `slot.ev_data_buf`
  (§5.1); slot buffers are zeroized and reset on release in `h2_upstream_close`.

## h2-window-limits

- [http2/connection.goose:506](../../http2/connection.goose#L506) (`apply_peer_initial_window_size_delta`):
  Pre-checks deltas against overflow, throttles >16 INITIAL_WINDOW_SIZE changes
  with ENHANCE_YOUR_CALM, and rejects increasing GOAWAY Last-Stream-ID.

## h2-wire-bounds

- [wire/h2.goose:32](../../wire/h2.goose#L32) (`encode_frame_header`):
  Guards 24-bit frame length and 31-bit stream ID MSB and rolls back headers on
  payload overflow; removing masks 0x80000000 to stream 0 (RFC 9113 Section
  4.1).

## h3-body-drain-bounded

- [client/session/h3_quic_internal.goose:1033](../../client/session/h3_quic_internal.goose#L1033) (`h3_ep_pump_readable_stream`):
  Slices reads to 16 KiB and drains response body into out_body per slice when
  draining a request stream, preventing H3ConnLargeBuf (64 KiB) overflow.

## h3-connect-only-data

- [http3/edge_session_response.goose:140](../../http3/edge_session_response.goose#L140) (`mark_edge_connect_tunnel_open`):
  Marks the edge stream as a CONNECT tunnel after a 2xx response so later
  HEADERS frames fail H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
- [http3/stream_internal.goose:711](../../http3/stream_internal.goose#L711) (`handle_bidi_headers`):
  After a 2xx response to CONNECT, only DATA (and unknown extension frames) may
  arrive on the stream; HEADERS/PUSH_PROMISE are connection errors
  H3_FRAME_UNEXPECTED (RFC 9114 §4.4).

## h3-edge-conn-cap

- [server/reactor_accel_internal.goose:1058](../../server/reactor_accel_internal.goose#L1058):
  Checks h3_edge_open() validity and caps tracked connections at 1024.

## h3-edge-event-filter

- [server/reactor_accel_internal.goose:1574](../../server/reactor_accel_internal.goose#L1574):
  Handles control/reset events before allocating stream slots and resets
  overflowed streams.

## h3-fin-once

- [client/session/h3_quic_internal.goose:1031](../../client/session/h3_quic_internal.goose#L1031) (`h3_ep_pump_readable_stream`):
  Breaks as soon as out_fin is delivered (and skips duplicate FIN on bidi
  streams) because ep_read_stream_bytes can repeat out_fin=true past
  rx_final_size.

## h3-header-name-cap

- [server/reactor.goose:413](../../server/reactor.goose#L413) (`handle_h3_server_datagram`):
  Bounds lname to 256 B and guards hdr_name.len <= lname.cap before lowercasing;
  removing aborts on header names > 64 B.

## h3-host-authority-match

- [server/reactor_accel_internal.goose:1404](../../server/reactor_accel_internal.goose#L1404):
  Rejects mismatched :authority/host and duplicate host even when :authority is
  absent (RFC 9110 Section 7.2, RFC 9114 Section 4.3.1).

## h3-key-zeroize

- [server/reactor.goose:540](../../server/reactor.goose#L540):
  Wipes loaded PEM private key buffer before returning.

## h3-legacy-scheme

- [server/reactor.goose:402](../../server/reactor.goose#L402):
  Reads st.req_scheme because store_bidi_headers excludes pseudo-headers from
  st.headers; preserves :scheme=http for DPoP URI reconstruction.

## h3-pem-zeroize

- [server/reactor_accel_internal.goose:1038](../../server/reactor_accel_internal.goose#L1038):
  Wipes PEM read scratch chunk before returning.

## h3-pool-isolation

- [client/session/h3_quic_internal.goose:885](../../client/session/h3_quic_internal.goose#L885):
  Mirror build_live_hop_pool_key (NIK, tenant_id_hash, socket_auth_binding) so
  cross-site, cross-tenant, and differently-authed H3 requests never coalesce
  onto one QUIC connection.

## h3-pool-isolation-race

- [client/session/h3_quic_internal.goose:803](../../client/session/h3_quic_internal.goose#L803) (`has_pooled_h3_endpoint`):
  Matches isolation_hash on pooled H3 endpoint checks when non-zero.

## h3-push-qpack-sid

- [http3/stream_internal.goose:635](../../http3/stream_internal.goose#L635) (`handle_bidi_push_promise`):
  Keys QPACK-blocked PUSH_PROMISE on bidi stream_id rather than push_id to stop
  cross-stream smuggling (RFC 9114).

## h3-qpack-tx

- [wire/h3.goose:205](../../wire/h3.goose#L205) (`encode_h3_headers_from_map`):
  Rejects invalid stream IDs/pseudo-headers, verifies every field grew
  body_fields, and rolls back out_enc_stream, out_frame, and tbl on overflow
  (RFC 9204 Section 2.1).

## h3-settings-cap

- [http3/internal.goose:34](../../http3/internal.goose#L34) (`H3_MAX_SETTINGS_PAYLOAD_SIZE`):
  Caps SETTINGS frame payload at 256 bytes per connection to block oversized
  control-frame memory/CPU floods while covering all defined HTTP/3 settings.

## h3-sni-coalescing

- [server/reactor_accel_internal.goose:1433](../../server/reactor_accel_internal.goose#L1433) (`h3_dispatch_edge_pipeline`):
  Rejects requests whose :authority or Host conflicts with tls_sni (or resolves
  to a configured vhost when tls_sni is empty) with 421 Misdirected Request (RFC
  9110, RFC 9114), blocking cross-vhost coalescing.
- [server/reactor_accel_internal.goose:2026](../../server/reactor_accel_internal.goose#L2026) (`h3_small_send_response`):
  Applies the same 421 Misdirected Request SNI/vhost conflict guard on the
  small-footprint HTTP/3 state path before execute_pipeline.

## h3-split-uni-header

- [http3/connection_internal.goose:847](../../http3/connection_internal.goose#L847) (`resolve_peer_uni_header`):
  Buffers an incomplete unidirectional stream type or push ID varint across QUIC
  chunks per RFC 9114 §6.2 and §6.2.2; removing rejects valid split headers.

## h3-uni-no-slice

- [client/session/h3_quic_internal.goose:1008](../../client/session/h3_quic_internal.goose#L1008):
  Keep unidirectional streams (e.g. QPACK encoder) intact in one
  handle_stream_data call so instructions spanning 16 KiB cannot overflow the
  8448 B work_buf.

## h3-wt-bidi-preamble

- [http3/stream_internal.goose:788](../../http3/stream_internal.goose#L788) (`handle_webtransport_bidi_stream_data`):
  Decodes the WebTransport bidi preamble (0x41 || session_id) incrementally and
  delivers remaining bytes as application data (RFC 9297 / WebTransport).

## h3-wt-server-bidi

- [http3/connection.goose:582](../../http3/connection.goose#L582) (`get_or_create_bidi_stream`):
  A client allocates peer-initiated WebTransport bidi streams only when both
  sides enabled WebTransport; other server bidi streams fail H3_STREAM_CREATION.

## he-rd-cad-floor

- [net/happy_eyeballs.goose:316](../../net/happy_eyeballs.goose#L316) (`on_dns_a_response`):
  Unblocks IPv4 immediately when AAAA already settled (Failed/Negative) and
  floors CAD at 10ms per RFC 8305 Section 8; omitting stalls IPv4 for 50ms or
  causes bursts.

## he-winner-state

- [net/happy_eyeballs.goose:513](../../net/happy_eyeballs.goose#L513) (`bind_winner_attempt`):
  Rejects Failed or Cancelled attempts before setting Connected; removing this
  guard lets dead sockets win the Happy Eyeballs race.

## head-suppress-after-egress

- [server/pipeline_internal.goose:604](../../server/pipeline_internal.goose#L604) (`handle_head_method_suppression`):
  Defers HEAD body suppression until after dispatch_egress_pipeline and
  PreSerialize; clearing res.body earlier breaks ETag, 304, and Content-Encoding
  (RFC 9110 Section 9.3.2).

## header-arena-remove

- [http/headers.goose:2036](../../http/headers.goose#L2036):
  Without OverflowArena& the custom arena-backed name bytes cannot be verified;
  do not remove on FNV-1a hash collision alone.

## header-arena-replace

- [http/headers.goose:1848](../../http/headers.goose#L1848):
  Custom HEADER_SRC_ARENA names cannot be verified without OverflowArena&; fail
  closed instead of removing an unrelated header on FNV-1a hash collision.

## header-arena-slice-guard

- [http/headers.goose:1301](../../http/headers.goose#L1301) (`resolve_entry_name_buf`):
  Dispatches HEADER_SRC_ARENA against spill_raw bounds instead of map.raw_buf so
  compaction and has_header never OOB-slice spilled entries.

## header-cap-rollback

- [http/cache/internal.goose:1171](../../http/cache/internal.goose#L1171) (`try_set_range_headers`):
  stage framing headers in a copied HeaderMap before mutating resp so a full
  HeaderMap cannot drop Content-Length or overwrite a prior Content-Range.

## header-crlf-strip

- [http/headers/internal.goose:992](../../http/headers/internal.goose#L992) (`set_header_sanitized`):
  Strips CR, LF, and NUL from header names and values before insertion to
  prevent response/request splitting (RFC 9110 Section 5.5).

## header-ctl

- [auth/internal.goose:274](../../auth/internal.goose#L274) (`try_consume_quoted_char`):
  Rejects ASCII CTLs (0x00..0x1F, 0x7F) in quoted Digest params via
  is_valid_quoted_digest_byte to block control-byte injection.

## header-hygiene-framing-flags

- [http/headers/wire_internal.goose:398](../../http/headers/wire_internal.goose#L398) (`validate_folded_framing`):
  Rejects obs-folded Host; sibling guards mark Proxy-Authenticate non-cacheable,
  enforce strict status lines, roll back 304 merge, and bound escapes.

## header-keepalive-zeroize

- [http/headers.goose:735](../../http/headers.goose#L735):
  Zeroizes raw_buf before clearing whenever sensitive credentials
  (Authorization, Cookie, Set-Cookie, challenges) or unparsed failed wire bytes
  were present.

## header-presence-empty-val

- [http/headers.goose:1465](../../http/headers.goose#L1465) (`has_header_slices`):
  Checks inline slots and entry names instead of value length so empty first
  Host headers cannot bypass duplicate Host rejection.

## health-counter-sync

- [proxy/internal.goose:442](../../proxy/internal.goose#L442) (`sync_cluster_target_health`):
  Preserves failure and probe success counters across threshold transitions
  instead of resetting to 0/1.

## health-down-sync

- [proxy/health_check.goose:236](../../proxy/health_check.goose#L236) (`sync_slot_from_cluster`):
  Forces Probing/Up slots back to Down and clears consecutive_successes when
  cluster_state is Down; skipping Probing lets stale successes revive failed
  targets.

## health-sync-and-parse

- [proxy/health_check.goose:149](../../proxy/health_check.goose#L149) (`parse_probe_status_code`):
  Syncs Up/Probing state with cluster circuit_open, guards
  register_target_for_probing index >= 0, and requires strict HTTP/1.x 3-digit
  SP status lines.

## host-port-bounds

- [server/h1_codec_internal.goose:120](../../server/h1_codec_internal.goose#L120) (`validate_optional_host_port`):
  Enforces port 1..65535 and ASCII reg-name/bracket rules; removing accepts :0,
  obs-text >= 0x80, and delimiter smuggling (RFC 3986 Section 3.2.2).

## hpack-cookie-zeroize

- [http2/hpack.goose:722](../../http2/hpack.goose#L722) (`record_validated_regular_field`):
  Rolls back has_regular_header, has_content_length, and content_length_val on
  error. Duplicate cookie fields join via join_existing_cookie_impl, which
  propagates HEADER_FLAG_SENSITIVE and wipes cookie_buf via secure_zeroize_slice
  (unindexed literal decoding also wipes val_buf).

## hpack-dyn-size-sync

- [server/h2_mux_types_internal.goose:507](../../server/h2_mux_types_internal.goose#L507) (`emit_pending_dyn_size_updates`):
  Tracks min pending size and emits 0x20 dynamic table size updates after
  SETTINGS_HEADER_TABLE_SIZE; removing desyncs encoder/decoder dynamic tables
  (RFC 7541 Section 4.2).

## hpack-int-overflow

- [http2/hpack.goose:533](../../http2/hpack.goose#L533) (`decode_hpack_string`):
  Guards offset, next_off, and str_len against 0x7FFFFFFFFFFFFFFF before casting
  u64 to i64, caps str_len at HPACK_MAX_HUFF_OUT_BYTES, and uses add_sat_i64.

## hpack-never-index-huff

- [http2/hpack.goose:1734](../../http2/hpack.goose#L1734) (`encode_hpack_field`):
  Disables Huffman encoding (eff_huffman = false) whenever indexing is
  NeverIndexed and rolls back out to start_len on failure.

## hpack-sensitive-policy

- [http2/hpack.goose:1833](../../http2/hpack.goose#L1833) (`select_hpack_indexing`):
  Classifies authorization, proxy-authorization, cookie, and set-cookie as
  NeverIndexed (RFC 7541 Section 7.1.3), and marks volatile headers or entries
  above 3/4 of max_table_size as None.

## hpack-trailer-blocklist

- [wire/hpack.goose:327](../../wire/hpack.goose#L327) (`is_forbidden_h2_trailer_field`):
  Blocks hop-by-hop and RFC 9110 Section 6.5.1 disallowed trailer fields across
  both H2 HPACK and H3 QPACK encoding; removing leaks forbidden trailers.

## hpack-transactional-out

- [wire/hpack.goose:85](../../wire/hpack.goose#L85) (`hpack_encode_string`):
  Rolls back out on capacity failure; removing leaves partial HPACK octets when
  encoding overflows.

## hsts-strict-upgrade

- [http/hsts.goose:49](../../http/hsts.goose#L49) (`parse_hsts_header`):
  Splits directives outside quotes, checks unique extensions, lowercases scheme
  via core::parse_url on upgrade, and trims CRLF on cache lines.

## http-date-strict

- [core/time/format.goose:148](../../core/time/format.goose#L148) (`parse_http_date`):
  Requires a single SP after ',' without trimming, full 6..9-byte weekday names
  for RFC 850, and fixed 2-digit days per RFC 9110 Section 5.6.7.

## huff-out-cap

- [rfc/huffman.goose:423](../../rfc/huffman.goose#L423) (`huff_decode_bytes`):
  Fails closed when decoded bytes exceed output cap to prevent truncation or
  abort (RFC 7541 Section 5.2).

## huffman-bounds

- [core/compress/deflate.goose:891](../../core/compress/deflate.goose#L891):
  Negative `left` flags oversubscribed Kraft code lengths before populating
  `table`, preventing prefix collisions or invalid symbol dispatch.

## huffman-code-limit

- [core/compress/deflate.goose:1679](../../core/compress/deflate.goose#L1679) (`enforce_max_code_size`):
  Folds depths > `max_code_size` and rebalances the Kraft sum to
  `2^max_code_size`; without this, emitted codes exceed RFC 1951's 15-bit
  ceiling.

## i32-send-cap

- [tls/session_net.goose:183](../../tls/session_net.goose#L183):
  Clamps transmit slice to MAX_TRANSPORT_SEND_BYTES (i32::MAX) before sending so
  returned byte count never wraps on >=2 GiB slices.

## interceptor-log-redact-clamp

- [client/internal.goose:423](../../client/internal.goose#L423) (`log_redacted_headers`):
  Redacts sensitive headers and clamps formatted names/values to h_line.cap
  (256B) before push_log clamps to 128B; removing panics on long headers or
  leaks secrets.

## ipv4-fragment-bypass

- [net/driver/l2_frame.goose:706](../../net/driver/l2_frame.goose#L706):
  Reject MF=1 or nonzero fragment offset, matching decode_ipv4_udp_body_at, so
  partial ICMP fragments are not parsed.

## jar-b64url-cap

- [security/crypto_internal.goose:35](../../security/crypto_internal.goose#L35) (`can_fit_base64url`):
  Verifies 4 * raw_len <= 3 * buf.cap before base64url encoding so bounded
  cookie buffers fail cleanly instead of truncating or aborting.

## jar-expiry-cors-auth

- [security/crypto_jar.goose:50](../../security/crypto_jar.goose#L50) (`add_key`):
  Wipes plaintext on expired jar cookies, blocks pre-revoked keys, and forbids
  wildcard Authorization/credentialed CORS.

## jar-hkdf-seal-cap

- [security/crypto_internal.goose:206](../../security/crypto_internal.goose#L206) (`seal_binary_hkdf_aes`):
  Checks out capacity covers header, ciphertext, and tag before sealing to
  prevent bounded-buffer aborts.

## jar-open-cap

- [security/crypto_internal.goose:308](../../security/crypto_internal.goose#L308) (`open_binary_xchacha20`):
  Verifies out capacity covers saved_len + ct_len before decrypting and wipes
  partial output on failure.

## jar-xchacha-seal-cap

- [security/crypto_internal.goose:260](../../security/crypto_internal.goose#L260) (`seal_binary_xchacha20`):
  Checks out capacity covers header, ciphertext, and tag before sealing to
  prevent bounded-buffer aborts.

## json-preval-nonzero-pos

- [http/json_codec.goose:260](../../http/json_codec.goose#L260) (`ensure_json_document_valid`):
  Closes depth/number/surrogate bypass for callers starting at r.pos > 0.

## jwe-apu-apv-bounds

- [auth/jwe.goose:667](../../auth/jwe.goose#L667) (`jwe_build_ecdh_protected_b64`):
  Bounds apu/apv to 128 bytes and checks Base64URL encoding so header fields and
  Concat KDF inputs cannot diverge (RFC 7518 §4.6.2).

## jwe-kdf-prot-uri

- [auth/jwe.goose:65](../../auth/jwe.goose#L65) (`concat_kdf_sha256`):
  Rejects KDF input truncation, validates JWE protected_b64, and enforces
  https:// with unique JSON keys in device grants.

## jwk-ops-x5t

- [auth/jwk.goose:119](../../auth/jwk.goose#L119) (`validate_jwks_key_compatibility`):
  Blocks encryption-only JWKs from verification and verifies x5t#S256 against
  x5c[0] leaf DER in constant time (RFC 7517 Sections 4.3, 4.7, 4.9).

## jwk-valid-flag

- [auth/jwk.goose:28](../../auth/jwk.goose#L28) (`compute_canonical_jwk`):
  Rejects keys with valid == false before formatting canonical JWK JSON;
  removing lets zeroized or invalidated JwksKey structs produce thumbprints
  directly.

## jwks-alg-binding

- [auth/jwk.goose:121](../../auth/jwk.goose#L121) (`validate_jwks_key_compatibility`):
  Blocks OKP/oct cross-family confusion, non-Ed25519 OKP curves, and <128-bit
  oct keys (RFC 8725 Sections 3.2 and 3.6; RFC 8037 Section 2).

## jwt-aud-default

- [auth/jwt.goose:151](../../auth/jwt.goose#L151) (`validate_jwt_identity_claims`):
  Rejects non-empty aud when expected_audience and allowed_audiences are
  unconfigured (RFC 7519 Section 4.1.3).

## jwt-typ-confusion

- [auth/jwt_core.goose:331](../../auth/jwt_core.goose#L331) (`is_matching_jwt_typ`):
  Folds application/ case-insensitively and forbids / in the stripped subtype;
  removing either mishandles APPLICATION/at+jwt or double-prefixed types (RFC
  7515 Section 4.1.9).

## key-zeroize

- [auth/jwk.goose:105](../../auth/jwk.goose#L105) (`zeroize_jwks_key`):
  Wipes ec_x, ec_y, rsa_n, and rsa_e alongside symmetric_key and public_key
  before resetting JwksKey; omitting them leaves key coordinates on the stack.

## ktls-eagain-nonfatal

- [server/reactor_events.goose:353](../../server/reactor_events.goose#L353) (`classify_ktls_recv_turn`):
  Treats recvd == -2 as non-fatal in classify_ktls_recv_turn; removing drops
  idle kTLS slots.

## ktls-eof-alert-close

- [server/reactor_events.goose:365](../../server/reactor_events.goose#L365):
  Always signals close on EOF/alert so level-triggered epoll cannot spin.

## ktls-no-worker-sleep

- [server/reactor_io_internal.goose:146](../../server/reactor_io_internal.goose#L146):
  Bounds EAGAIN spins to 64 tries without sleeping 1.5s inside the reactor
  worker.

## l2-ipv6-distinct-ip

- [server/reactor_accel_internal.goose:2291](../../server/reactor_accel_internal.goose#L2291) (`format_l2_client_ip`):
  Formats all 16 IPv6 bytes instead of a constant "ipv6-l2" tag so distinct
  peers sharing a UDP port keep separate L2 routes and rate-limit keys.

## lb-circuit-recover

- [proxy/load_balancer.goose:247](../../proxy/load_balancer.goose#L247) (`select_upstream`):
  Recomputes circuit_open from selectable targets on probing transition so Open
  clusters can recover.

## link-param-unquoted-semi

- [http/ext_internal.goose:350](../../http/ext_internal.goose#L350) (`read_next_link_param`):
  Splits Link parameters via find_unquoted_byte(';') so semicolons inside quoted
  values cannot inject or overwrite rel.

## lock-order

- [tls/backend_pure_internal.goose:1768](../../tls/backend_pure_internal.goose#L1768):
  ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT ->
  CIPHER.
- [tls/backend_pure_internal.goose:2001](../../tls/backend_pure_internal.goose#L2001):
  ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT ->
  CIPHER.

## lpm-pre-decomp-check

- [grpc/server_dispatch_internal.goose:1930](../../grpc/server_dispatch_internal.goose#L1930) (`next_mux_lpm_message`):
  Checks the 5-byte LPM length against max_message_size and validates
  compression headers before waiting for the remaining bytes or decompressing.

## lru-detach-before-reuse

- [http/cache/store_internal.goose:212](../../http/cache/store_internal.goose#L212):
  Detach only when linked because lru_detach overwrites lru_head/lru_tail when
  both prev_lru and next_lru are -1.

## lz77-distance

- [core/compress/deflate.goose:1286](../../core/compress/deflate.goose#L1286):
  Blocks back-references exceeding `max_window_dist` or reaching before the
  combined output and preset dictionary history.

## masque-config-bounds

- [net/masque.goose:696](../../net/masque.goose#L696) (`new_connect_udp_tunnel`):
  Uses try_append and marks config.valid=false and state=Failed on proxy_url or
  target_host overflow; removing panics on >256B MASQUE URLs or hosts.

## masque-ipv6-encode

- [client/session/realtime_internal.goose:1585](../../client/session/realtime_internal.goose#L1585) (`encode_masque_target_host`):
  Strips IPv6 brackets, validates syntax, rejects zone IDs, and encodes ':' as
  %3A per RFC 9298 Section 2; removing emits unencoded IPv6 literals rejected by
  proxies.

## masque-route-order

- [net/masque.goose:553](../../net/masque.goose#L553) (`is_valid_route_order`):
  Rejects out-of-order, adjacent-equal, or overlapping ranges in both encode and
  decode; removing accepts malformed multi-entry capsules per RFC 9484 Section
  4.7.3.

## masque-uri-zone-and-range

- [net/tunnel_internal.goose:631](../../net/tunnel_internal.goose#L631) (`decode_connect_udp_target_host`):
  Rejects raw ':' and decoded '%' (blocking zone IDs like %253A) per RFC 9298
  Section 3; omitting breaks URI target parsing.
- [net/tunnel_internal.goose:746](../../net/tunnel_internal.goose#L746) (`is_valid_ip_range`):
  Enforces start_ip <= end_ip for ROUTE_ADVERTISEMENT entries; removing installs
  inverted RFC 9484 Section 4.7.3 ranges.

## mime-param-strict

- [http/mime.goose:30](../../http/mime.goose#L30) (`strict_unquote`):
  Rejects unescaped interior quotes, empty/whitespace unquoted values, and all
  duplicate parameter names to prevent Content-Disposition smuggling.

## mime-quoted-escape

- [http/mime.goose:97](../../http/mime.goose#L97) (`parse_media_type`):
  Handles escaped quotes and semicolons inside quoted MIME parameters without
  splitting early (RFC 9110 Section 5.6.4).

## mmap-wire-rollback

- [server/server.goose:2263](../../server/server.goose#L2263) (`write_static_mmap_wire_opened`):
  Resizes wire_out back to prev_len unless verify_mmap_transfer_complete
  succeeds; removing leaves partial static headers in wire_out.

## mock-route-bounds

- [client/client.goose:1166](../../client/client.goose#L1166):
  Reject overflowed routes or full tables via checked try_set instead of
  panicking append or returning mock_routes[0] (Rule 13).

## mock-sse-cookie-bounds

- [client/client.goose:1235](../../client/client.goose#L1235) (`add_mock_sse`):
  Uses checked try_set/try_append into MockExchange.body (1024B) and set_cookie
  raw_hdr (4128B); unchecked appends panic on >1024B SSE mocks or >2048B
  cookies.

## molt-mask-reclaim

- [core/io/molt.goose:124](../../core/io/molt.goose#L124) (`molt_can_reclaim_mask`):
  True only when phase is Ready and every drain bit is clear.

## molt-use-after-drain

- [core/io/molt.goose:200](../../core/io/molt.goose#L200) (`molt_can_reclaim`):
  True only after quarantine drains every op and bit flag.

## mp-max-path-id-bound

- [quic/endpoint_api.goose:58](../../quic/endpoint_api.goose#L58):
  Caps advertised initial_max_path_id at 63 so peers cannot exhaust the 32-entry
  sparse abandoned_ranges table and trigger false PROTOCOL_VIOLATION.

## multipart-cte-and-mem

- [http/multipart.goose:900](../../http/multipart.goose#L900) (`parse_multipart`):
  Rejects Content-Transfer-Encoding (RFC 7578 Section 4.7) and counts part
  header bytes toward max_memory_bytes.

## multipart-stream-eof-close

- [http/multipart.goose:820](../../http/multipart.goose#L820):
  Require CRLF/LF after `--` while !p.eof so split body bytes resembling a
  closing boundary are held back until the next chunk arrives.

## nest-fifo-freelist-alias

- [core/io/nest.goose:285](../../core/io/nest.goose#L285) (`nest_reclaim_with`):
  Reclaims a Ready slot matching `h`, invokes `F(&slot.value)` so callers can
  zeroize secrets without importing `core.crypto.ct`, and pushes `h.slot_idx`
  onto `fs.free_head` in O(1). Rejects any node still linked in a FIFO
  (`next_idx != -1`, incl. tail).

## nest-fifo-unlink-tail

- [core/io/nest.goose:477](../../core/io/nest.goose#L477) (`nest_fifo_detach`):
  Preserves `NEST_FIFO_TAIL` (`-2`) on any promoted tail so `nest_reclaim` keeps
  rejecting queued tail and sole-node slots after an unlink.

## nest-release-one-step

- [core/io/nest.goose:332](../../core/io/nest.goose#L332) (`nest_release_with`):
  One-step Live -> Free drain+reclaim for non-quarantined pools. Validates
  generation, Live phase, zero `inflight_ops`/`ops_mask`, and detached `next_idx
  == -1` before mutating slot phase so failures remain transactional, then
  invokes `F(&slot.value)`.

## nest-trim-aba

- [core/io/nest.goose:387](../../core/io/nest.goose#L387) (`nest_arena_trim`):
  Drops trailing Free slots from a grow-only `NestSlot<T>[>..]` arena down to
  `min_keep` while preserving `fs.next_gen` so stale handles remain invalid
  after resize or clear. Stops at any Live, Draining, or Ready slot and rebuilds
  `fs.free_head` over `0..new_len`. Returns the number of trailing slots
  reclaimed (0 if tail is non-Free or <= min_keep).

## nvs-inner-list-sfv

- [http/hsts_nvs_internal.goose:482](../../http/hsts_nvs_internal.goose#L482) (`parse_nvs_inner_list`):
  Parses inner-list members with parse_sfv_bare_item instead of raw ')' scanning
  so parentheses and escaped quotes inside strings stay intact.

## nvs-sfv-and-filter-order

- [http/hsts_nvs_internal.goose:692](../../http/hsts_nvs_internal.goose#L692) (`parse_and_filter_query_params`):
  Filters ignored query keys before parsing 256 B values, enforces except/params
  dependency and boolean params, and unescapes SFV strings.

## ohttp-open-cap-zeroize

- [http/ohttp.goose:288](../../http/ohttp.goose#L288) (`ohttp_open_request`):
  Checks plaintext length against out.cap before AEAD open and zeroizes
  session.ctx/enc on hpke_open failure.

## ohttp-replay-zeroize

- [http/ohttp.goose:360](../../http/ohttp.goose#L360):
  Wipe decrypted plaintext before clear on replay rejection.

## origin-authority-parse

- [security/cross_origin_isolation.goose:161](../../security/cross_origin_isolation.goose#L161) (`extract_hostname_from_origin`):
  Requires http(s)://, forbids '@' and '\' in authority, and requires IPv6 ']'
  to be followed only by end-of-authority or ':port'.

## page-ring-h2-cleanup

- [server/server.goose:1970](../../server/server.goose#L1970):
  Releases partial H2 streams and pipeline slabs before return.

## page-ring-h2-persist

- [server/server_transport_internal.goose:1338](../../server/server_transport_internal.goose#L1338) (`drive_page_ring_conn`):
  Allocates one h2_idx per TCP connection across turns with deferred free;
  removing resets H2 connection state between reads.

## param-injection

- [auth/digest_internal.goose:61](../../auth/digest_internal.goose#L61) (`apply_digest_core_param`):
  Enforces unique Digest parameter names and non-empty qop; removing seen_mask
  lets duplicate algorithm=MD5 silently downgrade SHA-256 challenges (RFC 9110
  Section 11.2).

## parked-count-u32

- [server/reactor_async_internal.goose:332](../../server/reactor_async_internal.goose#L332):
  Rejects overflow above u32 max instead of wrapping u16 to 0 at 65,536.

## partition-key-cap

- [net/isolation.goose:90](../../net/isolation.goose#L90) (`new_network_isolation_key`):
  Uses try_set/try_append and fail-closed overflowed state; raw appends abort or
  truncate keys and collapse distinct origins into one partition.
- [net/isolation.goose:135](../../net/isolation.goose#L135) (`format_partitioned_key`):
  Rolls back out via defer on !committed so overflowed isolation keys never emit
  partial prefixes into shared partition maps.

## pb-tag-bounds

- [grpc/framing.goose:519](../../grpc/framing.goose#L519) (`pb_read_varint_field`):
  Validates shifted 64-bit field numbers are within 1..PB_MAX_FIELD_NUM before
  narrowing to u32, preventing field 0 acceptance and wrap aborts.

## pbuf-leak-enobufs

- [net/io_host_loop_internal.goose:969](../../net/io_host_loop_internal.goose#L969) (`dispatch_uring_recv_cqe`):
  Recycles bid via uring_recycle_pbuf on every exit (out-of-range slot,
  ENOBUFS/ECANCELED, EOF, error, and post-copy). Skipping any branch permanently
  leaks provided buffers until reads fail with ENOBUFS.
- [server/reactor_accel_internal.goose:532](../../server/reactor_accel_internal.goose#L532) (`reactor_dispatch_uring_recv_cqe`):
  Arms defer uring_recycle_pbuf right after extracting bid and clears
  pbuf_pending only immediately before TLS/plain helpers that recycle bid
  unconditionally on every branch. Any missed recycle permanently exhausts
  provided buffers until recv fails with ENOBUFS.

## pipe-completed-write

- [core/io/pipe.goose:206](../../core/io/pipe.goose#L206) (`complete_pipe`):
  Rejects write/commit_write/get_write_span after complete_pipe with
  IoError.Closed to prevent post-FIN injection.

## pipeline-custom-enforce

- [server/pipeline_internal.goose:341](../../server/pipeline_internal.goose#L341):
  Computes ran_mask during custom_bindings so omitted PSO security stages still
  execute instead of silently bypassing JWT/CSRF/CORS/rate limits.

## pipeline-ext-lifetime

- [server/pipeline.goose:965](../../server/pipeline.goose#L965) (`execute_server_pipeline_async`):
  Keeps ext_slot_idx live via outer defer through egress and PreSerialize;
  releasing early falls back to dummy_ext (wing;dur=0, missing X-Matched-Route).

## pipeline-pending-ext

- [server/pipeline.goose:1001](../../server/pipeline.goose#L1001):
  Keeps ext_slot_idx and Slowloris timer live across Pending suspension so
  concurrent requests cannot alias the slot before resume_server_pipeline_egress
  finishes.

## pkce-partial-leak

- [auth/pkce.goose:109](../../auth/pkce.goose#L109) (`create_pkce_pair`):
  Zeroizes verifier and returns empty method on any error; otherwise callers
  receive a partial PkcePair with default method=S256 (RFC 7636 Section 4.2).

## policy-nan-bounds

- [client/policy.goose:40](../../client/policy.goose#L40) (`delay`):
  Clamps negative, zero, and NaN backoff parameters using negated comparisons
  (!(current < cap_f64)); removing yields negative delays or NaN.
- [client/policy.goose:83](../../client/policy.goose#L83) (`allow`):
  Rejects non-positive/NaN rate parameters and resets NaN/overflow tokens to
  burst_capacity via !(new_tokens <= burst_capacity); removing poisons the token
  bucket.

## pool-fifo-cycle

- [core/io/pool.goose:92](../../core/io/pool.goose#L92) (`fifo_push`):
  Marks queued tails with -2 instead of overloading -1 so duplicate enqueues
  (idx == tail, already-queued nodes, or cross-queue pushes) cannot form cycles.

## pool-poisoning

- [client/session/h1_h2_internal.goose:761](../../client/session/h1_h2_internal.goose#L761) (`dispatch_pooled_h1_hop`):
  Returns an HTTP/1.x socket to the pool only when keep_alive holds, http1_0 is
  off, the response is HTTP/1.x and not 101 Switching Protocols, rx_buf is
  empty, and source_exhausted is false. Otherwise defer closes the socket so
  leftover bytes cannot bleed.

## pool-scheme-iso

- [net/pool.goose:174](../../net/pool.goose#L174) (`pool_key_equals`):
  Requires exact PoolScheme match so plaintext h2c never serves https requests.

## pool-slot-reclaim

- [net/pool.goose:888](../../net/pool.goose#L888) (`register_connection`):
  Reclaims closed or idle slots at pool cap 64 and returns -1 when all slots are
  active to prevent starvation.

## pp2-tcp-stream

- [server/server_transport_internal.goose:1043](../../server/server_transport_internal.goose#L1043):
  Reject PROXY v2 DATAGRAM headers on TCP listeners.

## pp2-unspec-transport

- [net/proxy_protocol.goose:489](../../net/proxy_protocol.goose#L489) (`encode_proxy_v2_fam_trans`):
  Forces PP2_TRANS_UNSPEC (0x00) whenever family is Unspec; emitting 0x01 fails
  strict parse_proxy_v2_family_transport validation and breaks LOCAL/Unspec
  round-trips.

## pre-1970-date

- [http/cache/internal.goose:910](../../http/cache/internal.goose#L910):
  start at I64_MIN instead of -1 so valid pre-1970 HTTP-dates (negative Unix
  seconds) are not dropped as cache misses.

## presence-mask-sync

- [http/response.goose:247](../../http/response.goose#L247) (`remove_header`):
  Clears res.presence_mask when remove_header succeeds (and setters check
  has_header before setting); removing leaves stale fast-path presence bits.

## privacypass-dup-params

- [security/privacypass_internal.goose:217](../../security/privacypass_internal.goose#L217) (`apply_privacypass_param`):
  Tracks challenge, token-key, and max-age in seen_mask so duplicate auth-params
  are rejected and both required params are enforced.

## privacypass-put-guards

- [security/privacypass.goose:324](../../security/privacypass.goose#L324) (`put_private_token`):
  Rejects empty raw_token, negative ttl_sec, and negative now_sec so negative
  TTLs cannot create perpetual cache entries.

## private-jwk-leak

- [auth/jwks_internal.goose:71](../../auth/jwks_internal.goose#L71) (`parse_jwk_key_field`):
  Rejects RSA multi-prime oth alongside d/p/q/dp/dq/qi; removing oth lets
  private key material enter public JWKS sets (RFC 7517 Section 4, RFC 7518
  Section 6.3.2.7).

## probe-target-bounds

- [proxy/health_check.goose:308](../../proxy/health_check.goose#L308) (`on_probe_success`):
  Guards target_idx < cluster.targets.len before indexing; stale slot indices
  after target removal trigger runtime bounds aborts.
- [proxy/health_check.goose:339](../../proxy/health_check.goose#L339) (`on_probe_failure`):
  Guards target_idx < cluster.targets.len before indexing; stale slot indices
  after target removal trigger runtime bounds aborts.
- [proxy/health_check.goose:369](../../proxy/health_check.goose#L369) (`check_probe_timeouts`):
  Guards target_idx < cluster.targets.len before indexing and cleans up invalid
  slots; removing aborts after target removal.

## problem-json-stream

- [http/message_internal.goose:229](../../http/message_internal.goose#L229) (`read_problem_string_member`):
  Calls json::skip only on non-string tokens so failed
  core::read_json_string_into reads never desync the reader; emits JSON via
  try_format_json_string.

## profile-custom-reset

- [client/client.goose:543](../../client/client.goose#L543) (`set_profile`):
  Dispatches Profile.Custom through new_client_profile and apply_profile;
  omitting Custom leaves prior profile_spec and default_headers active.

## proxy-conn-host-authority

- [proxy/headers_internal.goose:960](../../proxy/headers_internal.goose#L960) (`has_consistent_framing_headers_slices`):
  Rejects Connection options naming
  content-length/transfer-encoding/host/max-forwards, brackets bare IPv6
  literals, and avoids duplicate :port.

## proxy-drop-metric

- [proxy/reverse_proxy.goose:1310](../../proxy/reverse_proxy.goose#L1310) (`prepare_proxy_wire_impl`):
  Rolls back active_conns, clears out_wire, and increments total_dropped via
  defer on failure after target selection; otherwise aborted prepares leak
  active_conns and drift telemetry.

## proxy-exchange-1xx-cap

- [proxy/internal.goose:891](../../proxy/internal.goose#L891) (`exchange_prepared_wire_impl`):
  Resets out_resp, stages and clears conn.rx_buf before pumping body, and caps
  consecutive interim 1xx responses at 5.

## proxy-location-control

- [proxy/reverse_proxy.goose:1789](../../proxy/reverse_proxy.goose#L1789) (`try_rewrite_upstream_url`):
  Rejects raw control/space bytes in rewritten redirects so a backend cannot
  turn stripped tabs into a scheme-relative cross-origin Location (RFC 9110
  §10.2.2).

## proxy-serialize-cl-check

- [proxy/reverse_proxy.goose:612](../../proxy/reverse_proxy.goose#L612) (`serialize_upstream_request_spill`):
  Propagates wire serialization bool failure to trigger active_conns rollback
  and rejects Content-Length != body.len before upstream send.

## proxy-via-xff-combined

- [proxy/headers_internal.goose:1716](../../proxy/headers_internal.goose#L1716) (`inject_via_header_spill`):
  Combines multi-line Via (max 950 B) and X-Forwarded-For (max 1024 B) via
  get_combined_slices and fails closed on overflow.

## pubsub-palette-active-len

- [realtime/pubsub_wt_internal.goose:663](../../realtime/pubsub_wt_internal.goose#L663) (`send_palette_message`):
  Checks msg_idx < tree.palette_len in addition to array length so stale slots
  beyond active palette entries cannot be transmitted.

## pure-tls-scaling

- [tls/backend_pure_internal.goose:1953](../../tls/backend_pure_internal.goose#L1953):
  Seal app-data outside global TLS_LOCK_* once `in_step` pins this slot.
- [tls/backend_pure_internal.goose:2350](../../tls/backend_pure_internal.goose#L2350):
  Decrypt app-data records outside global TLS_LOCK_* once `in_step` pins this
  slot.

## qop-validation

- [auth/digest_core.goose:288](../../auth/digest_core.goose#L288) (`qop_list_has_token`):
  Validates every token in raw_qop instead of returning on first match; early
  return accepts trailing malformed tokens (RFC 7616 Section 3.3).

## qpack-ric-base

- [http3/qpack_codec.goose:257](../../http3/qpack_codec.goose#L257) (`decode_base`):
  Rejects RIC=0 with sign=1 and derives FullRange from max_capacity_bytes rather
  than shrunk capacity_bytes (RFC 9204 Section 4.5.1).

## quic-ack-eliciting-only

- [quic/conn_crypto_internal.goose:1317](../../quic/conn_crypto_internal.goose#L1317) (`process_single_coalesced_packet_with_plain`):
  Returns res_frames.needs_ack instead of generate_space_ack presence so
  ACK-only or PADDING-only packets cannot trigger ACK ping-pong.

## quic-alert-bound

- [quic/endpoint_rx.goose:815](../../quic/endpoint_rx.goose#L815) (`maybe_decode_ep_peer_tls_alert`):
  Decodes peer TLS alerts only when Draining && !handshake_confirmed and
  close_code is inside QUIC_CRYPTO_ERROR_BASE..QUIC_EP_CRYPTO_ERROR_MAX
  (0x0100..0x01FF).

## quic-anti-amplification

- [quic/endpoint_rx.goose:1079](../../quic/endpoint_rx.goose#L1079):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.
- [quic/endpoint_tx.goose:1101](../../quic/endpoint_tx.goose#L1101):
  Enforce 3x budget on server probes even before the first byte is sent, and
  clear pending probe flags when the unvalidated AA budget is exhausted.
- [quic/endpoint_tx.goose:1150](../../quic/endpoint_tx.goose#L1150) (`try_emit_ep_unvalidated_path_resp_packet`):
  Clamps PATH_RESPONSE datagrams to calc_amplification_limit(path_resp_bytes_rx)
  - path_resp_bytes_tx and skips padding to 1200 B when the remaining 3x budget
  is smaller.
- [quic/server_endpoint.goose:1534](../../quic/server_endpoint.goose#L1534):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.

## quic-cid-map-retire-leak

- [quic/endpoint_conn.goose:390](../../quic/endpoint_conn.goose#L390) (`ep_retire_mp_path_cid`):
  Removes a path > 0 local CID from g_quic_ep_cid_map (even when
  local_cid_retired is true, since handle_mp_retire_conn_id_frame does not
  unindex it) and clears it so rotations and drain-expiry slot reuse cannot leak
  global map entries.
- [quic/endpoint_conn.goose:435](../../quic/endpoint_conn.goose#L435):
  Unindex replaced CID before inserting the new one so PathRetireConnectionId
  floods cannot exhaust QUIC_EP_INDEX_MAX_CAP across endpoints.
- [quic/endpoint_tx.goose:1870](../../quic/endpoint_tx.goose#L1870):
  Unindex and clear path > 0 local_cid on drain expiry so mp_ensure_path_slot
  cannot overwrite the inactive slot and leak its CID entry.

## quic-close-backoff

- [quic/endpoint_rx.goose:1097](../../quic/endpoint_rx.goose#L1097) (`maybe_schedule_ep_closing_close_tx`):
  Throttles Closing CONNECTION_CLOSE retransmits with exponential backoff
  starting at QUIC_EP_CLOSE_MIN_RETRY_NS (5 ms) up to shift 6 (320 ms).

## quic-close-delivery

- [quic/endpoint.goose:724](../../quic/endpoint.goose#L724):
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset are non-reclaimable so reactor/TLS/H3 state cannot leak.
- [quic/server_endpoint.goose:347](../../quic/server_endpoint.goose#L347) (`enqueue_srv_event`):
  Preserve all accepted ConnectionClosed, NeedSniCredentials, HandshakeComplete,
  StreamReadable, and StreamReset events in g_quic_srv_events so H3 reactor
  cleanup, TLS credential prompts, and stream notifications are never silently
  dropped.

## quic-dgram-cap

- [realtime/webtransport.goose:423](../../realtime/webtransport.goose#L423) (`decode_quic_datagram_frame`):
  Checks payload length against ws_buf_cap(out_payload) before clear/append;
  removing truncates or panics on oversized RFC 9221 datagrams.

## quic-event-fairness

- [quic/endpoint.goose:752](../../quic/endpoint.goose#L752) (`reclaim_ep_event_from_heaviest`):
  Reclaims only the oldest droppable event from another active endpoint strictly
  heavier than `eslot` when the global pool is full, preserving queued
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset intact.

## quic-frame-packet-matrix

- [quic/connection.goose:339](../../quic/connection.goose#L339) (`is_frame_allowed_in_packet`):
  Validates a frame type against RFC 9000 §12.5 Table 3 before dispatch;
  removing accepts frames in packet types that must reject them. RFC 9000
  Section 12.5 (Table 3): Validates whether a frame type is permitted in a
  packet type.

## quic-long-hdr-version

- [quic/conn_crypto_internal.goose:1090](../../quic/conn_crypto_internal.goose#L1090) (`validate_packet_route_and_rx_pn`):
  parse_quic_long_header stops after invariant CIDs for unknown versions, and
  validate_packet_route_and_rx_pn rejects hdr.version != conn.version.

## quic-rtt-sample-sat

- [quic/conn_internal.goose:268](../../quic/conn_internal.goose#L268) (`process_space_ack`):
  Samples RTT when largest_acked is newly acked and any packet was
  ack-eliciting, saturating ack_delay shift and min_rtt + eff_delay against u64
  wrap.

## quic-stream-fc-guards

- [quic/conn_internal.goose:473](../../quic/conn_internal.goose#L473) (`resolve_inbound_stream_idx`):
  Validates stream direction, local existence (STREAM_STATE_ERROR), and peer
  MAX_STREAMS (STREAM_LIMIT_ERROR) on stream flow-control frames.

## quic-token-replay

- [quic/endpoint_rx.goose:1274](../../quic/endpoint_rx.goose#L1274) (`open_ep_retry_token`):
  Verifies AES-128-GCM tag (AAD (peer_ip, peer_port, hdr.dcid) with peer_ip-only
  fallback), enforces 10 s Retry / 24 h NEW_TOKEN TTL, bounds odcid_len, and
  inserts into the 64-entry single-use retry_seen_hashes ring buffer.

## radix-backtrack-stack

- [server/router_internal.goose:735](../../server/router_internal.goose#L735) (`pop_route_backtrack`):
  Maintains a 32-entry bt_stack restoring params.len and preserving catch-all
  frames across static dead-ends; removing breaks deep wildcard matching.

## range-len-cap

- [http/multipart.goose:1068](../../http/multipart.goose#L1068) (`parse_range_header`):
  Rejects Range headers over 1024 bytes with ExceededMaxRanges to prevent
  multi-range CPU floods.

## ratelimit-route-key

- [server/pipeline_internal.goose:385](../../server/pipeline_internal.goose#L385):
  Keys per-route GCRA buckets on matched handler_id rather than raw URL path so
  parameterized routes (/users/1, /users/2) share one bucket.

## reactor-eof-after-data

- [server/reactor_io_internal.goose:160](../../server/reactor_io_internal.goose#L160) (`reactor_read_bounded_turns`):
  Returns any_recvd || chunk.len > 0 and suppresses close when EOF/-1 follows
  earlier bytes; removing drops complete pipelined requests.

## reactor-full-leftover-close

- [server/reactor_tls.goose:150](../../server/reactor_tls.goose#L150):
  Closes the slot when leftover hits REACTOR_INGRESS_CAP with zero bytes
  consumed.

## reactor-h2-slab-reclaim

- [server/reactor.goose:166](../../server/reactor.goose#L166) (`free_worker_h2_session`):
  Calls cleanup_h2_server_session on slot teardown; removing leaks 64 KiB
  SpillSlabs.

## reactor-quarantine-order

- [server/reactor_conn_internal.goose:738](../../server/reactor_conn_internal.goose#L738):
  Cancels/quarantines async ops before closing FD and only frees SoA slot when
  retired.

## reactor-udata-gen-recheck

- [server/reactor_events.goose:222](../../server/reactor_events.goose#L222):
  Revalidates the packed 16-bit accel slot generation on dispatch so a slot
  closed and reused earlier in the same batch drops stale events.

## reassembly-overhead

- [tls/backend_pure_internal.goose:1274](../../tls/backend_pure_internal.goose#L1274) (`pure_decrypt_one_hs_record_buf`):
  Checks decrypted dec_len against hs_plain capacity after AEAD open; checking
  pre-decrypt ciphertext length rejects valid near-cap multi-record flights (RFC
  8446 Section 5.1).

## redirect-cred-strip

- [client/redirect.goose:320](../../client/redirect.goose#L320) (`sanitize_headers_on_redirect`):
  Strips Authorization, Cookie, Proxy-Authorization, API keys, and stale Host on
  cross-origin/port/scheme changes even with trusted forwarding.

## redirect-hsts-multi-loc

- [client/session/hop_context_internal.goose:764](../../client/session/hop_context_internal.goose#L764) (`process_redirect_hop`):
  Rejects conflicting Location headers and applies HSTS upgrade before
  compute_redirect_info; removing accepts ambiguous redirects or misclassifies
  HSTS targets as downgrades.

## redirect-try-set

- [http/response.goose:618](../../http/response.goose#L618):
  Set Location before mutating status_code or clearing body so header-table
  overflow fails closed without corrupting the response.

## reentrant-slot-reuse

- [net/io_host_loop_internal.goose:160](../../net/io_host_loop_internal.goose#L160) (`drain_virtual_slot`):
  Captures gen before emitting Writable and re-checks
  host_slot_still_valid(host, slot, gen) immediately after so a callback closing
  or recycling the slot cannot cause RX drain against the wrong link.

## reentrant-wake-loss

- [net/io_host_loop_internal.goose:73](../../net/io_host_loop_internal.goose#L73) (`dispatch_host_wakes`):
  Snapshots pending = host.wake_queue.len before dispatch and shifts
  [pending..len] down afterward instead of calling clear(). Unconditional clear
  drops wakes enqueued re-entrantly by event callbacks.

## req-rollback-copy

- [http/request.goose:439](../../http/request.goose#L439) (`query_param`):
  Snapshots out with copy(out) before mutation to prevent resize panic or stale
  DTO fields on error.

## resp-json-rollback

- [http/response.goose:520](../../http/response.goose#L520) (`json`):
  Snapshots, restores, and zeroizes Secret fields on JSON decode failure or
  trailing tokens.

## retry-after-no-shorten

- [net/retry.goose:248](../../net/retry.goose#L248) (`trip_circuit_breaker_if_exceeded`):
  Extends blocked_until_mono_ns monotonically via max(); overwriting it lets a
  shorter Retry-After response reopen a circuit-broken host early (RFC 9110
  Section 10.2.3).

## retry-rewindable

- [net/retry.goose:43](../../net/retry.goose#L43) (`should_retry_tier1_stale_socket`):
  Blocks stale-socket replay when request.rewindable is false.

## retry-signed-range

- [net/retry.goose:144](../../net/retry.goose#L144) (`uniform_random`):
  Maps i64 bounds to order-preserving u64 via sign-bit XOR so signed-crossing
  ranges (min_val < 0 <= max_val) and wide spans stay inside [min_val, max_val].

## reuseport-prebind

- [net/accel.goose:389](../../net/accel.goose#L389) (`listen_accelerated_tcp`):
  `wing_tcp_listen` (shim/tcp.c:837) already sets SO_REUSEPORT = 1 before bind()
  on POSIX for multi-worker listeners; Windows sets SO_EXCLUSIVEADDRUSE = 1 in
  both `wing_tcp_listen` (shim/tcp.c:832) and `wing_rio_listen`
  (shim/rio.c:1224, CWE-200).

## rfc-parity

- [auth/digest.goose:128](../../auth/digest.goose#L128) (`sync_digest_stale_challenge`):
  Allows empty creds.password during stale-nonce sync; requiring password.len >
  0 breaks RFC 7616 Section 3.4 passwd = *OCTET accounts accepted by
  compute_digest_response.

## rfc1951-eob

- [core/compress/deflate.goose:1485](../../core/compress/deflate.goose#L1485):
  Without symbol 256, a crafted dynamic block cannot terminate normally.

## rfc6979-order-reduce

- [core/crypto/ecdsa.goose:102](../../core/crypto/ecdsa.goose#L102) (`limbs_reduce_order_bytes`):
  Reduces private scalars modulo curve order in constant time and rejects
  0/order before signing so deterministic HMAC-DRBG receives canonical
  int2octets(x).

## rfc9110-range-syntax

- [http/cache/internal.goose:1132](../../http/cache/internal.goose#L1132):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.
- [http/cache/internal.goose:1155](../../http/cache/internal.goose#L1155):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.

## rfc9218-prio-setting

- [server/h2_mux_frames_internal.goose:164](../../server/h2_mux_frames_internal.goose#L164) (`check_ingress_settings_frame`):
  Validates all SETTINGS atomically and forbids toggling
  H2_SETTING_NO_RFC7540_PRIORITIES once set; removing lets peers switch priority
  modes mid-connection (RFC 9218 Section 2.1).

## rfc9421-scheme-trust

- [http/sig_internal.goose:420](../../http/sig_internal.goose#L420):
  Derive origin-form @scheme from :scheme or req.is_https rather than untrusted
  X-Forwarded-Proto headers.

## ring-commit-bounds

- [core/io/ring.goose:204](../../core/io/ring.goose#L204) (`commit_written`):
  Rejects negative or over-capacity commit_written values and resets head/tail
  to 0 on full drain to prevent wrap corruption.

## rio-corrupt-no-spin

- [server/reactor_accel_internal.goose:346](../../server/reactor_accel_internal.goose#L346):
  Disables RIO mode and listener tag after CQ teardown so epoll waits.

## rio-cq-teardown

- [net/io_host_loop_internal.goose:741](../../net/io_host_loop_internal.goose#L741) (`close_corrupt_rio_links`):
  Releases all active RIO link slots before calling
  native_rio_close_cq(host.rio_cq) and zeroing rio_cq so corrupt-CQ recovery
  leaves no live link referencing a closed completion queue.
- [server/reactor_accel_internal.goose:305](../../server/reactor_accel_internal.goose#L305) (`reactor_handle_corrupt_rio_cq`):
  Closes active slots with slot_rio_rq != 0 and resets quarantined slots before
  deregistering the slab buffer and closing RIO CQs. Reversing this order leaves
  live request queues pointing at deregistered memory.

## rio-hs-unlocked-read

- [net/driver/rio_hs_internal.goose:500](../../net/driver/rio_hs_internal.goose#L500):
  Guard deferred-queue and slab_quarantined checks with native_rio_hs_lock()
  (never held across native_rio_dequeue_or_wait) so handshake completions cannot
  bypass rio_hs_check_retire_item.

## rio-single-unstarve

- [server/reactor_accel_internal.goose:370](../../server/reactor_accel_internal.goose#L370):
  Runs starvation recovery after 1-element TX completion batches too.

## rio-slot-quarantine

- [net/accel.goose:677](../../net/accel.goose#L677):
  Route both IoUring and Rio through quarantine so live kernel RX/TX ops cannot
  write into a reset slot's slab or leak TX bids.

## rio-subbuf-overflow

- [net/driver/rio.goose:84](../../net/driver/rio.goose#L84) (`rio_sub_buffer`):
  Checks parent_end >= parent.offset and sub_end >= off; u64 wraps silently,
  letting off + len bypass sub_end <= parent_end.

## role-confusion

- [tls/session_net_internal.goose:414](../../tls/session_net_internal.goose#L414) (`process_received_nst_locked`):
  Rejects NewSessionTicket on server slots; accepting client-sent tickets
  violates RFC 8446 Section 4.6.1 and corrupts ticket state.

## route-brace-validation

- [server/router.goose:113](../../server/router.goose#L113) (`insert_route`):
  Rejects unclosed, stray, nested braces and '/' inside param names via
  has_valid_route_braces; removing silently registers malformed static literals.

## route-cache-hdr-preserve

- [server/pipeline_egress_internal.goose:616](../../server/pipeline_egress_internal.goose#L616):
  Skips caching responses carrying Content-Encoding, CSP, Cache-Control, or CORS
  headers because HttpRouteCache stores only Content-Type and ETag.

## route-cache-isolation

- [server/pipeline_egress_internal.goose:458](../../server/pipeline_egress_internal.goose#L458) (`stage_server_cache_lookup`):
  Keys entries on handler_id and url_key, restores Content-Type/ETag on hit, and
  gates HitStaleNeedsUpdate with is_updating; removing allows cross-route
  poisoning or SWR lockup.

## route-cache-trim-s51

- [server/cache.goose:188](../../server/cache.goose#L188):
  Defer nest_arena_trim to cache_invalidate because cache_store runs inside
  drain_pipelined_stream_turns while `rem: const u8[:]` is still live (Goose
  §5.1).

## router-abs-uri-remap

- [server/router.goose:311](../../server/router.goose#L311):
  Strips scheme+authority before segment matching while preserving raw_path
  offsets.

## router-custom-method-lit

- [server/router_l0_internal.goose:148](../../server/router_l0_internal.goose#L148):
  Blocks radix wildcard chars ('*', '{', '}', ':') in custom HTTP method tokens
  so '*' or 'M*SEARCH' cannot match unrelated methods.

## router-nonneg-handler

- [server/router_l0_internal.goose:168](../../server/router_l0_internal.goose#L168):
  Rejects negative handler IDs across L0 and radix routes.

## router-pct-ctl

- [server/router_internal.goose:594](../../server/router_internal.goose#L594) (`is_valid_route_pct_triplet`):
  Rejects percent-encoded ASCII CTLs (0x00..0x1F, 0x7F) as well as '\', '/',
  ';'.

## router-suffix-end-seg

- [server/router_internal.goose:482](../../server/router_internal.goose#L482) (`matches_static_suffix_chain`):
  Requires has_more_segs before accepting a partial prefix ending in '/'.

## router-u16-bounds

- [server/router.goose:279](../../server/router.goose#L279):
  Prevents silent u16 truncation on >65,535-byte collapsing paths.

## rsa-min-bits

- [tls/internal.goose:146](../../tls/internal.goose#L146) (`is_valid_rsa_pubkey_min_bits`):
  Moduli strictly longer than MIN_RSA_MODULUS_BYTES (256B = 2048 bits) always
  have >= 2049 bits even when n_be[0] is in 0x01..0x7F; omitting the length
  check rejects valid 2049/3071/4095-bit RSA keys.

## rsa-pkcs1-full-em

- [core/crypto/rsa.goose:265](../../core/crypto/rsa.goose#L265) (`rsa_verify_core`):
  Rebuilds canonical EM and compares whole with ct_eq_bytes so Bleichenbacher
  cube-root suffixes and nested DigestInfo NULLs fail.

## rsa-pss-embits

- [core/crypto/rsa.goose:263](../../core/crypto/rsa.goose#L263) (`rsa_verify_core`):
  Delegates PSS encode and verify to bignum routines deriving emBits = modBits -
  1 and masking top zbits so non-byte-aligned moduli (e.g. 2049-bit) work.

## samesite-cross-site-hop

- [client/session/hop_context_internal.goose:395](../../client/session/hop_context_internal.goose#L395) (`classify_main_frame_samesite`):
  Evaluates NEVER_CHANGE_FIRST_PARTY_URL and had_cross_site_hop before granting
  SameSiteStrict; removing leaks Strict cookies after cross-site redirect
  chains.

## samesite-default-redirect

- [cookie/policy.goose:164](../../cookie/policy.goose#L164) (`is_sendable_for_samesite`):
  Requires !access.had_cross_site_hop before granting the 2-minute
  Lax-allowing-unsafe window to Default cookies; removing enables CSRF across
  cross-site 307/308 POST chains.

## secret-zeroize

- [quic/endpoint.goose:1084](../../quic/endpoint.goose#L1084) (`zeroize_and_free_ep_conn_slot`):
  Decrements active_conns, frees stream arena slabs, closes TLS state, and wipes
  connection secrets, tx_init_crypto, tx_hs_crypto, tx_zero_rtt_keys,
  alt_reset_token, pending_dgram_tx, and per-path tokens/challenges before
  resetting the slot.
- [tls/handshake_io_client_internal.goose:529](../../tls/handshake_io_client_internal.goose#L529) (`build_ech_sealed_client_hello`):
  Defers secure_zeroize_slice on ch_inner_pay so ECH inner_random, SNI, and ALPN
  are wiped on every exit path.

## send-zc-wedge

- [net/driver/uring.goose:579](../../net/driver/uring.goose#L579):
  Only URING_CQE_F_MORE promises follow-up CQEs. Treating URING_CQE_F_NOTIF as
  intermediate leaks active_pending on every SEND_ZC request and wedges
  uring_submit_batch once room reaches 0.

## sensitive-header-strip

- [http/headers.goose:2317](../../http/headers.goose#L2317) (`remove_sensitive_headers`):
  Removes entries marked sensitive or matching the credential heuristic from
  stack entries, rewriting kept bytes through a zeroized scratch buffer. ARENA
  entries whose names live in spill_raw are checked by name_hash; skipping that
  path or clearing the flag on copy leaks secrets.

## sensitive-header-strip-arena

- [http/headers.goose:2348](../../http/headers.goose#L2348) (`remove_sensitive_headers_spill`):
  Same strip across map.entries and arena.spill_entries, then compacts spill_raw
  and re-adds surviving spill names to bloom. Omitting bloom re-add hides kept
  spilled headers; failing to filter either table leaves credentials reachable.

## sf-param-fail-closed

- [security/fetch_policy_internal.goose:148](../../security/fetch_policy_internal.goose#L148) (`strip_sf_parameters`):
  Returns non-token sentinel ';' on unquoted commas, leading ';', or malformed
  SF parameters so callers fail closed to Unknown.

## sfv-inner-decimal-b64

- [http/sfv_sig_internal.goose:550](../../http/sfv_sig_internal.goose#L550) (`sf_parse_inner_list_items`):
  Enforces SP delimiters and parses item params in inner lists, serializes
  Decimal items, and validates Base64 length and padding.

## sha384-psk-cap

- [tls/session_slot_internal.goose:170](../../tls/session_slot_internal.goose#L170) (`store_slot_nst_global`):
  Sizes resumption PSK buffer to 48 bytes and slices to hash_len; a 32-byte
  buffer fails all TLS_AES_256_GCM_SHA384 tickets (RFC 8446 Section 4.6.1).

## shared-session-tag

- [client/session/h3_quic_internal.goose:741](../../client/session/h3_quic_internal.goose#L741):
  Use client::alloc_client_session_tag so eager factory sessions and lazy
  zero-tag sessions never collide on the same session_tag.

## sig-item-param-escape

- [http/sig_internal.goose:1138](../../http/sig_internal.goose#L1138) (`append_wire_escaped_sf_string`):
  Re-escapes unescaped SfItemParam string values when emitting @signature-params
  without double-escaping raw SfItem.str_val callers (RFC 9421 / RFC 9651).

## sig-params-and-derive

- [http/signatures.goose:331](../../http/signatures.goose#L331) (`verify_signature_input_label`):
  Verifies alg/keyid/created/expires/nonce on combined 4096 B
  Signature-Input/Signature, lowercases @scheme/@authority, and supports
  @request-target.

## signed-jar-cap

- [security/crypto_jar.goose:176](../../security/crypto_jar.goose#L176) (`seal_binary`):
  Verifies out capacity before serializing signed wire bytes or copying verified
  plaintext to prevent bounded-buffer aborts.

## slowloris-spill-slab

- [server/reactor_async_internal.goose:1742](../../server/reactor_async_internal.goose#L1742) (`evict_expired_h2_slab_stream`):
  Emits RST_STREAM CANCEL (H2_ERR_CANCEL), reclaims parked slots for sid, and
  terminates streams whose spill slab exceeds slab_lease_deadline_ns so stalled
  peers cannot pin pooled spill slabs.

## sni-key-zeroize

- [server/sni.goose:100](../../server/sni.goose#L100) (`sni_zeroize_slot_key`):
  Zeroizes key arena span before freeing or overwriting SNI entries; removing
  leaves stale private key PEM bytes in g_sni_key_arena.

## socks5-rsv-nonzero

- [net/tunnel_internal.goose:282](../../net/tunnel_internal.goose#L282) (`socks5_needed_length`):
  Rejects non-zero RSV bytes (buf[2] != 0) per RFC 1928 Section 6; ignoring RSV
  accepts malformed or desynced proxy replies.

## socks5-ssrf

- [client/live_realtime.goose:255](../../client/live_realtime.goose#L255):
  Refuse unvalidated hostnames on local-DNS socks5:// so
  net::socks5_client_handshake never falls back to raw system DNS.
- [client/live_realtime.goose:283](../../client/live_realtime.goose#L283):
  Resolve and enforce SsrfGuardPolicy, resolve_overrides, DoH/DoT, and ip_family
  before dialing the SOCKS5 proxy.

## sse-reconnect-ctl

- [realtime/sse.goose:217](../../realtime/sse.goose#L217) (`prepare_request`):
  Sanitizes last_event_id via sse_clean_token_len before emitting Last-Event-ID;
  removing risks header injection on reconnect.

## stack-scrub

- [core/crypto/blake3.goose:527](../../core/crypto/blake3.goose#L527):
  Scrub caller stack frames only in keyed/KDF modes so secret chaining words do
  not linger after returning without penalizing unkeyed hashing throughput.

## stale-tx-gen

- [server/reactor_accel_internal.goose:727](../../server/reactor_accel_internal.goose#L727) (`try_handle_wk_uring_short_tx_cqe`):
  Worker-local short-TX check requiring !slot_tx_notif_pending and
  wk.accel.slot_uring_tx_gen[slot] != 0 matching wk.accel.slot_gen[slot] before
  compacting and re-queuing unsent bytes.

## stale-wake-cleanup

- [server/reactor_async_internal.goose:1971](../../server/reactor_async_internal.goose#L1971) (`handle_http_wake_event`):
  Validates (parked.in_use, parked.gen == token.gen) and (conn.in_use,
  conn.link.raw == parked.link.raw, conn.req_seq == parked.conn_seq). Stale
  wakes still invoke ResumeHandler via dispatch_stale_resume so callers can
  release app handles instead of leaking them.

## static-route-id-alloc

- [server/router.goose:501](../../server/router.goose#L501):
  Finds first free ID in 2048..2079 instead of indexing by len so explicit IDs
  are never overwritten.

## static-route-txn

- [server/router.goose:490](../../server/router.goose#L490) (`add_static_route`):
  Prechecks payload sizes and static_payloads capacity before add_route;
  removing leaves dangling route entries.

## status-quoted-escape

- [http/meta_internal.goose:536](../../http/meta_internal.goose#L536) (`read_quoted_status_val`):
  Handles backslash escapes, rejects control bytes, and rolls back idx on
  malformed or unclosed quoted status values.

## stream-close-eol

- [http/multipart.goose:735](../../http/multipart.goose#L735):
  Unlike buffered parse_multipart, streaming cannot accept bare "--" or
  "--<LWS>" until EOF is signaled or CRLF/LF arrives, or suffixes get truncated.

## stream-proxy-hdr-strip

- [client/session/response_stream_internal.goose:1866](../../client/session/response_stream_internal.goose#L1866):
  Strips Proxy-Authorization and hop-by-hop headers before proxied stream hops.

## stream-reader-framing

- [client/stream.goose:267](../../client/stream.goose#L267) (`new_stream_reader`):
  Matches chunked via header_has_token and clamps non-chunked raw_data to
  Content-Length; removing misses compound TEs (gzip, chunked) or exposes
  trailing bytes.

## svcb-param-validation

- [dns/internal.goose:377](../../dns/internal.goose#L377) (`parse_https_svc_params_status`):
  Rejects empty ECH values and no-default-alpn without alpn; accepting them
  violates RFC 9460 Section 7.1.1 and poisons ALPN/ECH negotiation.

## synthetic-fd-os-peek

- [net/pool.goose:412](../../net/pool.goose#L412):
  Skip OS recv(MSG_PEEK) on virtual pipes and proxy-tunnel descriptors; validate
  transport health non-consumingly instead so closed peers are evicted while
  live tunnels avoid EBADF or handle collisions.

## tcp-halfclose-teardown

- [net/tcp.goose:958](../../net/tcp.goose#L958) (`async_socket_on_peer_fin`):
  Closes fd only after both peer FIN and write shutdown complete and clears
  backpressure on write error to stop spin (RFC 9293 Section 3.5).

## te-chunked-final

- [http/headers/lexical.goose:470](../../http/headers/lexical.goose#L470) (`validate_transfer_encoding_value`):
  Requires chunked to appear exactly once and last in Transfer-Encoding to
  prevent desync (RFC 9112 Section 6.1).

## time-sub-overflow

- [core/time/time.goose:179](../../core/time/time.goose#L179) (`sub`):
  Guards cross-sign deltas in saturating u64 and uses
  sub_sat_i64/mul_sat_i64/add_sat_i64 so extreme Time pairs clamp without signed
  overflow.

## timer-double-fire

- [net/io_host_loop_internal.goose:129](../../net/io_host_loop_internal.goose#L129) (`dispatch_host_timers`):
  Reschedules interval timers or retires one-shot timers onto free_timer_head
  before invoking emit_host_event so callbacks cannot re-fire the same timer or
  observe an inconsistent active timer entry.

## tls-app-fatal-alert

- [tls/backend_pure_internal.goose:2023](../../tls/backend_pure_internal.goose#L2023) (`pure_seal_app_fatal_alert`):
  Sets slot.last_alert and seals an RFC 8446 Section 6.2 encrypted fatal alert
  onto io.wire_out before latching fatal closure so peers receive the exact
  alert code.

## tls-control-record-idle

- [net/pool.goose:380](../../net/pool.goose#L380):
  Bytes below Transport.Tls/TlsBackend may be post-handshake control records
  (e.g. NewSessionTicket), not unexpected HTTP/1.1 bytes.
- [net/pool.goose:430](../../net/pool.goose#L430):
  Unread bytes on TLS sockets may be post-handshake TLS 1.3
  NewSessionTicket/KeyUpdate records, not unexpected HTTP/1.1 data.

## tls-crl-ticket

- [tls/session_wire_internal.goose:468](../../tls/session_wire_internal.goose#L468) (`verify_crl_for_chain`):
  Verifies CRL issuer/signature/OID match and enforces RFC 8446 Section 4.6.1
  ticket lifetime <= 604800 s with STEK zeroization.

## tls-eof-drain-tx

- [server/reactor_plaintext.goose:303](../../server/reactor_plaintext.goose#L303):
  Uses reactor_request_slot_close so queued response bytes drain before close.

## tls-ep-drain-all

- [server/reactor_tls.goose:574](../../server/reactor_tls.goose#L574):
  Drains outbound BIO until n <= 0 (bounded to 4096 iterations = 32 MiB) instead
  of stopping at 8 iterations (64 KiB) and stranding ciphertext.

## tls-ep-overflow-close

- [server/reactor_tls.goose:705](../../server/reactor_tls.goose#L705):
  Closes the native TLS endpoint when active slots overflow before clearing
  tls_hs_eps so the OpenSSL/SChannel handle cannot leak.

## tls-fatal-latch

- [tls/backend_pure_internal.goose:2208](../../tls/backend_pure_internal.goose#L2208) (`mark_pure_slot_fatal`):
  Latches slot.stage=Failed alongside slot.peer_closed, cs.peer_closed, and
  cs.fatal_closed so write_app and close_notify refuse sealing after fatal read
  errors (RFC 8446 Section 6.2).

## tls-slot-gen-close

- [tls/session_net.goose:539](../../tls/session_net.goose#L539):
  When expected_gen != 0, verifies slot generation before wiping keys or closing
  fd so a stale close after slot reuse cannot destroy a newer connection.

## tls-sni-mtls-strict

- [server/reactor_tls.goose:996](../../server/reactor_tls.goose#L996):
  Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides
  exist.
- [server/server_transport_internal.goose:1582](../../server/server_transport_internal.goose#L1582):
  Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides
  exist.

## tls-ticket-isolation

- [client/session/tls_hop_internal.goose:391](../../client/session/tls_hop_internal.goose#L391):
  Scope TLS 1.3 session tickets per Session instance and policy context when
  callers do not pass an explicit tenant_hash.

## tls-ticket-port-nik

- [client/session/dns_dial_internal.goose:1563](../../client/session/dns_dial_internal.goose#L1563):
  Key TLS 1.3 PSK tickets on port and full PoolKey partition/auth binding.

## tls-truncation

- [tls/stream.goose:217](../../tls/stream.goose#L217):
  Surface raw TCP FIN without close_notify as UnexpectedEof, never Closed or
  Error.

## tls13-ee-rpk-solicited

- [tls/session_codec_internal.goose:189](../../tls/session_codec_internal.goose#L189) (`validate_ee_solicited_extensions`):
  Rejects server/client_certificate_type in EncryptedExtensions unless
  explicitly offered in ClientHello (RFC 8446 Section 4.2).

## tls13-empty-inner

- [tls/record.goose:452](../../tls/record.goose#L452) (`unpack_inner_plaintext`):
  Rejects all-zero padding and empty Handshake inner plaintexts with
  UnexpectedMessage while permitting empty AppData (RFC 8446 Section 5.4).

## tls13-hs-fsm

- [tls/handshake.goose:48](../../tls/handshake.goose#L48) (`validate_client_handshake_transition`):
  Rejects out-of-order handshake messages, wire message_hash (254), and
  post-Connected renegotiation (RFC 8446 Section 4).

## tls13-key-epoch-boundary

- [tls/backend_pure_hs_internal.goose:452](../../tls/backend_pure_hs_internal.goose#L452) (`pure_client_step_sh`):
  Rejects leftover plaintext/handshake bytes after CH, SH, or Finished so
  messages cannot cross key epochs (RFC 8446 Section 5.1).

## tls13-keyupdate-zero-app

- [tls/handshake_wire_internal.goose:594](../../tls/handshake_wire_internal.goose#L594) (`track_received_key_update`):
  Resets consecutive_updates only on dec_len > 0 and caps empty AppData records
  at 32 against KeyUpdate+0 B floods.

## tls13-nst-strict

- [tls/handshake.goose:278](../../tls/handshake.goose#L278) (`parse_new_session_ticket`):
  Rejects forbidden/duplicate NST extensions, early_data with lifetime 0, and
  duplicate ticket nonce/payload (RFC 8446 Sections 4.2 and 4.6.1).

## transactional-out

- [wire/h1.goose:391](../../wire/h1.goose#L391) (`encode_h1_response`):
  Uses try_append and defers out.resize(start_len) on !committed; removing
  silently truncates HTTP/1.1 responses or corrupts pre-existing bytes in out.
- [wire/hpack.goose:65](../../wire/hpack.goose#L65):
  Stage continuation bytes in tmp so bounded out stays untouched on overflow.

## transactional-parse

- [auth/jwt.goose:473](../../auth/jwt.goose#L473) (`parse_jwt_unverified`):
  Rejects = padding and writes out_header/out_claims only after full decode;
  partial writes leak untrusted data on error.

## tunnel-cred-strip

- [client/session/h1_h2_internal.goose:2823](../../client/session/h1_h2_internal.goose#L2823) (`mux_open_pending_streams`):
  Strips Proxy-Authorization and hop-by-hop headers on tunneled batch HTTP/2
  requests before encoding HEADERS frames (RFC 9110 Section 7.6.1).
- [client/session/h1_h2_internal.goose:3208](../../client/session/h1_h2_internal.goose#L3208):
  Strip Proxy-Authorization and hop-by-hop headers (RFC 9110 Section 7.6.1).

## tx-out-rollback

- [tls/handshake_wire_internal.goose:508](../../tls/handshake_wire_internal.goose#L508) (`fragment_client_hello`):
  Uses try_append with saved_len rollback so undersized fixed out_records fail
  closed instead of aborting or leaving partial TLS records.

## uaf-quarantine

- [net/io_host_internal.goose:775](../../net/io_host_internal.goose#L775) (`release_host_slot`):
  Marks non-virtual slots Closing with in_use = false, cancels backend ops,
  closes fd, and calls finalize_host_slot only when no io_uring/RIO inflight
  flags remain. Recycling an inflight slot causes ABA CQE hijack and
  cross-socket corruption.
- [server/reactor_accel_internal.goose:106](../../server/reactor_accel_internal.goose#L106) (`reactor_finalize_quarantined`):
  Frees the reactor slot only after net::reactor_finalize_quarantined_slot
  verifies slot_rx_inflight, slot_rx_armed, slot_tx_inflight, and
  slot_tx_notif_pending are all false and bumps slot_gen. Freeing earlier lets
  in-flight RIO/io_uring DMA or late CQEs hit a recycled slot.

## umem-leak

- [server/reactor_accel_internal.goose:2396](../../server/reactor_accel_internal.goose#L2396) (`serve_h3_af_xdp`):
  Returns desc.addr via af_xdp_fill_push on every drop, failed decode/write, or
  failed af_xdp_tx_submit branch, and drains completed TX frames in
  recycle_af_xdp_completions. Missing any return path permanently leaks UMEM
  frames.

## underscore-header-smuggling

- [proxy/headers_internal.goose:719](../../proxy/headers_internal.goose#L719):
  Drop request headers containing '_' by default (nginx `underscores_in_headers
  off`) so origins mapping '_' -> '-' cannot treat `Transfer_Encoding` or
  `Content_Length` as framing headers.

## upgrade-smuggling

- [server/reactor_async_internal.goose:1135](../../server/reactor_async_internal.goose#L1135) (`try_upgrade_async_h1_conn`):
  Blocks h2c upgrades on HTTP/1.0 and CONNECT, requires Upgrade: h2c,
  Connection: upgrade, and non-empty HTTP2-Settings, and releases the temporary
  H2 session slot if try_upgrade_h1_to_h2c fails before WS fallback.

## upload-location-origin

- [http/resumable_upload.goose:180](../../http/resumable_upload.goose#L180) (`resolve_and_validate_upload_location`):
  Resolves relative Location URIs against base_url, rejects
  credentials/CTLs/non-http(s) schemes, forbids https->http downgrade, and
  enforces same-origin.

## upstream-host-nonempty

- [proxy/load_balancer.goose:134](../../proxy/load_balancer.goose#L134) (`add_upstream_target_tls`):
  Rejects empty or delimiter-bearing hosts and port 0 before registration;
  otherwise targets serialize invalid empty upstream authorities.

## upstream-rdhup-loss

- [net/upstream_pool.goose:239](../../net/upstream_pool.goose#L239) (`notify_upstream_epoll_events`):
  Accumulates epoll flags via bitwise OR while in_use and merges on release;
  overwriting or skipping in_use sockets loses EPOLLRDHUP and re-pools dead fds.

## uri-nc-ip-literal

- [tls/pki_nc_san_internal.goose:607](../../tls/pki_nc_san_internal.goose#L607) (`x509_match_uri_nc_3state`):
  Rejects IPv4/IPv6 literal URI authorities whenever URI name constraints apply
  (RFC 5280 §4.2.1.10); removing enables constraint bypass.

## uri-nc-nul-zone

- [tls/x509_san.goose:294](../../tls/x509_san.goose#L294) (`match_uri_name_constraint`):
  Rejects embedded NUL and strips IPv6 zone IDs during constraint matching so
  excluded subtrees cannot be bypassed (RFC 5280 Section 4.2.1.10).

## uri-san-zone

- [tls/x509_san.goose:119](../../tls/x509_san.goose#L119) (`match_uri_san`):
  Rejects '%' zone IDs and NUL bytes in URI SAN comparisons (RFC 5280).

## uring-rss

- [net/accel.goose:284](../../net/accel.goose#L284):
  Defer resizing accel.slab until an async TX actually needs a slot buffer;
  inline non-blocking send(2) avoids allocating 1-3 MiB per worker when sockets
  stay writable.
- [net/poller_internal.goose:63](../../net/poller_internal.goose#L63):
  256 x 4 KiB (1 MiB) covers a full 256-CQE batch while saving 3 MiB/worker vs
  1024 entries; ENOBUFS is cleanly re-armed after recv CQEs recycle their pbuf
  slots immediately.

## vary-token-exact

- [server/pipeline_egress_internal.goose:162](../../server/pipeline_egress_internal.goose#L162):
  Matches Vary tokens on comma boundaries across all linked entries, coalesces
  on full header tables, and fails closed if Accept-Encoding cannot be recorded.

## via-dedup-and-spoof

- [proxy/reverse_proxy.goose:125](../../proxy/reverse_proxy.goose#L125) (`is_forwarded_metadata_header`):
  Strips incoming Via and forwarding metadata before inject_via_header_spill
  appends the chained entry; otherwise raw and chained Via duplicate (RFC 9110
  Section 7.6.3).

## window-clamp

- [core/compress/deflate.goose:3328](../../core/compress/deflate.goose#L3328):
  Clamps caller window distance into `[256, 32768]` so match emission never
  exceeds RFC 1951's 32 KiB limit or produces degenerate non-positive windows.

## wipe-interceptor-compact

- [client/client.goose:1327](../../client/client.goose#L1327):
  Remove sensitive entries completely and zeroize both name and value so
  subsequent requests never emit empty sensitive headers.

## ws-async-oversize

- [server/reactor_async_internal.goose:944](../../server/reactor_async_internal.goose#L944):
  Detects frames exceeding rx_copy.cap via header peek and emits Close 1009,
  deferring teardown until queued close bytes drain.

## ws-callback-reentrancy

- [server/reactor_async_internal.goose:916](../../server/reactor_async_internal.goose#L916) (`process_async_ws_conn`):
  Copies up to 65600 RX bytes onto the stack before calling
  consume_frame_view_into and on_ws_message so pooled buffer growth or
  consumption inside callbacks cannot invalidate the active frame slice. Yields
  after 64 frames via ws_pending_conns when another complete frame stays
  buffered.

## ws-ctrl-priority

- [realtime/websocket.goose:584](../../realtime/websocket.goose#L584) (`set_max_backpressure`):
  Exempts Ping and Close frames from data backpressure drops so peers retain
  liveness and clean teardown (RFC 6455 Section 5.5).

## ws-ext-cap

- [server/server.goose:592](../../server/server.goose#L592) (`defer_ws_upgrade`):
  Rejects WebSocket extensions exceeding 256 bytes before deferring upgrade;
  removing truncates extension headers.

## ws-frag-buf-cap

- [realtime/ws_pmd_internal.goose:265](../../realtime/ws_pmd_internal.goose#L265) (`drain_ws_session_frames_pmd`):
  Clamps eff_frag_cap to ws_buf_cap(frag_buf) so continuation frames cannot
  overflow fixed fragment buffers.

## ws-handshake-strict

- [realtime/ws_handshake.goose:103](../../realtime/ws_handshake.goose#L103) (`has_subprotocol_token`):
  Validates every byte of target with core::is_tchar and matches tokens
  case-sensitively so malformed or ambiguous subprotocols fail closed (RFC 6455
  Section 4.1).
- [realtime/ws_handshake.goose:191](../../realtime/ws_handshake.goose#L191) (`ws_upgrade_request`):
  Rejects HTTP/1.0 upgrades, duplicate Sec-WebSocket-Key/Version/Host/Origin
  headers, and non-tchar subprotocol tokens (RFC 6455 Sections 4.1-4.2.1).

## ws-heartbeat-clamp

- [realtime/websocket.goose:441](../../realtime/websocket.goose#L441) (`arm_heartbeat`):
  Clamps idle_timeout_s to 239 before halving for the modular 240-slot tick
  wheel so multiples of 240 s cannot wrap ping_delay to 0.

## ws-nonce-csprng

- [client/session/realtime_internal.goose:176](../../client/session/realtime_internal.goose#L176) (`prepare_ws_upgrade_request`):
  Generates each Sec-WebSocket-Key from CSPRNG/sim_rng, fails closed on RNG
  error, and zeroizes the 16B nonce; removing produces predictable static
  handshake keys.

## ws-pmd-sync-bounds

- [realtime/ws_deflate.goose:96](../../realtime/ws_deflate.goose#L96) (`ws_inflate_message`):
  Appends 0x00 0x00 0xFF 0xFF 0x03 0x00 for BFINAL=0 sync-flush termination,
  caps inflate at ws_buf_cap(out_plain), and skips raw fallback on
  OutputBufferOverflow (RFC 7692 Section 7.2.2).
- [realtime/ws_deflate.goose:206](../../realtime/ws_deflate.goose#L206) (`inflate_message_dedicated`):
  Appends sync-flush terminator, caps inflate at ws_buf_cap(out_plain), and
  clears scratch/out on failure to avoid truncating bounded outputs (RFC 7692
  Section 7.2.2).

## ws-proxy-hdr-strip

- [client/session/realtime_internal.goose:640](../../client/session/realtime_internal.goose#L640) (`strip_ws_proxy_headers`):
  Strips Proxy-Authorization, Proxy-Connection, and non-Upgrade hop-by-hop
  headers while keeping Connection: Upgrade and Upgrade: websocket for RFC 6455
  handshake.

## ws-recv-bounds

- [client/session/realtime_internal.goose:1385](../../client/session/realtime_internal.goose#L1385):
  Enforce overall deadline and control/fragment caps matching
  realtime::ws_recv_frame so H3 epoll timeouts and ping floods cannot spin
  indefinitely.

## ws-route-dedup

- [server/server.goose:419](../../server/server.goose#L419) (`add_ws_route`):
  Updates matching canonical WebSocket route paths in place; removing allows
  duplicate stale route entries.

## ws-rsv-mask

- [realtime/internal.goose:214](../../realtime/internal.goose#L214) (`validate_ws_raw_header_invariants`):
  Fails connection with 1002 on non-zero RSV bits or invalid client/server mask
  bit (RFC 6455 Section 5.1).

## ws-rx-buf-cap

- [realtime/websocket.goose:1064](../../realtime/websocket.goose#L1064) (`append_ws_session_rx_chunk`):
  Caps max_wire_cap to ws_buf_cap(in_buf) before append so ws.max_payload_length
  > in_buf.cap cannot trigger a capacity abort.

## ws-single-close

- [realtime/websocket.goose:1101](../../realtime/websocket.goose#L1101) (`serve_ws_session_buf`):
  close_on_exit = false lets callers holding defer tcp_close avoid double-close.
- [realtime/ws_pmd_internal.goose:302](../../realtime/ws_pmd_internal.goose#L302):
  Drain unread bytes and half-close, skipping tr.close() when caller owns fd.

## ws-status-version

- [realtime/ws_live.goose:125](../../realtime/ws_live.goose#L125) (`parse_http1_status_code`):
  Defaults to HTTP/1.1 only so malformed or HTTP/1.0 status lines cannot
  complete a WebSocket upgrade (RFC 6455 §4.1, RFC 9112 §2.3); SSE callers opt
  in via `allow_http10 = true` while malformed status lines remain rejected.
  Parses the 3-digit HTTP/1.x status code from a raw response header block.

## ws-subproto-exact

- [client/session/realtime_internal.goose:279](../../client/session/realtime_internal.goose#L279) (`validate_ws_101_response`):
  Rejects comma-joined or case-mismatched Sec-WebSocket-Protocol tokens via
  exact has_subprotocol_token; removing violates RFC 6455 Section 4.2.2.

## ws-unlimited-cap-state

- [realtime/ws_pmd_internal.goose:900](../../realtime/ws_pmd_internal.goose#L900) (`drain_ws_session_frames`):
  Handles max_payload_length==0 sentinel, suppresses pings after CloseSent, and
  resets reused WsMessage.

## ws-upgrade-pipeline

- [server/server_h1_internal.goose:854](../../server/server_h1_internal.goose#L854):
  Preserves trailing pipelined WebSocket frames on successful Upgrade.

## wt-close-be-u32

- [realtime/webtransport.goose:575](../../realtime/webtransport.goose#L575) (`decode_webtransport_close_session`):
  Uses core::read_be_u32 after payload.len >= 4 check instead of mixed-width
  manual shifts.

## x25519-zero-secret

- [core/crypto/x25519.goose:28](../../core/crypto/x25519.goose#L28) (`x25519_scalarmult`):
  Masks non-canonical MSB and rejects all-zero shared secrets from low-order
  points (RFC 7748 Sections 5 and 6.1).

## x509-anchor-selfsig

- [tls/x509_chain_internal.goose:417](../../tls/x509_chain_internal.goose#L417) (`x509_validate_direct_anchor_node`):
  Verifies self-issued trust anchor signatures, resets ParsedCert on reuse, and
  rejects duplicate AKID/SKID extensions.

## x509-bc-der-strict

- [tls/pki_x509_ext_internal.goose:189](../../tls/pki_x509_ext_internal.goose#L189) (`x509_parse_basic_constraints_ext`):
  Rejects truncated basicConstraints SEQUENCE and non-BOOLEAN cA by flagging
  has_unsupported_critical (RFC 5280 Section 4.2.1.9).

## x509-nc-case-fold

- [tls/x509_san.goose:248](../../tls/x509_san.goose#L248) (`match_dns_name_constraint`):
  ASCII-folds DNS and rfc822 domain comparisons against both permitted and
  excluded subtrees (RFC 5280 Section 4.2.1.10).

## x509-nc-chain-persist

- [tls/x509_chain_internal.goose:298](../../tls/x509_chain_internal.goose#L298) (`x509_enforce_chain_name_constraints`):
  Enforces every CA's NameConstraints across all non-self-issued certs below
  index k (RFC 5280 Section 4.2.1.10).

## x509-no-cn-fallback

- [tls/pki_nc_san_internal.goose:754](../../tls/pki_nc_san_internal.goose#L754) (`check_cert_sans_against_nc`):
  Never matches Subject CN as a TLS DNS host and checks Subject DN/email plus
  all SANs against NameConstraints (RFC 5280 Section 4.2.1.10).

## x509-no-explicit-ec

- [tls/pki_sig_internal.goose:148](../../tls/pki_sig_internal.goose#L148) (`validate_x509_spki_alg_params`):
  Requires named-curve OID parameter for id-ecPublicKey, rejecting explicit
  ECParameters SEQUENCE (CurveBall).

## zerocopy-notif-lifetime

- [net/io_host_loop_internal.goose:910](../../net/io_host_loop_internal.goose#L910) (`dispatch_uring_send_cqe`):
  Sets tx_notif_pending on URING_CQE_F_MORE until the matching URING_CQE_F_NOTIF
  arrives. Partial-TX re-arm and Writable signaling both wait for !tx_inflight
  && !tx_notif_pending so slab bytes stay intact while pinned by the kernel.
- [server/reactor_accel_internal.goose:814](../../server/reactor_accel_internal.goose#L814) (`reactor_dispatch_uring_send_cqe`):
  Worker-local SEND handler keeps the TX slab, pending flushes, and
  close_after_tx teardown pinned until both slot_tx_inflight and
  slot_tx_notif_pending clear after URING_CQE_F_NOTIF, preventing buffer reuse
  while zero-copy send pages are still referenced by the kernel.

## zerocopy-slab-overwrite

- [net/io_host_internal.goose:876](../../net/io_host_internal.goose#L876) (`send_accel_slab_tx`):
  Returns WouldBlock while tx_inflight, tx_notif_pending, or tx_pending_len > 0
  is set so new writes never overwrite the 4 KiB slot TX slab while kernel send
  or zero-copy notification is pending.

## zeroization

- [core/crypto/blake3.goose:348](../../core/crypto/blake3.goose#L348):
  Erase popped subtree chaining values immediately so keyed or derived
  intermediate states do not persist inside `h.cv_stack` across later chunk
  rollovers.

## zlib-header

- [core/compress/stream.goose:472](../../core/compress/stream.goose#L472):
  Validates RFC 1950 CMF/FLG mod-31 check, CM=8, and CINFO<=7 before shifting
  `256 << cinfo`; skipping this allows invalid `max_window_dist` values over 32
  KiB.

## zstd-block-complete

- [core/compress/zstd.goose:2258](../../core/compress/zstd.goose#L2258):
  Callers verify p + block_size <= src.len before entering decode_sequences, so
  short Number_of_Sequences or missing Symbol_Compression_Modes is a malformed
  block, not an incomplete stream frame (returning InputBufferTruncated stalls
  zstream_decompress_zstd_step indefinitely).

## zstd-empty-input

- [core/compress/zstd.goose:2957](../../core/compress/zstd.goose#L2957) (`zstd_decompress_frames_core`):
  Rejects 0-byte input with InputBufferTruncated instead of treating empty data
  as zero valid frames.

## zstd-huf-kraft

- [core/compress/zstd.goose:940](../../core/compress/zstd.goose#L940) (`huf_read_table`):
  Requires weight_total > 0, table_log <= 11, and power-of-two remainder rest so
  malformed Huffman weight tables fail before building HufTable.

## zstd-huf-weight-cap

- [core/compress/zstd.goose:856](../../core/compress/zstd.goose#L856) (`decode_fse_huf_weights`):
  Stops FSE weight decoding at 255 symbols before setting tail_state so room
  remains for the implicit last weight without overflowing weights[256].

## zstd-rle-shift

- [core/compress/zstd.goose:70](../../core/compress/zstd.goose#L70) (`zstd_extract_bits`):
  Shifts a zero-extended u64 by (32 - nb) & 63 so nb == 0 (RLE_Mode table_log ==
  0) yields 0 instead of triggering a shift-by-64 UB.

## zstream-dict-seed

- [core/compress/stream.goose:314](../../core/compress/stream.goose#L314) (`zstream_write_deflate`):
  Seeds the 32 KiB sliding window from s.dict once when window_len == 0
  (excluding Gzip) so preset dictionaries survive across sync-flush blocks.
- [core/compress/stream.goose:640](../../core/compress/stream.goose#L640) (`zstream_decompress_deflate_step`):
  Seeds d.window from d.dict when d.allow_dict is true and window_len == 0 so
  Raw and FDICT Zlib streams resolve dictionary back-references.

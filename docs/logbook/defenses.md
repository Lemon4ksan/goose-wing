# Wing logbook: defenses

Generated from `// Defense(...):` tags by `scripts/gen_encyclopedia_docs.py`. Do
not edit manually.

## 1xx Desync

- [spar/h1.goose:428](../../spar/h1.goose#L428):
  RFC 9110 Section 15.2 & RFC 9112 Section 6.3 forbid bodies and 101 on
  H2-forwarded interim 1xx; keep_alive and active stream must stay intact.

## Active Stream Wedge

- [spar/proxy.goose:530](../../spar/proxy.goose#L530):
  h2_step emits Effect.Send(RST_STREAM) directly on framing violations instead
  of Deliver(StreamReset); release the proxy slot and reset H1.

## Authority/Host Confusion

- [spar/proxy.goose:163](../../spar/proxy.goose#L163) (`proxy_check_req_authority`):
  RFC 9113 Section 8.3.1 requires valid authority syntax on :authority and Host,
  and ASCII case-insensitive equality when both exist.

## Boundary Burst

- [core/time/gcra.goose:86](../../core/time/gcra.goose#L86) (`gcra_eval`):
  evaluates one GCRA admission without mutating caller state, returning
  `(decision, next_tat_ns)`. Unlike tumbling windows, idle expiry cannot permit
  2x.

## CL+TE Smuggling

- [spar/proxy.goose:189](../../spar/proxy.goose#L189) (`proxy_check_fwd_headers`):
  re-checks forwarded QuillView headers before transcoding.
- [spar/quill.goose:558](../../spar/quill.goose#L558):
  reject conflicting Transfer-Encoding and Content-Length in H1, and reject RFC
  9113 Section 8.2.2 connection-specific headers in H2.

## CONTINUATION Flood

- [core/time/airbrake.goose:88](../../core/time/airbrake.goose#L88) (`airbrake_note_cont`):
  increments `cont_count`; returns false once `max_cont` is reached.
- [spar/h2.goose:643](../../spar/h2.goose#L643):
  cap consecutive CONTINUATION frames per header block.

## CRIME/BREACH Compression Side Channel

- [spar/hpack.goose:939](../../spar/hpack.goose#L939):
  Disable Huffman on NeverIndexed fields.

## CVE-2019-9512 Ping Flood

- [core/time/airbrake.goose:113](../../core/time/airbrake.goose#L113) (`airbrake_check_ping`):
  charges one inbound non-ACK PING against `pol.ping_rule`.
- [spar/h2.goose:833](../../spar/h2.goose#L833):
  GCRA rate/burst cap on inbound non-ACK PING frames.

## CVE-2019-9515 Settings Flood

- [core/time/airbrake.goose:118](../../core/time/airbrake.goose#L118) (`airbrake_check_settings`):
  charges one inbound non-ACK SETTINGS against `pol.settings_rule`. Avoids
  monotonic pending-control counters that lock out long connections.
- [spar/h2.goose:432](../../spar/h2.goose#L432):
  GCRA cap on inbound non-ACK SETTINGS frames.

## CVE-2019-9518 Empty Frames

- [core/time/airbrake.goose:95](../../core/time/airbrake.goose#L95) (`airbrake_note_empty`):
  caps consecutive empty non-FIN DATA frames; resets the streak on any non-empty
  frame.
- [spar/h2.goose:705](../../spar/h2.goose#L705):
  cap consecutive empty non-FIN DATA frames.

## CVE-2023-44487 Rapid Reset

- [spar/h2.goose:762](../../spar/h2.goose#L762):
  continuous GCRA cap on inbound RST_STREAM frames.

## CVE-2023-44487 Rapid Reset / CVE-2025-8671 MadeYouReset

- [core/time/airbrake.goose:107](../../core/time/airbrake.goose#L107) (`airbrake_check_rst`):
  charges both inbound RST_STREAM frames and server-initiated stream rejects
  against one shared GCRA budget.

## CVE-2025-8671 MadeYouReset

- [spar/h2.goose:325](../../spar/h2.goose#L325) (`h2_reject_stream`):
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
- [spar/h1.goose:216](../../spar/h1.goose#L216) (`h1_fail`):
  On Role.Server, writes an HTTP/1.1 4xx/5xx diagnostic reply and latches
  pending_close so Effect.Close fires on the next Flush/step. Drops directly if
  Client or if `out` cannot hold the full error reply without truncation.

## FastHookJwtGate

- [server/server_fast_l0_internal.goose:706](../../server/server_fast_l0_internal.goose#L706):
  Fall back to the full pipeline when the route requires JWT auth.

## FastReplyPrevalidate

- [server/server_fast_l0_internal.goose:580](../../server/server_fast_l0_internal.goose#L580):
  Validate fallible reply fields before emitting any bytes, because
  wire_buf_rollback is a no-op for grow-only `u8[>..]` output buffers.

## FlowControl/Truncation

- [spar/proxy.goose:563](../../spar/proxy.goose#L563):
  cap H1 body emission inside h1_step across phase transitions (ChunkSize ->
  ChunkData) without slicing data or falsifying eof.

## HandlerFail500

- [h1/fast.goose:1271](../../h1/fast.goose#L1271):
  Non-overflow handler errors emit 500 + close instead of growing TX to 16 MB.

## Integer Shift Overflow / FIND-401

- [spar/hpack.goose:328](../../spar/hpack.goose#L328):
  Reject continuation bytes past shift 28 or payload > 0x0F at shift 28 before
  shifting or adding.

## MemoSmuggle

- [h1/fast.goose:169](../../h1/fast.goose#L169) (`H1FieldsMemo`):
  Never stores CL or TE blocks; matches exact bytes plus trailing CRLF; always
  re-parses the request line and re-checks HTTP/1.1 Host and max_head_bytes.

## PRIORITY Flood

- [core/time/airbrake.goose:142](../../core/time/airbrake.goose#L142) (`airbrake_check_prio_update`):
  charges one inbound PRIORITY or PRIORITY_UPDATE frame.
- [spar/h2.goose:858](../../spar/h2.goose#L858):
  GCRA rate/burst cap on inbound PRIORITY frames.

## PartialBatch

- [h1/fast.goose:1394](../../h1/fast.goose#L1394) (`fast_serve_batch`):
  When a reply overflows the remaining `tx` slice, `H1Reply.spill` captures the
  full wire bytes into `ctx.pending_reply` so the handler executes once and is
  never replayed across flushes or `tx_over` growth.

## RFC 7541 Section 5.2 EOS & Padding

- [spar/hpack.goose:417](../../spar/hpack.goose#L417):
  Final state must accept EOS-prefix padding and last symbol must finish in the
  final byte (strictly <= 7 padding bits).

## RouteCacheDoubleFree

- [server/cache.goose:239](../../server/cache.goose#L239):
  Clear generation before recycling so copied HttpRouteCache handles fail
  ownership validation instead of double-freeing.

## Slowloris

- [core/time/airbrake.goose:83](../../core/time/airbrake.goose#L83) (`airbrake_header_expired`):
  returns true when an armed header/trailer deadline has elapsed.
- [spar/h1.goose:239](../../spar/h1.goose#L239) (`h1_wait_head_bytes`):
  Arms airbrake.header_deadline_ns once on byte 1 of an incomplete head or
  trailer block, emitting Effect.Timer; later partial reads check timeout and
  return NeedBytes.

## Stream Serialization

- [spar/proxy.goose:254](../../spar/proxy.goose#L254):
  Defer non-active streams even when p.queue is full so queue overflow never
  bypasses serialization or jumps ahead of queued FIFO entries.
- [spar/proxy.goose:310](../../spar/proxy.goose#L310):
  Never overwrite an active H2 stream ID.

## Tiny-DATA Flood

- [core/time/airbrake.goose:128](../../core/time/airbrake.goose#L128) (`airbrake_check_tiny_data`):
  charges non-FIN DATA payloads smaller than `pol.tiny_data_threshold`.
- [spar/h2.goose:711](../../spar/h2.goose#L711):
  GCRA cap on non-FIN DATA frames smaller than threshold.

## WsUpgradeOrigin

- [server/reactor_io_internal.goose:1665](../../server/reactor_io_internal.goose#L1665):
  Rebase `chunk` with `raw_off` so preliminary upgrade parsing and WS/h2c
  promotion apply suffix-relative `consumed` counts past drained GET requests.

## aba-uring-tag

- [net/io_host_internal.goose:208](../../net/io_host_internal.goose#L208) (`host_match_any_uring_tag`):
  Unpacks (op << 48) | (gen << 32) | slot, rejects HOST_URING_CANCEL_TAG and gen
  == 0, accepts in_use or Closing slots, and requires links[slot].gen == gen.
  Removing this check lets stale CQEs hijack recycled slots or drop Closing
  completions needed to leave quarantine.
- [net/io_host_loop_internal.goose:1104](../../net/io_host_loop_internal.goose#L1104) (`dispatch_uring_cqe`):
  Matches CQEs via host_match_any_uring_tag (rejecting CANCEL_TAG and gen == 0),
  routes Closing slots to handle_closing_uring_cqe, and recycles any attached
  pbuf bid on unmatched, Closing, or non-RECV completions.

## aba-wake-routing

- [server/reactor_async_internal.goose:144](../../server/reactor_async_internal.goose#L144) (`ParkedHttpRequest`):
  Identifies parked async work with the 4-tuple (conn_idx, link.raw, conn_seq,
  gen) where gen is non-zero and advances on reserve and release. Dropping any
  component allows stale wakes to hit a recycled slot.

## acme-https-default

- [client/acme.goose:90](../../client/acme.goose#L90):
  RFC 8555 Section 6.1 requires HTTPS. Plaintext HTTP is allowed only when both
  `https_only` and `ssrf_guard` are explicitly disabled and the session origin
  URL already uses `http://` (preventing https->http downgrade by default).

## acme-no-redirect

- [client/acme.goose:111](../../client/acme.goose#L111):
  RFC 8555 Section 6.1 / 6.2 - disable automatic redirect following on
  directory, nonce, and signed JWS requests to block downgrade/SSRF pivots.

## acme-slot-binding

- [auth/acme.goose:87](../../auth/acme.goose#L87) (`find_acme_challenge`):
  Verifies key_auth matches token + '.' + valid 43-char thumbprint before
  serving a slot; removing this lets a corrupt slot shadow a valid HTTP-01 entry
  (RFC 8555 Section 8.1).

## alg-confusion

- [auth/jwt.goose:511](../../auth/jwt.goose#L511) (`verify_jwt_hmac`):
  Rejects non-HMAC header.alg with AlgorithmMismatch before MAC verification;
  removing this obscures asymmetric-token confusion as SignatureInvalid (RFC
  8725 Section 3.1).

## alg-downgrade

- [auth/digest_internal.goose:226](../../auth/digest_internal.goose#L226) (`resolve_stale_digest_algo`):
  Keeps stored_algo when stale=true omits algorithm and rejects explicit non-MD5
  to MD5 downgrade; otherwise defaults silently downgrade SHA-256 to MD5 (RFC
  7616 Section 3.3).

## alpn-nul-empty

- [tls/handshake_internal.goose:284](../../tls/handshake_internal.goose#L284) (`is_valid_alpn_proto`):
  Rejects empty ALPN lists and protocol names containing NUL bytes (RFC 7301
  Section 3.1).

## altsvc-h3-ssrf

- [client/session/h3_internal.goose:121](../../client/session/h3_internal.goose#L121) (`resolve_h3_target_ip`):
  Validates Alt-Svc target host, port, and resolved IPs against
  session.ssrf_guard before opening UDP/QUIC; removing lets Alt-Svc headers
  reach loopback or metadata IPs.

## auth-retry-cookie-refresh

- [client/session/hop_auth_internal.goose:427](../../client/session/hop_auth_internal.goose#L427) (`prepare_auth_retry_hop`):
  Removes existing Cookie header before reloading jar after 401 Set-Cookie
  ingestion; removing keeps stale cookies when a 401 expires them.

## authority-less-double-slash

- [core/url/parser.goose:1095](../../core/url/parser.goose#L1095) (`ensure_trailing_slash_if_needed`):
  Prepends '/.' to authority-less paths starting with '//' so re-parsing href
  cannot promote the first path segment into a host.

## auto-short-raw

- [core/compress/stream.goose:406](../../core/compress/stream.goose#L406) (`try_resolve_auto_stream_format`):
  Delays past 2 bytes only for Zstd/Gzip/Zlib magic prefixes so valid <10-byte
  raw DEFLATE streams are not stalled waiting for extra header bytes.

## b64-canonical

- [core/crypto/base64.goose:232](../../core/crypto/base64.goose#L232) (`base64url_decode`):
  Rejects non-zero padding bits, len%4==1, malformed padding, and trailing bytes
  to prevent malleable encodings (RFC 4648 Section 3.5).

## b64-decode-zeroize

- [core/crypto/base64.goose:172](../../core/crypto/base64.goose#L172):
  Wipe hoisted 3-byte decode scratch on every exit path.

## b64-rollback-zeroize

- [core/crypto/base64.goose:84](../../core/crypto/base64.goose#L84):
  Clear partial encoded bytes in slack capacity on overflow.

## basic-auth-bounds-reset

- [client/session/hop_auth_internal.goose:254](../../client/session/hop_auth_internal.goose#L254) (`compute_401_basic_header`):
  Sizes buffers for 128+1+128B credentials (zeroized on exit), checks
  auth-scheme delimiter boundaries, and resets auth_retried across redirects;
  removing truncates valid creds.

## bbr-ecn-alpha-bounds

- [quic/bbr.goose:184](../../quic/bbr.goose#L184) (`on_congestion_signal`):
  Clamps ecn_ce_count to new_acked_packets, uses mul_sat_u64, and caps
  ecn_alpha_scaled at 1024 to prevent u64 wrap and invalid ECN cuts.

## bhttp-decode-strict

- [http/bhttp.goose:178](../../http/bhttp.goose#L178) (`bhttp_decode_request`):
  Enforces lowercase field names via is_valid_header_name_h2, decodes leading
  1xx sections on known-length responses, and resets out on request error.

## bidi-turn-budget

- [grpc/server_dispatch_internal.goose:1965](../../grpc/server_dispatch_internal.goose#L1965) (`step_mux_stream_bidi_fn`):
  Caps per-turn bidi dispatch at 64 LPM messages before compacting consumed RX
  slabs (mirrored in step_mux_stream_bidi_stage).

## bind-cookie-fold

- [http/bind.goose:654](../../http/bind.goose#L654):
  Joins multiple Cookie entries with "; " per RFC 9113 Section 8.2.3 and rejects
  overflow.

## bind-header-fold

- [http/bind.goose:180](../../http/bind.goose#L180) (`bind_single_header_field`):
  Combines repeated foldable headers per RFC 9110 Section 5.3 and fails closed
  on overflow or HEADER_FLAG_NO_COMMA_FOLD headers falling back to single-value
  lookup.

## bytebuilder-prefix-pop

- [core/io/cursor.goose:390](../../core/io/cursor.goose#L390) (`finish_prefix_be`):
  Pops b.offsets before bounds and max_body checks and resizes b.buf to start on
  overflow so rejected frames cannot leak entries in the 8-slot offset stack.

## cache-304-etag-match

- [http/cache/store_internal.goose:759](../../http/cache/store_internal.goose#L759):
  Rejects 304 responses whose ETag conflicts with the stored entry per RFC 9111
  Section 4.3.4 before mutating cached metadata or pairing bodies.

## cache-304-target-suffix

- [http/cache/store_internal.goose:810](../../http/cache/store_internal.goose#L810):
  Matches and strips stale bare/suffixed target headers.

## cache-dup-cc-directive

- [http/cache/internal.goose:116](../../http/cache/internal.goose#L116) (`apply_cache_control_numeric`):
  Marks freshness invalid when repeated max-age, s-maxage, or min-fresh
  directives disagree so a later laxer value cannot override an earlier stricter
  limit.

## cache-reval-valid-check

- [http/cache/internal.goose:602](../../http/cache/internal.goose#L602) (`matches_revalidated_entry`):
  Requires entry.is_valid && !entry.security_zeroed so invalidated slots cannot
  resurrect on 304; sibling guards check Cache-Group origin and 5xx codes.

## cache-strip-vary-304

- [http/cache/internal.goose:950](../../http/cache/internal.goose#L950) (`should_strip_from_cache`):
  Strips only listed private/no-cache fields, fails closed on >512 B combined
  Vary values, and merges multi-line 304 headers in two passes with rollback.

## cache-vary-hop-headers

- [client/session/stage_bricks_internal.goose:71](../../client/session/stage_bricks_internal.goose#L71) (`stage_cache_lookup`):
  Evaluates Vary against effective hop headers (including jar cookies) and
  rebuilds presence_mask on hits/304; removing serves cross-user Vary: Cookie
  hits.

## cgnat-bounds

- [security/policy_internal.goose:249](../../security/policy_internal.goose#L249) (`is_private_ipv4_octets`):
  Matches 100.64.0.0/10 with 64 <= octet1 <= 127; wider masks block public
  100.60/14 or miss 100.108/15 and 100.118/15.

## chacha-poly-boundary

- [core/crypto/chacha.goose:62](../../core/crypto/chacha.goose#L62) (`poly1305_mac`):
  Enforces 2^128 Poly1305 padding and AAD length binding across 16-byte
  boundaries (RFC 8439 Sections 2.5 and 2.8).

## chunk-ext-cap

- [http/headers/chunked.goose:344](../../http/headers/chunked.goose#L344) (`decode_chunked_body`):
  Rejects chunk extension lines over 1024 bytes with InvalidChunkExtension (RFC
  9112 Section 7.1.1).

## chunk-fsm-split-crlf

- [http/headers/chunked_fsm.goose:552](../../http/headers/chunked_fsm.goose#L552) (`chunk_fsm_feed`):
  Enforces CR then LF across chunk boundaries and latches sticky Error on bare
  LF/NUL/non-CR (RFC 9112 Section 7.1).

## chunk-overhead-ratio

- [http/headers/chunked.goose:47](../../http/headers/chunked.goose#L47) (`is_chunk_overhead_excessive`):
  Aborts chunked streams once framing overhead hits >=100 KiB and >75% of wire
  bytes to block micro-chunk/extension CPU DoS.

## chunk-size-trailer-strict

- [http/headers/chunked.goose:188](../../http/headers/chunked.goose#L188) (`parse_chunked_trailers_with_out`):
  Rejects space-before-colon in trailers and 64-bit chunk size overflow with
  ChunkSizeOverflow (RFC 9112 Section 7.1).

## chunked-ext-te-strict

- [http/headers/chunked_fsm.goose:183](../../http/headers/chunked_fsm.goose#L183) (`feed_chunk_hex_char`):
  Counts every chunk-size/BWS byte against ext_bytes, allows BWS before '=' in
  chunk-ext, and validates Transfer-Encoding params during tracking.

## chunked-premature-eof

- [client/stream_facade_internal.goose:171](../../client/stream_facade_internal.goose#L171) (`read_chunk_chunked`):
  Marks decoder Error and reader.finished on 0-byte incomplete reads (and
  read_all rolls back partial out); removing loops infinitely and emits
  truncated payloads.

## chunked-trailers-leftover

- [wire/h1_exchange.goose:462](../../wire/h1_exchange.goose#L462) (`feed_chunk_slice`):
  Fails closed on trailer buffer overflow (>4096B) or
  parse_chunked_trailers_with_out errors, preserving leftover bytes in
  conn.rx_buf; removing allows trailer smuggling.

## cl-comma-canonicalize

- [http/headers/internal.goose:119](../../http/headers/internal.goose#L119) (`canonical_content_length_value`):
  Replaces a validated identical comma-separated Content-Length list with its
  first decimal value so forwarding never emits the invalid list form (RFC 9110
  §8.6).

## client-cert-der-bounds

- [proxy/reverse_proxy.goose:130](../../proxy/reverse_proxy.goose#L130) (`append_proxy_client_cert_spill`):
  Clamps client_cert_der_len to client_cert_der.len before slicing; mismatched
  length metadata otherwise triggers a slice bounds abort.

## client-cert-nonempty

- [http/client_cert.goose:88](../../http/client_cert.goose#L88) (`parse_client_cert_chain`):
  Rejects empty or whitespace-only Client-Cert-Chain values before returning ok
  = true.

## client-egress-complete

- [client/session/pipeline_internal.goose:417](../../client/session/pipeline_internal.goose#L417) (`dispatch_client_egress_stage`):
  Dispatches both STAGE_ID_CLI_OUT_ALT_SVC and STAGE_ID_CLI_OUT_DECOMPRESS
  registered in DEFAULT_CLI_OUT_STAGES; omitting either silently skips
  HSTS/Alt-Svc/dict or decompression.

## closing-cqe-fd-leak

- [net/io_host_loop_internal.goose:814](../../net/io_host_loop_internal.goose#L814) (`handle_closing_uring_cqe`):
  Drains late CQEs for Closing slots across RECV, SEND, ACCEPT, CONNECT, and
  POLL_W, sets tx_notif_pending on F_MORE, closes any stray accepted fd (cqe.res
  > 0 on ACCEPT), and calls finalize_closing_host_slot so the slot is recycled
  only once all 7 inflight flags clear.

## comp-dict-match-bounds

- [http/codec_internal.goose:804](../../http/codec_internal.goose#L804) (`find_matching_dict_entry_index`):
  Requires non-empty id on id-match, picks longest match_pattern, enforces SFV
  types for match/ttl/type, and checks output cap in DCZ/DCB codecs.

## compress-header-strict

- [core/compress/gzip.goose:226](../../core/compress/gzip.goose#L226) (`gzip_decompress`):
  Rejects reserved gzip FLG bits 0xE0, zlib CINFO>7, and trailing garbage.

## conn-retire-on-recv-err

- [grpc/client.goose:965](../../grpc/client.goose#L965):
  Any receive failure (EOF, socket error, CONTINUATION or framing error,
  control/window-update failure, or HPACK desync) can leave the connection
  closed, desynchronized, or with await_cont set on the shared hpack_idx slot.
  Setting recv_closed = true would otherwise let close_client_stream release a
  half-closed stream.

## connect-endstream-cursor

- [grpc/connect.goose:183](../../grpc/connect.goose#L183) (`parse_connect_end_stream`):
  Advances past metadata without jumping to EOF so trailing error objects cannot
  collapse to OK.

## connect-err-poison

- [net/http_connect.goose:141](../../net/http_connect.goose#L141) (`should_close_connection_on_connect_error`):
  Marks failed or 407 CONNECT sockets for closure so untrusted proxy state
  cannot return to pool.

## connect-header-snapshot

- [net/http_connect.goose:67](../../net/http_connect.goose#L67) (`sanitize_tunnel_headers_for_origin`):
  Checks Connection nominations against an immutable copy and zeroizes
  scratch/raw_buf on compaction; in-place writes corrupt Connection values and
  leak Proxy-Authorization.

## connect-prefix-smuggle

- [net/http_connect.goose:98](../../net/http_connect.goose#L98) (`verify_connect_tunnel_response`):
  Fails closed with TunnelBufferedTooManyBytes on trailing bytes after CONNECT
  200 CRLFCRLF and rejects non-200 replies.

## connect-tunnel-handoff

- [wire/h1_stream_transport.goose:454](../../wire/h1_stream_transport.goose#L454):
  RFC 9110 Section 9.3.6 bytes arriving after a 2xx CONNECT head belong to the
  tunnel, never res.body; keep them for subsequent recv_slice.

## content-encoding-digest-order

- [http/message_internal.goose:482](../../http/message_internal.goose#L482) (`decode_single_standard_encoding`):
  Fails closed on unknown Content-Encoding and verifies RFC 9530 Content-Digest
  before decompression.

## continuation-flood

- [client/session/h1_h2_internal.goose:1408](../../client/session/h1_h2_internal.goose#L1408) (`process_h2_continuation_frame`):
  While state.await_cont is set, accepts only CONTINUATION frames for the
  matching stream_id and bounds accumulated bytes to state.cont_buf (64 KiB).
- [grpc/server_dispatch_internal.goose:1780](../../grpc/server_dispatch_internal.goose#L1780) (`process_one_mux_frame`):
  While mux.await_cont is true, accepts only CONTINUATION frames for
  mux.cont_stream_id and caps mux.cont_buf at 64 KiB, sending
  GOAWAY(COMPRESSION_ERROR) if exceeded.

## cookie-count-cap

- [cookie/store.goose:262](../../cookie/store.goose#L262) (`parse_server_cookie_header`):
  Caps server-side parsed Cookie pairs at 100 to prevent flood amplification.

## cookie-fqdn-dot

- [cookie/canonical.goose:252](../../cookie/canonical.goose#L252) (`matches_domain`):
  Does not fold trailing-dot FQDNs in host-only matching to prevent cross-origin
  leakage (RFC 6055).

## cookie-import-psl-ctl

- [cookie/store.goose:444](../../cookie/store.goose#L444) (`import_netscape`):
  Rejects public-suffix supercookies and CTL bytes during Netscape jar import.

## cookie-jar-disabled

- [client/session/hop_context_internal.goose:560](../../client/session/hop_context_internal.goose#L560) (`ingest_hop_response_cookies`):
  Enforces session.enable_cookie_jar across all callers including
  streaming/upload hops.

## cookie-psl-party

- [cookie/policy.goose:241](../../cookie/policy.goose#L241) (`site_for_cookies_from_url`):
  Rejects empty/dot/bare-PSL hosts and uppercase opaque schemes in first-party
  checks.

## cookie-url-norm

- [cookie/parser.goose:166](../../cookie/parser.goose#L166) (`parse_canonical_cookie_url`):
  Strips userinfo/fragment from cookie URLs, normalizes dot-segments, and orders
  query before fragment.

## cork-chunk-partial

- [server/cork.goose:197](../../server/cork.goose#L197):
  Buffers unsent chunk tail when it fits in sc.buffer so retries never desync
  the HTTP/1.1 chunk stream; returns -1 on unrecoverable partial overflow.

## cork-vfd-err

- [server/cork.goose:79](../../server/cork.goose#L79):
  Propagates virtual-pipe body errors instead of returning partial w1 as
  success.

## corrupt-rio-quarantine-leak

- [net/io_host_loop_internal.goose:739](../../net/io_host_loop_internal.goose#L739):
  Clear inflight RIO flags before release/finalize because host.rio_cq is
  corrupt and closed right after this loop, so no future completion can drain
  quarantined Closing slots.

## corrupt-rio-quarantine-retire

- [server/reactor_accel_internal.goose:323](../../server/reactor_accel_internal.goose#L323):
  Clear stale RIO inflight flags so reactor_reset_accel_slot clears quarantine
  before returning slot to pool.

## cors-wildcard-lws

- [security/cors.goose:54](../../security/cors.goose#L54) (`add_allowed_origin`):
  Trims LWS before storing and matching '*' / 'null' origin patterns and rejects
  empty patterns so slots are not wasted or bypassed.

## creds-wipe-on-rotate

- [client/client.goose:754](../../client/client.goose#L754):
  Zeroize prior credentials and Digest challenge state before writing new values
  so stale secrets or nonces never persist across rotation.

## critical-ext-truncation

- [tls/pki_x509_ext_internal.goose:661](../../tls/pki_x509_ext_internal.goose#L661) (`read_cert_extensions`):
  Returns false on malformed extension elements instead of breaking; silent
  break skips subsequent critical extensions (RFC 5280 Section 4.2).

## csrf-fetch-metadata

- [security/csrf.goose:119](../../security/csrf.goose#L119) (`parse_sec_fetch_site`):
  Maps empty Sec-Fetch-Site to Unknown and gates same-site GET/iframe access on
  allow_same_site.

## csrf-nonempty-rules

- [security/csrf.goose:189](../../security/csrf.goose#L189) (`add_trusted_origin`):
  Rejects empty trusted origins and empty or non-'/'-prefixed exempt paths so
  misconfiguration cannot exempt all routes.

## csrf-path-canon

- [security/csrf.goose:393](../../security/csrf.goose#L393) (`extract_fetch_context`):
  Canonicalizes extracted paths through server::canonicalize_route_path
  (clearing ctx.path on failure) to match RadixTree routing.

## cve-2019-9512

- [server/h2_mux_streams_internal.goose:122](../../server/h2_mux_streams_internal.goose#L122):
  Cap un-drained PING ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES.

## cve-2019-9515

- [server/h2_mux_frames_internal.goose:254](../../server/h2_mux_frames_internal.goose#L254):
  Cap un-drained SETTINGS ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES.

## decomp-bomb-4gib

- [grpc/server_dispatch_internal.goose:278](../../grpc/server_dispatch_internal.goose#L278) (`append_decompressed_stream_span`):
  Rejects byte offsets above 0xFFFFFFFF (4 GiB) before narrowing to
  MessageSpan.offset: u32, caps stream entries via MessageSpan[..32], and bounds
  gzip expansion with calc_grpc_gzip_limit.

## decompression-bomb

- [core/compress/stream.goose:45](../../core/compress/stream.goose#L45) (`ZSTREAM_MAX_IN_BUF_BYTES`):
  Caps buffered compressed bytes in `ZStreamDecompressor.in_buf` when callers
  feed incomplete frames without reaching a terminal trailer or error.
- [core/compress/stream.goose:497](../../core/compress/stream.goose#L497) (`calc_stream_step_limit`):
  Intersects remaining `max_output_bytes` quota with caller fixed buffer
  headroom before decoding so neither counter overflow nor silent truncation can
  occur.

## deferred-task-reentrancy

- [net/event_loop.goose:349](../../net/event_loop.goose#L349):
  Snapshot pending tasks and reset deferred_count before invoking TaskFn so
  full-queue callbacks can defer new tasks immediately and reentrant drains
  cannot drop queued tasks.

## diag-crlf-escape

- [http/headers.goose:122](../../http/headers.goose#L122) (`escape_diagnostic_control_chars`):
  Escapes CR, LF, NUL, and control bytes in untrusted tokens so diagnostic logs
  cannot forge entries.

## dict-decode-before-store

- [client/session/hop_auth_internal.goose:629](../../client/session/hop_auth_internal.goose#L629) (`process_dictionary_response`):
  Decompresses dcz/dcb and verifies magic/hash before inserting out[prev_len..]
  into dict_cache; inserting raw_body poisons the cache on decode failure.

## dict-id-sfv-escape

- [http/compression_dict.goose:159](../../http/compression_dict.goose#L159) (`format_dictionary_id_header`):
  Enforces ASCII printable bytes, escapes backslash and quote, and rolls back
  out on overflow (RFC 9842 Section 2.1, RFC 9651 Section 3.3.3).

## dict-stage-order

- [client/session/stage_bricks_internal.goose:306](../../client/session/stage_bricks_internal.goose#L306) (`stage_client_dict_negotiate`):
  Emits or clears Dictionary-ID per active cache entry so delta updates do not
  desync from body decompression (RFC 9842 Section 2.1).
- [wire/pipeline.goose:271](../../wire/pipeline.goose#L271) (`DEFAULT_CLI_OUT_STAGES`):
  Runs STAGE_ID_CLI_OUT_DECOMPRESS before STAGE_ID_CLI_OUT_ALT_SVC so
  Use-As-Dictionary updates cannot overwrite the active dictionary before
  decompression (RFC 9842 Section 2.1).

## digest-combined-and-cap

- [http/digest_fields.goose:136](../../http/digest_fields.goose#L136) (`verify_request_content_digest`):
  Combines all Digest field lines up to 4096 B before verification and routes
  Want-*-Digest through a capacity-guarded 4096 B buffer.

## digest-wipe-atomic

- [auth/digest.goose:183](../../auth/digest.goose#L183) (`compute_digest_response`):
  Clears out_header on failure and zeroizes HA1/A3 intermediates before return.

## disposition-crlf

- [http/multipart.goose:165](../../http/multipart.goose#L165) (`format_content_disposition`):
  Rejects CR, LF, and NUL bytes in name and filename before quoting to stop
  header injection.

## dns-cache-clock-skew

- [dns/internal.goose:133](../../dns/internal.goose#L133) (`eval_cache_entry_status`):
  Rejects backward clock skew and saturates ttl + stale_ttl_sec in u64; removing
  either returns Fresh for future timestamps or wraps large TTLs past expiry.

## dns-ttl-msb-clamp

- [dns/internal.goose:1102](../../dns/internal.goose#L1102) (`process_answer_rr`):
  Clamps TTLs with bit 31 set to 0 before caching; keeping the raw u32 turns
  invalid negative TTLs into ~68-year cache lifetimes.

## doh-query-sep

- [dns/doh.goose:48](../../dns/doh.goose#L48) (`build_doh_get_url`):
  Selects ?dns=, dns=, or &dns= based on base_url query state; unconditionally
  appending ?dns= produces malformed duplicate '?' delimiters.

## doh-response-verify

- [client/stream_facade_internal.goose:545](../../client/stream_facade_internal.goose#L545) (`doh_query`):
  Validates NOERROR, question match, and tx_id (tx_id on POST, 0 on GET) and
  clones trust_store/insecure_skip_verify; removing allows SERVFAIL acceptance
  or TLS policy drift.

## dos-calm-abort

- [wire/hpack.goose:462](../../wire/hpack.goose#L462):
  Stop on ENHANCE_YOUR_CALM like http2::decode_hpack_to_map_loop so oversized
  blocks cannot force post-limit Huffman decoding or dynamic table inserts.

## dpop-alg-jwk-binding

- [auth/dpop_claims.goose:150](../../auth/dpop_claims.goose#L150) (`parse_dpop_header_jwk_info`):
  Enforces is_dpop_alg_jwk_compatible and public-only JWK checks; removing this
  allows alg/kty mismatches, use=enc, or off-curve EC points (RFC 9449 Section
  4.3).

## dpop-attach-vchar-rollback

- [auth/dpop.goose:268](../../auth/dpop.goose#L268) (`try_attach_dpop`):
  Requires strict VCHAR (0x21..0x7E) on proof and token, rejecting spaces and
  non-ASCII bytes, and restores/removes DPoP if setting Authorization fails.

## dpop-htu-authority

- [auth/dpop_claims.goose:33](../../auth/dpop_claims.goose#L33) (`normalize_dpop_target_uri`):
  Requires ASCII VCHAR bytes and non-empty parsed host before normalizing htu;
  otherwise empty hosts, invalid ports, or spaces bypass URI matching (RFC 9449
  Section 4.2).

## dpop-jti-iat-strict

- [auth/dpop.goose:154](../../auth/dpop.goose#L154) (`verify_dpop_proof`):
  Rejects missing/empty jti, non-positive iat, symmetric algs, and private-seed
  keys (RFC 9449 Section 4.3).

## dpop-jwk-reset

- [auth/dpop_leaf_internal.goose:164](../../auth/dpop_leaf_internal.goose#L164) (`verify_dpop_jwk`):
  Resets info.valid=false before parsing non-object or duplicate jwk members.

## dpop-uniq-and-htu

- [server/pipeline_internal.goose:246](../../server/pipeline_internal.goose#L246) (`evaluate_server_dpop_auth`):
  Rejects duplicate DPoP headers (RFC 9449 Section 4.3) and reconstructs
  absolute http(s)://host+path htu from origin-form req.url.

## driver-int-format

- [net/driver/manager.goose:283](../../net/driver/manager.goose#L283) (`format_driver_summary`):
  Delegates integer formatting to core::format_i64_dec; custom while v > 0 loops
  drop negative values and emit empty strings.

## duration-ms-precision

- [core/time/duration.goose:98](../../core/time/duration.goose#L98) (`format_subsecond_duration`):
  Passes full nanosecond remainder with width 6 when formatting milliseconds so
  sub-microsecond digits are not silently truncated.

## ecdsa-der-range

- [core/crypto/ecdsa.goose:227](../../core/crypto/ecdsa.goose#L227) (`ecdsa_p256_decode_der_sig`):
  Rejects r or s outside [1, P256_ORDER - 1] before copying into out_raw,
  preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.
- [core/crypto/ecdsa.goose:478](../../core/crypto/ecdsa.goose#L478) (`ecdsa_p384_decode_der_sig`):
  Rejects r or s outside [1, P384_ORDER - 1] before copying into out_raw,
  preventing zero or out-of-range ASN.1 integers from escaping the DER decoder.

## ech-alpn-isolation

- [tls/ech.goose:190](../../tls/ech.goose#L190) (`validate_ech_alpn_negotiation`):
  Restricts accepted ECH to inner ALPN and rejected ECH to outer ALPN to prevent
  cross-hello ALPN leakage.

## ech-fresh-only

- [client/client.goose:1247](../../client/client.goose#L1247) (`resolve_ech_config`):
  Queries dns_cache with now_sec and accepts only Fresh entries into a clean
  try_set buffer; passing 0 or accepting Stale serves expired ECH configs
  indefinitely.

## ech-slot-reset

- [tls/ech_internal.goose:510](../../tls/ech_internal.goose#L510) (`zeroize_ech_client_state`):
  Wipes HPKE and inner transcript secrets and resets all EchClientState fields
  so pooled PureTlsHsExt reuse cannot leak prior ECH mode, SNI, or transcript
  state.

## edge-head-matches-get

- [server/edge_filter.goose:83](../../server/edge_filter.goose#L83):
  Applies GET-scoped rules to HEAD because match_route falls back HEAD -> GET
  (RFC 9110 Section 9.3.2).

## edge-prefix-boundary

- [server/edge_filter.goose:74](../../server/edge_filter.goose#L74) (`edge_rule_scope_matches`):
  Strips trailing slash on rule.path_prefix and requires end-of-path or '/'
  boundary after canonicalization; removing lets '/admin' match
  '/administrator'.

## edge-rl-preserve-freelist

- [security/rate_limit_internal.goose:643](../../security/rate_limit_internal.goose#L643):
  Temporarily clear free_head around nest_arena_acquire so pushing a new larger
  slot never pops and orphans a smaller free slot's sub-arena spans.

## edge-unreported-ready

- [net/poller_internal.goose:133](../../net/poller_internal.goose#L133) (`apply_trigger_clear_mask`):
  Clears only the reported triggered mask in Edge mode; clearing all ready bits
  drops unpolled write/error readiness.

## egress-compress-vary-etag

- [server/pipeline.goose:681](../../server/pipeline.goose#L681) (`client_accepts_encoding`):
  Tokenizes Accept-Encoding strictly and checks q=0 via is_zero_qvalue; removing
  falsely matches zstd;q=0 or x-br (RFC 9110 Section 12.5.3).
- [server/pipeline_egress_internal.goose:654](../../server/pipeline_egress_internal.goose#L654) (`dispatch_egress_pipeline`):
  Compresses and appends Accept-Encoding to existing Vary before computing ETag;
  removing drops Vary: Origin and miscomputes ETags.

## empty-gzip-flood

- [core/compress/stream.goose:605](../../core/compress/stream.goose#L605) (`MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS`):
  Bounds chained zero-output Gzip members inside one input buffer so crafted
  streams of empty headers/trailers cannot spin the decompression loop
  indefinitely.

## err-token-sanitize

- [http/headers.goose:291](../../http/headers.goose#L291) (`sanitize_untrusted_for_error`):
  Replaces CTL, CR, LF, DEL, and non-printable bytes with '?' in untrusted error
  text.

## expect-100-no-dup

- [server/reactor_async_internal.goose:1026](../../server/reactor_async_internal.goose#L1026):
  Keep sent_100_continue latched until emit_h1_response_and_check_close consumes
  it (or WS upgrade clears it) so split header/body requests never emit 100
  Continue twice.

## ext-header-quote-strict

- [http/ext_internal.goose:80](../../http/ext_internal.goose#L80) (`parse_altsvc_params`):
  Scans Alt-Svc and Link delimiters outside escaped quotes, validates proto/host
  syntax, keeps first rel/as, and rejects trailing tokens in Incremental.

## ext-placement

- [tls/handshake_internal.goose:421](../../tls/handshake_internal.goose#L421) (`validate_sh_or_hrr_extensions`):
  Rejects extensions disallowed by RFC 8446 Section 4.2 Table 2 in ServerHello
  or HRR; omitting lets peers smuggle EncryptedExtensions-only extensions before
  encryption.

## fail-open-sig

- [tls/pki_crl_internal.goose:97](../../tls/pki_crl_internal.goose#L97) (`x509_crl_read_outer_sig`):
  Requires unused_bits == 0 and non-empty CRL signature BIT STRING; removing
  admits empty outer CRL signatures (RFC 5280 Section 5.1).
- [tls/pki_ocsp_internal.goose:360](../../tls/pki_ocsp_internal.goose#L360) (`x509_ocsp_read_basic_sig`):
  Requires unused_bits == 0 and non-empty OCSP signature BIT STRING; removing
  admits empty BasicOCSPResponse signatures (RFC 6960 Section 4.2.1).
- [tls/pki_x509_ext_internal.goose:800](../../tls/pki_x509_ext_internal.goose#L800) (`x509_read_outer_signature`):
  Requires unused_bits == 0 and non-empty signature BIT STRING; removing lets
  empty or padded outer signatures pass X.509 parsing (RFC 5280 Section
  4.1.1.3).
- [tls/x509_san.goose:363](../../tls/x509_san.goose#L363) (`x509_verify_cert_signature`):
  Returns Alert.BadCertificate when signature_value or tbs_cert is empty;
  returning CloseNotify treats unsigned certificates as valid (RFC 5280 Section
  4.1.1.3).

## fast-loop-guard

- [core/compress/deflate.goose:1035](../../core/compress/deflate.goose#L1035):
  Requires >=16 input bytes and >=260 output/quota bytes so each
  `step_inflate_fast` emits at most 2 literals or 1 literal + 258 B match
  without overflow.

## file-url-norm

- [core/url/parser.goose:530](../../core/url/parser.goose#L530) (`apply_canonical_host_and_port`):
  Rejects any port or colon on file: URLs and lowercases before collapsing
  localhost to empty host so file://LOCALHOST normalizes cleanly.

## forwarded-rtl-unbounded

- [server/pipeline.goose:521](../../server/pipeline.goose#L521) (`step_forwarded_header_rtl`):
  Walks RFC 7239 Forwarded right-to-left with quote-aware comma splitting
  instead of a 32-element cap so leading entries cannot hide the real client IP.

## forwarded-strict-unique

- [http/meta_internal.goose:176](../../http/meta_internal.goose#L176) (`apply_forwarded_param`):
  Rejects duplicate RFC 7239 parameters within an element and fails closed on
  malformed elements so forwarding parsers cannot disagree.

## frame-chop-zero-consume

- [http3/framing.goose:39](../../http3/framing.goose#L39) (`parse_frame_header`):
  Rejects truncated H3 frame varints without advancing cursor (RFC 9114 Section
  7.1).

## gcra-floor-clamp

- [core/time/gcra.goose:73](../../core/time/gcra.goose#L73):
  Never drop a penalized peer below floor_tat on backward clock steps.

## gcra-oversized-fallback

- [security/gcra.goose:143](../../security/gcra.goose#L143) (`check_gateway_rate_limit`):
  Routes client_id > 64B and saturated table misses to persistent
  limiter.fallback_cell; a per-call stack cell resets TAT and bypasses rate
  limiting.

## gcra-sat-bypass

- [core/time/gcra.goose:115](../../core/time/gcra.goose#L115):
  compare owed <= headroom instead of sub_sat(add_sat(tat_base, delta), win) so
  saturating tat_new or limit_window_ns at U64_MAX cannot collapse t_allow to 0
  and fail open.

## gcra-slot-reuse-reset

- [security/rate_limit_internal.goose:159](../../security/rate_limit_internal.goose#L159) (`allocate_client_entry`):
  Reuses deactivated !in_use slots before growing limiter.entries, clears
  entries on reset, and allocates a slot when penalizing unseen clients.

## grpc-cget-unary-only

- [grpc/server_dispatch_internal.goose:1531](../../grpc/server_dispatch_internal.goose#L1531):
  Connect GET omits POST/Content-Type checks and is restricted to unary RPCs.

## grpc-encoding-mismatch

- [grpc/server_dispatch_internal.goose:328](../../grpc/server_dispatch_internal.goose#L328) (`validate_and_decompress_client_stream`):
  Rejects unsupported grpc-encoding values with gRPC status 12 and rejects
  frames carrying the compressed flag when encoding is identity.

## grpc-h2-stream-admission

- [grpc/server_dispatch_internal.goose:1594](../../grpc/server_dispatch_internal.goose#L1594) (`handle_mux_headers_frame`):
  Rejects trailing HEADERS without END_STREAM and rejects new streams that are
  even or follow mux.goaway_sent. Exceeding GRPC_H2_MAX_STREAMS (16) answers
  with RST_STREAM(REFUSED_STREAM) without closing the connection.

## grpc-lpm-min-len

- [grpc/server_internal.goose:656](../../grpc/server_internal.goose#L656) (`decode_and_validate_single_lpm`):
  Rejects request bodies shorter than the 5-byte LPM header with InvalidArgument
  so empty RPC bodies are not accepted as valid frames.

## grpc-message-cap

- [grpc/status.goose:77](../../grpc/status.goose#L77) (`decode_message`):
  Stops decoding at 256 bytes and uses try_push so oversized grpc-message
  headers cannot abort bounded output buffers.

## grpc-message-encode-cap

- [grpc/status.goose:55](../../grpc/status.goose#L55) (`encode_message`):
  Reserves 3 bytes per %XX escape against max_out_len and uses
  try_push/try_append so encoding cannot overflow or split escapes.

## grpc-meta-crlf

- [grpc/internal.goose:74](../../grpc/internal.goose#L74) (`is_valid_custom_metadata`):
  Rejects reserved keys, non-[a-z0-9._-] key bytes, and CR/LF/CTL/NUL values so
  custom metadata cannot inject gRPC-Web trailers or spoof grpc-status.

## grpc-mux-lpm-peek

- [grpc/server_dispatch_internal.goose:658](../../grpc/server_dispatch_internal.goose#L658) (`peek_mux_rx_bytes`):
  Reads a bounded byte range directly from rx_body or the slab chain so header
  checks and LPM extraction avoid copying the full remaining chain (O(N^2) DoS).

## grpc-mux-method-ct

- [grpc/server_dispatch_internal.goose:1476](../../grpc/server_dispatch_internal.goose#L1476):
  Rejects non-POST (except Connect unary GET) and missing/unsupported
  content-type before routing built-in Health/Reflection or streaming handlers.

## grpc-mux-slot-drain

- [grpc/server_dispatch_internal.goose:1702](../../grpc/server_dispatch_internal.goose#L1702):
  Response already ended before client END_STREAM; drop post-response DATA,
  refund conn and stream WU, and release the slot on END_STREAM.

## grpc-mux-tx-cap

- [grpc/server_dispatch_internal.goose:758](../../grpc/server_dispatch_internal.goose#L758):
  Caps queued outbound slab bytes at GRPC_H2_MAX_CONN_TX_BYTES so
  INITIAL_WINDOW_SIZE=0 peers cannot grow tx_slabs without bound.

## grpc-no-path-fallback

- [grpc/server.goose:1661](../../grpc/server.goose#L1661) (`decode_hpack_request_into_pending`):
  Clears pending.url when :path is missing so requests without :path fail path
  validation instead of routing to a fabricated service.

## grpc-path-cap

- [grpc/client.goose:103](../../grpc/client.goose#L103) (`build_request_headers`):
  Sizes path_buf to u8[..288] (max 258 bytes for two 128-byte segments plus
  slashes) so oversized names cannot abort.

## grpc-pseudo-status

- [grpc/internal.goose:184](../../grpc/internal.goose#L184) (`resolve_effective_http_status`):
  Reads :status when headers.status_code is 0 or 200 and rejects negative codes
  before u16 cast.

## grpc-server-path-cap

- [grpc/server_internal.goose:66](../../grpc/server_internal.goose#L66) (`register_method`):
  Guards service/method <= 128 bytes via try_set before assembling full_path in
  u8[..260], preventing registration aborts.

## grpc-stage-pipeline-admission

- [grpc/server_dispatch_internal.goose:2437](../../grpc/server_dispatch_internal.goose#L2437) (`serve_web_http1_transport_stage`):
  Match serve_web_http1_transport via execute_server_unary so Stage HTTP/1.1
  gRPC/Connect requests cannot bypass pipeline middleware.

## grpc-status-neg-code

- [grpc/status.goose:233](../../grpc/status.goose#L233) (`build_status_details`):
  Rejects negative i32 status codes before casting to u64 to prevent debug
  range-check aborts.

## grpc-web-framing

- [grpc/internal.goose:366](../../grpc/internal.goose#L366) (`parse_status_proto_field`):
  Rejects duplicate/reordered trailer frames, rolls back out on LPM overflow,
  and rejects >u32 status varints.

## grpc-web-strict

- [grpc/framing.goose:90](../../grpc/framing.goose#L90) (`decode_lpm_slice`):
  Rejects truncated 5-byte LPM prefixes, bad base64 padding, and missing/empty
  grpc-status without failing open to Ok.

## h1-101-no-body

- [wire/h1_exchange.goose:872](../../wire/h1_exchange.goose#L872) (`pump_empty_or_upgrade_response`):
  Ends HTTP/1.1 framing for 101/CONNECT-2xx, preserves tunnel bytes in
  conn.rx_buf, and disables keep-alive; removing hangs on EOF or leaks tunnel
  bytes into the pool.

## h1-1xx-cap

- [wire/h1_exchange.goose:1112](../../wire/h1_exchange.goose#L1112) (`execute_h1_exchange`):
  Bounds consecutive interim 1xx responses to 5 (6 iterations) and forbids TE/CL
  on 1xx; removing allows endless 1xx streams to hang clients or desync framing.

## h1-chunked-cumul-limit

- [server/h1_codec_internal.goose:974](../../server/h1_codec_internal.goose#L974) (`classify_partial_chunked_status`):
  Sums partial/complete chunk sizes against eff_body on UnexpectedEof so
  multi-chunk floods return ContentTooLarge before buffering up to 10 MiB;
  rejects ChunkSizeOverflow as BadRequest per RFC 9112 Section 7.1.

## h1-chunked-ready-and-hdr-cap

- [server/server.goose:1289](../../server/server.goose#L1289) (`is_chunked_body_ready`):
  Walks chunk lengths and validates trailers via parse_chunked_trailers;
  removing misfires on embedded 0\r\n\r\n sequences inside chunk payloads.
- [server/server_h1_internal.goose:934](../../server/server_h1_internal.goose#L934) (`handle_pipelined_parse_failure`):
  Bounds hdr_end + 4 <= 8192 via add_sat_i64; removing aborts or misclassifies
  >8 KB partial bodies.

## h1-cl-te-smuggle

- [wire/h1.goose:124](../../wire/h1.goose#L124) (`record_h1_framing_header`):
  Rejects duplicate Content-Length, duplicate/invalid Transfer-Encoding, and
  Content-Length+Transfer-Encoding co-presence on encode; removing enables
  request/response smuggling or chunk-framed desync (RFC 9112 §6.1, §6.2).

## h1-encode-atomic

- [wire/h1.goose:256](../../wire/h1.goose#L256) (`encode_h1_request_slices`):
  Uses try_append and rolls back out.resize(start_len) on overflow or validation
  failure; removing emits truncated HTTP/1.1 requests without terminating
  CRLFCRLF.

## h1-fast-ct-and-bounds

- [server/h1_codec.goose:266](../../server/h1_codec.goose#L266) (`parse_http1_wire_response`):
  Guards hdr_end + 4 <= 8192 before slicing header end; removing accepts
  oversized response headers.
- [server/h1_serialize_internal.goose:361](../../server/h1_serialize_internal.goose#L361) (`try_serialize_http1_fast_single_ct`):
  Verifies entry 0 is Content-Type before fast-path emission; removing emits
  wrong header names when another header occupies slot 0.

## h1-head-no-body

- [spar/h1.goose:454](../../spar/h1.goose#L454):
  RFC 9112 Section 6.3 rule 1 forbids response bodies for HEAD; consuming
  Content-Length or chunk bytes would desync the next keep-alive response.

## h1-header-strict

- [wire/h1_exchange.goose:230](../../wire/h1_exchange.goose#L230) (`parse_h1_header_block`):
  Rejects bare CR/LF, missing ':', invalid field names/values, and conflicting
  Content-Length headers; removing enables HTTP/1.1 response smuggling and pool
  desync.

## h1-host-chars

- [wire/h1.goose:64](../../wire/h1.goose#L64) (`is_valid_h1_host_value`):
  Rejects CTL, SP, DEL, and URI/header delimiters in Host; removing permits
  malformed or injected HTTP/1.1 Host lines on the wire.

## h1-incr-crlfcrlf

- [server/h1_codec_internal.goose:921](../../server/h1_codec_internal.goose#L921) (`scan_crlfcrlf_incremental`):
  Resumes CRLFCRLF scans from max(hdr_scan_cursor - 3, 0) instead of rescanning
  from offset 0 on fragmented reads.

## h1-iov-consume

- [server/h1_codec.goose:440](../../server/h1_codec.goose#L440) (`send_iovec_array_all`):
  Lets net::tcp_sendv consume cur in place (no double-skip) and tracks
  total_sent as i64.

## h1-iov-framing

- [server/h1_codec.goose:464](../../server/h1_codec.goose#L464):
  Rejects Transfer-Encoding/trailers and mismatched preset Content-Length before
  emitting raw unchunked iovec bytes (RFC 9112 Section 6.3).

## h1-request-line-syntax

- [http/headers.goose:872](../../http/headers.goose#L872) (`is_valid_request_line`):
  Validates request-line = method SP request-target SP HTTP-version and requires
  CRLF so malformed request lines cannot reach body framing (RFC 9112 §3, §3.1,
  §2.3).

## h1-stream-req-framing

- [wire/h1_stream_transport.goose:421](../../wire/h1_stream_transport.goose#L421) (`validate_h1_stream_request_framing`):
  Rejects outbound Transfer-Encoding and requires Content-Length to match
  req.body.len even for empty bodies before single-shot encode_h1_request.

## h1-stream-resp-framing

- [wire/h1_stream_transport.goose:137](../../wire/h1_stream_transport.goose#L137) (`read_h1_stream_final_head`):
  Rejects Transfer-Encoding/Content-Length on interim 1xx responses and
  Transfer-Encoding on HTTP/1.0 (RFC 9112 Sections 6.1 and 6.3).

## h1-swar-tchar

- [http/headers/lexical.goose:499](../../http/headers/lexical.goose#L499) (`scan_header_field_name_swar`):
  Guards 8-byte header-name fast path with is_valid_token_word_swar so non-tchar
  delimiters cannot bypass RFC 9110 Section 5.6.2.

## h1-te-cl-limits

- [server/h1_codec_internal.goose:548](../../server/h1_codec_internal.goose#L548) (`parse_http1_request_headers_fixed`):
  Validates Transfer-Encoding to reject HTTP/1.0 TE and non-chunked-final TE;
  removing hangs TE:gzip or permits smuggling (RFC 9112 Section 6.1).
- [server/stream_consumer.goose:102](../../server/stream_consumer.goose#L102) (`feed_http_stream_chunk`):
  Completes CL:0 immediately and enforces MAX_SERVER_BODY_LIMIT in stream
  entrypoints; removing fails empty streams or bypasses body caps.

## h1-te-close-delim

- [server/server_h1_internal.goose:215](../../server/server_h1_internal.goose#L215):
  Closes pipelined connection when non-chunked Transfer-Encoding forces
  close-delimited framing (RFC 9112 Section 6.3).

## h1-te-single-chunked

- [wire/h1_exchange.goose:69](../../wire/h1_exchange.goose#L69) (`validate_h1_outbound_te`):
  Rejects duplicate Transfer-Encoding entries and non-chunked final codings
  before serialization/send to prevent H1 request framing desync (RFC 9112
  Section 6.1).

## h2-1xx-cap

- [client/session/h1_h2_internal.goose:1309](../../client/session/h1_h2_internal.goose#L1309) (`apply_initial_h2_response_headers`):
  Bounds consecutive interim 1xx responses to 5 via
  http::validate_informational_response_count; without it a peer can stream
  unlimited 1xx header blocks until the read deadline expires (RFC 9110 Section
  15.2, Go #65035).

## h2-batch-auth-iso

- [client/session/h1_h2_internal.goose:3236](../../client/session/h1_h2_internal.goose#L3236):
  Partition batch multiplexing by socket_auth_binding so differing
  Authorization/Proxy-Authorization headers never share one H2 socket.

## h2-body-spill-isolation

- [server/h2_mux_streams_internal.goose:358](../../server/h2_mux_streams_internal.goose#L358) (`stash_pending_response_body`):
  Spills >8 KiB response tails into SpillSlabPool and resets stream on
  exhaustion; removing drops or corrupts unsent HTTP/2 response bodies.
- [server/h2_mux_streams_internal.goose:526](../../server/h2_mux_streams_internal.goose#L526) (`load_h2_stream_body`):
  Clears st.body after copying into out_req.body and releases spill slabs;
  removing leaks client request bytes into response DATA on partial send.

## h2-bodyless-data

- [http2/connection.goose:593](../../http2/connection.goose#L593) (`validate_data_stream_state`):
  Rejects non-empty DATA frames on 205 and any DATA on 204/304/1xx responses
  (RFC 9113 §8.1.1, RFC 9110 §15.3.6); empty 205 completion DATA stays valid.
- [proxy/h2_upstream.goose:1849](../../proxy/h2_upstream.goose#L1849) (`validate_up_data_stream_state`):
  Rejects upstream DATA frames on 204/205/304/1xx responses before queuing body
  events so the proxy cannot forward content for bodyless statuses.

## h2-cl-path-and-txn

- [http2/hpack.goose:953](../../http2/hpack.goose#L953) (`decode_hpack_to_map`):
  Rejects >19-digit Content-Length, empty/absolute :path (RFC 9113 Section
  8.3.1), and rolls back partial headers on decode error.

## h2-coalesce-and-san

- [net/pool.goose:441](../../net/pool.goose#L441) (`matches_san_pattern`):
  Rejects trailing-dot, IPv4/numeric-TLD, and public-suffix wildcards; omitting
  enables overly broad wildcard matches (RFC 6125 Section 6.4.3).
- [net/pool.goose:487](../../net/pool.goose#L487) (`can_coalesce_h2_connection`):
  Requires matching origin port and rejects mTLS/custom-CA coalescing; omitting
  enables cross-port or cross-origin TLS session hijacking (RFC 9113 Section
  9.1.1).

## h2-conn-window-leak

- [server/h2_mux_frames_internal.goose:636](../../server/h2_mux_frames_internal.goose#L636) (`replenish_conn_window_direct`):
  Replenishes connection receive window on stream-level DATA errors and resets;
  removing wedges the connection after 65,535 B (RFC 9113 Section 6.9).

## h2-frame-rules

- [wire/h2.goose:428](../../wire/h2.goose#L428) (`decode_h2_frame_header`):
  Validates frame size, stream-ID association, and frame-type length via
  http2::validate_frame_header_rules; removing accepts illegal frames such as
  PING on stream 1 (RFC 9113 Section 4.2).

## h2-frame-validation

- [client/session/h1_h2_internal.goose:1573](../../client/session/h1_h2_internal.goose#L1573) (`process_h2_non_stream_frame`):
  Rejects PUSH_PROMISE, validates stream-ID frame association, checks GOAWAY
  last_stream_id >= stream_id on the active stream, guards WINDOW_UPDATE against
  zero and 31-bit overflow, and queues frames only for odd stream IDs <
  conn.next_h2_stream_id.

## h2-goaway-parity

- [rfc/h2.goose:125](../../rfc/h2.goose#L125) (`validate_goaway_last_stream_id`):
  Enforces peer-initiated stream parity on GOAWAY Last-Stream-ID so peers cannot
  acknowledge self-initiated streams (RFC 9113 Section 6.8).

## h2-head-no-body

- [spar/h2.goose:469](../../spar/h2.goose#L469) (`h2_validate_headers_body_state`):
  RFC 9113 Section 8.1 and RFC 9112 Section 6.3 rule 1 forbid a response body
  for HEAD/304/1xx; keep Content-Length metadata but expect zero bytes.

## h2-header-name-cap

- [server/h2_mux_types_internal.goose:531](../../server/h2_mux_types_internal.goose#L531) (`encode_h2_response_headers_block`):
  Sizes lower_name to 256 B and guards name_slice.len <= lower_name.cap before
  lowercasing; removing aborts on response header names > 64 B.
- [server/h2_mux_types_internal.goose:753](../../server/h2_mux_types_internal.goose#L753) (`encode_h2_response_trailers_block`):
  Sizes lower_name to 256 B and guards name_slice.len <= lower_name.cap before
  lowercasing; removing aborts on trailer header names > 64 B.

## h2-headers-bounds

- [grpc/server.goose:1710](../../grpc/server.goose#L1710):
  Passes no_rfc7540_priorities=false so RFC 9113 Section 6.2 padding bounds (1 +
  prio + pad_len <= payload.len) and self-dependency rejection (stream_dep !=
  hdr.stream_id) are both enforced by the shared http2 helper.

## h2-max-header-list-size

- [server/h2_mux_frames_internal.goose:451](../../server/h2_mux_frames_internal.goose#L451) (`commit_decoded_h2_header_block`):
  Passes sess.conn.max_header_list_size to decode_hpack_to_map instead of a
  literal 16384; removing ignores server max_header_bytes settings.

## h2-no-end-stream-wu

- [server/h2_mux_frames_internal.goose:661](../../server/h2_mux_frames_internal.goose#L661) (`replenish_ingress_data_windows`):
  Skips stream window updates when is_end_stream is set and checks
  !st.body_received before deferred flush; removing sends redundant
  WINDOW_UPDATE on half-closed streams (RFC 9113 Section 6.9).

## h2-partial-no-spin

- [server/server_transport_internal.goose:259](../../server/server_transport_internal.goose#L259):
  Returns handled=0 when no bytes were consumed or emitted so loops wait in
  recv.

## h2-pseudo-validate

- [client/session/h1_h2_internal.goose:922](../../client/session/h1_h2_internal.goose#L922):
  Enforce RFC 9113 Section 8.3.1 / RFC 8441 Section 4 validation on custom
  pseudo_header_order presets matching wire::encode_hpack_pseudo_fields.

## h2-rejected-continuation

- [server/h2_mux_streams_internal.goose:860](../../server/h2_mux_streams_internal.goose#L860) (`accumulate_rejected_headers_block`):
  Retains continuation_stream_id until END_HEADERS on stream-level rejections
  and decompresses rejected HEADERS; removing causes false GOAWAY and HPACK
  desync (RFC 9113 Section 4.3).

## h2-rst-conn-window

- [http2/connection.goose:432](../../http2/connection.goose#L432) (`on_ingress_frame_header`):
  Charges DATA on reset streams to conn_recv_window and fails with
  FLOW_CONTROL_ERROR on underflow (RFC 9113 Section 6.9).

## h2-server-push-reject

- [client/session/h1_h2_internal.goose:1187](../../client/session/h1_h2_internal.goose#L1187) (`apply_h2_server_setting`):
  Rejects ENABLE_PUSH != 0 (client disables push in preface), bounds
  INITIAL_WINDOW_SIZE <= H2_MAX_WINDOW_SIZE and MAX_FRAME_SIZE to [16384,
  16777215], clamps MAX_CONCURRENT_STREAMS to 100 (retiring on 0), and records
  shrunk HEADER_TABLE_SIZE.

## h2-settings-bounds

- [wire/h2.goose:68](../../wire/h2.goose#L68) (`is_valid_wire_setting`):
  Rejects out-of-range HTTP/2 SETTINGS values before emitting the frame;
  removing emits invalid settings (RFC 9113 Section 6.5.2, RFC 8441 Section 3,
  RFC 9218 Section 5.1).

## h2-settings-server-push

- [http2/server_session.goose:2810](../../http2/server_session.goose#L2810) (`is_supported_edge_send_setting`):
  Validates outbound SETTINGS as receiver-is-client so a server never emits
  SETTINGS_ENABLE_PUSH=1 (RFC 9113 §6.5.2); removing causes peer GOAWAY.

## h2-slab-reclaim-err

- [server/h2_mux_streams_internal.goose:1076](../../server/h2_mux_streams_internal.goose#L1076) (`ingest_h2_server_frames`):
  Reclaims 64 KiB SpillSlabs via cleanup_h2_server_session on fatal ingress
  errors.

## h2-spill-owner

- [client/session/response_stream_internal.goose:101](../../client/session/response_stream_internal.goose#L101):
  Match session_tag so one session closing (conn_id=1, stream_id=1) cannot drop
  another session's undrained H2 spill bytes.

## h2-spill-reclaim

- [client/response_stream.goose:64](../../client/response_stream.goose#L64):
  Reclaim only this session's global H2 spill bytes on every close path,
  including early aborts and connections already evicted from pool.

## h2-stream-err-boundary

- [server/h2_mux_streams_internal.goose:917](../../server/h2_mux_streams_internal.goose#L917) (`is_h2_stream_level_header_error`):
  Routes PROTOCOL_ERROR on an active stream HEADERS frame (except 0-byte
  non-END_HEADERS) to RST_STREAM instead of GOAWAY so one bad trailer cannot
  kill the connection (RFC 9113 Section 8.1).

## h2-trailer-allowlist

- [http2/hpack_internal.goose:342](../../http2/hpack_internal.goose#L342) (`is_forbidden_h2_trailer`):
  Rejects connection-specific and rfc::is_disallowed_trailer_field names when
  pseudo.is_trailer is set; removing accepts framing/auth headers in trailers
  (RFC 9110 Section 6.5.1).

## h2-up-ev-slice-lifetime

- [proxy/h2_upstream.goose:304](../../proxy/h2_upstream.goose#L304) (`h2_upstream_trim_pools_locked`):
  Keeps `g_h2_up_slots` arena backing alive across close because
  `h2_upstream_poll_event` returns `ev.data` slices into `slot.ev_data_buf`
  (§5.1); slot buffers are zeroized and reset on release in `h2_upstream_close`.

## h2-window-limits

- [http2/connection.goose:468](../../http2/connection.goose#L468) (`apply_peer_initial_window_size_delta`):
  Pre-checks deltas against overflow, throttles >16 INITIAL_WINDOW_SIZE changes
  with ENHANCE_YOUR_CALM, and rejects increasing GOAWAY Last-Stream-ID.

## h2-wire-bounds

- [wire/h2.goose:31](../../wire/h2.goose#L31) (`encode_frame_header`):
  Guards 24-bit frame length and 31-bit stream ID MSB and rolls back headers on
  payload overflow; removing masks 0x80000000 to stream 0 (RFC 9113 Section
  4.1).

## h3-connect-only-data

- [http3/server_session.goose:3181](../../http3/server_session.goose#L3181) (`mark_edge_connect_tunnel_open`):
  Marks the edge stream as a CONNECT tunnel after a 2xx response so later
  HEADERS frames fail H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
- [http3/stream_internal.goose:706](../../http3/stream_internal.goose#L706) (`handle_bidi_headers`):
  After a 2xx response to CONNECT, only DATA (and unknown extension frames) may
  arrive on the stream; HEADERS/PUSH_PROMISE are connection errors
  H3_FRAME_UNEXPECTED (RFC 9114 §4.4).

## h3-edge-conn-cap

- [server/reactor_accel_internal.goose:1057](../../server/reactor_accel_internal.goose#L1057):
  Checks h3_edge_open() validity and caps tracked connections at 1024.

## h3-edge-event-filter

- [server/reactor_accel_internal.goose:1561](../../server/reactor_accel_internal.goose#L1561):
  Handles control/reset events before allocating stream slots and resets
  overflowed streams.

## h3-header-name-cap

- [server/reactor.goose:412](../../server/reactor.goose#L412) (`handle_h3_server_datagram`):
  Bounds lname to 256 B and guards hdr_name.len <= lname.cap before lowercasing;
  removing aborts on header names > 64 B.

## h3-host-authority-match

- [server/reactor_accel_internal.goose:1395](../../server/reactor_accel_internal.goose#L1395):
  Rejects mismatched :authority/host and duplicate host even when :authority is
  absent (RFC 9110 Section 7.2, RFC 9114 Section 4.3.1).

## h3-key-zeroize

- [server/reactor.goose:539](../../server/reactor.goose#L539):
  Wipes loaded PEM private key buffer before returning.

## h3-legacy-scheme

- [server/reactor.goose:401](../../server/reactor.goose#L401):
  Reads st.req_scheme because store_bidi_headers excludes pseudo-headers from
  st.headers; preserves :scheme=http for DPoP URI reconstruction.

## h3-pem-zeroize

- [server/reactor_accel_internal.goose:1037](../../server/reactor_accel_internal.goose#L1037):
  Wipes PEM read scratch chunk before returning.

## h3-pool-isolation

- [client/session/h3_quic_internal.goose:894](../../client/session/h3_quic_internal.goose#L894):
  Mirror build_live_hop_pool_key (NIK, tenant_id_hash, socket_auth_binding) so
  cross-site, cross-tenant, and differently-authed H3 requests never coalesce
  onto one QUIC connection.

## h3-pool-isolation-race

- [client/session/h3_quic_internal.goose:812](../../client/session/h3_quic_internal.goose#L812) (`has_pooled_h3_endpoint`):
  Matches isolation_hash on pooled H3 endpoint checks when non-zero.

## h3-push-qpack-sid

- [http3/stream_internal.goose:630](../../http3/stream_internal.goose#L630) (`handle_bidi_push_promise`):
  Keys QPACK-blocked PUSH_PROMISE on bidi stream_id rather than push_id to stop
  cross-stream smuggling (RFC 9114).

## h3-qpack-tx

- [wire/h3.goose:205](../../wire/h3.goose#L205) (`encode_h3_headers_from_map`):
  Rejects invalid stream IDs/pseudo-headers, verifies every field grew
  body_fields, and rolls back out_enc_stream, out_frame, and tbl on overflow
  (RFC 9204 Section 2.1).

## h3-settings-cap

- [http3/internal.goose:33](../../http3/internal.goose#L33) (`H3_MAX_SETTINGS_PAYLOAD_SIZE`):
  Caps SETTINGS frame payload at 256 bytes per connection to block oversized
  control-frame memory/CPU floods while covering all defined HTTP/3 settings.

## h3-sni-coalescing

- [server/reactor_accel_internal.goose:1424](../../server/reactor_accel_internal.goose#L1424) (`h3_dispatch_edge_pipeline`):
  Rejects requests whose :authority or Host conflicts with tls_sni (or resolves
  to a configured vhost when tls_sni is empty) with 421 Misdirected Request (RFC
  9110, RFC 9114), blocking cross-vhost coalescing.
- [server/reactor_accel_internal.goose:2013](../../server/reactor_accel_internal.goose#L2013) (`h3_small_send_response`):
  Applies the same 421 Misdirected Request SNI/vhost conflict guard on the
  small-footprint HTTP/3 state path before execute_pipeline.

## h3-split-uni-header

- [http3/connection_internal.goose:846](../../http3/connection_internal.goose#L846) (`resolve_peer_uni_header`):
  Buffers an incomplete unidirectional stream type or push ID varint across QUIC
  chunks per RFC 9114 §6.2 and §6.2.2; removing rejects valid split headers.

## h3-wt-bidi-preamble

- [http3/stream_internal.goose:783](../../http3/stream_internal.goose#L783) (`handle_webtransport_bidi_stream_data`):
  Decodes the WebTransport bidi preamble (0x41 || session_id) incrementally and
  delivers remaining bytes as application data (RFC 9297 / WebTransport).

## h3-wt-server-bidi

- [http3/connection.goose:573](../../http3/connection.goose#L573) (`get_or_create_bidi_stream`):
  A client allocates peer-initiated WebTransport bidi streams only when both
  sides enabled WebTransport; other server bidi streams fail H3_STREAM_CREATION.

## he-rd-cad-floor

- [net/happy_eyeballs.goose:289](../../net/happy_eyeballs.goose#L289) (`on_dns_a_response`):
  Unblocks IPv4 immediately when AAAA already settled (Failed/Negative) and
  floors CAD at 10ms per RFC 8305 Section 8; omitting stalls IPv4 for 50ms or
  causes bursts.

## he-winner-state

- [net/happy_eyeballs.goose:475](../../net/happy_eyeballs.goose#L475) (`bind_winner_attempt`):
  Rejects Failed or Cancelled attempts before setting Connected; removing this
  guard lets dead sockets win the Happy Eyeballs race.

## head-suppress-after-egress

- [server/pipeline_internal.goose:601](../../server/pipeline_internal.goose#L601) (`handle_head_method_suppression`):
  Defers HEAD body suppression until after dispatch_egress_pipeline and
  PreSerialize; clearing res.body earlier breaks ETag, 304, and Content-Encoding
  (RFC 9110 Section 9.3.2).

## header-arena-slice-guard

- [http/headers.goose:1082](../../http/headers.goose#L1082) (`resolve_entry_name_buf`):
  Dispatches HEADER_SRC_ARENA against spill_raw bounds instead of map.raw_buf so
  compaction and has_header never OOB-slice spilled entries.

## header-cap-rollback

- [http/cache/internal.goose:717](../../http/cache/internal.goose#L717) (`try_set_range_headers`):
  stage framing headers in a copied HeaderMap before mutating resp so a full
  HeaderMap cannot drop Content-Length or overwrite a prior Content-Range.

## header-crlf-strip

- [http/headers/internal.goose:905](../../http/headers/internal.goose#L905) (`set_header_sanitized`):
  Strips CR, LF, and NUL from header names and values before insertion to
  prevent response/request splitting (RFC 9110 Section 5.5).

## header-ctl

- [auth/internal.goose:273](../../auth/internal.goose#L273) (`try_consume_quoted_char`):
  Rejects ASCII CTLs (0x00..0x1F, 0x7F) in quoted Digest params via
  is_valid_quoted_digest_byte to block control-byte injection.

## header-hygiene-framing-flags

- [http/headers/wire_internal.goose:405](../../http/headers/wire_internal.goose#L405) (`validate_folded_framing`):
  Rejects obs-folded Host; sibling guards mark Proxy-Authenticate non-cacheable,
  enforce strict status lines, roll back 304 merge, and bound escapes.

## header-keepalive-zeroize

- [http/headers.goose:533](../../http/headers.goose#L533):
  Zeroizes raw_buf before clearing so sensitive credentials (Authorization,
  Cookie, Set-Cookie) do not linger in unused tail bytes across keep-alive
  reuse.

## header-presence-empty-val

- [http/headers.goose:1245](../../http/headers.goose#L1245) (`has_header_slices`):
  Checks inline slots and entry names instead of value length so empty first
  Host headers cannot bypass duplicate Host rejection.

## health-counter-sync

- [proxy/internal.goose:438](../../proxy/internal.goose#L438) (`sync_cluster_target_health`):
  Preserves failure and probe success counters across threshold transitions
  instead of resetting to 0/1.

## health-down-sync

- [proxy/health_check.goose:220](../../proxy/health_check.goose#L220) (`sync_slot_from_cluster`):
  Forces Probing/Up slots back to Down and clears consecutive_successes when
  cluster_state is Down; skipping Probing lets stale successes revive failed
  targets.

## health-sync-and-parse

- [proxy/health_check.goose:140](../../proxy/health_check.goose#L140) (`parse_probe_status_code`):
  Syncs Up/Probing state with cluster circuit_open, guards
  register_target_for_probing index >= 0, and requires strict HTTP/1.x 3-digit
  SP status lines.

## hex-overflow

- [core/bytes/parse.goose:132](../../core/bytes/parse.goose#L132) (`parse_u64_hex`):
  Rejects >16 significant hex digits to prevent u64 wrap-around.

## host-port-bounds

- [server/h1_codec_internal.goose:185](../../server/h1_codec_internal.goose#L185) (`validate_optional_host_port`):
  Enforces port 1..65535 and ASCII reg-name/bracket rules; removing accepts :0,
  obs-text >= 0x80, and delimiter smuggling (RFC 3986 Section 3.2.2).

## hpack-cookie-zeroize

- [http2/hpack.goose:493](../../http2/hpack.goose#L493) (`record_validated_regular_field`):
  Rolls back has_regular_header, has_content_length, and content_length_val on
  error. Duplicate cookie fields join via join_existing_cookie_impl, which
  propagates HEADER_FLAG_SENSITIVE and wipes cookie_buf via secure_zeroize_slice
  (unindexed literal decoding also wipes val_buf).

## hpack-dyn-size-sync

- [server/h2_mux_types_internal.goose:500](../../server/h2_mux_types_internal.goose#L500) (`emit_pending_dyn_size_updates`):
  Tracks min pending size and emits 0x20 dynamic table size updates after
  SETTINGS_HEADER_TABLE_SIZE; removing desyncs encoder/decoder dynamic tables
  (RFC 7541 Section 4.2).

## hpack-int-overflow

- [http2/hpack.goose:285](../../http2/hpack.goose#L285) (`decode_hpack_string`):
  Guards offset, next_off, and str_len against 0x7FFFFFFFFFFFFFFF before casting
  u64 to i64, caps str_len at HPACK_MAX_HUFF_OUT_BYTES, and uses add_sat_i64.

## hpack-never-index-huff

- [http2/hpack.goose:1016](../../http2/hpack.goose#L1016) (`encode_hpack_field`):
  Disables Huffman encoding (eff_huffman = false) whenever indexing is
  NeverIndexed and rolls back out to start_len on failure.

## hpack-sensitive-policy

- [http2/hpack.goose:1090](../../http2/hpack.goose#L1090) (`select_hpack_indexing`):
  Classifies authorization, proxy-authorization, cookie, and set-cookie as
  NeverIndexed (RFC 7541 Section 7.1.3), and marks volatile headers or entries
  above 3/4 of max_table_size as None.

## hpack-trailer-blocklist

- [wire/hpack.goose:317](../../wire/hpack.goose#L317) (`is_forbidden_h2_trailer_field`):
  Blocks hop-by-hop and RFC 9110 Section 6.5.1 disallowed trailer fields across
  both H2 HPACK and H3 QPACK encoding; removing leaks forbidden trailers.

## hpack-transactional-out

- [wire/hpack.goose:84](../../wire/hpack.goose#L84) (`hpack_encode_string`):
  Rolls back out on capacity failure; removing leaves partial HPACK octets when
  encoding overflows.

## hsts-strict-upgrade

- [http/hsts.goose:47](../../http/hsts.goose#L47) (`parse_hsts_header`):
  Splits directives outside quotes, checks unique extensions, lowercases scheme
  via core::parse_url on upgrade, and trims CRLF on cache lines.

## http-date-strict

- [core/time/format.goose:145](../../core/time/format.goose#L145) (`parse_http_date`):
  Requires a single SP after ',' without trimming, full 6..9-byte weekday names
  for RFC 850, and fixed 2-digit days per RFC 9110 Section 5.6.7.

## huff-out-cap

- [rfc/huffman.goose:173](../../rfc/huffman.goose#L173) (`huff_decode_bytes`):
  Fails closed when decoded bytes exceed output cap to prevent truncation or
  abort (RFC 7541 Section 5.2).

## huffman-bounds

- [core/compress/deflate.goose:759](../../core/compress/deflate.goose#L759):
  Negative `left` flags oversubscribed Kraft code lengths before populating
  `symbol`/`fast`, preventing prefix collisions or invalid symbol dispatch.

## huffman-code-limit

- [core/compress/deflate.goose:1585](../../core/compress/deflate.goose#L1585) (`enforce_max_code_size`):
  Folds depths > `max_code_size` and rebalances the Kraft sum to
  `2^max_code_size`; without this, emitted codes exceed RFC 1951's 15-bit
  ceiling.

## i32-send-cap

- [tls/session_net.goose:182](../../tls/session_net.goose#L182):
  Clamps transmit slice to MAX_TRANSPORT_SEND_BYTES (i32::MAX) before sending so
  returned byte count never wraps on >=2 GiB slices.

## idna-punycode-strict

- [core/url/idna.goose:517](../../core/url/idna.goose#L517) (`validate_punycode_label`):
  Rejects pure-ASCII xn-- labels ending in '-' and invalid IDNA domain label
  bounds.

## interceptor-log-redact-clamp

- [client/internal.goose:403](../../client/internal.goose#L403) (`log_redacted_headers`):
  Redacts sensitive headers and clamps formatted names/values to h_line.cap
  (256B) before push_log clamps to 128B; removing panics on long headers or
  leaks secrets.

## ipv4-fragment-bypass

- [net/driver/l2_frame.goose:705](../../net/driver/l2_frame.goose#L705):
  Reject MF=1 or nonzero fragment offset, matching decode_ipv4_udp_body_at, so
  partial ICMP fragments are not parsed.

## jar-b64url-cap

- [security/crypto_internal.goose:34](../../security/crypto_internal.goose#L34) (`can_fit_base64url`):
  Verifies 4 * raw_len <= 3 * buf.cap before base64url encoding so bounded
  cookie buffers fail cleanly instead of truncating or aborting.

## jar-expiry-cors-auth

- [security/crypto_jar.goose:49](../../security/crypto_jar.goose#L49) (`add_key`):
  Wipes plaintext on expired jar cookies, blocks pre-revoked keys, and forbids
  wildcard Authorization/credentialed CORS.

## jar-hkdf-seal-cap

- [security/crypto_internal.goose:205](../../security/crypto_internal.goose#L205) (`seal_binary_hkdf_aes`):
  Checks out capacity covers header, ciphertext, and tag before sealing to
  prevent bounded-buffer aborts.

## jar-open-cap

- [security/crypto_internal.goose:307](../../security/crypto_internal.goose#L307) (`open_binary_xchacha20`):
  Verifies out capacity covers saved_len + ct_len before decrypting and wipes
  partial output on failure.

## jar-xchacha-seal-cap

- [security/crypto_internal.goose:259](../../security/crypto_internal.goose#L259) (`seal_binary_xchacha20`):
  Checks out capacity covers header, ciphertext, and tag before sealing to
  prevent bounded-buffer aborts.

## json-esc-atomic

- [core/bytes/json.goose:97](../../core/bytes/json.goose#L97):
  Append the 6-byte escape in one call so short buffers stay unmodified.

## json-preval-nonzero-pos

- [http/json_codec.goose:248](../../http/json_codec.goose#L248) (`ensure_json_document_valid`):
  Closes depth/number/surrogate bypass for callers starting at r.pos > 0.

## jwe-apu-apv-bounds

- [auth/jwe.goose:663](../../auth/jwe.goose#L663) (`jwe_build_ecdh_protected_b64`):
  Bounds apu/apv to 128 bytes and checks Base64URL encoding so header fields and
  Concat KDF inputs cannot diverge (RFC 7518 §4.6.2).

## jwe-kdf-prot-uri

- [auth/jwe.goose:64](../../auth/jwe.goose#L64) (`concat_kdf_sha256`):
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

- [auth/jwt.goose:150](../../auth/jwt.goose#L150) (`validate_jwt_identity_claims`):
  Rejects non-empty aud when expected_audience and allowed_audiences are
  unconfigured (RFC 7519 Section 4.1.3).

## jwt-typ-confusion

- [auth/jwt_core.goose:327](../../auth/jwt_core.goose#L327) (`is_matching_jwt_typ`):
  Folds application/ case-insensitively and forbids / in the stripped subtype;
  removing either mishandles APPLICATION/at+jwt or double-prefixed types (RFC
  7515 Section 4.1.9).

## key-zeroize

- [auth/jwk.goose:105](../../auth/jwk.goose#L105) (`zeroize_jwks_key`):
  Wipes ec_x, ec_y, rsa_n, and rsa_e alongside symmetric_key and public_key
  before resetting JwksKey; omitting them leaves key coordinates on the stack.

## ktls-eagain-nonfatal

- [server/reactor_io_internal.goose:3185](../../server/reactor_io_internal.goose#L3185) (`classify_ktls_recv_turn`):
  Treats recvd == -2 as non-fatal in classify_ktls_recv_turn; removing drops
  idle kTLS slots.

## ktls-eof-alert-close

- [server/reactor_io_internal.goose:3197](../../server/reactor_io_internal.goose#L3197):
  Always signals close on EOF/alert so level-triggered epoll cannot spin.

## ktls-no-worker-sleep

- [server/reactor_io_internal.goose:144](../../server/reactor_io_internal.goose#L144):
  Bounds EAGAIN spins to 64 tries without sleeping 1.5s inside the reactor
  worker.

## l2-ipv6-distinct-ip

- [server/reactor_accel_internal.goose:2265](../../server/reactor_accel_internal.goose#L2265) (`format_l2_client_ip`):
  Formats all 16 IPv6 bytes instead of a constant "ipv6-l2" tag so distinct
  peers sharing a UDP port keep separate L2 routes and rate-limit keys.

## lb-circuit-recover

- [proxy/load_balancer.goose:224](../../proxy/load_balancer.goose#L224) (`select_upstream`):
  Recomputes circuit_open from selectable targets on probing transition so Open
  clusters can recover.

## link-param-unquoted-semi

- [http/ext_internal.goose:348](../../http/ext_internal.goose#L348) (`read_next_link_param`):
  Splits Link parameters via find_unquoted_byte(';') so semicolons inside quoted
  values cannot inject or overwrite rel.

## lock-order

- [tls/backend_pure_internal.goose:1457](../../tls/backend_pure_internal.goose#L1457):
  ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT ->
  CIPHER.
- [tls/backend_pure_internal.goose:1690](../../tls/backend_pure_internal.goose#L1690):
  ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT ->
  CIPHER.

## lpm-pre-decomp-check

- [grpc/server_dispatch_internal.goose:1884](../../grpc/server_dispatch_internal.goose#L1884) (`next_mux_lpm_message`):
  Checks the 5-byte LPM length against max_message_size and validates
  compression headers before waiting for the remaining bytes or decompressing.

## lru-detach-before-reuse

- [http/cache/store_internal.goose:364](../../http/cache/store_internal.goose#L364):
  Detach only when linked because lru_detach overwrites lru_head/lru_tail when
  both prev_lru and next_lru are -1.

## lz77-distance

- [core/compress/deflate.goose:1167](../../core/compress/deflate.goose#L1167):
  Blocks back-references exceeding `max_window_dist` or reaching before the
  combined output and preset dictionary history.

## masque-config-bounds

- [net/masque.goose:654](../../net/masque.goose#L654) (`new_connect_udp_tunnel`):
  Uses try_append and marks config.valid=false and state=Failed on proxy_url or
  target_host overflow; removing panics on >256B MASQUE URLs or hosts.

## masque-ipv6-encode

- [client/session/realtime_internal.goose:1265](../../client/session/realtime_internal.goose#L1265) (`encode_masque_target_host`):
  Strips IPv6 brackets, validates syntax, rejects zone IDs, and encodes ':' as
  %3A per RFC 9298 Section 2; removing emits unencoded IPv6 literals rejected by
  proxies.

## masque-route-order

- [net/masque.goose:532](../../net/masque.goose#L532) (`is_valid_route_order`):
  Rejects out-of-order, adjacent-equal, or overlapping ranges in both encode and
  decode; removing accepts malformed multi-entry capsules per RFC 9484 Section
  4.7.3.

## masque-uri-zone-and-range

- [net/tunnel_internal.goose:626](../../net/tunnel_internal.goose#L626) (`decode_connect_udp_target_host`):
  Rejects raw ':' and decoded '%' (blocking zone IDs like %253A) per RFC 9298
  Section 3; omitting breaks URI target parsing.
- [net/tunnel_internal.goose:741](../../net/tunnel_internal.goose#L741) (`is_valid_ip_range`):
  Enforces start_ip <= end_ip for ROUTE_ADVERTISEMENT entries; removing installs
  inverted RFC 9484 Section 4.7.3 ranges.

## mime-param-strict

- [http/mime.goose:29](../../http/mime.goose#L29) (`strict_unquote`):
  Rejects unescaped interior quotes, empty/whitespace unquoted values, and all
  duplicate parameter names to prevent Content-Disposition smuggling.

## mime-quoted-escape

- [http/mime.goose:96](../../http/mime.goose#L96) (`parse_media_type`):
  Handles escaped quotes and semicolons inside quoted MIME parameters without
  splitting early (RFC 9110 Section 5.6.4).

## mmap-wire-rollback

- [server/server.goose:2229](../../server/server.goose#L2229) (`write_static_mmap_wire_opened`):
  Resizes wire_out back to prev_len unless verify_mmap_transfer_complete
  succeeds; removing leaves partial static headers in wire_out.

## mock-route-bounds

- [client/client.goose:1134](../../client/client.goose#L1134):
  Reject overflowed routes or full tables via checked try_set instead of
  panicking append or returning mock_routes[0] (Rule 13).

## mock-sse-cookie-bounds

- [client/client.goose:1203](../../client/client.goose#L1203) (`add_mock_sse`):
  Uses checked try_set/try_append into MockExchange.body (1024B) and set_cookie
  raw_hdr (4128B); unchecked appends panic on >1024B SSE mocks or >2048B
  cookies.

## molt-mask-reclaim

- [core/io/molt.goose:114](../../core/io/molt.goose#L114) (`molt_can_reclaim_mask`):
  True only when phase is Ready and every drain bit is clear.

## molt-use-after-drain

- [core/io/molt.goose:190](../../core/io/molt.goose#L190) (`molt_can_reclaim`):
  True only after quarantine drains every op and bit flag.

## mp-max-path-id-bound

- [quic/endpoint.goose:5076](../../quic/endpoint.goose#L5076):
  Caps advertised initial_max_path_id at 63 so peers cannot exhaust the 32-entry
  sparse abandoned_ranges table and trigger false PROTOCOL_VIOLATION.

## multipart-cte-and-mem

- [http/multipart.goose:864](../../http/multipart.goose#L864) (`parse_multipart`):
  Rejects Content-Transfer-Encoding (RFC 7578 Section 4.7) and counts part
  header bytes toward max_memory_bytes.

## nest-fifo-freelist-alias

- [core/io/nest.goose:209](../../core/io/nest.goose#L209) (`nest_reclaim_with`):
  Reclaims a Ready slot matching `h`, invokes `F(&slot.value)` so callers can
  zeroize secrets without importing `core.crypto.ct`, and pushes `h.slot_idx`
  onto `fs.free_head` in O(1). Rejects any node still linked in a FIFO
  (`next_idx != -1`, incl. tail).

## nest-fifo-unlink-tail

- [core/io/nest.goose:396](../../core/io/nest.goose#L396) (`nest_fifo_detach`):
  Preserves `NEST_FIFO_TAIL` (`-2`) on any promoted tail so `nest_reclaim` keeps
  rejecting queued tail and sole-node slots after an unlink.

## nest-release-one-step

- [core/io/nest.goose:256](../../core/io/nest.goose#L256) (`nest_release_with`):
  One-step Live -> Free drain+reclaim for non-quarantined pools. Validates
  generation, Live phase, zero `inflight_ops`/`ops_mask`, and detached `next_idx
  == -1` before mutating slot phase so failures remain transactional, then
  invokes `F(&slot.value)`.

## nest-trim-aba

- [core/io/nest.goose:311](../../core/io/nest.goose#L311) (`nest_arena_trim`):
  Drops trailing Free slots from a grow-only `NestSlot<T>[>..]` arena while
  preserving `fs.next_gen` so stale handles remain invalid after resize or
  clear. Stops at any Live, Draining, or Ready slot and rebuilds `fs.free_head`
  over `0..new_len`. Returns the number of trailing slots reclaimed (0 if empty
  or tail is non-Free).

## nvs-inner-list-sfv

- [http/hsts_nvs_internal.goose:480](../../http/hsts_nvs_internal.goose#L480) (`parse_nvs_inner_list`):
  Parses inner-list members with parse_sfv_bare_item instead of raw ')' scanning
  so parentheses and escaped quotes inside strings stay intact.

## nvs-sfv-and-filter-order

- [http/hsts_nvs_internal.goose:690](../../http/hsts_nvs_internal.goose#L690) (`parse_and_filter_query_params`):
  Filters ignored query keys before parsing 256 B values, enforces except/params
  dependency and boolean params, and unescapes SFV strings.

## ohttp-open-cap-zeroize

- [http/ohttp.goose:287](../../http/ohttp.goose#L287) (`ohttp_open_request`):
  Checks plaintext length against out.cap before AEAD open and zeroizes
  session.ctx/enc on hpke_open failure.

## ohttp-replay-zeroize

- [http/ohttp.goose:359](../../http/ohttp.goose#L359):
  Wipe decrypted plaintext before clear on replay rejection.

## origin-authority-parse

- [security/cross_origin_isolation.goose:127](../../security/cross_origin_isolation.goose#L127) (`extract_hostname_from_origin`):
  Requires http(s)://, forbids '@' and '\' in authority, and requires IPv6 ']'
  to be followed only by end-of-authority or ':port'.

## origin-zone-strip

- [core/url/origin.goose:35](../../core/url/origin.goose#L35) (`origin_from_url`):
  Strips IPv6 ZoneIDs on tuple and blob: origins so link-local zone labels
  cannot split same-origin checks.

## page-ring-h2-cleanup

- [server/server.goose:1943](../../server/server.goose#L1943):
  Releases partial H2 streams and pipeline slabs before return.

## page-ring-h2-persist

- [server/server_transport_internal.goose:1327](../../server/server_transport_internal.goose#L1327) (`drive_page_ring_conn`):
  Allocates one h2_idx per TCP connection across turns with deferred free;
  removing resets H2 connection state between reads.

## param-injection

- [auth/digest_internal.goose:54](../../auth/digest_internal.goose#L54) (`apply_digest_core_param`):
  Enforces unique Digest parameter names and non-empty qop; removing seen_mask
  lets duplicate algorithm=MD5 silently downgrade SHA-256 challenges (RFC 9110
  Section 11.2).

## parked-count-u32

- [server/reactor_async_internal.goose:318](../../server/reactor_async_internal.goose#L318):
  Rejects overflow above u32 max instead of wrapping u16 to 0 at 65,536.

## partition-key-cap

- [net/isolation.goose:90](../../net/isolation.goose#L90) (`new_network_isolation_key`):
  Uses try_set/try_append and fail-closed overflowed state; raw appends abort or
  truncate keys and collapse distinct origins into one partition.
- [net/isolation.goose:135](../../net/isolation.goose#L135) (`format_partitioned_key`):
  Rolls back out via defer on !committed so overflowed isolation keys never emit
  partial prefixes into shared partition maps.

## pb-tag-bounds

- [grpc/framing.goose:523](../../grpc/framing.goose#L523) (`pb_read_varint_field`):
  Validates shifted 64-bit field numbers are within 1..PB_MAX_FIELD_NUM before
  narrowing to u32, preventing field 0 acceptance and wrap aborts.

## pbuf-leak-enobufs

- [net/io_host_loop_internal.goose:944](../../net/io_host_loop_internal.goose#L944) (`dispatch_uring_recv_cqe`):
  Recycles bid via uring_recycle_pbuf on every exit (out-of-range slot,
  ENOBUFS/ECANCELED, EOF, error, and post-copy). Skipping any branch permanently
  leaks provided buffers until reads fail with ENOBUFS.
- [server/reactor_accel_internal.goose:531](../../server/reactor_accel_internal.goose#L531) (`reactor_dispatch_uring_recv_cqe`):
  Arms defer uring_recycle_pbuf right after extracting bid and clears
  pbuf_pending only immediately before TLS/plain helpers that recycle bid
  unconditionally on every branch. Any missed recycle permanently exhausts
  provided buffers until recv fails with ENOBUFS.

## pct-decode-cap

- [core/url/path.goose:19](../../core/url/path.goose#L19) (`percent_decode`):
  Checks capacity against decoded output bytes per push and clears out on
  overflow instead of rejecting raw inputs whose decoded length fits.

## pipe-completed-write

- [core/io/pipe.goose:206](../../core/io/pipe.goose#L206) (`complete_pipe`):
  Rejects write/commit_write/get_write_span after complete_pipe with
  IoError.Closed to prevent post-FIN injection.

## pipeline-custom-enforce

- [server/pipeline_internal.goose:343](../../server/pipeline_internal.goose#L343):
  Computes ran_mask during custom_bindings so omitted PSO security stages still
  execute instead of silently bypassing JWT/CSRF/CORS/rate limits.

## pipeline-ext-lifetime

- [server/pipeline.goose:948](../../server/pipeline.goose#L948) (`execute_server_pipeline_async`):
  Keeps ext_slot_idx live via outer defer through egress and PreSerialize;
  releasing early falls back to dummy_ext (wing;dur=0, missing X-Matched-Route).

## pipeline-pending-ext

- [server/pipeline.goose:982](../../server/pipeline.goose#L982):
  Keeps ext_slot_idx and Slowloris timer live across Pending suspension so
  concurrent requests cannot alias the slot before resume_server_pipeline_egress
  finishes.

## pkce-partial-leak

- [auth/pkce.goose:107](../../auth/pkce.goose#L107) (`create_pkce_pair`):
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

- [core/io/pool.goose:74](../../core/io/pool.goose#L74) (`fifo_push`):
  Marks queued tails with -2 instead of overloading -1 so duplicate enqueues
  (idx == tail, already-queued nodes, or cross-queue pushes) cannot form cycles.

## pool-poisoning

- [client/session/h1_h2_internal.goose:750](../../client/session/h1_h2_internal.goose#L750) (`dispatch_pooled_h1_hop`):
  Returns an HTTP/1.x socket to the pool only when keep_alive holds, http1_0 is
  off, the response is HTTP/1.x and not 101 Switching Protocols, rx_buf is
  empty, and source_exhausted is false. Otherwise defer closes the socket so
  leftover bytes cannot bleed.

## pool-scheme-iso

- [net/pool.goose:148](../../net/pool.goose#L148) (`pool_key_equals`):
  Requires exact PoolScheme match so plaintext h2c never serves https requests.

## pool-slot-reclaim

- [net/pool.goose:823](../../net/pool.goose#L823) (`register_connection`):
  Reclaims closed or idle slots at pool cap 64 and returns -1 when all slots are
  active to prevent starvation.

## pp2-tcp-stream

- [server/server_transport_internal.goose:1038](../../server/server_transport_internal.goose#L1038):
  Reject PROXY v2 DATAGRAM headers on TCP listeners.

## pp2-unspec-transport

- [net/proxy_protocol.goose:302](../../net/proxy_protocol.goose#L302) (`encode_proxy_v2_fam_trans`):
  Forces PP2_TRANS_UNSPEC (0x00) whenever family is Unspec; emitting 0x01 fails
  strict parse_proxy_v2_family_transport validation and breaks LOCAL/Unspec
  round-trips.

## pre-1970-date

- [http/cache/internal.goose:667](../../http/cache/internal.goose#L667):
  start at I64_MIN instead of -1 so valid pre-1970 HTTP-dates (negative Unix
  seconds) are not dropped as cache misses.

## presence-mask-sync

- [http/response.goose:222](../../http/response.goose#L222) (`remove_header`):
  Clears res.presence_mask when remove_header succeeds (and setters check
  has_header before setting); removing leaves stale fast-path presence bits.

## privacypass-dup-params

- [security/privacypass_internal.goose:209](../../security/privacypass_internal.goose#L209) (`apply_privacypass_param`):
  Tracks challenge, token-key, and max-age in seen_mask so duplicate auth-params
  are rejected and both required params are enforced.

## privacypass-put-guards

- [security/privacypass.goose:323](../../security/privacypass.goose#L323) (`put_private_token`):
  Rejects empty raw_token, negative ttl_sec, and negative now_sec so negative
  TTLs cannot create perpetual cache entries.

## private-jwk-leak

- [auth/jwks_internal.goose:70](../../auth/jwks_internal.goose#L70) (`parse_jwk_key_field`):
  Rejects RSA multi-prime oth alongside d/p/q/dp/dq/qi; removing oth lets
  private key material enter public JWKS sets (RFC 7517 Section 4, RFC 7518
  Section 6.3.2.7).

## probe-target-bounds

- [proxy/health_check.goose:292](../../proxy/health_check.goose#L292) (`on_probe_success`):
  Guards target_idx < cluster.targets.len before indexing; stale slot indices
  after target removal trigger runtime bounds aborts.
- [proxy/health_check.goose:323](../../proxy/health_check.goose#L323) (`on_probe_failure`):
  Guards target_idx < cluster.targets.len before indexing; stale slot indices
  after target removal trigger runtime bounds aborts.
- [proxy/health_check.goose:353](../../proxy/health_check.goose#L353) (`check_probe_timeouts`):
  Guards target_idx < cluster.targets.len before indexing and cleans up invalid
  slots; removing aborts after target removal.

## problem-json-stream

- [http/message_internal.goose:227](../../http/message_internal.goose#L227) (`read_problem_string_member`):
  Calls json::skip only on non-string tokens so failed
  core::read_json_string_into reads never desync the reader; emits JSON via
  try_format_json_string.

## profile-custom-reset

- [client/client.goose:529](../../client/client.goose#L529) (`set_profile`):
  Dispatches Profile.Custom through new_client_profile and apply_profile;
  omitting Custom leaves prior profile_spec and default_headers active.

## proxy-conn-host-authority

- [proxy/headers_internal.goose:316](../../proxy/headers_internal.goose#L316) (`has_consistent_framing_headers_slices`):
  Rejects Connection options naming
  content-length/transfer-encoding/host/max-forwards, brackets bare IPv6
  literals, and avoids duplicate :port.

## proxy-drop-metric

- [proxy/reverse_proxy.goose:591](../../proxy/reverse_proxy.goose#L591) (`prepare_proxy_wire_impl`):
  Rolls back active_conns, clears out_wire, and increments total_dropped via
  defer on failure after target selection; otherwise aborted prepares leak
  active_conns and drift telemetry.

## proxy-exchange-1xx-cap

- [proxy/internal.goose:860](../../proxy/internal.goose#L860) (`exchange_prepared_wire_impl`):
  Resets out_resp, stages and clears conn.rx_buf before pumping body, and caps
  consecutive interim 1xx responses at 5.

## proxy-location-control

- [proxy/reverse_proxy.goose:1058](../../proxy/reverse_proxy.goose#L1058) (`try_rewrite_upstream_url`):
  Rejects raw control/space bytes in rewritten redirects so a backend cannot
  turn stripped tabs into a scheme-relative cross-origin Location (RFC 9110
  §10.2.2).

## proxy-serialize-cl-check

- [proxy/reverse_proxy.goose:327](../../proxy/reverse_proxy.goose#L327) (`serialize_upstream_request_spill`):
  Propagates wire serialization bool failure to trigger active_conns rollback
  and rejects Content-Length != body.len before upstream send.

## proxy-via-xff-combined

- [proxy/headers_internal.goose:544](../../proxy/headers_internal.goose#L544) (`inject_via_header_spill`):
  Combines multi-line Via (max 950 B) and X-Forwarded-For (max 1024 B) via
  get_combined_slices and fails closed on overflow.

## psl-flag-resolution

- [core/url/origin.goose:100](../../core/url/origin.goose#L100):
  Evaluate wildcard (*.) and exception (!) rules via dafsa_find_public_suffix so
  '!www.ck' returns false and 'foo.ck' under '*.ck' returns true.

## pubsub-palette-active-len

- [realtime/pubsub_wt_internal.goose:656](../../realtime/pubsub_wt_internal.goose#L656) (`send_palette_message`):
  Checks msg_idx < tree.palette_len in addition to array length so stale slots
  beyond active palette entries cannot be transmitted.

## punycode-canonical-uts46

- [core/url/idna.goose:457](../../core/url/idna.goose#L457) (`is_canonical_uts46_nfc_cps`):
  Reject non-canonical xn-- labels whose decoded scalars differ after UTS #46
  mapping (label separators rejected, multi-maps + folding applied) and NFC.

## pure-tls-scaling

- [tls/backend_pure_internal.goose:1642](../../tls/backend_pure_internal.goose#L1642):
  Seal app-data outside global TLS_LOCK_* once `in_step` pins this slot.
- [tls/backend_pure_internal.goose:1942](../../tls/backend_pure_internal.goose#L1942):
  Decrypt app-data records outside global TLS_LOCK_* once `in_step` pins this
  slot.

## qop-validation

- [auth/digest_core.goose:287](../../auth/digest_core.goose#L287) (`qop_list_has_token`):
  Validates every token in raw_qop instead of returning on first match; early
  return accepts trailing malformed tokens (RFC 7616 Section 3.3).

## qpack-ric-base

- [http3/qpack_codec.goose:166](../../http3/qpack_codec.goose#L166) (`decode_base`):
  Rejects RIC=0 with sign=1 and derives FullRange from max_capacity_bytes rather
  than shrunk capacity_bytes (RFC 9204 Section 4.5.1).

## query-frag-iso

- [core/url/query.goose:93](../../core/url/query.goose#L93) (`get_query_param_fast`):
  Stops query scan at '#' and fails closed on undersized output buffers to stop
  fragment parameter injection (RFC 3986 Section 3.4).

## quic-ack-eliciting-only

- [quic/conn_crypto_internal.goose:1115](../../quic/conn_crypto_internal.goose#L1115) (`process_single_coalesced_packet_with_plain`):
  Returns res_frames.needs_ack instead of generate_space_ack presence so
  ACK-only or PADDING-only packets cannot trigger ACK ping-pong.

## quic-alert-bound

- [quic/endpoint.goose:2345](../../quic/endpoint.goose#L2345) (`maybe_decode_ep_peer_tls_alert`):
  Decodes peer TLS alerts only when Draining && !handshake_confirmed and
  close_code is inside QUIC_CRYPTO_ERROR_BASE..QUIC_EP_CRYPTO_ERROR_MAX
  (0x0100..0x01FF).

## quic-anti-amplification

- [quic/endpoint.goose:2604](../../quic/endpoint.goose#L2604):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.
- [quic/endpoint.goose:4163](../../quic/endpoint.goose#L4163):
  Enforce 3x budget on server probes even before the first byte is sent, and
  clear pending probe flags when the unvalidated AA budget is exhausted.
- [quic/endpoint.goose:4210](../../quic/endpoint.goose#L4210) (`try_emit_ep_unvalidated_path_resp_packet`):
  Clamps PATH_RESPONSE datagrams to calc_amplification_limit(path_resp_bytes_rx)
  - path_resp_bytes_tx and skips padding to 1200 B when the remaining 3x budget
  is smaller.
- [quic/server_endpoint.goose:1497](../../quic/server_endpoint.goose#L1497):
  Share one 3x byte budget across PATH_RESPONSE and PATH_CHALLENGE probes
  targeting the same unvalidated address.

## quic-cid-map-retire-leak

- [quic/endpoint.goose:1382](../../quic/endpoint.goose#L1382) (`ep_retire_mp_path_cid`):
  Removes a path > 0 local CID from g_quic_ep_cid_map (even when
  local_cid_retired is true, since handle_mp_retire_conn_id_frame does not
  unindex it) and clears it so rotations and drain-expiry slot reuse cannot leak
  global map entries.
- [quic/endpoint.goose:1426](../../quic/endpoint.goose#L1426):
  Unindex replaced CID before inserting the new one so PathRetireConnectionId
  floods cannot exhaust QUIC_EP_INDEX_MAX_CAP across endpoints.
- [quic/endpoint.goose:4914](../../quic/endpoint.goose#L4914):
  Unindex and clear path > 0 local_cid on drain expiry so mp_ensure_path_slot
  cannot overwrite the inactive slot and leak its CID entry.

## quic-close-backoff

- [quic/endpoint.goose:2622](../../quic/endpoint.goose#L2622) (`maybe_schedule_ep_closing_close_tx`):
  Throttles Closing CONNECTION_CLOSE retransmits with exponential backoff
  starting at QUIC_EP_CLOSE_MIN_RETRY_NS (5 ms) up to shift 6 (320 ms).

## quic-close-delivery

- [quic/endpoint.goose:650](../../quic/endpoint.goose#L650):
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset are non-reclaimable so reactor/TLS/H3 state cannot leak.
- [quic/server_endpoint.goose:334](../../quic/server_endpoint.goose#L334) (`enqueue_srv_event`):
  Preserve all accepted ConnectionClosed, NeedSniCredentials, HandshakeComplete,
  StreamReadable, and StreamReset events in g_quic_srv_events so H3 reactor
  cleanup, TLS credential prompts, and stream notifications are never silently
  dropped.

## quic-dgram-cap

- [realtime/webtransport.goose:421](../../realtime/webtransport.goose#L421) (`decode_quic_datagram_frame`):
  Checks payload length against ws_buf_cap(out_payload) before clear/append;
  removing truncates or panics on oversized RFC 9221 datagrams.

## quic-event-fairness

- [quic/endpoint.goose:678](../../quic/endpoint.goose#L678) (`reclaim_ep_event_from_heaviest`):
  Reclaims only the oldest droppable event from another active endpoint strictly
  heavier than `eslot` when the global pool is full, preserving queued
  ConnectionClosed, NeedCredentials, HandshakeComplete, StreamReadable, and
  StreamReset intact.

## quic-frame-packet-matrix

- [quic/connection.goose:301](../../quic/connection.goose#L301) (`is_frame_allowed_in_packet`):
  Validates a frame type against RFC 9000 §12.5 Table 3 before dispatch;
  removing accepts frames in packet types that must reject them. RFC 9000
  Section 12.5 (Table 3): Validates whether a frame type is permitted in a
  packet type.

## quic-long-hdr-version

- [quic/conn_crypto_internal.goose:891](../../quic/conn_crypto_internal.goose#L891) (`validate_packet_route_and_rx_pn`):
  parse_quic_long_header stops after invariant CIDs for unknown versions, and
  validate_packet_route_and_rx_pn rejects hdr.version != conn.version.

## quic-rtt-sample-sat

- [quic/conn_internal.goose:267](../../quic/conn_internal.goose#L267) (`process_space_ack`):
  Samples RTT when largest_acked is newly acked and any packet was
  ack-eliciting, saturating ack_delay shift and min_rtt + eff_delay against u64
  wrap.

## quic-stream-fc-guards

- [quic/conn_internal.goose:472](../../quic/conn_internal.goose#L472) (`resolve_inbound_stream_idx`):
  Validates stream direction, local existence (STREAM_STATE_ERROR), and peer
  MAX_STREAMS (STREAM_LIMIT_ERROR) on stream flow-control frames.

## quic-token-replay

- [quic/endpoint.goose:2788](../../quic/endpoint.goose#L2788) (`open_ep_retry_token`):
  Verifies AES-128-GCM tag (AAD (peer_ip, peer_port, hdr.dcid) with peer_ip-only
  fallback), enforces 10 s Retry / 24 h NEW_TOKEN TTL, bounds odcid_len, and
  inserts into the 64-entry single-use retry_seen_hashes ring buffer.

## radix-backtrack-stack

- [server/router_internal.goose:716](../../server/router_internal.goose#L716) (`pop_route_backtrack`):
  Maintains a 32-entry bt_stack restoring params.len and preserving catch-all
  frames across static dead-ends; removing breaks deep wildcard matching.

## range-len-cap

- [http/multipart.goose:1018](../../http/multipart.goose#L1018) (`parse_range_header`):
  Rejects Range headers over 1024 bytes with ExceededMaxRanges to prevent
  multi-range CPU floods.

## ratelimit-route-key

- [server/pipeline_internal.goose:386](../../server/pipeline_internal.goose#L386):
  Keys per-route GCRA buckets on matched handler_id rather than raw URL path so
  parameterized routes (/users/1, /users/2) share one bucket.

## reactor-eof-after-data

- [server/reactor_io_internal.goose:158](../../server/reactor_io_internal.goose#L158) (`reactor_read_bounded_turns`):
  Returns any_recvd || chunk.len > 0 and suppresses close when EOF/-1 follows
  earlier bytes; removing drops complete pipelined requests.

## reactor-full-leftover-close

- [server/reactor_io_internal.goose:1948](../../server/reactor_io_internal.goose#L1948):
  Closes the slot when leftover hits REACTOR_INGRESS_CAP with zero bytes
  consumed.

## reactor-h2-slab-reclaim

- [server/reactor.goose:165](../../server/reactor.goose#L165) (`free_worker_h2_session`):
  Calls cleanup_h2_server_session on slot teardown; removing leaks 64 KiB
  SpillSlabs.

## reactor-quarantine-order

- [server/reactor_conn_internal.goose:718](../../server/reactor_conn_internal.goose#L718):
  Cancels/quarantines async ops before closing FD and only frees SoA slot when
  retired.

## reactor-udata-gen-recheck

- [server/reactor_io_internal.goose:3054](../../server/reactor_io_internal.goose#L3054):
  Revalidates the packed 16-bit accel slot generation on dispatch so a slot
  closed and reused earlier in the same batch drops stale events.

## reassembly-overhead

- [tls/backend_pure_internal.goose:1161](../../tls/backend_pure_internal.goose#L1161) (`pure_decrypt_one_hs_record_buf`):
  Checks decrypted dec_len against hs_plain capacity after AEAD open; checking
  pre-decrypt ciphertext length rejects valid near-cap multi-record flights (RFC
  8446 Section 5.1).

## redirect-cred-strip

- [client/redirect.goose:270](../../client/redirect.goose#L270) (`sanitize_headers_on_redirect`):
  Strips Authorization, Cookie, Proxy-Authorization, API keys, and stale Host on
  cross-origin/port/scheme changes even with trusted forwarding.

## redirect-hsts-multi-loc

- [client/session/hop_context_internal.goose:729](../../client/session/hop_context_internal.goose#L729) (`process_redirect_hop`):
  Rejects conflicting Location headers and applies HSTS upgrade before
  compute_redirect_info; removing accepts ambiguous redirects or misclassifies
  HSTS targets as downgrades.

## redirect-try-set

- [http/response.goose:575](../../http/response.goose#L575):
  Set Location before mutating status_code or clearing body so header-table
  overflow fails closed without corrupting the response.

## reentrant-slot-reuse

- [net/io_host_loop_internal.goose:159](../../net/io_host_loop_internal.goose#L159) (`drain_virtual_slot`):
  Captures gen before emitting Writable and re-checks
  host_slot_still_valid(host, slot, gen) immediately after so a callback closing
  or recycling the slot cannot cause RX drain against the wrong link.

## reentrant-wake-loss

- [net/io_host_loop_internal.goose:72](../../net/io_host_loop_internal.goose#L72) (`dispatch_host_wakes`):
  Snapshots pending = host.wake_queue.len before dispatch and shifts
  [pending..len] down afterward instead of calling clear(). Unconditional clear
  drops wakes enqueued re-entrantly by event callbacks.

## req-rollback-copy

- [http/request.goose:433](../../http/request.goose#L433) (`query_param`):
  Snapshots out with copy(out) before mutation to prevent resize panic or stale
  DTO fields on error.

## resp-json-rollback

- [http/response.goose:481](../../http/response.goose#L481) (`json`):
  Snapshots and restores out on JSON decode failure or trailing tokens.

## retry-after-no-shorten

- [net/retry.goose:226](../../net/retry.goose#L226) (`trip_circuit_breaker_if_exceeded`):
  Extends blocked_until_mono_ns monotonically via max(); overwriting it lets a
  shorter Retry-After response reopen a circuit-broken host early (RFC 9110
  Section 10.2.3).

## retry-rewindable

- [net/retry.goose:42](../../net/retry.goose#L42) (`should_retry_tier1_stale_socket`):
  Blocks stale-socket replay when request.rewindable is false.

## reuseport-prebind

- [net/accel.goose:352](../../net/accel.goose#L352) (`listen_accelerated_tcp`):
  `wing_tcp_listen` (shim/tcp.c:837) already sets SO_REUSEPORT = 1 before bind()
  on POSIX for multi-worker listeners; Windows sets SO_EXCLUSIVEADDRUSE = 1 in
  both `wing_tcp_listen` (shim/tcp.c:832) and `wing_rio_listen`
  (shim/rio.c:1224, CWE-200).

## rfc-parity

- [auth/digest.goose:125](../../auth/digest.goose#L125) (`sync_digest_stale_challenge`):
  Allows empty creds.password during stale-nonce sync; requiring password.len >
  0 breaks RFC 7616 Section 3.4 passwd = *OCTET accounts accepted by
  compute_digest_response.

## rfc1951-eob

- [core/compress/deflate.goose:1366](../../core/compress/deflate.goose#L1366):
  Without symbol 256, a crafted dynamic block cannot terminate normally.

## rfc6979-order-reduce

- [core/crypto/ecdsa.goose:93](../../core/crypto/ecdsa.goose#L93) (`limbs_reduce_order_bytes`):
  Reduces private scalars modulo curve order in constant time and rejects
  0/order before signing so deterministic HMAC-DRBG receives canonical
  int2octets(x).

## rfc9110-range-syntax

- [http/cache/internal.goose:678](../../http/cache/internal.goose#L678):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.
- [http/cache/internal.goose:701](../../http/cache/internal.goose#L701):
  parse_dec_bounded rejects '+' signs, whitespace, and > I64_MAX.

## rfc9218-prio-setting

- [server/h2_mux_frames_internal.goose:163](../../server/h2_mux_frames_internal.goose#L163) (`check_ingress_settings_frame`):
  Validates all SETTINGS atomically and forbids toggling
  H2_SETTING_NO_RFC7540_PRIORITIES once set; removing lets peers switch priority
  modes mid-connection (RFC 9218 Section 2.1).

## ring-commit-bounds

- [core/io/ring.goose:203](../../core/io/ring.goose#L203) (`commit_written`):
  Rejects negative or over-capacity commit_written values and resets head/tail
  to 0 on full drain to prevent wrap corruption.

## rio-corrupt-no-spin

- [server/reactor_accel_internal.goose:345](../../server/reactor_accel_internal.goose#L345):
  Disables RIO mode and listener tag after CQ teardown so epoll waits.

## rio-cq-teardown

- [net/io_host_loop_internal.goose:726](../../net/io_host_loop_internal.goose#L726) (`close_corrupt_rio_links`):
  Releases all active RIO link slots before calling
  native_rio_close_cq(host.rio_cq) and zeroing rio_cq so corrupt-CQ recovery
  leaves no live link referencing a closed completion queue.
- [server/reactor_accel_internal.goose:304](../../server/reactor_accel_internal.goose#L304) (`reactor_handle_corrupt_rio_cq`):
  Closes active slots with slot_rio_rq != 0 and resets quarantined slots before
  deregistering the slab buffer and closing RIO CQs. Reversing this order leaves
  live request queues pointing at deregistered memory.

## rio-hs-unlocked-read

- [net/driver/rio_hs_internal.goose:500](../../net/driver/rio_hs_internal.goose#L500):
  Guard deferred-queue and slab_quarantined checks with native_rio_hs_lock()
  (never held across native_rio_dequeue_or_wait) so handshake completions cannot
  bypass rio_hs_check_retire_item.

## rio-single-unstarve

- [server/reactor_accel_internal.goose:369](../../server/reactor_accel_internal.goose#L369):
  Runs starvation recovery after 1-element TX completion batches too.

## rio-slot-quarantine

- [net/accel.goose:603](../../net/accel.goose#L603):
  Route both IoUring and Rio through quarantine so live kernel RX/TX ops cannot
  write into a reset slot's slab or leak TX bids.

## rio-subbuf-overflow

- [net/driver/rio.goose:84](../../net/driver/rio.goose#L84) (`rio_sub_buffer`):
  Checks parent_end >= parent.offset and sub_end >= off; u64 wraps silently,
  letting off + len bypass sub_end <= parent_end.

## role-confusion

- [tls/session_net_internal.goose:403](../../tls/session_net_internal.goose#L403) (`process_received_nst_locked`):
  Rejects NewSessionTicket on server slots; accepting client-sent tickets
  violates RFC 8446 Section 4.6.1 and corrupts ticket state.

## route-brace-validation

- [server/router.goose:112](../../server/router.goose#L112) (`insert_route`):
  Rejects unclosed, stray, nested braces and '/' inside param names via
  has_valid_route_braces; removing silently registers malformed static literals.

## route-cache-hdr-preserve

- [server/pipeline_egress_internal.goose:562](../../server/pipeline_egress_internal.goose#L562):
  Skips caching responses carrying Content-Encoding, CSP, Cache-Control, or CORS
  headers because HttpRouteCache stores only Content-Type and ETag.

## route-cache-isolation

- [server/pipeline_egress_internal.goose:404](../../server/pipeline_egress_internal.goose#L404) (`stage_server_cache_lookup`):
  Keys entries on handler_id and url_key, restores Content-Type/ETag on hit, and
  gates HitStaleNeedsUpdate with is_updating; removing allows cross-route
  poisoning or SWR lockup.

## route-cache-trim-s51

- [server/cache.goose:148](../../server/cache.goose#L148):
  Defer nest_arena_trim to cache_invalidate because cache_store runs inside
  drain_pipelined_stream_turns while `rem: const u8[:]` is still live (Goose
  §5.1).

## router-abs-uri-remap

- [server/router.goose:302](../../server/router.goose#L302):
  Strips scheme+authority before segment matching while preserving raw_path
  offsets.

## router-custom-method-lit

- [server/router_l0_internal.goose:147](../../server/router_l0_internal.goose#L147):
  Blocks radix wildcard chars ('*', '{', '}', ':') in custom HTTP method tokens
  so '*' or 'M*SEARCH' cannot match unrelated methods.

## router-nonneg-handler

- [server/router_l0_internal.goose:167](../../server/router_l0_internal.goose#L167):
  Rejects negative handler IDs across L0 and radix routes.

## router-pct-ctl

- [server/router_internal.goose:580](../../server/router_internal.goose#L580) (`is_valid_route_pct_triplet`):
  Rejects percent-encoded ASCII CTLs (0x00..0x1F, 0x7F) as well as '\', '/',
  ';'.

## router-suffix-end-seg

- [server/router_internal.goose:468](../../server/router_internal.goose#L468) (`matches_static_suffix_chain`):
  Requires has_more_segs before accepting a partial prefix ending in '/'.

## router-u16-bounds

- [server/router.goose:270](../../server/router.goose#L270):
  Prevents silent u16 truncation on >65,535-byte collapsing paths.

## rsa-pkcs1-full-em

- [core/crypto/rsa.goose:265](../../core/crypto/rsa.goose#L265) (`rsa_verify_core`):
  Rebuilds canonical EM and compares whole with ct_eq_bytes so Bleichenbacher
  cube-root suffixes and nested DigestInfo NULLs fail.

## rsa-pss-embits

- [core/crypto/rsa.goose:263](../../core/crypto/rsa.goose#L263) (`rsa_verify_core`):
  Delegates PSS encode and verify to bignum routines deriving emBits = modBits -
  1 and masking top zbits so non-byte-aligned moduli (e.g. 2049-bit) work.

## samesite-cross-site-hop

- [client/session/hop_context_internal.goose:359](../../client/session/hop_context_internal.goose#L359) (`classify_main_frame_samesite`):
  Evaluates NEVER_CHANGE_FIRST_PARTY_URL and had_cross_site_hop before granting
  SameSiteStrict; removing leaks Strict cookies after cross-site redirect
  chains.

## samesite-default-redirect

- [cookie/policy.goose:151](../../cookie/policy.goose#L151) (`is_sendable_for_samesite`):
  Requires !access.had_cross_site_hop before granting the 2-minute
  Lax-allowing-unsafe window to Default cookies; removing enables CSRF across
  cross-site 307/308 POST chains.

## secret-zeroize

- [quic/endpoint.goose:1010](../../quic/endpoint.goose#L1010) (`zeroize_and_free_ep_conn_slot`):
  Decrements active_conns, frees stream arena slabs, closes TLS state, and wipes
  connection secrets, tx_init_crypto, tx_hs_crypto, tx_zero_rtt_keys,
  alt_reset_token, pending_dgram_tx, and per-path tokens/challenges before
  resetting the slot.
- [tls/handshake_io_client_internal.goose:528](../../tls/handshake_io_client_internal.goose#L528) (`build_ech_sealed_client_hello`):
  Defers secure_zeroize_slice on ch_inner_pay so ECH inner_random, SNI, and ALPN
  are wiped on every exit path.

## send-zc-wedge

- [net/driver/uring.goose:492](../../net/driver/uring.goose#L492):
  Only URING_CQE_F_MORE promises follow-up CQEs. Treating URING_CQE_F_NOTIF as
  intermediate leaks active_pending on every SEND_ZC request and wedges
  uring_submit_batch once room reaches 0.

## sensitive-header-strip

- [http/headers.goose:2004](../../http/headers.goose#L2004) (`remove_sensitive_headers`):
  Removes entries marked sensitive or matching the credential heuristic from
  stack entries, rewriting kept bytes through a zeroized scratch buffer. ARENA
  entries whose names live in spill_raw are checked by name_hash; skipping that
  path or clearing the flag on copy leaks secrets.

## sensitive-header-strip-arena

- [http/headers.goose:2035](../../http/headers.goose#L2035) (`remove_sensitive_headers_spill`):
  Same strip across map.entries and arena.spill_entries, then compacts spill_raw
  and re-adds surviving spill names to bloom. Omitting bloom re-add hides kept
  spilled headers; failing to filter either table leaves credentials reachable.

## sf-param-fail-closed

- [security/fetch_policy_internal.goose:147](../../security/fetch_policy_internal.goose#L147) (`strip_sf_parameters`):
  Returns non-token sentinel ';' on unquoted commas, leading ';', or malformed
  SF parameters so callers fail closed to Unknown.

## sfv-inner-decimal-b64

- [http/sfv_sig_internal.goose:454](../../http/sfv_sig_internal.goose#L454) (`sf_parse_inner_list_items`):
  Enforces SP delimiters and parses item params in inner lists, serializes
  Decimal items, and validates Base64 length and padding.

## sha384-psk-cap

- [tls/session_slot_internal.goose:161](../../tls/session_slot_internal.goose#L161) (`store_slot_nst_global`):
  Sizes resumption PSK buffer to 48 bytes and slices to hash_len; a 32-byte
  buffer fails all TLS_AES_256_GCM_SHA384 tickets (RFC 8446 Section 4.6.1).

## shared-session-tag

- [client/session/h3_quic_internal.goose:750](../../client/session/h3_quic_internal.goose#L750):
  Use client::alloc_client_session_tag so eager factory sessions and lazy
  zero-tag sessions never collide on the same session_tag.

## short-eq-gap

- [core/bytes/search.goose:10](../../core/bytes/search.goose#L10) (`equal_short`):
  Falls back to full slice equality for n > 32 so middle bytes beyond the
  32-byte head/tail windows are never skipped.

## sig-item-param-escape

- [http/sig_internal.goose:1130](../../http/sig_internal.goose#L1130) (`append_wire_escaped_sf_string`):
  Re-escapes unescaped SfItemParam string values when emitting @signature-params
  without double-escaping raw SfItem.str_val callers (RFC 9421 / RFC 9651).

## sig-params-and-derive

- [http/signatures.goose:319](../../http/signatures.goose#L319) (`verify_signature_input_label`):
  Verifies alg/keyid/created/expires/nonce on combined 4096 B
  Signature-Input/Signature, lowercases @scheme/@authority, and supports
  @request-target.

## signed-jar-cap

- [security/crypto_jar.goose:175](../../security/crypto_jar.goose#L175) (`seal_binary`):
  Verifies out capacity before serializing signed wire bytes or copying verified
  plaintext to prevent bounded-buffer aborts.

## signed-overflow

- [core/math/ct.goose:82](../../core/math/ct.goose#L82) (`ct_min_i64`):
  Subtracts in wrapping u64 and folds (a ^ b) into the sign bit so extreme pairs
  like I64_MIN - 1 do not abort in debug builds.
- [core/math/ct.goose:94](../../core/math/ct.goose#L94) (`ct_max_i64`):
  Subtracts in wrapping u64 and folds (a ^ b) into the sign bit so extreme pairs
  like I64_MIN - 1 do not abort in debug builds.
- [core/math/ct.goose:106](../../core/math/ct.goose#L106) (`ct_abs_i64`):
  Computes branchless abs in wrapping u64 so I64_MIN does not trigger a signed
  overflow abort in debug builds.

## slowloris-spill-slab

- [server/reactor_async_internal.goose:1224](../../server/reactor_async_internal.goose#L1224) (`evict_expired_h2_slab_stream`):
  Emits RST_STREAM CANCEL (H2_ERR_CANCEL), reclaims parked slots for sid, and
  terminates streams whose spill slab exceeds slab_lease_deadline_ns so stalled
  peers cannot pin pooled spill slabs.

## sni-key-zeroize

- [server/sni.goose:99](../../server/sni.goose#L99) (`sni_zeroize_slot_key`):
  Zeroizes key arena span before freeing or overwriting SNI entries; removing
  leaves stale private key PEM bytes in g_sni_key_arena.

## socks5-rsv-nonzero

- [net/tunnel_internal.goose:280](../../net/tunnel_internal.goose#L280) (`socks5_needed_length`):
  Rejects non-zero RSV bytes (buf[2] != 0) per RFC 1928 Section 6; ignoring RSV
  accepts malformed or desynced proxy replies.

## socks5-ssrf

- [client/live_realtime.goose:254](../../client/live_realtime.goose#L254):
  Refuse unvalidated hostnames on local-DNS socks5:// so
  net::socks5_client_handshake never falls back to raw system DNS.
- [client/live_realtime.goose:281](../../client/live_realtime.goose#L281):
  Resolve and enforce SsrfGuardPolicy, resolve_overrides, DoH/DoT, and ip_family
  before dialing the SOCKS5 proxy.

## sse-reconnect-ctl

- [realtime/sse.goose:217](../../realtime/sse.goose#L217) (`prepare_request`):
  Sanitizes last_event_id via sse_clean_token_len before emitting Last-Event-ID;
  removing risks header injection on reconnect.

## ssrf-ipv6-len-siit

- [security/ssrf.goose:55](../../security/ssrf.goose#L55) (`is_private_or_reserved_ip`):
  Fails closed past 256 bytes, lowercases before matching, and checks SIIT/NAT64
  prefixes in both parsers; removing lets uppercase or compressed IPv6 bypass
  SSRF checks.

## stack-scrub

- [core/crypto/blake3.goose:398](../../core/crypto/blake3.goose#L398):
  Scrub caller stack frames only in keyed/KDF modes so secret chaining words do
  not linger after returning without penalizing unkeyed hashing throughput.

## stale-tx-gen

- [server/reactor_accel_internal.goose:726](../../server/reactor_accel_internal.goose#L726) (`try_handle_wk_uring_short_tx_cqe`):
  Worker-local short-TX check requiring !slot_tx_notif_pending and
  wk.accel.slot_uring_tx_gen[slot] != 0 matching wk.accel.slot_gen[slot] before
  compacting and re-queuing unsent bytes.

## stale-wake-cleanup

- [server/reactor_async_internal.goose:1417](../../server/reactor_async_internal.goose#L1417) (`handle_http_wake_event`):
  Validates (parked.in_use, parked.gen == token.gen) and (conn.in_use,
  conn.link.raw == parked.link.raw, conn.req_seq == parked.conn_seq). Stale
  wakes still invoke ResumeHandler via dispatch_stale_resume so callers can
  release app handles instead of leaking them.

## static-route-id-alloc

- [server/router.goose:492](../../server/router.goose#L492):
  Finds first free ID in 2048..2079 instead of indexing by len so explicit IDs
  are never overwritten.

## static-route-txn

- [server/router.goose:481](../../server/router.goose#L481) (`add_static_route`):
  Prechecks payload sizes and static_payloads capacity before add_route;
  removing leaves dangling route entries.

## status-quoted-escape

- [http/meta_internal.goose:550](../../http/meta_internal.goose#L550) (`read_quoted_status_val`):
  Handles backslash escapes, rejects control bytes, and rolls back idx on
  malformed or unclosed quoted status values.

## stream-close-eol

- [http/multipart.goose:701](../../http/multipart.goose#L701):
  Unlike buffered parse_multipart, streaming cannot accept bare "--" or
  "--<LWS>" until EOF is signaled or CRLF/LF arrives, or suffixes get truncated.

## stream-proxy-hdr-strip

- [client/session/response_stream_internal.goose:1805](../../client/session/response_stream_internal.goose#L1805):
  Strips Proxy-Authorization and hop-by-hop headers before proxied stream hops.

## stream-reader-framing

- [client/stream.goose:250](../../client/stream.goose#L250) (`new_stream_reader`):
  Matches chunked via header_has_token and clamps non-chunked raw_data to
  Content-Length; removing misses compound TEs (gzip, chunked) or exposes
  trailing bytes.

## svcb-param-validation

- [dns/internal.goose:369](../../dns/internal.goose#L369) (`parse_https_svc_params_status`):
  Rejects empty ECH values and no-default-alpn without alpn; accepting them
  violates RFC 9460 Section 7.1.1 and poisons ALPN/ECH negotiation.

## synthetic-fd-os-peek

- [net/pool.goose:372](../../net/pool.goose#L372):
  Skip OS recv(MSG_PEEK) on virtual pipes and proxy-tunnel descriptors; validate
  transport health non-consumingly instead so closed peers are evicted while
  live tunnels avoid EBADF or handle collisions.

## target-uri-tx

- [core/url/types.goose:361](../../core/url/types.goose#L361):
  Check remaining capacity (cap - len) and roll back to saved_len on failure.

## tcp-halfclose-teardown

- [net/tcp.goose:791](../../net/tcp.goose#L791) (`async_socket_on_peer_fin`):
  Closes fd only after both peer FIN and write shutdown complete and clears
  backpressure on write error to stop spin (RFC 9293 Section 3.5).

## te-chunked-final

- [http/headers/lexical.goose:403](../../http/headers/lexical.goose#L403) (`validate_transfer_encoding_value`):
  Requires chunked to appear exactly once and last in Transfer-Encoding to
  prevent desync (RFC 9112 Section 6.1).

## time-sub-overflow

- [core/time/time.goose:178](../../core/time/time.goose#L178) (`sub`):
  Guards cross-sign deltas in saturating u64 and uses
  sub_sat_i64/mul_sat_i64/add_sat_i64 so extreme Time pairs clamp without signed
  overflow.

## timer-double-fire

- [net/io_host_loop_internal.goose:128](../../net/io_host_loop_internal.goose#L128) (`dispatch_host_timers`):
  Reschedules interval timers or retires one-shot timers onto free_timer_head
  before invoking emit_host_event so callbacks cannot re-fire the same timer or
  observe an inconsistent active timer entry.

## tls-control-record-idle

- [net/pool.goose:340](../../net/pool.goose#L340):
  Bytes below Transport.Tls/TlsBackend may be post-handshake control records
  (e.g. NewSessionTicket), not unexpected HTTP/1.1 bytes.

## tls-crl-ticket

- [tls/session_wire_internal.goose:454](../../tls/session_wire_internal.goose#L454) (`verify_crl_for_chain`):
  Verifies CRL issuer/signature/OID match and enforces RFC 8446 Section 4.6.1
  ticket lifetime <= 604800 s with STEK zeroization.

## tls-eof-drain-tx

- [server/reactor_io_internal.goose:1754](../../server/reactor_io_internal.goose#L1754):
  Uses reactor_request_slot_close so queued response bytes drain before close.

## tls-ep-drain-all

- [server/reactor_io_internal.goose:2373](../../server/reactor_io_internal.goose#L2373):
  Drains outbound BIO until n <= 0 (bounded to 1024 iterations = 8 MiB) instead
  of stopping at 8 iterations (64 KiB) and stranding ciphertext.

## tls-ep-overflow-close

- [server/reactor_io_internal.goose:2504](../../server/reactor_io_internal.goose#L2504):
  Closes the native TLS endpoint when active slots overflow before clearing
  tls_hs_eps so the OpenSSL/SChannel handle cannot leak.

## tls-fatal-latch

- [tls/backend_pure_internal.goose:1820](../../tls/backend_pure_internal.goose#L1820) (`mark_pure_slot_fatal`):
  Latches slot.stage=Failed alongside slot.peer_closed, cs.peer_closed, and
  cs.fatal_closed so write_app and close_notify refuse sealing after fatal read
  errors (RFC 8446 Section 6.2).

## tls-slot-gen-close

- [tls/session_net.goose:528](../../tls/session_net.goose#L528):
  When expected_gen != 0, verifies slot generation before wiping keys or closing
  fd so a stale close after slot reuse cannot destroy a newer connection.

## tls-sni-mtls-strict

- [server/reactor_io_internal.goose:2795](../../server/reactor_io_internal.goose#L2795):
  Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides
  exist.
- [server/server_transport_internal.goose:1571](../../server/server_transport_internal.goose#L1571):
  Rejects unregistered non-empty SNI as well as absent SNI when mTLS overrides
  exist.

## tls-ticket-isolation

- [client/session/tls_hop_internal.goose:368](../../client/session/tls_hop_internal.goose#L368):
  Scope TLS 1.3 session tickets per Session instance and policy context when
  callers do not pass an explicit tenant_hash.

## tls-ticket-port-nik

- [client/session/dns_dial_internal.goose:1495](../../client/session/dns_dial_internal.goose#L1495):
  Key TLS 1.3 PSK tickets on port and full PoolKey partition/auth binding.

## tls13-ee-rpk-solicited

- [tls/session_codec_internal.goose:185](../../tls/session_codec_internal.goose#L185) (`validate_ee_solicited_extensions`):
  Rejects server/client_certificate_type in EncryptedExtensions unless
  explicitly offered in ClientHello (RFC 8446 Section 4.2).

## tls13-empty-inner

- [tls/record.goose:415](../../tls/record.goose#L415) (`unpack_inner_plaintext`):
  Rejects all-zero padding and empty Handshake inner plaintexts with
  UnexpectedMessage while permitting empty AppData (RFC 8446 Section 5.4).

## tls13-hs-fsm

- [tls/handshake.goose:47](../../tls/handshake.goose#L47) (`validate_client_handshake_transition`):
  Rejects out-of-order handshake messages, wire message_hash (254), and
  post-Connected renegotiation (RFC 8446 Section 4).

## tls13-key-epoch-boundary

- [tls/backend_pure_hs_internal.goose:438](../../tls/backend_pure_hs_internal.goose#L438) (`pure_client_step_sh`):
  Rejects leftover plaintext/handshake bytes after CH, SH, or Finished so
  messages cannot cross key epochs (RFC 8446 Section 5.1).

## tls13-keyupdate-zero-app

- [tls/handshake_wire_internal.goose:593](../../tls/handshake_wire_internal.goose#L593) (`track_received_key_update`):
  Resets consecutive_updates only on dec_len > 0 and caps empty AppData records
  at 32 against KeyUpdate+0 B floods.

## tls13-nst-strict

- [tls/handshake.goose:270](../../tls/handshake.goose#L270) (`parse_new_session_ticket`):
  Rejects forbidden/duplicate NST extensions, early_data with lifetime 0, and
  duplicate ticket nonce/payload (RFC 8446 Sections 4.2 and 4.6.1).

## transactional-out

- [wire/h1.goose:383](../../wire/h1.goose#L383) (`encode_h1_response`):
  Uses try_append and defers out.resize(start_len) on !committed; removing
  silently truncates HTTP/1.1 responses or corrupts pre-existing bytes in out.
- [wire/hpack.goose:64](../../wire/hpack.goose#L64):
  Stage continuation bytes in tmp so bounded out stays untouched on overflow.

## transactional-parse

- [auth/jwt.goose:466](../../auth/jwt.goose#L466) (`parse_jwt_unverified`):
  Rejects = padding and writes out_header/out_claims only after full decode;
  partial writes leak untrusted data on error.

## tunnel-cred-strip

- [client/session/h1_h2_internal.goose:2713](../../client/session/h1_h2_internal.goose#L2713) (`mux_open_pending_streams`):
  Strips Proxy-Authorization and hop-by-hop headers on tunneled batch HTTP/2
  requests before encoding HEADERS frames (RFC 9110 Section 7.6.1).
- [client/session/h1_h2_internal.goose:3098](../../client/session/h1_h2_internal.goose#L3098):
  Strip Proxy-Authorization and hop-by-hop headers (RFC 9110 Section 7.6.1).

## tx-out-rollback

- [tls/handshake_wire_internal.goose:507](../../tls/handshake_wire_internal.goose#L507) (`fragment_client_hello`):
  Uses try_append with saved_len rollback so undersized fixed out_records fail
  closed instead of aborting or leaving partial TLS records.

## uaf-quarantine

- [net/io_host_internal.goose:700](../../net/io_host_internal.goose#L700) (`release_host_slot`):
  Marks non-virtual slots Closing with in_use = false, cancels backend ops,
  closes fd, and calls finalize_host_slot only when no io_uring/RIO inflight
  flags remain. Recycling an inflight slot causes ABA CQE hijack and
  cross-socket corruption.
- [server/reactor_accel_internal.goose:105](../../server/reactor_accel_internal.goose#L105) (`reactor_finalize_quarantined`):
  Frees the reactor slot only after net::reactor_finalize_quarantined_slot
  verifies slot_rx_inflight, slot_rx_armed, slot_tx_inflight, and
  slot_tx_notif_pending are all false and bumps slot_gen. Freeing earlier lets
  in-flight RIO/io_uring DMA or late CQEs hit a recycled slot.

## umem-leak

- [server/reactor_accel_internal.goose:2370](../../server/reactor_accel_internal.goose#L2370) (`serve_h3_af_xdp`):
  Returns desc.addr via af_xdp_fill_push on every drop, failed decode/write, or
  failed af_xdp_tx_submit branch, and drains completed TX frames in
  recycle_af_xdp_completions. Missing any return path permanently leaks UMEM
  frames.

## upgrade-smuggling

- [server/reactor_async_internal.goose:910](../../server/reactor_async_internal.goose#L910) (`try_upgrade_async_h1_conn`):
  Blocks h2c upgrades on HTTP/1.0 and CONNECT, requires Upgrade: h2c,
  Connection: upgrade, and non-empty HTTP2-Settings, and releases the temporary
  H2 session slot if try_upgrade_h1_to_h2c fails before WS fallback.

## upstream-host-nonempty

- [proxy/load_balancer.goose:115](../../proxy/load_balancer.goose#L115) (`add_upstream_target_tls`):
  Rejects empty or delimiter-bearing hosts and port 0 before registration;
  otherwise targets serialize invalid empty upstream authorities.

## upstream-rdhup-loss

- [net/upstream_pool.goose:90](../../net/upstream_pool.goose#L90) (`notify_upstream_epoll_events`):
  Accumulates epoll flags via bitwise OR while in_use and merges on release;
  overwriting or skipping in_use sockets loses EPOLLRDHUP and re-pools dead fds.

## uri-nc-ip-literal

- [tls/pki_nc_san_internal.goose:589](../../tls/pki_nc_san_internal.goose#L589) (`x509_match_uri_nc_3state`):
  Rejects IPv4/IPv6 literal URI authorities whenever URI name constraints apply
  (RFC 5280 §4.2.1.10); removing enables constraint bypass.

## uri-nc-nul-zone

- [tls/x509_san.goose:293](../../tls/x509_san.goose#L293) (`match_uri_name_constraint`):
  Rejects embedded NUL and strips IPv6 zone IDs during constraint matching so
  excluded subtrees cannot be bypassed (RFC 5280 Section 4.2.1.10).

## uri-san-zone

- [tls/x509_san.goose:118](../../tls/x509_san.goose#L118) (`match_uri_san`):
  Rejects '%' zone IDs and NUL bytes in URI SAN comparisons (RFC 5280).

## uring-rss

- [net/accel.goose:255](../../net/accel.goose#L255):
  Defer resizing accel.slab until an async TX actually needs a slot buffer;
  inline non-blocking send(2) avoids allocating 1-3 MiB per worker when sockets
  stay writable.
- [net/poller_internal.goose:62](../../net/poller_internal.goose#L62):
  256 x 4 KiB (1 MiB) covers a full 256-CQE batch while saving 3 MiB/worker vs
  1024 entries; ENOBUFS is cleanly re-armed after recv CQEs recycle their pbuf
  slots immediately.

## url-resolve-cap

- [core/url/types.goose:211](../../core/url/types.goose#L211) (`parse_url_with_base`):
  Returns InputTooLong when base+relative exceeds 2048-byte URL buffer instead
  of truncating or aborting (RFC 3986 Section 5.2).

## url-scheme-fallback

- [core/url/path.goose:212](../../core/url/path.goose#L212) (`parse_endpoint`):
  Rejects malformed explicit-scheme URLs instead of joining them as relative
  paths and blocks CTL/space/file:port.

## url-syntax-strict

- [core/url/parser.goose:897](../../core/url/parser.goose#L897) (`parse_url_view`):
  Rejects malformed IPv6 (double ::, non-hex, unclosed bracket), CTLs, spaces,
  and file:port in URL views.

## utf8-dfa-stream

- [core/bytes/utf8.goose:180](../../core/bytes/utf8.goose#L180) (`validate_utf8_dfa_chunk`):
  Rejects overlong prefixes and UTF-16 surrogates immediately and incomplete
  sequences at final=true (RFC 6455 Section 8.1).

## uts46-fullwidth-delims

- [core/url/idna.goose:398](../../core/url/idna.goose#L398):
  Reject unmapped fullwidth ASCII (U+FF01..U+FF5E) so delimiters ('＠', '／', '＼',
  '：', '？', '＃', '％', '［', '］') cannot encode into xn-- labels. Valid fullwidth
  LDH chars (-, 0-9, A-Z, a-z, .) fold/map to ASCII before reaching this check.

## vary-token-exact

- [server/pipeline_egress_internal.goose:137](../../server/pipeline_egress_internal.goose#L137):
  Matches Vary tokens on comma boundaries and preserves header overflow safety
  (RFC 9111 Section 4.1).

## via-dedup-and-spoof

- [proxy/reverse_proxy.goose:108](../../proxy/reverse_proxy.goose#L108) (`is_forwarded_metadata_header`):
  Strips incoming Via and forwarding metadata before inject_via_header_spill
  appends the chained entry; otherwise raw and chained Via duplicate (RFC 9110
  Section 7.6.3).

## window-clamp

- [core/compress/deflate.goose:3014](../../core/compress/deflate.goose#L3014):
  Clamps caller window distance into `[256, 32768]` so match emission never
  exceeds RFC 1951's 32 KiB limit or produces degenerate non-positive windows.

## wipe-interceptor-compact

- [client/client.goose:1295](../../client/client.goose#L1295):
  Remove sensitive entries completely and zeroize both name and value so
  subsequent requests never emit empty sensitive headers.

## ws-async-oversize

- [server/reactor_async_internal.goose:764](../../server/reactor_async_internal.goose#L764):
  Detects frames exceeding rx_copy.cap via header peek and emits Close 1009
  instead of wedging.

## ws-callback-reentrancy

- [server/reactor_async_internal.goose:737](../../server/reactor_async_internal.goose#L737) (`process_async_ws_conn`):
  Copies up to 65600 RX bytes onto the stack before calling
  consume_frame_view_into and on_ws_message so pooled buffer growth or
  consumption inside callbacks cannot invalidate the active frame slice. Yields
  after 64 frames via ws_pending_conns when another complete frame stays
  buffered.

## ws-ctrl-priority

- [realtime/websocket.goose:527](../../realtime/websocket.goose#L527) (`set_max_backpressure`):
  Exempts Ping and Close frames from data backpressure drops so peers retain
  liveness and clean teardown (RFC 6455 Section 5.5).

## ws-ext-cap

- [server/server.goose:591](../../server/server.goose#L591) (`defer_ws_upgrade`):
  Rejects WebSocket extensions exceeding 256 bytes before deferring upgrade;
  removing truncates extension headers.

## ws-frag-buf-cap

- [realtime/ws_pmd_internal.goose:263](../../realtime/ws_pmd_internal.goose#L263) (`drain_ws_session_frames_pmd`):
  Clamps eff_frag_cap to ws_buf_cap(frag_buf) so continuation frames cannot
  overflow fixed fragment buffers.

## ws-handshake-strict

- [realtime/ws_handshake.goose:107](../../realtime/ws_handshake.goose#L107) (`has_subprotocol_token`):
  Validates every byte of target with core::is_tchar and matches tokens
  case-sensitively so malformed or ambiguous subprotocols fail closed (RFC 6455
  Section 4.1).
- [realtime/ws_handshake.goose:184](../../realtime/ws_handshake.goose#L184) (`ws_upgrade_request`):
  Rejects HTTP/1.0 upgrades, duplicate Sec-WebSocket-Key/Version/Host/Origin
  headers, and non-tchar subprotocol tokens (RFC 6455 Sections 4.1-4.2.1).

## ws-heartbeat-clamp

- [realtime/websocket.goose:384](../../realtime/websocket.goose#L384) (`arm_heartbeat`):
  Clamps idle_timeout_s to 239 before halving for the modular 240-slot tick
  wheel so multiples of 240 s cannot wrap ping_delay to 0.

## ws-nonce-csprng

- [client/session/realtime_internal.goose:168](../../client/session/realtime_internal.goose#L168) (`prepare_ws_upgrade_request`):
  Generates each Sec-WebSocket-Key from CSPRNG/sim_rng, fails closed on RNG
  error, and zeroizes the 16B nonce; removing produces predictable static
  handshake keys.

## ws-pmd-sync-bounds

- [realtime/ws_deflate.goose:95](../../realtime/ws_deflate.goose#L95) (`ws_inflate_message`):
  Appends 0x00 0x00 0xFF 0xFF 0x03 0x00 for BFINAL=0 sync-flush termination,
  caps inflate at ws_buf_cap(out_plain), and skips raw fallback on
  OutputBufferOverflow (RFC 7692 Section 7.2.2).
- [realtime/ws_deflate.goose:205](../../realtime/ws_deflate.goose#L205) (`inflate_message_dedicated`):
  Appends sync-flush terminator, caps inflate at ws_buf_cap(out_plain), and
  clears scratch/out on failure to avoid truncating bounded outputs (RFC 7692
  Section 7.2.2).

## ws-proxy-hdr-strip

- [client/session/realtime_internal.goose:594](../../client/session/realtime_internal.goose#L594) (`strip_ws_proxy_headers`):
  Strips Proxy-Authorization, Proxy-Connection, and non-Upgrade hop-by-hop
  headers while keeping Connection: Upgrade and Upgrade: websocket for RFC 6455
  handshake.

## ws-recv-bounds

- [client/session/realtime_internal.goose:1070](../../client/session/realtime_internal.goose#L1070):
  Enforce overall deadline and control/fragment caps matching
  realtime::ws_recv_frame so H3 epoll timeouts and ping floods cannot spin
  indefinitely.

## ws-route-dedup

- [server/server.goose:418](../../server/server.goose#L418) (`add_ws_route`):
  Updates matching canonical WebSocket route paths in place; removing allows
  duplicate stale route entries.

## ws-rsv-mask

- [realtime/internal.goose:213](../../realtime/internal.goose#L213) (`validate_ws_raw_header_invariants`):
  Fails connection with 1002 on non-zero RSV bits or invalid client/server mask
  bit (RFC 6455 Section 5.1).

## ws-rx-buf-cap

- [realtime/websocket.goose:1001](../../realtime/websocket.goose#L1001) (`append_ws_session_rx_chunk`):
  Caps max_wire_cap to ws_buf_cap(in_buf) before append so ws.max_payload_length
  > in_buf.cap cannot trigger a capacity abort.

## ws-single-close

- [realtime/websocket.goose:1034](../../realtime/websocket.goose#L1034) (`serve_ws_session_buf`):
  close_on_exit = false lets callers holding defer tcp_close avoid double-close.
- [realtime/ws_pmd_internal.goose:300](../../realtime/ws_pmd_internal.goose#L300):
  Drain unread bytes and half-close, skipping tr.close() when caller owns fd.

## ws-status-version

- [realtime/ws_live.goose:124](../../realtime/ws_live.goose#L124) (`parse_http1_status_code`):
  Defaults to HTTP/1.1 only so malformed or HTTP/1.0 status lines cannot
  complete a WebSocket upgrade (RFC 6455 §4.1, RFC 9112 §2.3); SSE callers opt
  in via `allow_http10 = true` while malformed status lines remain rejected.
  Parses the 3-digit HTTP/1.x status code from a raw response header block.

## ws-subproto-exact

- [client/session/realtime_internal.goose:269](../../client/session/realtime_internal.goose#L269) (`validate_ws_101_response`):
  Rejects comma-joined or case-mismatched Sec-WebSocket-Protocol tokens via
  exact has_subprotocol_token; removing violates RFC 6455 Section 4.2.2.

## ws-unlimited-cap-state

- [realtime/ws_pmd_internal.goose:898](../../realtime/ws_pmd_internal.goose#L898) (`drain_ws_session_frames`):
  Handles max_payload_length==0 sentinel, suppresses pings after CloseSent, and
  resets reused WsMessage.

## ws-upgrade-pipeline

- [server/server_h1_internal.goose:827](../../server/server_h1_internal.goose#L827):
  Preserves trailing pipelined WebSocket frames on successful Upgrade.

## wt-close-be-u32

- [realtime/webtransport.goose:560](../../realtime/webtransport.goose#L560) (`decode_webtransport_close_session`):
  Uses core::read_be_u32 after payload.len >= 4 check instead of mixed-width
  manual shifts.

## x25519-zero-secret

- [core/crypto/x25519.goose:20](../../core/crypto/x25519.goose#L20) (`x25519_scalarmult`):
  Masks non-canonical MSB and rejects all-zero shared secrets from low-order
  points (RFC 7748 Sections 5 and 6.1).

## x509-anchor-selfsig

- [tls/x509_chain_internal.goose:416](../../tls/x509_chain_internal.goose#L416) (`x509_validate_direct_anchor_node`):
  Verifies self-issued trust anchor signatures, resets ParsedCert on reuse, and
  rejects duplicate AKID/SKID extensions.

## x509-bc-der-strict

- [tls/pki_x509_ext_internal.goose:188](../../tls/pki_x509_ext_internal.goose#L188) (`x509_parse_basic_constraints_ext`):
  Rejects truncated basicConstraints SEQUENCE and non-BOOLEAN cA by flagging
  has_unsupported_critical (RFC 5280 Section 4.2.1.9).

## x509-nc-case-fold

- [tls/x509_san.goose:247](../../tls/x509_san.goose#L247) (`match_dns_name_constraint`):
  ASCII-folds DNS and rfc822 domain comparisons against both permitted and
  excluded subtrees (RFC 5280 Section 4.2.1.10).

## x509-nc-chain-persist

- [tls/x509_chain_internal.goose:297](../../tls/x509_chain_internal.goose#L297) (`x509_enforce_chain_name_constraints`):
  Enforces every CA's NameConstraints across all non-self-issued certs below
  index k (RFC 5280 Section 4.2.1.10).

## x509-no-cn-fallback

- [tls/pki_nc_san_internal.goose:736](../../tls/pki_nc_san_internal.goose#L736) (`check_cert_sans_against_nc`):
  Never matches Subject CN as a TLS DNS host and checks Subject DN/email plus
  all SANs against NameConstraints (RFC 5280 Section 4.2.1.10).

## x509-no-explicit-ec

- [tls/pki_sig_internal.goose:147](../../tls/pki_sig_internal.goose#L147) (`validate_x509_spki_alg_params`):
  Requires named-curve OID parameter for id-ecPublicKey, rejecting explicit
  ECParameters SEQUENCE (CurveBall).

## zerocopy-notif-lifetime

- [net/io_host_loop_internal.goose:892](../../net/io_host_loop_internal.goose#L892) (`dispatch_uring_send_cqe`):
  Sets tx_notif_pending on URING_CQE_F_MORE until the matching URING_CQE_F_NOTIF
  arrives. Partial-TX re-arm and Writable signaling both wait for !tx_inflight
  && !tx_notif_pending so slab bytes stay intact while pinned by the kernel.
- [server/reactor_accel_internal.goose:813](../../server/reactor_accel_internal.goose#L813) (`reactor_dispatch_uring_send_cqe`):
  Worker-local SEND handler keeps the TX slab, pending flushes, and
  close_after_tx teardown pinned until both slot_tx_inflight and
  slot_tx_notif_pending clear after URING_CQE_F_NOTIF, preventing buffer reuse
  while zero-copy send pages are still referenced by the kernel.

## zerocopy-slab-overwrite

- [net/io_host_internal.goose:801](../../net/io_host_internal.goose#L801) (`send_accel_slab_tx`):
  Returns WouldBlock while tx_inflight, tx_notif_pending, or tx_pending_len > 0
  is set so new writes never overwrite the 4 KiB slot TX slab while kernel send
  or zero-copy notification is pending.

## zeroization

- [core/crypto/blake3.goose:347](../../core/crypto/blake3.goose#L347):
  Erase popped subtree chaining values immediately so keyed or derived
  intermediate states do not persist inside `h.cv_stack` across later chunk
  rollovers.

## zlib-header

- [core/compress/stream.goose:443](../../core/compress/stream.goose#L443):
  Validates RFC 1950 CMF/FLG mod-31 check, CM=8, and CINFO<=7 before shifting
  `256 << cinfo`; skipping this allows invalid `max_window_dist` values over 32
  KiB.

## zone-id-bracket-guard

- [core/url/ip.goose:121](../../core/url/ip.goose#L121) (`strip_ipv6_zone_id`):
  Searches for '%' only when host_str starts with '[' and requires a closing ']'
  so non-bracketed hostnames containing %25 are not truncated (RFC 6874 Section
  4).

## zstd-empty-input

- [core/compress/zstd.goose:2950](../../core/compress/zstd.goose#L2950) (`zstd_decompress_frames_core`):
  Rejects 0-byte input with InputBufferTruncated instead of treating empty data
  as zero valid frames.

## zstd-huf-kraft

- [core/compress/zstd.goose:937](../../core/compress/zstd.goose#L937) (`huf_read_table`):
  Requires weight_total > 0, table_log <= 11, and power-of-two remainder rest so
  malformed Huffman weight tables fail before building HufTable.

## zstd-huf-weight-cap

- [core/compress/zstd.goose:853](../../core/compress/zstd.goose#L853) (`decode_fse_huf_weights`):
  Stops FSE weight decoding at 255 symbols before setting tail_state so room
  remains for the implicit last weight without overflowing weights[256].

## zstd-rle-shift

- [core/compress/zstd.goose:71](../../core/compress/zstd.goose#L71) (`zstd_extract_bits`):
  Shifts a zero-extended u64 by (32 - nb) & 63 so nb == 0 (RLE_Mode table_log ==
  0) yields 0 instead of triggering a shift-by-64 UB.

## zstream-dict-seed

- [core/compress/stream.goose:288](../../core/compress/stream.goose#L288) (`zstream_write_deflate`):
  Seeds the 32 KiB sliding window from s.dict once when window_len == 0
  (excluding Gzip) so preset dictionaries survive across sync-flush blocks.
- [core/compress/stream.goose:609](../../core/compress/stream.goose#L609) (`zstream_decompress_deflate_step`):
  Seeds d.window from d.dict when d.allow_dict is true and window_len == 0 so
  Raw and FDICT Zlib streams resolve dictionary back-references.

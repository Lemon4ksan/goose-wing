# Architecture

`goose-wing` is a networking and HTTP engine written in Goose with platform C
shims. It consists of top-level namespaces `core` (`core.goose`), `rfc`
(`rfc/`), and `wing` (`wing.goose`), plus a standalone `cli` package (`cli/`).

## Memory and execution model

Goose has no heap allocator or garbage collector; memory lives on the call
stack, static data, and compile-time data stacks. Most wire parsers operate on
borrowed byte slices (`const u8[:]`) and fixed-capacity inline buffers
(`u8[..N]`, `HeaderMap`) and return typed structs paired with an error enum or
boolean status.

Several subsystems do use resizable data-stack arrays (`[>..]`, 994 non-comment
occurrences across production `.goose` files, concentrated in `server/` with
188, `client/` with 126, `http/` with 107, `core/` with 101, and `grpc/` with
95) and module-level `g_*` global pools or tables (181 `var`/`let g_*`
declarations across production `.goose` files, concentrated in `tls/` with 34,
`http3/` with 25, `server/` with 23, `http2/` with 21, `client/` with 20, `net/`
with 19, `quic/` with 18, and `proxy/` with 9).

Raw network bytes are validated once at the ingress boundary: the L4 socket
driver, the TLS 1.3 record framer, or the HTTP frame decoder. Internal state
machines operate on validated structs without repeating bounds checks.

Core decoders enforce strict RFC conformance and do not include compatibility
workarounds for non-compliant servers or middleboxes. Protocol framing uses
slice-driven (`const u8[:]`) codecs in `wire/` across `client/`, `server/`,
`proxy/`, and `grpc/`. On the L7 path, `WirePipeline` stage masks and bindings
(`wire/pipeline.goose`) are wired into `client/client.goose`,
`client/session/stages.goose`, and `server/pipeline.goose`, so callers can
preprocess raw buffers or configure L7 stages at the application boundary
without forking `goose-wing`. `wire/service.goose` (`LayeredService`) and
`wire/compose.goose` (`LayerStack`, `WireEngine`) are exported by `wing.goose`;
`auth/layers.goose` (`BearerAuthLayer`), `http/layers.goose`
(`DefaultHeaderLayer`, HSTS), and `security/layers.goose` (`SsrfRequestLayer`)
implement layer hooks against them, and `wire/h1_stream_transport.goose` adapts
stream transports for `WireEngine`. `h1/` / `wing_h1.goose` lives outside
`wing.goose`.

## Module layout

`core.goose` exports foundational utilities used across all protocol layers:

- `core/bytes/`: byte slice searching, ASCII case folding, integer formatting,
  and base encodings.
- `core/math/` and `core/time/`: wrapping arithmetic, monotonic clocks, and RFC
  9110 HTTP date parsers.
- `core/compress/`: streaming codecs for Zstandard, Brotli (RFC 7932 and RFC
  9842 dictionary compression), Gzip, Deflate, and Zlib.
- `core/crypto/`: SHA-2, HMAC, HKDF, ChaCha20-Poly1305, XChaCha20-Poly1305,
  X25519, Ed25519, ECDSA P-256 (`core/crypto/ecdsa.goose`), and RSA
  (`core/crypto/rsa.goose`) primitives.
- `core/url/`: RFC 3986 URI parser and percent-encoding normalizer.
- `core/io/` and `core/ufcs.goose`: binary cursors, ring and pipe buffers,
  cork buffers, page rings, SPSC rings, index pools, and fixed-buffer extension
  methods (`try_push`, `try_append`).

`wing.goose` assembles the transport and application protocols:

- `shim/`: C11 platform shims (`shim/rio.c` for Windows Registered I/O,
  exporting `wing_rio_dequeue_slice` and `wing_rio_dequeue_or_wait`,
  `shim/uring.c` for Linux `io_uring`, `shim/kqueue.c` for macOS/BSD,
  `shim/af_xdp.c`, `shim/dpdk.c`, `shim/smartnic.c`, `shim/page_mem.c`,
  `shim/page_ring.c`, `shim/spsc.c`, `shim/tcp.c`, `shim/tls_backend.c`, and
  SIMD/crypto helpers in `shim/simd.c`). `wing.build` lists all 14 C shims on
  every OS because the 6 OS-specific shims (`rio.c`, `uring.c`, `kqueue.c`,
  `af_xdp.c`, `dpdk.c`, `smartnic.c`) compile `#else` stubs for unconditional
  `extern fn` bindings in `net/driver/*.goose`.
- `rfc/`: Standardized IETF RFC wire constants namespace (`rfc/http.goose`,
  `rfc/h2.goose`, `rfc/h3_quic.goose`, `rfc/tls.goose`, `rfc/ws.goose`,
  `rfc/grpc.goose`).
- `net/`: L4 transport driver, non-blocking event poller, nanosecond tick timer
  wheel, Happy Eyeballs v2 (RFC 8305), SOCKS5/SOCKS5h and HTTP CONNECT proxies,
  HAProxy PROXY protocol v1/v2, DNS cache, and MASQUE tunnels.
- `tls/`: TLS 1.3 record layer and handshake state machine (RFC 8446), X.509
  ASN.1 DER parser, HPKE (RFC 9180), Encrypted Client Hello (ECH), Zstd
  certificate compression (RFC 8879), and hybrid ML-KEM-768 key exchange.
- `quic/`: RFC 9000 packet codec, ACK frame tracker, and BBR v1/v2 congestion
  control.
- `http/`: HTTP/1.1 SWAR header tokenizer (`HeaderMap` with
  `entries: HeaderEntry[..128]`, `raw_buf: u8[..8192]`, `inline_slots: u8[64]`,
  a 256-bit SipHash-1-3 Bloom filter `u64[4]`, and `OverflowArena` spilling up
  to 512 entries and 65,535 bytes), chunked transfer coding FSM, multipart
  parser, RFC 9111 HTTP cache (`http/cache/`), Alt-Svc, HSTS, Early Hints, HTTP
  Message Signatures (RFC 9421), and resumable uploads.
- `http2/`: RFC 9113 9-byte frame codec, RFC 7541 HPACK encoder and 256-state
  Huffman decoder, stream flow control, and priority scheduler.
- `http3/`: RFC 9114 frame codec, RFC 9204 QPACK encoder/decoder, and H3
  connection state machine.
- `cookie/`: RFC 6265bis storage engine, Mozilla Public Suffix List matcher,
  CHIPS partitioned cookies, and 6-round eviction policy.
- `security/` and `auth/`: `CryptoJar` authenticated cookie encryption, W3C
  Fetch Metadata CSRF guard, CORS policy evaluator, GCRA rate limiter, Privacy
  Pass (RFC 9576-9578), Digest auth, PKCE, DPoP (RFC 9449), JWT, and JWKS.
- `fingerprint/`: JA4 TLS client fingerprinting, p0f TCP signature analysis, and
  Akamai HTTP/2 fingerprint generation.
- `wire/`: Two-tier framing and pipeline helpers. Tier 1 wire framing codecs
  (`wire/h1.goose`, `wire/h1_exchange.goose`, `wire/hpack.goose`,
  `wire/h2.goose`, `wire/h3.goose`) decode directly into `HeaderMap` and are
  imported by `client/`, `server/`, `proxy/`, and `grpc/`. Tier 2 provides
  `WirePipeline` stage bitmasks and bindings (`wire/pipeline.goose`), used by
  `client/client.goose`, `client/session/stages.goose`, and
  `server/pipeline.goose`; `wire/service.goose` (`LayeredService`) and
  `wire/compose.goose` (`LayerStack`, `WireEngine`) are exported by
  `wing.goose` and paired with `auth/layers.goose`, `http/layers.goose`,
  `security/layers.goose`, and `wire/h1_stream_transport.goose`.
- `client/`: connection pool, redirect policy, 3-tier SSRF guard, replay
  protection, composable L7 client stages (`client/session/stages.goose`),
  request/response interceptors, and retry backoff.
- `server/`: compressed radix trie router (`ZeroAllocParams`), self-relative
  packed route snapshot (`server/packed_router.goose`, exported by
  `wing.goose`, compiling `RadixTree` into `PackedRoute..[>..]`), Tako v2
  connection pool, composable L7 server pipeline (`server/pipeline.goose`), and
  HTTP/2 server frame multiplexer. Opt-in `SO_REUSEPORT` multi-worker serving
  lives in `server/workers.goose` (`serve_workers`) and stays outside
  `wing.goose` because Goose's TinyCC JIT (`goose run`) rejects programs
  containing `thread_fn` / `thread_spawn`; compile executables importing
  `server.workers` with `goose build`.
- `realtime/` and `grpc/`: RFC 6455 WebSocket codec with 64-bit XOR masking,
  OASIS MQTT-style `TopicTree` pub/sub router, Server-Sent Events (SSE),
  WebTransport over H3, and gRPC / gRPC-Web length-prefixed framing.
- `cli/`: Standalone `wing` curl/serve command-line interface.

## Request and response data flow

On the client path, `client/session/exec.goose` orchestrates the L7 stage
pipeline (`client/session/stages.goose`) controlled by `Client.wire_pipeline`
(`wire::WirePipeline`). Ingress stages validate the target URL through
`client/session/ssrf.goose`, apply Alt-Svc and HSTS upgrades, load matching
cookie indices (`u16[..180]`), check `http/cache/engine.goose`, negotiate
compression dictionaries, and acquire a socket from `net/pool.goose`. Outbound
headers in `Request.headers: HeaderMap` are framed via `wire/` codecs
(`wire::encode_h1_request`, `wire::encode_h2_headers_frame_from_map`,
`wire::encode_h3_headers_from_map`) and flushed over `Transport`
(`net/transport.goose`).

On the server path, `net/poller.goose` dispatches readiness events from
`io_uring`, `kqueue`, or Windows RIO to `server/server.goose` and
`server/reactor.goose`. Incoming bytes pass through the HTTP/1.1 lexical scanner
(`http/headers/lexical.goose`), the HTTP/2 multiplexer
(`server/h2_mux_types_internal.goose`, `server/h2_mux_frames_internal.goose`,
`server/h2_mux_streams_internal.goose`), or the HTTP/3 connection coordinator
(`http3/connection.goose`), populating `Request.headers: HeaderMap`.
`server/pipeline.goose` executes the bitmask-configured L7 ingress and egress
stage bricks (`stage_server_*`) around `server/router.goose` and writes the
framed response back via `wire/`.

## Internal mechanism names

Non-RFC mechanisms use internal names while RFC terms stay standard:

- `spar`: zero-global, zero-crypto, zero-`[>..]` Sans-IO HTTP/1.1, HTTP/2,
  HPACK, and proxy slice (`spar/`, entrypoint `wing_spar.goose`).
- `quill`: zero-copy 12-byte offset header record table (`spar/quill.goose`).
- `tunnel`: seeded deterministic simulated wire transport for `spar` tests
  (`spar/tunnel.goose`).
- `logbook`: source-tag extractor and generated index under `docs/logbook/`.
- `molt`: quarantine and generation-drain slot lifecycle
  (`core/io/molt.goose`, re-exported by `spar/molt.goose`).
- `nest`: O(1) intrusive generational typed pool (`core/io/nest.goose`,
  re-exported by `spar/nest.goose`), adopted in `http2/hpack.goose`,
  `http2/server_session.goose`, `http3/server_session.goose`,
  `http3/stream_internal.goose`, `proxy/h2_upstream.goose`, and
  `quic/{endpoint,endpoint_core_internal,server_endpoint}.goose`.
- `airbrake`: per-connection Slowloris and GCRA flood limiter
  (`core/time/{gcra,airbrake}.goose`, used by `spar/{airbrake,h1,h2}.goose`).

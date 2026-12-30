# `client`

Package `client` (`namespace client;`) provides the HTTP/1.1, HTTP/2, and HTTP/3
client session facade, TLS and proxy controls, SSRF and DNS-rebinding defenses,
interceptors, redirect handling, 0-RTT replay checks (RFC 8470), chunked
streaming I/O, typed endpoint contracts, and HAR 1.2 telemetry export.

Internal hop, framing, and stage helpers live in `namespace client_internal;`.

## Quick start

```goose
import wing;

var c = client::new_client("https://api.example.com");
defer c.close();

let resp, err = c.get("/v1/health");
if http::ok(err) && resp.status_code == 200 {
    print("body:", resp.body[..]);
}
```

## Task recipes

### GET and POST JSON

Use `get`, `post`, `put`, `delete`, or `query` on a `Client` (`Session`).
Trailing blocks receive `req: http::Request&` for headers, query parameters, and
request bodies.

```goose
var c = client::new_client("https://api.example.com");
defer c.close();

let resp, err = c.post("/v1/items") { req =>
    req.set_header("Content-Type", "application/json");
    req.set_header("Accept", "application/json");
    req.body.append("{\"name\":\"widget\"}");
};
```

### Timeouts, retries, proxies, and IP family

Configure split timeouts (`connect_timeout_ms`, `tls_handshake_timeout_ms`,
`read_timeout_ms`, `pool_idle_timeout_ms`), automatic retries, proxy bypasses,
static host overrides, and response body limits through `Config` or setter
methods. For unbounded streaming bodies (such as 24/7 audio or event streams
read incrementally via `open_response_stream`), set
`unlimited_response_stream: true` so streaming bypasses the buffered body cap
while keeping buffered `do()` / `get()` calls bounded.

```goose
var c = client::new_client(client::Config {
    base_url:                 "https://api.example.com",
    timeout_ms:               15000,
    connect_timeout_ms:       3000,
    tls_handshake_timeout_ms: 4000,
    read_timeout_ms:          8000,
    pool_idle_timeout_ms:     60000,
    max_retries:              2,
    ip_family:                net::IpFamily.Ipv4Only,
    use_env_proxy:            true,
    max_response_body_bytes:  4194304,
    ..
});
defer c.close();

let _ = c.set_proxy("http://127.0.0.1:8080");
let _ = c.add_no_proxy(".internal.local");
let _ = c.add_resolve_override("api.example.com", 443, "203.0.113.10");
```

### TLS, mTLS, CA bundles, and SSRF defense

By default, `Client` uses the native TLS 1.3 stack (`PureGoose`) and blocks
loopback, link-local, private, and cloud-metadata IP ranges after DNS resolution
before dialing. Load a custom CA bundle, client mTLS credentials, or CRL file,
or switch to an OS TLS backend as needed.

```goose
var c = client::new_client("https://mtls.example.com");
defer c.close();

let _, ok_ca = c.load_trust_anchors_pem_file("certs/ca.pem");
let _ = c.set_tls_client_cert("certs/client.pem", "certs/client.key");
let _ = c.set_tls_crl_file("certs/revoked.crl.pem");
c.set_tls_require_ocsp_stapling(true);
let _ = c.allow_port(443);
let _ = c.deny_port(25);
```

### Streaming downloads and chunked uploads

Stream large request bodies with `post_chunked` (RFC 9112 Section 7.1) and track
download progress incrementally with `download_stream`.

```goose
var c = client::new_client("https://files.example.com");
defer c.close();

let up_resp, up_err = c.post_chunked("/upload") { writer =>
    writer.write_chunk("first part ");
    writer.write_chunk("second part");
    let _ = writer.add_trailer("X-Checksum", "sha256:...");
};

var body: u8[>..] = [];
let dl_resp, dl_err = c.download_stream("/archive.bin", 16384, body) { prog =>
    print("bytes:", prog.bytes_processed, "done:", prog.is_finished);
};
```

### WebSocket, SSE, and MASQUE tunnels

Upgrade directly from a `Client` to RFC 6455 WebSocket sessions, W3C Server-Sent
Events streams, or RFC 9298 / RFC 9484 MASQUE tunnels.

```goose
var c = client::new_client("https://realtime.example.com");
defer c.close();

let ws_sess, ws_resp, ws_err = c.ws("/socket") { req =>
    req.set_header("Sec-WebSocket-Protocol", "chat");
};
let sse_sub, sse_resp, sse_err = c.sse("/events");
let udp_tun, udp_resp, udp_err = c.connect_udp(
    "https://proxy.example.com/.well-known/masque/udp/{target_host}/{target_port}/",
    "198.51.100.4",
    443,
);
```

## Public API

### Client lifecycle and core configuration (`client/client.goose`)

Create, configure, and close `Client` (`Session`) instances owning a connection
pool, RFC 9111 cache, cookie jar, HSTS store, `Alt-Svc` table, and compression
dictionary cache.

```goose
struct Config { ... }
type SessionConfig = Config;
struct Client { ... }
type Session = Client;

fn new_client() -> Client
fn new_client(cfg: Config) -> Client
fn new_client(base_url: const u8[:]) -> Client
fn new_session() -> Client
fn new_session(cfg: Config) -> Client
fn new_session(base_url: const u8[:]) -> Client
fn close(session: Session&)

fn set_base_url(session: Session&, url: const u8[:])
fn set_profile(session: Session&, profile: fingerprint::Profile)
fn set_user_agent(session: Session&, ua: const u8[:])
fn set_timeout_ms(session: Session&, ms: i64)
fn set_redirect_mode(session: Session&, mode: RedirectMode)
fn set_auto_decompress(session: Session&, enabled: bool)
fn set_max_response_body_bytes(session: Session&, max_bytes: i64)
fn default_header(session: Session&, name: const u8[:], value: const u8[:])
fn set_cookie(session: Session&, name: const u8[:], value: const u8[:])
fn cookie(session: const Session&, name: const u8[:]) -> const u8[:]
```

### TLS, proxies, DNS, and security controls (`client/client.goose`)

Configure TLS backends, trust anchors, mTLS credentials, ALPN, revocation
checks, proxies, static IP overrides, HSTS, and SSRF port rules on a session.

```goose
fn load_trust_anchors_pem_file(sess: Session&, path: const u8[:]) -> i64, bool
fn configure_session_tls_ca_pem(sess: Session&, pem_bundle: const u8[:], allow_loopback: bool = false) -> i64, bool
fn set_tls_backend(session: Session&, kind: tls::TlsBackendKind)
fn set_tls_min_version(session: Session&, ver: tls::TlsMinVersion)
fn set_tls_ca_file(session: Session&, path: const u8[:]) -> bool
fn set_tls_use_system_roots(session: Session&, enabled: bool)
fn set_tls_client_cert(session: Session&, cert_file: const u8[:], key_file: const u8[:]) -> bool
fn set_tls_alpn(session: Session&, alpn_csv: const u8[:]) -> bool
fn set_tls_enable_pq_hybrid(session: Session&, enabled: bool)
fn set_tls_enable_session_tickets(session: Session&, enabled: bool)
fn set_tls_require_ocsp_stapling(session: Session&, required: bool)
fn set_tls_crl_file(session: Session&, path: const u8[:]) -> bool
fn set_tls_keylog_file(session: Session&, path: const u8[:]) -> bool

fn set_proxy(session: Session&, proxy_url: const u8[:]) -> bool
fn add_no_proxy(session: Session&, pattern: const u8[:]) -> bool
fn is_no_proxy_host(session: const Session&, host: const u8[:]) -> bool
fn set_ip_family(session: Session&, family: net::IpFamily)
fn add_resolve_override(session: Session&, host: const u8[:], port: u16, ip: const u8[:]) -> bool

fn allow_port(session: Session&, port_num: i32) -> bool
fn deny_port(session: Session&, port_num: i32) -> bool
fn enable_hsts(session: Session&, enabled: bool = true)
fn is_hsts(session: const Session&, hostname: const u8[:]) -> bool
```

### Protocols, authentication, and offline mocks (`client/client.goose`)

Toggle DoH/ECH/Alt-Svc/HTTP3 racing and compression dictionaries, configure
Digest/Basic/DPoP/RFC 9421 credentials, and register mock routes for tests.

```goose
fn enable_doh(session: Session&, endpoint: const u8[:] = "https://cloudflare-dns.com/dns-query", use_post: bool = true)
fn enable_ech(session: Session&, auto_discover: bool = true)
fn resolve_ech_config(session: Session&, domain: const u8[:], now_sec: i64) -> u8[..512], bool
fn enable_altsvc(session: Session&, enabled: bool = true)
fn enable_protocol_racing(session: Session&, enabled: bool = true, quic_delay_ms: i64 = 200)
fn enable_compression_dict(session: Session&, enabled: bool = true)

fn set_credentials(session: Session&, username: const u8[:], password: const u8[:]) -> bool
fn set_dpop_credentials(session: Session&, private_key: const u8[32]&, token: const u8[:] = "") -> bool
fn set_http_signature_keys(session: Session&, key_id: const u8[:], private_key: const u8[:], public_key: const u8[:] = "") -> bool

fn mock_route(session: Session&, method: const u8[:], pattern_url: const u8[:], status_code: i32, body_str: const u8[:]) -> MockExchange&
fn add_mock_header(session: Session&, name: const u8[:], value: const u8[:])
fn add_mock_set_cookie(session: Session&, set_cookie_raw: const u8[:])
fn add_mock_resolved_ip(session: Session&, ip_str: const u8[:])
fn set_mock_quic_blocked(session: Session&, blocked: bool = true)
fn add_mock_websocket(session: Session&, url_pattern: const u8[:], subprotocol: const u8[:] = "")
fn add_mock_sse(session: Session&, url_pattern: const u8[:], sample_events: const u8[:] = "")
```

### Interceptors, redirects, backoff, and rate limiting

Configure two-tier interceptors, RFC 9110 redirect policy, exponential backoff,
and token-bucket rate limiting (`client/interceptor.goose`,
`client/redirect.goose`, `client/policy.goose`).

```goose
enum InterceptorScope { Application, Network }
enum LogLevel { None, Basic, Headers, Body }
enum RedirectMode { Follow, Manual, Error }
enum ReferrerPolicy { ... }
enum RedirectError { ... }
struct Backoff { base_ns: i64, max_ns: i64, factor: f64 }
struct RateLimiter { rate_per_sec: f64, burst_capacity: f64, tokens: f64, last_update_mono_ns: i64 }

fn add_header(pipeline: InterceptorPipeline&, scope: InterceptorScope, name: const u8[:], val: const u8[:]) -> bool
fn add_logging(pipeline: InterceptorPipeline&, scope: InterceptorScope, level: LogLevel) -> bool
fn add_bearer_auth(pipeline: InterceptorPipeline&, token: const u8[:]) -> bool
fn add_request_id(pipeline: InterceptorPipeline&, prefix: const u8[:] = "req-") -> bool
fn add_traceparent(pipeline: InterceptorPipeline&, sample_flag: const u8[:] = "01") -> bool
fn add_retry(pipeline: InterceptorPipeline&, max_retries: i32, retry_on_5xx: bool = true) -> bool
fn add_metrics(pipeline: InterceptorPipeline&) -> bool
fn new_backoff(base_ns: i64, max_ns: i64, factor: f64 = 2.0) -> Backoff
fn delay(backoff: const Backoff&, attempt: i64) -> i64
fn new_rate_limiter(rate_per_sec: f64, burst: i64) -> RateLimiter
fn allow(limiter: RateLimiter&, now_mono: i64) -> bool
```

### 0-RTT early data, streaming body I/O, contracts, and HAR telemetry

Check RFC 8470 0-RTT safety (`client/replay_guard.goose`), stream live HTTP/1.1
and HTTP/2 response bodies incrementally with `AbortSignal` cancellation
(`client/stream.goose`, `client/response_stream.goose`), call typed JSON
contracts (`client/contract.goose`, using `http/contract.goose` spec types), and
serialize HAR 1.2 entries (`client/telemetry.goose`).

```goose
enum EarlyDataDecision { Allow, RejectMutating, RetryOn1Rtt }
struct AbortSignal { aborted: bool, reason: u8[..128] }
enum ResponseStreamReadStatus { Data, Eof, Aborted, Error }
struct ResponseStream { ... }
struct ChunkWriter { ... }
struct StreamProgress { bytes_processed: u64, total_bytes: i64, percent: f64, is_finished: bool }
struct StreamReader { ... }
struct HarEntry { ... }

fn evaluate_early_data_request(method: const u8[:], allow_mutating_override: bool = false) -> EarlyDataDecision
fn evaluate_early_data_response(status_code: u16, was_sent_early: bool) -> EarlyDataDecision
fn trigger_abort(signal: AbortSignal&, reason: const u8[:] = "aborted")
fn reset_abort(signal: AbortSignal&)
fn open_response_stream(session: Session&, req: const http::Request&, signal: const AbortSignal&, out_stream: ResponseStream&) -> http::Error
fn read_response_stream_chunk(session: Session&, stream: ResponseStream&, dst: u8[:], signal: const AbortSignal&) -> i64, ResponseStreamReadStatus
fn close_response_stream(session: Session&, stream: ResponseStream&)
fn write_chunk(writer: ChunkWriter&, data: const u8[:])
fn add_trailer(writer: ChunkWriter&, name: const u8[:], val: const u8[:]) -> bool
fn finish_chunk_writer(writer: ChunkWriter&)
fn new_stream_reader(resp: const http::Response&) -> StreamReader
fn read_chunk<B>(reader: StreamReader&, max_bytes: i64, out: B&) -> StreamReadStatus, bool
fn read_all<B>(reader: StreamReader&, out: B&) -> u64
fn stream_progress(reader: const StreamReader&) -> StreamProgress
fn call_endpoint<Params, Query, ReqBody, ResBody>(c: Client&, spec: const http::EndpointSpec<Params, Query, ReqBody, ResBody>&, base_url: const u8[:], params: const Params&, query_dto: const Query&, body_dto: const ReqBody&) -> ResBody, http::Response, http::Error
fn serialize_har_entry_json<B>(entry: const HarEntry&, out: B&)
```

See [client/session/README.md](session/README.md) for HTTP verbs, programmable
pipeline stages, SSRF URL validation, and offline mock exchanges.

### Internal cross-file contracts

Cross-file helpers shared inside `client/` (public `wing_client` helpers not
listed under `client/README.md` above plus `wing_client_internal` routines
invoked by sibling files):

| Symbol | File | Namespace | Role |
| :--- | :--- | :--- | :--- |
| `alloc_client_session_tag` | `client/client.goose` | `wing_client` | Allocates a unique nonzero client session tag |
| `decode_json_or_problem` | `client/client.goose` | `wing_client` | Decodes JSON body or RFC 9457 problem response |
| `effective_clock_us` | `client/client.goose` | `wing_client` | Returns override clock or current wall clock in us |
| `add_scoped_bearer_auth` | `client/interceptor.goose` | `wing_client` | Adds Bearer auth scoped to session base origin |
| `apply_app_interceptors_request` | `client/interceptor.goose` | `wing_client` | Runs application-tier request interceptors |
| `apply_network_interceptors_request` | `client/interceptor.goose` | `wing_client` | Runs network-tier request interceptors per hop |
| `find_retry_policy` | `client/interceptor.goose` | `wing_client` | Returns configured application retry policy |
| `apply_app_interceptors_response` | `client/internal.goose` | `wing_client_internal` | Runs application-tier response interceptors |
| `apply_network_interceptors_response` | `client/internal.goose` | `wing_client_internal` | Runs network-tier response interceptors |
| `classify_redirect_origin_relation` | `client/internal.goose` | `wing_client_internal` | Classifies redirect origin change relationship |
| `compute_new_referrer` | `client/internal.goose` | `wing_client_internal` | Computes outbound `Referer` under referrer policy |
| `compute_redirect_site_for_cookies` | `client/internal.goose` | `wing_client_internal` | Computes cookie site context after redirect |
| `format_us_as_ms` | `client/internal.goose` | `wing_client_internal` | Formats microseconds as milliseconds with 2 decimals |
| `generate_traceparent` | `client/internal.goose` | `wing_client_internal` | Builds W3C `traceparent` header value |
| `inherit_target_fragment` | `client/internal.goose` | `wing_client_internal` | Copies source URL fragment onto redirect target |
| `log_interceptor_request` | `client/internal.goose` | `wing_client_internal` | Appends redacted app-tier request log entry |
| `log_network_interceptor_request` | `client/internal.goose` | `wing_client_internal` | Appends redacted network-tier request log entry |
| `mutate_redirect_method` | `client/internal.goose` | `wing_client_internal` | Rewrites HTTP method and body flag for redirect |
| `redirect_error_to_string` | `client/internal.goose` | `wing_client_internal` | Maps `RedirectError` variant to message slice |
| `remove_payload_and_conditional_headers` | `client/internal.goose` | `wing_client_internal` | Drops payload and conditional headers on GET redirect |
| `remove_sec_headers_on_downgrade` | `client/internal.goose` | `wing_client_internal` | Drops `Sec-*` headers on cross-origin or downgrade |
| `sanitize_origin_header_on_redirect` | `client/internal.goose` | `wing_client_internal` | Strips or clears `Origin` across redirect hop |
| `upsert_interceptor_header` | `client/internal.goose` | `wing_client_internal` | Replaces or inserts an interceptor header entry |
| `validate_redirect_target` | `client/internal.goose` | `wing_client_internal` | Validates redirect URL syntax and scheme policy |
| `apply_custom_redirect_strip` | `client/redirect.goose` | `wing_client` | Strips caller-configured headers across redirect |
| `compute_redirect_info` | `client/redirect.goose` | `wing_client` | Computes method, origin, and referrer for redirect |
| `record_redirect_hop_cache_headers` | `client/redirect.goose` | `wing_client` | Tracks uncacheable headers across redirect hops |
| `sanitize_headers_on_redirect` | `client/redirect.goose` | `wing_client` | Strips sensitive and stale headers on redirect |
| `apply_session_tcp_opts` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Applies session TCP socket options to fd |
| `build_session_tcp_opts` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Builds TCP dial options from session config |
| `calc_effective_timeout_ms` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Picks effective timeout in ms from request/session |
| `calc_phase_timeout_ms` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Clamps phase timeout against overall deadline |
| `dial_live_tcp_or_proxy` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Dials direct TCP or configured proxy transport |
| `establish_pooled_connection` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Dials, upgrades TLS, and registers pooled socket |
| `execute_dot_live_query` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Runs RFC 7858 DNS-over-TLS query on live socket |
| `is_ssrf_blocked_ip` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Checks whether resolved IP is blocked by SSRF policy |
| `is_ssrf_blocked_port` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Checks whether target port is blocked by SSRF policy |
| `lookup_dns_https_h3_endpoint` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Reads cached HTTPS SVCB HTTP/3 endpoint hint |
| `match_no_proxy_pattern` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Matches host against one `NO_PROXY` pattern |
| `matches_env_no_proxy` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Checks host against environment `NO_PROXY` entries |
| `normalize_no_proxy_host` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Strips port and trailing dot for `NO_PROXY` match |
| `race_ssrf_candidates_happy_eyeballs` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Races SSRF-checked candidates via Happy Eyeballs |
| `register_dialed_socket_to_pool` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Inserts dialed socket into session connection pool |
| `resolve_and_validate_live_host` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Resolves host candidates and enforces SSRF checks |
| `resolve_doh_bootstrap_candidates` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Resolves DoH bootstrap host candidates safely |
| `resolve_effective_hop_proxy` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Selects proxy URL for hop honoring `NO_PROXY` |
| `resolve_live_host_candidates_no_ech` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Resolves live candidates without ECH lookup |
| `resolve_live_host_ech_only` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Resolves cached or discovered ECHConfigList without DNS |
| `validate_resolved_ips_against_ssrf` | `client/session/dns_dial_internal.goose` | `wing_client_internal` | Rejects resolved IP sets violating SSRF policy |
| `execute_request` | `client/session/exec.goose` | `wing_client` | Executes request through interceptors and retries |
| `execute_request_with_arena` | `client/session/exec.goose` | `wing_client` | Executes request with spill headers in caller arena |
| `calc_h2_wu_threshold` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Computes HTTP/2 `WINDOW_UPDATE` batch threshold |
| `dispatch_pooled_h1_hop` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Sends and parses one pooled HTTP/1.1 wire hop |
| `dispatch_pooled_h2_hop` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Sends and parses one pooled HTTP/2 wire hop |
| `encode_h2_headers_block` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Encodes HTTP/2 pseudo and regular headers with HPACK |
| `ensure_h2_mux_slot` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Initializes HTTP/2 mux sidecar state for pool slot |
| `execute_h2_batch` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Drives batched concurrent HTTP/2 client requests |
| `get_h2_local_max_frame` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Returns local HTTP/2 max frame size for pool slot |
| `mark_client_h2_preface_sent` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Records client HTTP/2 connection preface sent |
| `mux_add_stream_window` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Buffers stream-window delta in sidecar |
| `mux_pop_next_frame_for_stream` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Pops next queued mux frame for one stream ID |
| `mux_queue_other_stream_frame` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Queues demuxed frame belonging to another stream |
| `mux_raw_rx_append` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Appends raw RX bytes into slot sidecar buffer |
| `mux_raw_rx_pop_frame` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Pops one framed HTTP/2 packet from raw RX buffer |
| `mux_reset_slot` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Clears mux sidecar queues for a closed pool slot |
| `mux_take_stream_window` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Consumes buffered stream-window delta from sidecar |
| `process_h2_control_frame` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Handles inbound HTTP/2 SETTINGS, PING, and GOAWAY |
| `record_session_transport_meta` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Stores negotiated protocol metadata on response |
| `recv_h2_response_loop_with_state` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Reads HTTP/2 response frames into caller state |
| `send_all_deadline` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Writes all bytes to transport before deadline |
| `send_h2_trailers_block` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Encodes and sends trailing HTTP/2 HEADERS block |
| `trim_h2_mux_sidecars` | `client/session/h1_h2_internal.goose` | `wing_client_internal` | Shrinks dead HTTP/2 mux sidecar queues and vectors |
| `execute_cleartext_h3_datagram_hop` | `client/session/h3_internal.goose` | `wing_client_internal` | Runs unencrypted HTTP/3 UDP hop for dev/test |
| `populate_h3_response_from_stream` | `client/session/h3_internal.goose` | `wing_client_internal` | Copies decoded HTTP/3 stream head/body to response |
| `resolve_h3_target_ip` | `client/session/h3_internal.goose` | `wing_client_internal` | Resolves SSRF-checked target IP for HTTP/3 hop |
| `close_session_h3_endpoints` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Closes all pooled HTTP/3 QUIC endpoints for session |
| `execute_live_h3_hop` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Runs encrypted QUIC or cleartext HTTP/3 hop |
| `h3_begin_pooled_or_race` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Reuses pooled HTTP/3 slot or starts QUIC handshake |
| `h3_ep_close_slot` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Closes and releases one pooled HTTP/3 slot |
| `h3_ep_drive_handshake_until` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Steps HTTP/3 QUIC handshake until established/fail |
| `h3_ep_exchange_on_slot` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Runs full HTTP/3 request/response on pooled slot |
| `h3_ep_flush_tx` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Flushes pending QUIC UDP datagrams from slot |
| `h3_ep_is_stream_complete` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Reports whether an HTTP/3 stream finished RX |
| `h3_ep_send_request_stream` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Opens and sends request headers/body on HTTP/3 slot |
| `h3_ep_step_io` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Steps UDP receive, endpoint events, and TX flush |
| `h3_ep_stream_write_all` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Writes all bytes onto a QUIC stream before deadline |
| `h3_hash_isolation` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Computes pool isolation hash for an HTTP/3 hop |
| `h3_hash_session_headers_isolation` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Mixes session auth headers into HTTP/3 pool hash |
| `has_pooled_h3_endpoint` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Reports whether a matching pooled HTTP/3 slot exists |
| `is_live_h3_ep_slot` | `client/session/h3_quic_internal.goose` | `wing_client_internal` | Validates HTTP/3 endpoint slot index and generation |
| `append_available_dict_header` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Adds `Available-Dictionary` header to request |
| `apply_client_early_data_and_dpop_headers` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Attaches RFC 8470 and RFC 9449 DPoP headers |
| `apply_client_request_signature` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Signs outbound request per RFC 9421 |
| `attach_dictionary_request_headers` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Adds matching RFC 9842 compression dict headers |
| `evaluate_response_retry_after` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Parses `Retry-After` delay from response headers |
| `find_auth_header_from_response` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Builds retry `Authorization` from 401 challenge |
| `ingest_compression_dict_header` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Parses `Use-As-Dictionary` into dictionary cache |
| `prepare_auth_retry_hop` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Prepares headers and cookies for 401 auth retry |
| `record_client_har_telemetry` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Records request timings into session HAR log |
| `should_retry_request` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Checks whether status/error qualifies for retry |
| `try_handle_early_data_or_dpop_challenge` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Handles HTTP 425 replay or DPoP nonce retry |
| `verify_dict_encoding_precheck` | `client/session/hop_auth_internal.goose` | `wing_client_internal` | Validates dictionary encoding preconditions |
| `build_effective_url` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Builds full target URL preserving fragment |
| `compute_hop_partition_key` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Builds CHIPS cookie partition key for hop |
| `compute_hop_samesite_context` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Computes `SameSite` context for outbound request |
| `compute_hop_samesite_context_for_response` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Computes `SameSite` context for inbound cookies |
| `finalize_success_response` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Populates final URL and timing metadata on response |
| `format_h2_request_target_path` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Formats `:path` pseudo-header from parsed URL |
| `format_url_origin` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Formats `scheme://host[:port]` origin from URL |
| `ingest_hop_response_cookies` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Stores stack and arena `Set-Cookie` headers in jar |
| `ingest_set_cookie_header_entry` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Parses and stores one `Set-Cookie` header value |
| `init_execution_context` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Initializes per-request hop execution state |
| `merge_session_and_request_headers` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Merges session defaults into request headers |
| `prepare_hop_cookie_header` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Attaches matching jar cookies to outbound request |
| `process_redirect_hop` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Validates and advances one HTTP redirect hop |
| `resolve_target_origin` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Extracts normalized origin slice from target URL |
| `validate_hop_prerequisites` | `client/session/hop_context_internal.goose` | `wing_client_internal` | Checks scheme and session preconditions before dial |
| `acquire_primary_pooled_connection` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Acquires or dials pooled TCP/TLS connection |
| `build_live_hop_pool_key` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Builds isolation-scoped pool key for live hop |
| `execute_mock_or_echo_hop` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Serves matched `MockExchange` or echo response |
| `hash_socket_auth_binding` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Hashes auth binding fields for pool isolation |
| `make_pooled_exchange_error` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Builds typed `http::Error` for failed pool exchange |
| `validate_live_hop_target` | `client/session/hop_dispatch_internal.goose` | `wing_client_internal` | Checks URL host, port, and SSRF policy pre-dial |
| `execute_request_inner_with_arena` | `client/session/pipeline_internal.goose` | `wing_client_internal` | Drives full L7 client pipeline with caller arena |
| `execute_single_client_hop_iteration` | `client/session/pipeline_internal.goose` | `wing_client_internal` | Executes one hop iteration with redirects and auth |
| `run_client_preflight_stages` | `client/session/pipeline_internal.goose` | `wing_client_internal` | Runs cache preflight and user pre-hop hook |
| `run_pre_hop_stages` | `client/session/pipeline_internal.goose` | `wing_client_internal` | Runs ingress stages and `PreWireHop` user hook |
| `encode_masque_target_host` | `client/session/realtime_internal.goose` | `wing_client_internal` | Encodes MASQUE URI template target host safely |
| `execute_masque_connect` | `client/session/realtime_internal.goose` | `wing_client_internal` | Opens RFC 9298/9484 MASQUE CONNECT tunnel |
| `masque_live_close` | `client/session/realtime_internal.goose` | `wing_client_internal` | Closes live MASQUE tunnel handle and stream |
| `masque_live_recv_capsule` | `client/session/realtime_internal.goose` | `wing_client_internal` | Reads next capsule frame from live MASQUE tunnel |
| `masque_live_send_capsule` | `client/session/realtime_internal.goose` | `wing_client_internal` | Sends one capsule frame over live MASQUE tunnel |
| `prepare_ws_upgrade_request` | `client/session/realtime_internal.goose` | `wing_client_internal` | Builds WebSocket upgrade request and nonce key |
| `sse_live_close` | `client/session/realtime_internal.goose` | `wing_client_internal` | Closes live SSE subscription socket and slot |
| `sse_live_read_events` | `client/session/realtime_internal.goose` | `wing_client_internal` | Reads and dispatches live SSE events to callback |
| `sse_perform_connect` | `client/session/realtime_internal.goose` | `wing_client_internal` | Connects live SSE stream and checks content type |
| `ws_live_close_op` | `client/session/realtime_internal.goose` | `wing_client_internal` | Sends WebSocket close frame and frees live slot |
| `ws_live_recv_op` | `client/session/realtime_internal.goose` | `wing_client_internal` | Receives next frame from live WebSocket slot |
| `ws_live_send_op` | `client/session/realtime_internal.goose` | `wing_client_internal` | Masks and sends frame on live WebSocket slot |
| `ws_perform_handshake` | `client/session/realtime_internal.goose` | `wing_client_internal` | Runs H1/H2/H3 WebSocket upgrade handshake |
| `wt_live_close` | `client/session/realtime_internal.goose` | `wing_client_internal` | Closes live WebTransport session and slot |
| `wt_live_connect` | `client/session/realtime_internal.goose` | `wing_client_internal` | Opens HTTP/3 Extended CONNECT WebTransport session |
| `wt_live_pump_capsules` | `client/session/realtime_internal.goose` | `wing_client_internal` | Pumps WebTransport capsules on live session |
| `acquire_stream_pooled_conn` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Acquires pooled socket for streaming request |
| `close_h3_response_stream` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Releases HTTP/3 stream owned by `ResponseStream` |
| `execute_file_upload_internal` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Streams memory-mapped file upload over HTTP/1.1 |
| `flush_h2_realtime_window_updates` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Sends queued HTTP/2 `WINDOW_UPDATE` frames |
| `handle_h2_stream_control_frame` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Processes HTTP/2 control frame during stream read |
| `open_stream_with_pipeline` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Opens streaming response through pipeline stages |
| `prepare_stream_url_and_proxy` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Resolves stream target URL and effective proxy |
| `read_h1_chunked_chunk` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads next decoded chunk from HTTP/1.1 stream |
| `read_h1_eof_chunk` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads HTTP/1.1 body bytes until EOF or abort |
| `read_h1_fixed_chunk` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads bounded HTTP/1.1 `Content-Length` chunk |
| `read_h2_body_chunk` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads next DATA chunk from HTTP/2 response stream |
| `read_h2_frame_abortable` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads one HTTP/2 frame while polling abort flag |
| `read_h3_body_chunk` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Reads next DATA chunk from HTTP/3 response stream |
| `retire_h3_ep_stream` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Retires finished HTTP/3 stream from endpoint slot |
| `send_h2_rst_cancel` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Sends HTTP/2 `RST_STREAM` with `CANCEL` code |
| `should_mux_queue_other_stream_frame` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Decides whether to queue non-target mux frame |
| `stream_clear_h2_spill` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Frees buffered HTTP/2 spill bytes for stream |
| `stream_drain_decoded_buf` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Copies buffered decoded stream bytes into `dst` |
| `strip_h2_data_payload` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Strips optional padding from HTTP/2 DATA payload |
| `wait_h2_response_headers_abortable` | `client/session/response_stream_internal.goose` | `wing_client_internal` | Waits for HTTP/2 response head honoring abort |
| `validate_url_against_ssrf` | `client/session/ssrf.goose` | `wing_client` | Enforces SSRF URL scheme, host, and port rules |
| `check_response_body_size_limit` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Enforces configured buffered body byte cap |
| `decode_stream_egress_body` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Decompresses egress body for streaming download |
| `prepare_unframed_h2_h3_request` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Unframes chunked H1 request for H2/H3 hops |
| `run_client_decompress_and_limit_stage` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Decompresses response body under bomb/size limits |
| `stage_cache_lookup` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Evaluates RFC 9111 cache hit and revalidation |
| `stage_cache_store` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Stores cacheable stack-header response in cache |
| `stage_client_alt_svc` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Records `Alt-Svc` response advertisements |
| `stage_client_auth_challenge` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Handles 401/425/DPoP response challenge stage |
| `stage_client_auth_header` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Applies outbound auth, DPoP, and signature stage |
| `stage_client_cookie_store` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Ingests response `Set-Cookie` headers into jar |
| `stage_client_dict_negotiate` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Updates compression dictionary state per hop |
| `stage_client_redirect` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Evaluates redirect status and location transition |
| `stage_client_ssrf_guard` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Runs SSRF URL validation stage before dialing |
| `stage_cookie_load` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Attaches matching jar cookies during ingress |
| `validate_cors_and_corp_response` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Checks CORS and CORP headers on response |
| `verify_response_signature` | `client/session/stage_bricks_internal.goose` | `wing_client_internal` | Verifies RFC 9421 response signature headers |
| `execute_pipeline_with_stage_and_arena` | `client/session/stages.goose` | `wing_client` | Runs client pipeline with custom stage and arena |
| `invoke_stage_hook` | `client/session/stages.goose` | `wing_client` | Calls chained compile-time stage hook in order |
| `is_noop_stage` | `client/session/stages.goose` | `wing_client` | Reports whether stage is `wire::NoOpStage` |
| `on_custom_slot` | `client/session/stages.goose` | `wing_client` | Default no-op custom slot hook for stages |
| `build_configured_stream_pool` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Builds `net::StreamPool` from client config |
| `encode_alpn_csv_to_wire` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Encodes comma-separated ALPN list to wire format |
| `establish_https_proxy_transport` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Upgrades HTTPS proxy tunnel with TLS handshake |
| `establish_https_transport` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Upgrades live TCP socket with TLS handshake |
| `has_fresh_cached_https_ech_flag` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Checks DNS cache for fresh ECH HTTPS flag |
| `load_crl_handle_from_file` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Loads X.509 CRL handle from PEM or DER file |
| `lookup_cached_ech_config` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Returns fresh cached `ECHConfigList` for domain |
| `prepare_client_knob_init` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Initializes TLS knob bundle from `Config` |
| `prepare_pure_tls_client_config` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Builds pure-Goose TLS 1.3 client config |
| `release_pure_tls_client_config_handles` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Releases transient handles from pure TLS config |
| `resolve_tls_tenant_hash` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Returns tenant isolation hash for TLS pool key |
| `stage_client_url_hsts` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Upgrades `http://` URL to `https://` via HSTS |
| `sync_session_pool_knobs` | `client/session/tls_hop_internal.goose` | `wing_client_internal` | Syncs session config knobs into connection pool |
| `do` | `client/session/verbs.goose` | `wing_client` | Dispatches an HTTP request on a session |
| `get` | `client/session/verbs.goose` | `wing_client` | Sends an HTTP GET request on a session |
| `is_sse_content_type` | `client/session/verbs.goose` | `wing_client` | Matches `text/event-stream` media type |
| `query` | `client/session/verbs.goose` | `wing_client` | Sends an HTTP QUERY request on a session |
| `copy_trailers_to_response` | `client/stream.goose` | `wing_client` | Copies decoded chunk trailers into response |
| `feed_chunked_stream` | `client/stream.goose` | `wing_client` | Feeds wire bytes into chunked stream decoder |
| `has_error` | `client/stream.goose` | `wing_client` | Reports whether chunk decoder hit a fatal error |
| `is_complete` | `client/stream.goose` | `wing_client` | Reports whether chunk decoder reached end |
| `parse_content_length_value` | `client/stream.goose` | `wing_client` | Parses strict `Content-Length` integer value |
| `trailer` | `client/stream.goose` | `wing_client` | Looks up decoded chunk trailer by folded name |
| `apply_contract_query` | `client/stream_facade_internal.goose` | `wing_client_internal` | Appends typed contract query fields to request |
| `apply_profile` | `client/stream_facade_internal.goose` | `wing_client_internal` | Applies browser fingerprint profile to client |
| `build_profile_headers` | `client/stream_facade_internal.goose` | `wing_client_internal` | Builds default headers from fingerprint profile |
| `decode_dict_compressed_body` | `client/stream_facade_internal.goose` | `wing_client_internal` | Decodes RFC 9842 dictionary-compressed body |
| `discover_and_cache_ech_config` | `client/stream_facade_internal.goose` | `wing_client_internal` | Queries DNS for ECH config and caches result |
| `discover_ech_config_readonly` | `client/stream_facade_internal.goose` | `wing_client_internal` | Queries DNS for ECH config without cache write |
| `doh_query` | `client/stream_facade_internal.goose` | `wing_client_internal` | Runs RFC 8484 DNS-over-HTTPS query on session |
| `expand_contract_path` | `client/stream_facade_internal.goose` | `wing_client_internal` | Expands typed route path params with escaping |
| `is_secure_dict_origin` | `client/stream_facade_internal.goose` | `wing_client_internal` | Checks whether origin allows compression dicts |
| `is_trusted_location_host` | `client/stream_facade_internal.goose` | `wing_client_internal` | Checks whether host is in session trust list |
| `read_chunk_chunked` | `client/stream_facade_internal.goose` | `wing_client_internal` | Reads one chunk from chunked-encoded reader |
| `read_chunk_identity` | `client/stream_facade_internal.goose` | `wing_client_internal` | Reads one chunk from unencoded identity reader |
| `step_chunk_data_crlf` | `client/stream_facade_internal.goose` | `wing_client_internal` | Steps chunk data trailing CRLF parser state |
| `step_chunk_size_line` | `client/stream_facade_internal.goose` | `wing_client_internal` | Steps hex chunk-size line parser state |
| `step_chunk_trailer` | `client/stream_facade_internal.goose` | `wing_client_internal` | Steps chunked trailer line parser state |
| `compute_total_timing_us` | `client/telemetry.goose` | `wing_client` | Sums waterfall timing stages in microseconds |

## Verification

```bash
python tools/test_runner.py -p "*client*"
python tools/test_runner.py --check-only
```

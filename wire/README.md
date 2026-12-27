# `wire`

Package `wire` provides the shared framing glue and L7 stage/service combinators
for `goose-wing`: Sans-IO HTTP/1.1, HTTP/2, and HTTP/3 codecs, pooled HTTP/1.1
exchange helpers, composable `WirePipeline` stage bitmasks, and `LayeredService`
resilience wrappers.

```goose
var out: u8[..256] = [];
let ok = wire::encode_ping_frame([1, 2, 3, 4, 5, 6, 7, 8], false, out);
```

## Public API reference

### 1. Framing types (`wire/types.goose`)

```goose
struct WireSetting { id: u16, val: u32 }
struct WireFrameHeader { length: u32, frame_type: u8, flags: u8, stream_id: u32 }
inline fn h2_setting(setting_id: u16, setting_val: u32) -> WireSetting
```

### 2. L7 stage pipeline (`wire/pipeline.goose`)

```goose
enum PipelineRole { Client, Server }
enum StageVerdict {
    Continue, ShortCircuit { status_code: u16 },
    RetryAuth, FollowRedirect, Abort { err_code: i32 }
}
struct PipelineState { verdict: StageVerdict }
enum ClientHookPhase { PreFlight, PreWireHop, PostWireHop }
enum ServerHookPhase {
    PreRoute, PostAuth, BodyChunk, RouteHandler, ResumeHandler,
    PreSerialize, OnError, AfterResponse
}
struct NoOpStage {}
struct StageChain<First, Next> { first: First, next: Next }
struct StageBinding { stage_id: u8, param_slot: u8 }
struct WirePipeline {
    role: PipelineRole, ingress_stages: u8[..64], egress_stages: u8[..64],
    custom_bindings: StageBinding[..64], ingress_mask: u64, egress_mask: u64,
    has_custom_order: bool, is_valid: bool
}
fn begin_pipeline() -> PipelineState
fn can_continue(p: const PipelineState&) -> bool
fn step(p: PipelineState&, next: StageVerdict) -> bool
fn chain_stages<First, Next>(first: First, next: Next) -> StageChain<First, Next>
fn default_client_pipeline() -> WirePipeline
fn default_server_pipeline() -> WirePipeline
fn add_ingress_stage(pipe: WirePipeline&, stage_id: u8) -> bool
fn add_egress_stage(pipe: WirePipeline&, stage_id: u8) -> bool
fn add_stage_binding(pipe: WirePipeline&, stage_id: u8, param_slot: u8 = 0) -> bool
fn clear_stage_bindings(pipe: WirePipeline&)
fn replace_ingress_bindings(pipe: WirePipeline&, bindings: const StageBinding[:]) -> bool
fn is_ingress_stage_enabled(pipe: const WirePipeline&, stage_id: u8) -> bool
fn is_egress_stage_enabled(pipe: const WirePipeline&, stage_id: u8) -> bool
fn enable_ingress_stage(pipe: WirePipeline&, mask_bit: u64)
fn disable_ingress_stage(pipe: WirePipeline&, mask_bit: u64)
fn enable_egress_stage(pipe: WirePipeline&, mask_bit: u64)
fn disable_egress_stage(pipe: WirePipeline&, mask_bit: u64)
```

`WirePipeline` tracks 64-bit stage bitmasks (`ingress_mask` and `egress_mask`)
and optional ordered `StageBinding` entries for client and server L7 pipelines.
Custom middleware hooks compose at compile time via `chain_stages(first, next)`.

### 3. Resilience service combinators (`wire/service.goose`)

```goose
struct LayeredService<Outer, Inner> { outer: Outer, inner: Inner }
struct RetryService<Inner> { ... }
struct RateLimitService<Inner, Limiter> { ... }
struct CircuitBreakerService<Inner> { ... }
fn stack_service<Outer, Inner>(outer: Outer, inner: Inner) -> LayeredService<Outer, Inner>
fn new_retry_service<Inner>(inner: Inner, max_attempts: i32 = 3) -> RetryService<Inner>
fn new_rate_limit_service<Inner, Limiter>(inner: Inner, limiter: Limiter, now_ns: u64 = 0) -> RateLimitService<Inner, Limiter>
fn new_circuit_breaker_service<Inner>(inner: Inner, failure_threshold: u32 = 5, cooldown_ms: u64 = 5000) -> CircuitBreakerService<Inner>
```

### 4. Sans-IO codecs (`wire/h1.goose`, `wire/h1_exchange.goose`, `wire/hpack.goose`, `wire/h2.goose`, `wire/h3.goose`)

- `wire/h1.goose`: HTTP/1.1 request and response wire framing
  (`encode_h1_request`, `encode_h1_request_spill`, `encode_h1_response`,
  `decode_h1_response_head`, `scan_h1_wire_field_name`,
  `parse_h1_wire_status_line`, `parse_http1_request_line`, `RequestTargetMode`,
  `RequestTargetVerb`).
- `wire/h1_exchange.goose`: Pooled HTTP/1.1 exchange driver over
  `wing::Transport` (`execute_h1_exchange`, `read_response_headers`,
  `pump_response_body`).
- `wire/hpack.goose`: RFC 7541 HPACK primitives and `HeaderMap` codecs
  (`encode_hpack_from_map`, `decode_hpack_to_map`, `hpack_encode_int`,
  `hpack_decode_int`, `hpack_decode_string`).
- `wire/h2.goose`: RFC 9113 and RFC 9218 HTTP/2 frame encoders and slice reader
  (`WireH2FrameReader`, `read_wire_h2_frame`, `encode_frame_header`,
  `parse_frame_header`, `decode_h2_frame_header`, `encode_settings_frame`,
  `encode_window_update_frame`, `encode_priority_update_frame`,
  `encode_rst_stream_frame`, `encode_ping_frame`, `encode_data_frame`,
  `encode_h2_headers_frame_from_map`).
- `wire/h1_stream_transport.goose`: Transport-agnostic HTTP/1.1 exchange driver
  over any compile-time `<Io>` stream (`send_exchange`, `recv_slice`).
- `wire/h3.goose`: RFC 9114 and RFC 9204 HTTP/3 and QPACK `HeaderMap` codecs
  (`encode_h3_headers_from_map`, `decode_h3_headers_to_map`,
  `encode_h3_data_frame`).

Cross-file codec and transport entrypoints consumed inside `wire/` and by higher
layers:

```goose
// wire/h1.goose
fn encode_h1_request<B>(
    method: const u8[:], target: const u8[:], host: const u8[:],
    headers: const http::HeaderMap&, body: const u8[:],
    filter_mode: H1HeaderFilterMode, out: B&,
    http_version: const u8[:] = "HTTP/1.1",
) -> bool
fn decode_h1_response_head(
    raw: const u8[:], out_status: u16&,
    out_headers: http::HeaderMap&, allow_obs_fold: bool = false,
) -> i64, http::HeaderParseError
fn parse_http1_request_line<Req>(
    req_line: const u8[:], out_req: Req&,
    target_mode: RequestTargetMode = RequestTargetMode.OriginOnly,
) -> bool

// wire/h1_stream_transport.goose
fn send_exchange<Io>(
    t: H1StreamTransport<Io>&, req: const http::Request&, res: http::Response&,
) -> core::LayerVerdict
fn recv_slice<Io>(t: H1StreamTransport<Io>&, dst: u8[:], timeout_ms: u32 = 5000) -> i32

// wire/hpack.goose
fn hpack_encode_int<B>(out: B&, val: u64, prefix_bits: u8, prefix_mask: u8) -> bool
inline fn should_skip_h2_entry(
    headers: const http::HeaderMap&, raw_name: const u8[:],
    val: const u8[:], kind: WireHeaderSectionKind,
) -> bool
inline fn is_forbidden_h2_trailer_field(lower_name: const u8[:]) -> bool
fn encode_hpack_from_map<B>(
    dt: http2::DynamicTable&, pseudo: const http2::PseudoHeaders&,
    headers: const http::HeaderMap&, out: B&, use_huffman: bool = true,
) -> bool
fn coalesce_h2_cookie_headers(map: http::HeaderMap&) -> bool
fn hpack_encode_header_block<B>(
    state: WireHpackState&, pseudo: const WireH2PseudoHeaders&,
    headers: const http::HeaderMap&, out: B&, use_huffman: bool = true,
) -> bool

// wire/h2.goose
fn encode_data_frame<B>(stream_id: u32, payload: const u8[:], end_stream: bool, out: B&) -> bool
```

### 5. Ingress RAM budget ceilings (`wire/budget.goose`)

```goose
enum IngressProtocol { Http1, Http2, Http3Quic, Tls13, Dns }
struct IngressRamBudget {
    protocol: IngressProtocol, per_connection_bytes: u64,
    per_request_bytes: u64, max_frame_or_record_len: u64,
    max_header_block_bytes: u64, max_payload_bytes: u64,
    max_concurrent_streams: u32
}
checkfree fn h1_connection_ram_budget() -> IngressRamBudget
checkfree fn h2_connection_ram_budget() -> IngressRamBudget
checkfree fn h3_connection_ram_budget() -> IngressRamBudget
checkfree fn tls_connection_ram_budget() -> IngressRamBudget
checkfree fn dns_packet_ram_budget() -> IngressRamBudget
checkfree fn verify_ingress_budget_bounds() -> bool
```

`wire/budget.goose` publishes compile-time per-connection and per-request RAM
ceilings for all five untrusted wire ingress parser families (HTTP/1.1, HTTP/2
and HPACK, QUIC and HTTP/3 and QPACK, TLS 1.3 and ASN.1, and DNS).
`verify_ingress_budget_bounds()` asserts at runtime that every budget stays
inside its control-plane envelope and matches the live parser capacity constants
(`http::MAX_OVERFLOW_*`, `http::MAX_CHUNKED_BODY_BYTES`,
`http2::HPACK_MAX_HUFF_OUT_BYTES`, `rfc::H2_DEFAULT_MAX_FRAME_SIZE`, and
`rfc::TLS_MAX_RECORD_*`).

# `grpc`

Package `grpc` (`namespace grpc;`) implements the gRPC and Connect-RPC transport
protocol engine over HTTP/2, HTTP/3, and gRPC-Web (binary and Base64 text),
providing Length-Prefixed Message framing, Protobuf `google.rpc.Status` codecs,
Connect envelopes, health checks, client RPCs, and server dispatching.

Internal helpers are isolated in `namespace grpc_internal;` across
`grpc/internal.goose` and `grpc/server_internal.goose`.

```goose
import wing;

var cfg = grpc::new_call_config("helloworld.Greeter", "SayHello");
var req = wing::Request { .. };
cfg.build_http_request("https://api.example.com", payload, req);
```

## Public API

### 1. Canonical status codes, error details & wire helpers (`grpc/constants.goose`)

```goose
enum StatusCode {
    Ok, Cancelled, Unknown, InvalidArgument, DeadlineExceeded, NotFound,
    AlreadyExists, PermissionDenied, ResourceExhausted, FailedPrecondition,
    Aborted, OutOfRange, Unimplemented, Internal, Unavailable, DataLoss,
    Unauthenticated,
}

struct Metadata { key: u8[..64], value: u8[..256] }
struct ErrorDetail { type_url: u8[..128], value: u8[..256] }
struct Status {
    code:    StatusCode,
    message: u8[..256],
    details: ErrorDetail[..4],
}

fn status_name(code: StatusCode) -> const u8[:]
fn status_to_code(code: StatusCode) -> u32
fn status_from_code(code: u32) -> StatusCode
fn status_from_http(http_status: i32) -> StatusCode
fn is_content_type(ct: const u8[:]) -> bool
fn h2_error_to_status(h2_err: u32) -> StatusCode
```

Defines canonical wire status mappings (`0`..`16`), HTTP status fallback
mappings (`400`, `401`, `403`, `404`, `429`, `502`, `503`, `504`), and RFC 9113
HTTP/2 `RST_STREAM` / `GOAWAY` error mappings. Wire constants
(`GRPC_LPM_HEADER_LEN`, `GRPC_FLAG_COMPRESSED`, `GRPC_WEB_FLAG_TRAILERS`,
`GRPC_DEFAULT_MAX_MESSAGE_SIZE`, content types, and protocol header names) live
in `namespace rfc;` (`rfc/grpc.goose`).

### 2. Length-prefixed message framing & Protobuf primitives (`grpc/framing.goose`)

```goose
struct StreamParser {
    max_size:  u32,
    read_pos:  i64,
    has_error: bool,
    buf:       u8[>..],
}

const PB_WIRE_VARINT:   u32 = 0
const PB_WIRE_I64:      u32 = 1
const PB_WIRE_LEN:      u32 = 2
const PB_WIRE_I32:      u32 = 5
const PB_MAX_FIELD_NUM: u32 = 0x1FFFFFFF

fn try_encode_lpm<B>(payload: const u8[:], out: B&, compressed: bool = false, encoding: const u8[:] = "gzip") -> bool
fn encode_lpm<B>(payload: const u8[:], out: B&, compressed: bool = false)
fn decode_lpm_slice(wire: const u8[:], offset: u32) -> const u8[:], bool, u32, bool
fn decode_lpm<B>(wire: const u8[:], offset: u32, out: B&, out_compressed: bool&) -> u32, bool
fn new_stream_parser(max_msg_size: u32 = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE) -> StreamParser
fn reset(p: StreamParser&)
fn feed(p: StreamParser&, chunk: const u8[:]) -> bool
fn next_message<B>(p: StreamParser&, out: B&, out_compressed: bool&) -> bool
fn encode_web_trailers_full<B>(status: StatusCode, message: const u8[:], details: const ErrorDetail[:], extra_trailers: const Metadata[:], out: B&) -> bool
fn encode_web_trailers_with_meta<B>(status: StatusCode, message: const u8[:], extra_trailers: const Metadata[:], out: B&)
fn encode_web_trailers<B>(status: StatusCode, message: const u8[:], out: B&)
fn decode_web_frame<B>(wire: const u8[:], offset: u32, out: B&, out_is_trailers: bool&, out_compressed: bool&) -> u32, bool
fn parse_web_trailers_full<B>(trailer_bytes: const u8[:], out_status: StatusCode&, out_message: B&, out_trailers: wing::HeaderMap&, out_details: ErrorDetail[..4]&) -> bool
fn parse_web_trailers<B>(trailer_bytes: const u8[:], out_status: StatusCode&, out_message: B&) -> bool
fn decode_web_text<B>(b64_stream: const u8[:], out: B&) -> bool
fn pb_read_varint(wire: const u8[:], idx: i64&) -> u64, bool
fn pb_write_varint<B>(val: u64, out: B&) -> bool
fn pb_skip_field(wire: const u8[:], idx: i64&, wire_type: u32) -> bool
fn pb_read_varint_field(wire: const u8[:], field_num: u32) -> u64, bool
fn pb_write_varint_field<B>(field_num: u32, val: u64, out: B&) -> bool
fn pb_read_bytes_field(wire: const u8[:], field_num: u32) -> const u8[:], bool
fn pb_write_bytes_field<B>(field_num: u32, payload: const u8[:], out: B&) -> bool
```

Length-Prefixed Messages use a 5-byte header
(`[flag: u8][len: u32_be][payload]`) where flag `0x01` marks compressed payloads
and `0x80` marks gRPC-Web trailer frames. `decode_lpm_slice` returns
`(payload_slice, is_compressed, bytes_consumed, ok)` without copying;
`StreamParser` reassembles segmented HTTP/2 or HTTP/3 `DATA` chunks and rejects
frames exceeding `max_size`.

### 3. Connect protocol codec (`grpc/connect.goose`)

```goose
struct ConnectUnaryGetParams {
    encoding:    u8[..16],
    compression: u8[..16],
    base64:      bool,
    has_version: bool,
}

fn is_connect_content_type(ct: const u8[:]) -> bool
fn parse_connect_get_query(query: const u8[:], out_params: ConnectUnaryGetParams&, out_payload: u8[>..]&) -> StatusCode
fn encode_connect_stream_frame<B>(payload: const u8[:], out: B&, compressed: bool = false, encoding: const u8[:] = "gzip") -> bool
fn decode_connect_stream_frame(wire: const u8[:], offset: u32) -> const u8[:], u8, u32, bool
fn encode_connect_end_stream_with_status<B>(st: const Status&, trailers: const wing::HeaderMap&, out: B&) -> bool
fn encode_connect_end_stream<B>(code: StatusCode, message: const u8[:], trailers: const wing::HeaderMap&, out: B&) -> bool
fn parse_connect_end_stream<B>(json_bytes: const u8[:], out_status: StatusCode&, out_message: B&, out_trailers: wing::HeaderMap&) -> bool
```

Decodes Connect Protocol unary HTTP GET query strings (`connect=v1`) and
encodes/parses streaming `EndStream` (`rfc::CONNECT_FLAG_END_STREAM`, `0x02`)
JSON error and trailer envelopes.

### 4. Status header, timeout & rich error codecs (`grpc/status.goose`, RFC 3986)

```goose
fn ok() -> Status
fn error(code: StatusCode, message: const u8[:]) -> Status
fn encode_message<B>(raw: const u8[:], out: B&, max_out_len: i64 = -1)
fn decode_message<B>(encoded: const u8[:], out: B&)
fn encode_timeout<B>(timeout_ms: u64, out: B&)
fn parse_timeout(val: const u8[:]) -> u64, bool
fn extract_status<B>(headers: const wing::HeaderMap&, trailers: const wing::HeaderMap&, out_status: StatusCode&, out_message: B&) -> bool
fn build_status_details(code: i32, msg: const u8[:], dst: u8[:]) -> i32, bool
fn encode_status_details_bin<B>(st: const Status&, out_b64: B&) -> bool
fn decode_status_details<B>(b64_val: const u8[:], expected_code: StatusCode, out_status: StatusCode&, out_msg: B&, out_details: ErrorDetail[..4]&) -> bool
```

Serializes and parses Protobuf `google.rpc.Status` messages and nested
`google.protobuf.Any` error details (`ErrorDetail`) in Base64 for
`grpc-status-details-bin`, percent-encodes `grpc-message` header values, and
converts `grpc-timeout` strings across `H`, `M`, `S`, `m`, `u`, and `n` units.
`extract_status` inspects HTTP trailers or `Trailers-Only` response headers and
falls back to HTTP status code mapping when `grpc-status` is absent.

### 5. gRPC client (`grpc/client.goose`)

```goose
struct CallConfig { .. }
struct Response {
    status:           StatusCode,
    message:          u8[..256],
    details:          ErrorDetail[..4],
    is_compressed:    bool,
    is_trailers_only: bool,
    trailers:         wing::HeaderMap,
    payload:          u8[>..],
}
struct ClientStreamOptions { .. }
struct ClientStream { .. }

fn new_call_config(service: const u8[:], method: const u8[:]) -> CallConfig
fn validate_call_config(cfg: const CallConfig&) -> StatusCode
fn is_success(res: const Response&) -> bool
fn build_request_headers(cfg: const CallConfig&, host: const u8[:], scheme: const u8[:], out_headers: wing::HeaderMap&) -> bool
fn try_build_http_request(cfg: const CallConfig&, base_url: const u8[:], serialized_msg: const u8[:], out_req: wing::Request&) -> bool
fn build_http_request(cfg: const CallConfig&, base_url: const u8[:], serialized_msg: const u8[:], out_req: wing::Request&)
fn parse_unary_response(res_headers: const wing::HeaderMap&, res_trailers: const wing::HeaderMap&, body: const u8[:], is_web: bool, out_resp: Response&) -> bool
fn parse_status_code(status_val: const u8[:]) -> u32
fn process_web_response(body: const u8[:], ct: const u8[:], out_resp: Response&) -> bool
fn unary_call(session: wing::Session&, base_url: const u8[:], cfg: const CallConfig&, request_msg: const u8[:], out_resp: Response&) -> bool
fn new_client_stream(stream_id: u32, opts: ClientStreamOptions = ClientStreamOptions { .. }) -> ClientStream
fn write_stream_message<B>(stream: ClientStream&, payload: const u8[:], out: B&)
fn feed_stream_chunk(stream: ClientStream&, chunk: const u8[:]) -> bool
fn read_stream_message<B>(stream: ClientStream&, out: B&, out_compressed: bool&) -> bool
fn open_client_stream(session: wing::Session&, base_url: const u8[:], cfg: const CallConfig&, out_stream: ClientStream&) -> bool
fn send_stream_message(session: wing::Session&, stream: ClientStream&, payload: const u8[:], end_stream: bool = false) -> bool
fn close_send_stream(session: wing::Session&, stream: ClientStream&) -> bool
fn recv_stream_message<B>(session: wing::Session&, stream: ClientStream&, out: B&, out_compressed: bool&) -> bool
fn cancel_stream(session: wing::Session&, stream: ClientStream&, error_code: u32 = rfc::H2_ERR_CANCEL) -> bool
fn close_client_stream(session: wing::Session&, stream: ClientStream&)
```

`CallConfig` specifies the target service, method, timeout, compression (`gzip`,
`deflate`, or `zstd`), gRPC-Web mode (`is_web`, `is_web_text`), and custom
metadata headers. `validate_call_config` rejects malformed service or method
path segments with `InvalidArgument` and unsupported compression encodings
with `Unimplemented`. `new_call_config` leaves both path fields empty when
validation fails instead of truncating them. `try_build_http_request` keeps
request output transactional and clears url, headers, and body on failure.
`unary_call` executes a unary exchange over `wing::Session`.
`ClientStream` supports both offline LPM chunk assembly (`write_stream_message`,
`feed_stream_chunk`, `read_stream_message`) and live HTTP/2 streaming sessions
(`open_client_stream`, `send_stream_message`, `close_send_stream`,
`recv_stream_message`, `cancel_stream`, `close_client_stream`) with flow-control
`WINDOW_UPDATE`, deadlines, and cancellation.

### 6. gRPC server dispatcher & built-in health service (`grpc/server.goose`, `grpc/health.goose`)

```goose
enum MethodType { Unary, ClientStreaming, ServerStreaming, BidiStreaming }
enum Idempotency { Default, Idempotent, NoSideEffects }
enum ServingStatus { Unknown, Serving, NotServing, ServiceUnknown }
struct HealthServiceEntry { service: u8[..128], status: ServingStatus }
struct ReflectionDescriptor { filename: u8[..128], data: u8[..4096] }
struct ServerContext { .. }
struct MethodEntry { .. }
struct ServerDispatcher {
    methods:           MethodEntry[..64],
    health_entries:    HealthServiceEntry[..32],
    descriptors:       ReflectionDescriptor[..16],
    max_message_size:  u32,
    enable_web:        bool,
    enable_reflection: bool,
    response_encoding: u8[..16],
}
struct MessageSpan { offset: u32, len: u32, compressed: bool }
struct ClientStreamReader { .. }
struct ServerStreamWriter { .. }
enum H2StreamState { Idle, ReservedLocal, ReservedRemote, Open, HalfClosedLocal, HalfClosedRemote, Closed }
struct H2Stream { .. }
struct LpmReader { .. }
struct LpmWriter { .. }

fn parse_path<S, M>(path: const u8[:], out_service: S&, out_method: M&) -> bool
fn get_metadata(ctx: const ServerContext&, key: const u8[:]) -> const u8[:]
fn add_response_metadata(ctx: ServerContext&, key: const u8[:], value: const u8[:]) -> bool
fn add_response_trailer(ctx: ServerContext&, key: const u8[:], value: const u8[:]) -> bool
fn is_deadline_exceeded(ctx: const ServerContext&, now_mono_ns: u64) -> bool
fn new_server_dispatcher(max_msg_size: u32 = rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE) -> ServerDispatcher
fn set_response_compression(d: ServerDispatcher&, encoding: const u8[:]) -> bool
fn register_reflection_descriptor(d: ServerDispatcher&, filename: const u8[:], raw_fd_proto: const u8[:]) -> bool
fn set_service_health(d: ServerDispatcher&, service: const u8[:], status: ServingStatus) -> bool
fn lookup_service_health(d: const ServerDispatcher&, service: const u8[:]) -> ServingStatus, bool
fn register_unary(d: ServerDispatcher&, service: const u8[:], method: const u8[:], handler_id: u16, idempotency: Idempotency = Idempotency.Default) -> bool
fn register_server_streaming(d: ServerDispatcher&, service: const u8[:], method: const u8[:], handler_id: u16) -> bool
fn register_client_streaming(d: ServerDispatcher&, service: const u8[:], method: const u8[:], handler_id: u16) -> bool
fn register_bidi_streaming(d: ServerDispatcher&, service: const u8[:], method: const u8[:], handler_id: u16) -> bool
fn find_method(d: const ServerDispatcher&, full_path: const u8[:]) -> i64, bool
fn find_method_by_name(d: const ServerDispatcher&, service: const u8[:], method: const u8[:]) -> i64, bool
fn parse_client_stream(raw_body: const u8[:], is_web_text: bool, out_reader: ClientStreamReader&) -> bool
fn get_client_stream_message(reader: const ClientStreamReader&, idx: i64) -> const u8[:]
fn write_stream_message(writer: ServerStreamWriter&, payload: const u8[:], compressed: bool = false)
fn validate_recv_compression(is_compressed: bool, enc: const u8[:], is_server: bool) -> StatusCode
fn handle_builtin_health_check(d: const ServerDispatcher&, req: const wing::Request&, ctx: const ServerContext&, res: wing::Response&) -> bool
fn handle_builtin_health_list(d: const ServerDispatcher&, req: const wing::Request&, ctx: const ServerContext&, res: wing::Response&) -> bool
fn handle_builtin_health_watch(d: const ServerDispatcher&, req_bytes: const u8[:], writer: ServerStreamWriter&) -> Status
fn handle_builtin_reflection_message(d: const ServerDispatcher&, req_bytes: const u8[:], writer: ServerStreamWriter&) -> Status
fn dispatch_unary<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status>(d: const ServerDispatcher&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn on_unary<B>(_stage: wire::NoOpStage&, _handler_id: u16, _ctx: ServerContext&, _req_bytes: const u8[:], _res_bytes: B&) -> Status
fn on_server_stream(_stage: wire::NoOpStage&, _handler_id: u16, _ctx: ServerContext&, _req_bytes: const u8[:], _writer: ServerStreamWriter&) -> Status
fn on_client_stream<B>(_stage: wire::NoOpStage&, _handler_id: u16, _ctx: ServerContext&, _reader: const ClientStreamReader&, _res_bytes: B&) -> Status
fn on_bidi_message(_stage: wire::NoOpStage&, _handler_id: u16, _ctx: ServerContext&, _req_msg: const u8[:], _writer: ServerStreamWriter&) -> Status
fn on_bidi_end(_stage: wire::NoOpStage&, _handler_id: u16, _ctx: ServerContext&, _writer: ServerStreamWriter&) -> Status
fn dispatch_unary_stage<Stage>(d: const ServerDispatcher&, stage: Stage&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn dispatch_server_streaming<HandlerFn: fn(u16, ServerContext&, const u8[:], ServerStreamWriter&) -> Status>(d: const ServerDispatcher&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn dispatch_server_streaming_stage<Stage>(d: const ServerDispatcher&, stage: Stage&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn dispatch_client_streaming<HandlerFn: fn(u16, ServerContext&, const ClientStreamReader&, u8[>..]&) -> Status>(d: const ServerDispatcher&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn dispatch_client_streaming_stage<Stage>(d: const ServerDispatcher&, stage: Stage&, req: const wing::Request&, now_mono_ns: u64, res: wing::Response&, req_start_mono_ns: u64 = 0) -> bool
fn feed_lpm_reader(reader: LpmReader&, raw: const u8[:]) -> bool
fn read_next_lpm(reader: LpmReader&) -> const u8[:], bool
fn write_lpm_frame(writer: LpmWriter&, payload: const u8[:], compressed: bool = false) -> bool
fn dispatch_bidi_streaming<HandlerFn: fn(u16, ServerContext&, const u8[:], LpmWriter&) -> Status>(conn: H2Stream&, ctx: ServerContext&, handler_id: u16, reader: LpmReader&, writer: LpmWriter&, encoding: const u8[:] = "") -> Status
fn dispatch_bidi_streaming_stage<Stage>(conn: H2Stream&, stage: Stage&, ctx: ServerContext&, handler_id: u16, reader: LpmReader&, writer: LpmWriter&, encoding: const u8[:] = "") -> Status
fn emit_h2_response_frames<B>(hpack_enc: http2::DynamicTable&, stream_id: u32, res: const wing::Response&, out: B&, max_frame_size: u32 = 16384) -> bool
fn handle_h2_control_frame(conn: i64, hdr: const wire::WireFrameHeader&, payload: const u8[:]) -> bool
fn handle_h2_wire_frame<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status, B>(conn: i64, server: wing::HttpServer&, d: const ServerDispatcher&, client_ip: const u8[:], hpack_dec: http2::DynamicTable&, hpack_enc: http2::DynamicTable&, pending: wing::Request&, pending_stream_id: u32&, hdr: const wire::WireFrameHeader&, payload: const u8[:], out_wire: B&) -> bool
fn serve_h2_transport<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status>(server: wing::HttpServer&, d: const ServerDispatcher&, trans: net::Transport&, peer_ip: const u8[:], force_h2: bool = false)
fn serve_h2_transport_stage<Stage>(server: wing::HttpServer&, d: const ServerDispatcher&, stage: Stage&, trans: net::Transport&, peer_ip: const u8[:], force_h2: bool = false)
fn serve_listener<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status>(listener_fd: i64, server: wing::HttpServer&, d: const ServerDispatcher&)
fn serve_listener_stage<Stage>(listener_fd: i64, server: wing::HttpServer&, d: const ServerDispatcher&, stage: Stage&)
fn serve_tls_listener<HandlerFn: fn(u16, ServerContext&, const u8[:], u8[>..]&) -> Status>(listener_fd: i64, server: wing::HttpServer&, d: const ServerDispatcher&)
fn serve_tls_listener_stage<Stage>(listener_fd: i64, server: wing::HttpServer&, d: const ServerDispatcher&, stage: Stage&)
```

`ServerDispatcher` routes up to 64 registered methods (`MethodEntry[..64]`), 32
`grpc.health.v1.Health` service entries (`HealthServiceEntry[..32]`), and 16
protobuf descriptors (`ReflectionDescriptor[..16]`). It handles unary,
server-streaming, client-streaming, and bidirectional streaming RPCs alongside
built-in `Health/Check|List` (with `Health/Watch` returning `Unimplemented`) and
`ServerReflection/ServerReflectionInfo` (`v1`/`v1alpha`) over multiplexed HTTP/2
(h2c and TLS), Connect-RPC GET/POST (unary and streaming), and gRPC-Web, with
flow-control accounting, `CONTINUATION` frames, response compression (`gzip`,
`deflate`, `zstd`), and per-call monotonic deadlines in `ServerContext`.

### Internal cross-file contracts

`scripts/check_module_isolation.py` treats this table and the blocks above as
the visibility boundary for cross-file calls inside `grpc/`.

| Function | File | Description |
| :--- | :--- | :--- |
| `append_connect_end_stream_error` | `connect_internal.goose` | Appends Connect `error` JSON object to an `EndStream` envelope |
| `append_connect_end_stream_metadata` | `connect_internal.goose` | Appends Connect `metadata` JSON object to an `EndStream` envelope |
| `connect_encoding_from_ct` | `connect_internal.goose` | Extracts `proto` or `json` encoding from Connect `Content-Type` |
| `connect_error_http_status` | `connect_internal.goose` | Maps a gRPC `StatusCode` to its Connect HTTP status code |
| `decode_connect_get_payload` | `connect_internal.goose` | Decodes raw or base64url Connect unary GET `message` payload |
| `decode_connect_member_key` | `connect_internal.goose` | Decodes and validates a JSON member key in Connect envelopes |
| `encode_connect_unary_error_json` | `connect_internal.goose` | Encodes a unary Connect JSON error response body |
| `is_connect_get_request` | `connect_internal.goose` | Identifies HTTP `GET` requests carrying Connect query params |
| `is_connect_streaming_media_type` | `connect_internal.goose` | Matches `application/connect+*` streaming media types |
| `is_connect_unary_media_type` | `connect_internal.goose` | Matches Connect unary `application/proto` or `application/json` |
| `parse_connect_error_member` | `connect_internal.goose` | Parses the Connect `EndStream` `error` JSON member |
| `parse_connect_metadata_member` | `connect_internal.goose` | Parses the Connect `EndStream` `metadata` JSON member |
| `scan_connect_query_pairs` | `connect_internal.goose` | Scans Connect unary GET query parameters and `message` span |
| `decode_reflection_request` | `health.goose` | Decodes a `ServerReflectionRequest` protobuf payload |
| `encode_health_check_payload` | `health.goose` | Encodes `grpc.health.v1.HealthCheckResponse` |
| `encode_health_list_payload` | `health.goose` | Encodes `grpc.health.v1.HealthListResponse` |
| `encode_reflection_error` | `health.goose` | Encodes a `ServerReflectionResponse` `ErrorResponse` |
| `encode_reflection_file_descriptors` | `health.goose` | Encodes `ServerReflectionResponse` file descriptor list |
| `encode_reflection_list_services` | `health.goose` | Encodes `ServerReflectionResponse` `ListServiceResponse` |
| `try_decode_health_list_request` | `health.goose` | Validates an empty `HealthListRequest` protobuf message |
| `append_call_content_type_headers` | `internal.goose` | Appends gRPC, gRPC-Web, or gRPC-Web text content-type headers |
| `append_call_metadata_headers` | `internal.goose` | Appends validated custom metadata to a `HeaderMap` |
| `append_custom_metadata_to_request` | `internal.goose` | Appends validated custom gRPC metadata entries to a request |
| `append_pb_header_and_payload` | `internal.goose` | Atomically appends protobuf tag header and payload with rollback |
| `apply_client_stream_compression` | `internal.goose` | Applies resolved request compression to a `ClientStream` |
| `clamp_utf8_prefix_len` | `internal.goose` | Truncates a byte length to a valid UTF-8 codepoint boundary |
| `compress_grpc_payload` | `internal.goose` | Compresses an RPC payload with `gzip`, `deflate`, or `zstd` |
| `convert_timeout_unit` | `internal.goose` | Converts `grpc-timeout` value and unit char to milliseconds |
| `count_header_occurrences` | `internal.goose` | Counts header entries matching `name` in `HeaderMap` |
| `decode_base64_into` | `internal.goose` | Decodes padded or unpadded Base64 into an output buffer |
| `decode_native_unary_body` | `internal.goose` | Decodes and optionally decompresses a native unary gRPC body |
| `decompress_grpc_payload` | `internal.goose` | Decompresses an RPC payload within `max_bytes` bomb limits |
| `extract_client_response_status` | `internal.goose` | Extracts client status and message from an HTTP response |
| `fail_web_decode` | `internal.goose` | Sets `StatusCode.Internal` on failed gRPC-Web frame decode |
| `is_compressed_grpc_encoding` | `internal.goose` | Matches non-identity gRPC compression encoding names |
| `is_message_unencoded` | `internal.goose` | Identifies RFC 3986 unencoded `grpc-message` bytes |
| `is_valid_custom_metadata` | `internal.goose` | Rejects reserved keys and CTL bytes in custom metadata |
| `is_valid_path_segment` | `internal.goose` | Validates gRPC service and method path segments |
| `is_web` | `internal.goose` | Matches `application/grpc-web*` media types |
| `is_web_text` | `internal.goose` | Matches `application/grpc-web-text*` media types |
| `matches_media_type` | `internal.goose` | Matches a MIME prefix followed by end, `;`, `+`, or OWS |
| `merge_varint_septet` | `internal.goose` | Merges one 7-bit protobuf varint payload group |
| `parse_status_proto_field` | `internal.goose` | Parses one field of `google.rpc.Status` protobuf wire |
| `parse_web_trailer_line` | `internal.goose` | Parses one CRLF-delimited line of a gRPC-Web trailer frame |
| `parse_web_unary_body` | `internal.goose` | Parses data and trailer frames from a gRPC-Web unary body |
| `prepare_unary_call_request` | `internal.goose` | Validates call config and builds the unary HTTP request |
| `protowire_varint_len` | `internal.goose` | Computes encoded byte length of a protobuf varint |
| `read_pb_len_bytes` | `internal.goose` | Reads a length-delimited protobuf byte slice |
| `read_pb_tag` | `internal.goose` | Reads a protobuf field number and 3-bit wire type |
| `resolve_client_compression` | `client.goose` | Resolves client request compression encoding and flag |
| `resolve_effective_http_status` | `internal.goose` | Extracts numeric `:status` header value from `HeaderMap` |
| `scan_web_unary_frames` | `internal.goose` | Scans gRPC-Web unary data and trailer frames sequentially |
| `try_decode_health_check_request` | `internal.goose` | Decodes service name from `HealthCheckRequest` |
| `write_pb_bytes_field_buf` | `internal.goose` | Writes a length-delimited protobuf field into a buffer |
| `write_pb_varint_field_buf` | `internal.goose` | Writes a varint protobuf field into a buffer |
| `write_protowire_varint` | `internal.goose` | Writes a raw protobuf varint into a mutable byte slice |
| `dispatch_unary` | `server.goose` | Dispatches a unary RPC (repeated here for `<... -> ...>` parser) |
| `build_connect_unary_get_response` | `server_dispatch_internal.goose` | Formats Connect unary GET success or JSON error responses |
| `dispatch_connect_unary_get` | `server_dispatch_internal.goose` | Runs handler and response build for Connect unary GET |
| `execute_server_unary` | `server_dispatch_internal.goose` | Executes one unary gRPC/Connect/Web request on the server |
| `is_valid_h2_settings_frame` | `server_dispatch_internal.goose` | Validates HTTP/2 `SETTINGS` frame stream ID and length |
| `prepare_connect_unary_get_call` | `server_dispatch_internal.goose` | Validates Connect GET query and resolves target method |
| `prepare_method_dispatch` | `server_dispatch_internal.goose` | Extracts context, checks built-ins, and resolves RPC method |
| `reply_method_not_found` | `server_dispatch_internal.goose` | Builds `Unimplemented` response for unknown RPC paths |
| `send_transport_all` | `server_dispatch_internal.goose` | Writes full buffer over `net::Transport` with optional deadline |
| `serve_connection` | `server_dispatch_internal.goose` | Serves a raw TCP socket fd with `ServerDispatcher` |
| `serve_transport_fn` | `server_dispatch_internal.goose` | Serves a `net::Transport` using a generic handler function |
| `serve_transport_stage` | `server_dispatch_internal.goose` | Serves a `net::Transport` using a pipeline `Stage` |
| `slice_h2_data_payload` | `server_dispatch_internal.goose` | Strips HTTP/2 `DATA` frame `PADDED` length and trailing pad |
| `validate_and_decompress_client_stream` | `server_dispatch_internal.goose` | Validates and decompresses frames in `ClientStreamReader` |
| `validate_h2_settings_payload` | `server_dispatch_internal.goose` | Rejects malformed HTTP/2 `SETTINGS` parameter values |
| `append_metadata_headers` | `server_internal.goose` | Appends `grpc::Metadata` entries onto a `HeaderMap` |
| `append_status_details_header` | `server_internal.goose` | Encodes and appends `grpc-status-details-bin` when present |
| `build_trailers_only_response` | `server_internal.goose` | Builds a gRPC Trailers-Only error response |
| `build_trailers_only_response_status` | `server_internal.goose` | Builds a Trailers-Only response from `grpc::Status` |
| `build_wire_response_status` | `server_internal.goose` | Builds a gRPC/Web response carrying LPM body and status |
| `calc_grpc_gzip_limit` | `server_internal.goose` | Computes bounded decompressed byte cap for compressed LPM |
| `decode_and_validate_single_lpm` | `server_internal.goose` | Decodes and validates one unary LPM frame from request body |
| `extract_server_context_status` | `server_internal.goose` | Populates `ServerContext` service, method, metadata, and deadline |
| `finalize_unary_response_status` | `server_internal.goose` | Encodes unary payload, compression, and trailers from `Status` |
| `init_context_transport` | `server_internal.goose` | Records transport mode flags (`web`, `connect`) on `ServerContext` |
| `is_request` | `server_internal.goose` | Identifies gRPC, gRPC-Web, or Connect requests |
| `is_supported_encoding` | `server_internal.goose` | Checks support for `identity`, `gzip`, `deflate`, or `zstd` |
| `register_method` | `server_internal.goose` | Registers a method entry in `ServerDispatcher` with bounds checks |
| `resolve_lpm_encoding_header` | `server_internal.goose` | Returns the inbound `grpc-encoding` header for LPM decode |
| `resolve_response_encoding` | `server_internal.goose` | Selects outbound compression encoding from dispatcher and context |

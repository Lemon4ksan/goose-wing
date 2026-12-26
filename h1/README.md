# Modular HTTP/1.1 pipeline (`wing_h1.goose`)

Compile-time modular HTTP/1.1 package entrypoint (`namespace wing_h1`) that
excludes `tls`, `http2`, `http3`, `quic`, `grpc`, `realtime`, `auth`, `cookie`,
`dns`, `security`, `core.compress`, and asymmetric crypto when wiring only
`Tcp -> Http1 -> Router`.

`wing_h1.build` compiles six C shims (`shim/core_base.c`, `shim/page_mem.c`,
`shim/page_ring.c`, `shim/spsc.c`, `shim/tcp.c`, and `shim/h1_loop_linux.c` on
Linux or `shim/h1_loop_portable.c` on Windows/macOS) with zero `goose-crypto`
dependency. The loop shims hold mutable process-wide stop and loop-registry
state (`g_h1_stop`/`g_h1_loops` on Linux; `g_h1p_stop`/`g_h1p_loops` on
Windows/macOS). On Windows, the portable binder sets `SO_REUSEADDR` rather than
`SO_EXCLUSIVEADDRUSE`. Opt into `wing_core::csprng_fill` and
`wing_core::csprng_u64` via `wing_h1_crypto.goose`.

## Quick start

```goose
import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing_h1 from "Lemon4ksan/goose-wing@v0.7.0";

namespace h1 = wing_h1;

struct AppHandler {}

fn example_handle_route(
    _h:  AppHandler&,
    req: const h1::RequestView&,
    ctx: const h1::StageCtx&,
    res: h1::ResponseView&,
) {
    if ctx.handler_id == 1 {
        h1::set_json_view(res, 200, "{\"ok\":true}");
        return;
    }
    let uid, ok = h1::route_param(ctx, "id");
    let _ = h1::set_body_buf(res, 200, "text/plain", if ok { uid } else { "" });
}

var router = h1::Router { .. };
let _ = h1::add_route(router, "GET", "/health", 1);
let _ = h1::add_route(router, "GET", "/users/:id", 2);

var lis, ok = h1::tcp_listen("127.0.0.1", 8080, 128);
guard ok else { return; }
defer h1::close(lis);

var stage = h1::NoOpStage {};
var handler = AppHandler {};
let _ = h1::serve_tcp_listener(lis, router, stage, handler, 1024, 5000);
```

## Public API

`scripts/check_module_isolation.py` treats this table as the visibility boundary
for cross-file calls inside `h1/` (symbols in the `Function` column are public;
any omitted `fn` is private to its file). Entries marked `(cross-file helper)`
are shared across `h1/*.goose` files.

| Function | File | Description |
| :--- | :--- | :--- |
| `tcp_listen` | `transport.goose` | Opens a TCP listener bound to `host:port` |
| `accept` | `transport.goose` | Accepts one TCP connection and enables `TCP_NODELAY` |
| `tcp_connect` | `transport.goose` | Connects to `host:port` and enables `TCP_NODELAY` |
| `send` | `transport.goose` | Sends bytes over `TcpStream` or `MemoryStream` |
| `send_all` | `transport.goose` | Sends all bytes over any `<Io>` stream |
| `send2` | `transport.goose` | Vectored two-slice send over `TcpStream` |
| `recv_slice` | `transport.goose` | Receives bytes into a caller slice over `<Io>` |
| `close` | `transport.goose` | Idempotently closes `TcpListener`, `TcpStream`, or `MemoryStream` |
| `recv_into_ring` | `transport.goose` | Receives directly into a `core::RingBuffer` writable span |
| `feed_input` | `transport.goose` | Enqueues inbound test bytes into `MemoryStream.rx` |
| `drain_output` | `transport.goose` | Drains outbound test bytes from `MemoryStream.tx` |
| `buf_append` | `wire.goose` | Bounded append into `u8[>..]` or fixed buffer (cross-file helper) |
| `buf_push` | `wire.goose` | Bounded single-element push (cross-file helper) |
| `buf_set` | `wire.goose` | Bounded overwrite of buffer contents (cross-file helper) |
| `is_valid_token` | `wire.goose` | Validates HTTP token characters (cross-file helper) |
| `is_valid_field_value` | `wire.goose` | Validates HTTP field-value octets (cross-file helper) |
| `is_valid_request_target` | `wire.goose` | Validates RFC 9112 request-target forms (cross-file helper) |
| `has_bare_cr_or_lf` | `wire.goose` | Rejects bare CR or LF bytes (cross-file helper) |
| `header_value_has_token` | `wire.goose` | Matches comma-delimited header tokens (cross-file helper) |
| `header_slice_name` | `wire.goose` | Resolves a `HeaderSlice` name from `raw` (cross-file helper) |
| `header_slice_val` | `wire.goose` | Resolves a `HeaderSlice` value from `raw` (cross-file helper) |
| `h1_scan_tchars` | `wire.goose` | Scans contiguous RFC 9110 token bytes (cross-file helper) |
| `h1_skip_lws` | `wire.goose` | Skips SP/HTAB linear whitespace (cross-file helper) |
| `h1_scan_field_val` | `wire.goose` | Scans RFC 9110 field-value octets to CR/LF via SWAR (cross-file helper) |
| `h1_trim_lws_end` | `wire.goose` | Trims trailing SP/HTAB from a field value end offset (cross-file helper) |
| `scan_origin_target` | `wire.goose` | Scans an origin-form request target to SP via SWAR (cross-file helper) |
| `parse_http_ver_crlf` | `wire.goose` | Parses `HTTP/1.x\r\n` using a 64-bit word match (cross-file helper) |
| `is_hdr_host` | `wire.goose` | Masked-word case-insensitive check for `Host` (cross-file helper) |
| `is_hdr_connection` | `wire.goose` | Masked-word case-insensitive check for `Connection` (cross-file helper) |
| `is_hdr_content_length` | `wire.goose` | Masked-word case-insensitive check for `Content-Length` (cross-file helper) |
| `is_hdr_transfer_encoding` | `wire.goose` | Masked-word case-insensitive check for `Transfer-Encoding` (cross-file helper) |
| `apply_connection_header` | `wire.goose` | Applies `Connection` keep-alive/close flags (cross-file helper) |
| `header` | `wire.goose` | Case-insensitive header lookup on `RequestView` or `ResponseHeadView` |
| `has_header` | `wire.goose` | Returns true when `RequestView` contains `name` |
| `wants_close` | `wire.goose` | Checks HTTP/1.0 and `Connection: close` semantics |
| `query_param_raw` | `wire.goose` | Zero-copy raw query parameter lookup on `RequestView` |
| `query_param` | `wire.goose` | Percent-decoded query parameter lookup into `out` |
| `apply_content_length_header` | `wire.goose` | Validates and records `Content-Length` (cross-file helper) |
| `apply_transfer_encoding_header` | `wire.goose` | Validates and records `Transfer-Encoding` (cross-file helper) |
| `parse_next_chunk_span` | `wire.goose` | Parses next chunk span and trailing CRLF (cross-file helper) |
| `scan_chunked_framing` | `wire.goose` | Validates complete chunked framing length (cross-file helper) |
| `decode_chunked_body` | `wire.goose` | Decodes chunked transfer body into `out` |
| `parse_request_view` | `wire.goose` | Parses an HTTP/1.1 request into a zero-copy `RequestView` |
| `reset_response` | `wire.goose` | Resets a `ResponseView` for reuse (cross-file helper) |
| `set_text_view` | `wire.goose` | Sets `text/plain` zero-copy body view on `ResponseView` |
| `set_json_view` | `wire.goose` | Sets `application/json` zero-copy body view on `ResponseView` |
| `set_body_buf` | `wire.goose` | Copies response body and content type into `ResponseView` |
| `write_body` | `wire.goose` | Appends bytes into `ResponseView.body_buf` |
| `add_header` | `wire.goose` | Validates and appends an extra response header |
| `is_empty_body_status` | `wire.goose` | Checks `1xx`, `204`, `304` empty-body statuses (cross-file helper) |
| `status_phrase` | `wire.goose` | Canonical HTTP reason phrase lookup (cross-file helper) |
| `serialize_response_head` | `wire.goose` | Serializes status line and headers into `out` |
| `serialize_response` | `wire.goose` | Serializes full HTTP/1.1 response into `out` |
| `send_response_vectored` | `wire.goose` | Sends response headers and body via `send2` |
| `param_by_name` | `router.goose` | Resolves a captured route parameter slice from `path` |
| `canonicalize_path` | `router.goose` | Normalizes dot segments per RFC 3986 Section 5.2.4 |
| `add_route` | `router.goose` | Inserts a static, param, or wildcard route entry |
| `match_route` | `router.goose` | Matches method and path with `HEAD` fallback and `405 Allow` |
| `route_param` | `pipeline.goose` | Looks up a captured route parameter from `StageCtx` |
| `chain_stages` | `pipeline.goose` | Composes two middleware stages at compile time |
| `on_ingress` | `pipeline.goose` | Ingress stage hook for `NoOpStage` and `StageChain` |
| `on_egress` | `pipeline.goose` | Egress stage hook for `NoOpStage` and `StageChain` |
| `dispatch_request` | `pipeline.goose` | Routes and executes `<Stage>` and `<Handler>` into `ResponseView` |
| `serve_wire_pipelined` | `pipeline.goose` | Serves pipelined requests from a borrowed wire slice |
| `serve_ring_pipelined` | `pipeline.goose` | Serves pipelined requests from a `core::RingBuffer` |
| `serve_stream` | `pipeline.goose` | Serves HTTP/1.1 requests over any `<Io>` stream |
| `serve_tcp_listener` | `pipeline.goose` | Accepts and serves connections from a `TcpListener` |
| `encode_client_request` | `client.goose` | Serializes an HTTP/1.1 client request with header checks |
| `parse_response_view` | `client.goose` | Parses an HTTP/1.1 response into `ResponseHeadView` |
| `exchange_stream` | `client.goose` | Runs one client request/response exchange over `<Io>` |
| `init_fast_ctx` | `fast.goose` | Initializes per-worker `H1FastCtx` with validated `Server:` header and flags |
| `fast_update_date` | `fast.goose` | Refreshes RFC 9110 `Date:` header cache once per Unix second |
| `parse_fast_request` | `fast.goose` | Single-pass strict RFC 9112 parser returning 96 B `H1Req` (optional 256 B memo) |
| `fast_header` | `fast.goose` | Case-insensitive header lookup over `H1Req.headers_raw` |
| `fast_host` | `fast.goose` | O(1) slice accessor for validated `Host` header on `H1Req` |
| `fast_wants_close` | `fast.goose` | Checks HTTP/1.0 and `Connection: close` semantics on `H1Req` |
| `fast_match_param` | `fast.goose` | Zero-copy single-segment `:id` prefix matcher rejecting extra slashes and dots |
| `fast_json_escape_append` | `fast.goose` | RFC 8259 JSON string escaping with single-copy plain fast path |
| `fast_reply_static` | `fast.goose` | Writes complete HTTP/1.1 response straight into TX buffer |
| `fast_reply_begin` | `fast.goose` | Starts a custom-header HTTP/1.1 response directly in TX buffer |
| `fast_reply_header` | `fast.goose` | Appends a validated response header (rejects CR/LF and framing headers) |
| `fast_reply_end` | `fast.goose` | Finishes a custom-header response with `Content-Length`, `Connection`, and body |
| `fast_reply_error` | `fast.goose` | Writes a plain-text error response with `Connection: close` into TX buffer |
| `fast_serve_batch` | `fast.goose` | Parses and writes pipelined HTTP/1.1 batches into caller TX buffer |
| `on_conn_data` | `fast.goose` | `h1/event_loop.goose` callback adapter for `H1FastCtx<Handler>` |
| `on_conn_done` | `fast.goose` | Clears stashed overflow reply when a reactor turn finishes or aborts |
| `loop_backend_available` | `event_loop.goose` | Reports whether a reactor backend is compiled and permitted |
| `install_loop_signals` | `event_loop.goose` | Installs `SIGINT`/`SIGTERM` drain handlers and ignores `SIGPIPE` |
| `request_loop_stop` | `event_loop.goose` | Requests graceful drain across all worker loops |
| `reset_loop_stop` | `event_loop.goose` | Clears the process stop flag before starting a new test loop |
| `loop_stop_requested` | `event_loop.goose` | Reports whether a stop signal or `request_loop_stop()` fired |
| `loop_pin_cpu` | `event_loop.goose` | Pins the calling worker thread to a CPU core on Linux |
| `bind_loop_listener` | `event_loop.goose` | Binds a non-blocking TCP listener with optional `SO_REUSEPORT` |
| `loop_listener_port` | `event_loop.goose` | Returns the bound TCP port for a listener descriptor |
| `close_loop_listener` | `event_loop.goose` | Idempotently closes a listener descriptor and resets it to `-1` |
| `run_loop_on_listener` | `event_loop.goose` | Runs one reactor worker loop on an already-bound listener |
| `serve_loop` | `event_loop.goose` | Binds a listener and runs the reactor worker loop until drain |

## Submodules

### `h1/transport.goose`: L4 TCP and in-memory streams

```goose
struct TcpListener { fd: i64, port: u16 }
struct TcpStream { fd: i64 }
struct MemoryStream { rx: core::PipeBuffer, tx: core::PipeBuffer, closed: bool }

fn tcp_listen(host: const u8[:], port: u16 = 0, backlog: i32 = 128) -> TcpListener, bool
fn accept(lis: const TcpListener&, timeout_ms: u32 = 1000) -> TcpStream, bool
fn close(lis: TcpListener&)
fn tcp_connect(host: const u8[:], port: u16, timeout_ms: u32 = 5000) -> TcpStream, bool
fn send(s: TcpStream&, data: const u8[:]) -> i32
fn send_all<Io>(io: Io&, data: const u8[:]) -> bool
fn send2(s: TcpStream&, hdr: const u8[:], body: const u8[:]) -> i32
fn recv_slice(s: TcpStream&, dst: u8[:], timeout_ms: u32 = 5000) -> i32
fn close(s: TcpStream&)
fn recv_into_ring<Io>(io: Io&, rb: core::RingBuffer&, timeout_ms: u32 = 5000) -> i32
fn feed_input(ms: MemoryStream&, data: const u8[:]) -> bool
fn drain_output(ms: MemoryStream&, out: u8[:]) -> i64
```

`TcpStream` and `MemoryStream` satisfy `core::stream_send<Io>`,
`core::stream_recv<Io>`, and `core::stream_close<Io>`. `recv_into_ring` reads
directly from `<Io>` into `core::RingBuffer`'s writable span without an
intermediate bounce buffer.

### `h1/wire.goose`: zero-copy HTTP/1.1 request and response codec

```goose
enum ParseStatus { Complete, Incomplete, BadRequest, HeadersTooLarge, PayloadTooLarge, NotImplemented }
enum QueryMatch { Missing, Valueless, Value }
struct HeaderSlice { name_start: u16, name_end: u16, val_start: u16, val_end: u16 }
struct RequestView { raw, method, target, path, query, body, host: const u8[:], headers: HeaderSlice[..64], content_length: i64, flags: u16 }
struct ResponseView { status_code: u16, content_type: u8[..64], extra_hdrs: u8[..512], body: const u8[:], body_buf: u8[..2048], close_conn: bool }

fn parse_request_view(wire: const u8[:]) -> RequestView, i64, ParseStatus
fn decode_chunked_body<B>(raw_chunked: const u8[:], out: B&) -> i64, ParseStatus
fn header(req: const RequestView&, name: const u8[:]) -> const u8[:]
fn has_header(req: const RequestView&, name: const u8[:]) -> bool
fn wants_close(req: const RequestView&) -> bool
fn query_param_raw(req: const RequestView&, key: const u8[:]) -> const u8[:], QueryMatch
fn query_param<B>(req: const RequestView&, key: const u8[:], out: B&) -> QueryMatch
fn set_text_view(res: ResponseView&, status: u16, body_view: const u8[:])
fn set_json_view(res: ResponseView&, status: u16, body_view: const u8[:])
fn set_body_buf(res: ResponseView&, status: u16, content_type: const u8[:], body: const u8[:]) -> bool
fn write_body(res: ResponseView&, chunk: const u8[:]) -> bool
fn add_header(res: ResponseView&, name: const u8[:], val: const u8[:]) -> bool
fn serialize_response_head<B>(res: const ResponseView&, is_head_req: bool, out: B&) -> bool
fn serialize_response<B>(res: const ResponseView&, is_head_req: bool, out: B&) -> bool
fn send_response_vectored(s: TcpStream&, res: const ResponseView&, is_head_req: bool) -> bool
```

`RequestView` (~640 B on the stack) borrows `method`, `target`, `path`, `query`,
`host`, `body`, and up to 64 header offset spans directly from the ingress
buffer. The parser enforces RFC 9112 framing rules: rejecting
`Transfer-Encoding` and `Content-Length` co-presence, duplicate `Host`, missing
HTTP/1.1 `Host`, bare CR/LF, and invalid header tokens. `send_response_vectored`
writes headers into a 1 KB stack buffer and sends headers and body in one
syscall via `wing_tcp_send2`.

### `h1/router.goose`: compact zero-copy router

```goose
struct RouteParamSpan { name: u8[..24], val_start: u16, val_end: u16 }
struct RouteParams { spans: RouteParamSpan[8], len: i64 }
struct Router { routes: RouteEntry[..64] }
enum RouteMatch { Found { handler_id: i32, stage_mask: u64 }, NotFound, MethodNotAllowed { allow: u8[..64] } }

fn canonicalize_path<B>(raw_path: const u8[:], out: B&) -> bool
fn add_route(router: Router&, method: const u8[:], pattern: const u8[:], handler_id: i32, stage_mask: u64 = 0) -> bool
fn match_route<B>(router: const Router&, method: const u8[:], raw_path: const u8[:], params: RouteParams&, out_canon: B&) -> RouteMatch
fn param_by_name(params: const RouteParams&, name: const u8[:], path: const u8[:]) -> const u8[:], bool
```

`Router` (~11 KB on the stack) supports static paths, `:param` and `{param}`
segments, `*wildcard` and `{*wildcard}` catch-alls, RFC 3986 Section 5.2.4 dot
canonicalization, insertion-order independent precedence (static > param >
wildcard), automatic `HEAD` to `GET` fallback (RFC 9110 Section 9.3.2), and
`405 Method Not Allowed` with `Allow` headers.

### `h1/pipeline.goose`: compile-time stage pipeline

```goose
enum StageVerdict { Continue, ShortCircuit, Abort }
struct StageCtx { handler_id: i32, stage_mask: u64, params: RouteParams, canon_path: u8[..512] }
struct NoOpStage {}
struct StageChain<First, Next> { first: First, next: Next }

fn chain_stages<First, Next>(first: First, next: Next) -> StageChain<First, Next>
fn route_param(ctx: const StageCtx&, name: const u8[:]) -> const u8[:], bool
fn dispatch_request<Stage, Handler>(router: const Router&, req: const RequestView&, stage: Stage&, handler: Handler&, res: ResponseView&) -> bool
fn serve_wire_pipelined<Stage, Handler, OutBuf>(router: const Router&, wire_in: const u8[:], stage: Stage&, handler: Handler&, wire_out: OutBuf&) -> i64, i64, bool, bool
fn serve_ring_pipelined<Stage, Handler, OutBuf>(router: const Router&, rx_ring: core::RingBuffer&, stage: Stage&, handler: Handler&, wire_out: OutBuf&) -> i64, bool, bool
fn serve_stream<Io, Stage, Handler>(io: Io&, router: const Router&, stage: Stage&, handler: Handler&, timeout_ms: u32 = 2000) -> i64
fn serve_tcp_listener<Stage, Handler>(lis: const TcpListener&, router: const Router&, stage: Stage&, handler: Handler&, max_conns: i64 = 1, timeout_ms: u32 = 2000) -> i64
```

Custom middleware stages implement `fn h1::on_ingress(...) -> h1::StageVerdict`
and `fn h1::on_egress(...)` and compose at compile time with `h1::chain_stages`.
Unwired stages are absent from memory and generated C. `serve_stream` uses
growable `u8[>..]` request and response buffers bounded by `MAX_H1_HEAD_BYTES`
and `MAX_H1_BODY_BYTES`.

### `h1/client.goose`: minimal zero-copy HTTP/1.1 client

```goose
struct ResponseHeadView { raw: const u8[:], status_code: u16, headers: HeaderSlice[..64], body: const u8[:], content_length: i64, flags: u16 }

fn header(res: const ResponseHeadView&, name: const u8[:]) -> const u8[:]
fn encode_client_request<B>(method: const u8[:], target: const u8[:], host: const u8[:], extra_hdrs: const u8[:], body: const u8[:], out: B&) -> bool
fn parse_response_view(wire: const u8[:], is_head_req: bool) -> ResponseHeadView, i64, ParseStatus
fn exchange_stream<Io, RxBuf>(io: Io&, method: const u8[:], target: const u8[:], host: const u8[:], extra_hdrs: const u8[:], req_body: const u8[:], rx_buf: RxBuf&, timeout_ms: u32 = 5000) -> ResponseHeadView, bool
```

## Footprint comparison

Measured on a minimal routed `GET /health` HTTP/1.1 service on Windows x64
(MinGW GCC 16.2, `--debug -O0` executable build):

| Metric | Full `wing` + `server::HttpServer` | Modular `wing_h1` + `h1::Router` |
| :--- | :---: | :---: |
| Generated C (`-O0`) | 8.26 MB (3,933 ms) | 277.6 KB (77 ms) |
| Generated C (`-O2`) | 16.66 MB (6,167 ms) | 476.4 KB (100 ms) |
| Native build (`--debug -O0`) | 39,891 ms | 3,980 ms cold / 1,002 ms warm |
| Executable size (`--debug -O0`) | 7.14 MB | 903.8 KB |
| `tls_`, `http2_`, `http3_`, `quic_`, `grpc_` symbols | Present | 0 |
| Default 2 MB Windows stack | Requires larger stack | Passes |

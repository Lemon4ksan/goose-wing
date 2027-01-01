// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module map: Input -> {h1_step, h2_step}(conn, input, consumed, out, now_ns) -> Effect
// State diagram:
//   Active --(wire err)--> PendingClose --(Send err/GOAWAY)--> Flush -> Close
// Usage:
//   guard is_fatal_proto_err(err) else { return Effect.NeedBytes { min_bytes: 1 }; }
//   let code = proto_err_to_h2_code(err);
//   let eff = effect_close_pending(pending_close, pending_wire_code);
// Non-goals: socket I/O, timers, TLS, buffer ownership, codec state.
//
// =========================================================================
// Single-loop Sans-IO symmetry (Client, Server, Proxy share one Effect loop)
//
//   Caller owns: rx_buf (const u8[:]), out (u8[:]), clock (now_ns: u64)
//   Signature:   step(conn, input, consumed: i64&, out: u8[:], now_ns: u64)
//                  -> Effect
//
//   Client:  SendHead -> Send -> Bytes -> Deliver(Headers/Data/Trailers)
//   Server:  Bytes -> Deliver(Headers/Data/Trailers) -> SendHead -> Send
//   Proxy:   H2 Deliver(Headers { head })
//              -> H1 Input.SendHead { view: head }  (same frame, 0 copy)
//              -> H1 Effect.Send { data: out[..n] }
//
//   Ownership & lifetime:
//     * Effect.Deliver borrows input.data or codec scratch/quill.entries;
//       valid only until the next step() call on that codec.
//     * Effect.Send borrows caller-owned out[..written]; caller drains or
//       copies it before reusing out for the next step().
//     * If out.len cannot fit the outbound frame/head, step() emits
//       Effect.Close { err: ProtoError.OutputFull, ... } without truncating.
//     * consumed advances strictly by decoded bytes for the emitted Effect.
//
//   Error-then-close sequencing (pending_close):
//     1. Fatal wire error requiring a reply stores pending_close + wire code
//        and returns Effect.Send (H1 4xx response or H2 GOAWAY).
//     2. Next Input.Flush (or step entry) calls effect_close_pending(),
//        clearing both pending fields and returning Effect.Close.
// =========================================================================
namespace wing_spar;

import std;
import .quill;

// RFC 9113 Section 7: Error Codes - HTTP/2 wire codes mapped from ProtoError.
const H2_ERR_NO_ERROR:           u32 = 0x00;
const H2_ERR_PROTOCOL_ERROR:     u32 = 0x01;
const H2_ERR_INTERNAL_ERROR:     u32 = 0x02;
const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x03;
const H2_ERR_SETTINGS_TIMEOUT:   u32 = 0x04;
const H2_ERR_FRAME_SIZE_ERROR:   u32 = 0x06;
const H2_ERR_COMPRESSION_ERROR:  u32 = 0x09;
const H2_ERR_ENHANCE_YOUR_CALM:  u32 = 0x0B;

// RFC 9110 Section 15.5: Client Error 4xx (and RFC 6585 Sections 4 and 5).
const HTTP_STATUS_BAD_REQUEST:       i32 = 400;
const HTTP_STATUS_REQUEST_TIMEOUT:   i32 = 408;
const HTTP_STATUS_CONTENT_TOO_LARGE: i32 = 413;
const HTTP_STATUS_TOO_MANY_REQUESTS: i32 = 429;
const HTTP_STATUS_HDRS_TOO_LARGE:    i32 = 431;
// RFC 9110 Section 15.6: Server Error 5xx
const HTTP_STATUS_INTERNAL_ERROR: i32 = 500;

// Endpoint perspective for protocol preface, framing, and pseudo-headers.
enum Role {
    // Sends the HTTP/2 client preface, initiates odd-numbered streams, and parses HTTP responses.
    Client,
    // Expects the HTTP/2 client preface, accepts odd-numbered streams, and parses HTTP requests.
    // Error replies (4xx/5xx in H1) are emitted only in `Server` mode.
    Server,
}

// Inbound event fed to `h1_step` or `h2_step`.
// Invariant(Lifetime): `Bytes.data`, `SendData.data`, and `SendHead.view`
//   must remain valid for the duration of a single `step()` call. `out: u8[:]`
//   is caller-owned scratch written only up to `Effect.Send.data.len`.
enum Input {
    // Raw peer bytes read from the transport; set `eof = true` after peer half-close.
    Bytes { data: const u8[:], eof: bool },
    // Current monotonic timestamp in nanoseconds used to enforce header/CONTINUATION timeouts.
    Tick { now_ns: u64 },
    // Outbound request/response header block, or trailing headers on H2 when
    // `QUILL_MSG_IS_TRAILER` is set in `view.msg_flags`. On H1, `QUILL_MSG_IS_TRAILER` is not
    // encoded as trailers (it runs through start-line encoding and yields `InvalidHeader` ->
    // `Effect.Close` without request/status fields). `stream_id` is ignored by H1.
    SendHead { stream_id: u32, view: QuillView, end_stream: bool },
    // Outbound body bytes for `stream_id`; set `end_stream = true` to finish the message/stream.
    SendData { stream_id: u32, data: const u8[:], end_stream: bool },
    // Header-only DATA step: debits flow-control windows and emits the 9-byte DATA frame header.
    // Callers send the permitted payload (reported via `consumed`) separately as a DMA/iov slab.
    SendDataHeader { stream_id: u32, payload_len: u32, end_stream: bool },
    // Requests stream reset with an HTTP/2 error code (`wire_code`). H1 closes the connection
    // immediately with `ProtoError.PeerClosed`.
    ResetStream { stream_id: u32, code: u32 },
    // Requests graceful shutdown (H2 emits GOAWAY; H1 disables keep-alive and closes only when
    // already idle in `StartLine` or `Done`).
    GoAway { last_stream_id: u32, code: u32 },
    // Flushes pending control output: emits H2 client preface/SETTINGS, auto WINDOW_UPDATE, or
    // completes pending error-then-close. On H1 (without `pending_close`), returns `NeedBytes`.
    Flush,
}

// Decoded HTTP message or control event delivered via `Effect.Deliver`.
// Invariant(Lifetime): Slices inside `HttpEvent` (`head`, `chunk`, `trailers`)
//   borrow `input.data` or codec-internal `quill.entries`/`scratch` and expire
//   on the next `step()` call on that codec; consume or transcode immediately.
enum HttpEvent {
    // Complete request or response header block. `stream_id` is always `H1_STREAM_ID` (1) for H1.
    Headers { stream_id: u32, head: QuillView, end_stream: bool },
    // Body bytes for `stream_id`. `end_stream = true` marks the final chunk (may have empty `chunk`).
    Data { stream_id: u32, chunk: const u8[:], end_stream: bool },
    // Trailing header block after the message body. Always terminates the inbound side of the stream.
    Trailers { stream_id: u32, trailers: QuillView },
    // Peer reset `stream_id` with RFC 9113 error code `code` (H2 only; H1 never emits this).
    StreamReset { stream_id: u32, code: u32 },
    // Peer sent GOAWAY frame advertising `last_stream_id` and error `code` (H2 only).
    GoAway { last_stream_id: u32, code: u32 },
}

// Action returned by `h1_step` or `h2_step` telling the caller what I/O or timer step to perform.
// Defense(Error-Then-Close): Codecs never drop a connection before emitting
//   their diagnostic reply. Store `pending_close` + `pending_wire_code`, return
//   `Effect.Send`, and emit `Effect.Close` via `effect_close_pending()` next.
enum Effect {
    // Caller should wait for at least `min_bytes` of input (or next outbound command) and call again.
    NeedBytes { min_bytes: i64 },
    // Caller must transmit `data` (a slice of the caller's `out` buffer) before reusing `out`.
    Send { data: const u8[:] },
    // Caller should handle the decoded HTTP event before calling `step()` again on this codec.
    Deliver { ev: HttpEvent },
    // Caller should arm a timer for `deadline_ns` and deliver `Input.Tick` when it expires.
    Timer { deadline_ns: u64 },
    // Terminal event: close the transport. `wire_code` holds the H2 error code or H1 HTTP status
    // (0 when no wire error code applies).
    Close { err: ProtoError, wire_code: u32 },
}

// Returns true when `err` terminates the connection after flushing any pending
// wire diagnostic. `None` and `Incomplete` are non-fatal.
inline fn is_fatal_proto_err(err: ProtoError) -> bool {
    return err != ProtoError.None && err != ProtoError.Incomplete;
}

// Maps `ProtoError` to its RFC 9113 Section 7 HTTP/2 error code.
// Flood and size-limit violations map to `ENHANCE_YOUR_CALM`; `Timeout` maps
// to `SETTINGS_TIMEOUT` (0x04).
inline fn proto_err_to_h2_code(err: ProtoError) -> u32 {
    return match err {
        None => H2_ERR_NO_ERROR,
        Incomplete => H2_ERR_NO_ERROR,
        BadFrame => H2_ERR_PROTOCOL_ERROR,
        FrameSize => H2_ERR_FRAME_SIZE_ERROR,
        FlowControl => H2_ERR_FLOW_CONTROL_ERROR,
        ProtocolError => H2_ERR_PROTOCOL_ERROR,
        CompressionError => H2_ERR_COMPRESSION_ERROR,
        SmuggleClTe => H2_ERR_PROTOCOL_ERROR,
        DuplicateHost => H2_ERR_PROTOCOL_ERROR,
        InvalidHeader => H2_ERR_PROTOCOL_ERROR,
        HeadersTooLarge => H2_ERR_ENHANCE_YOUR_CALM,
        BodyTooLarge => H2_ERR_ENHANCE_YOUR_CALM,
        RapidReset => H2_ERR_ENHANCE_YOUR_CALM,
        ContinuationFlood => H2_ERR_ENHANCE_YOUR_CALM,
        Timeout => H2_ERR_SETTINGS_TIMEOUT,
        PeerClosed => H2_ERR_NO_ERROR,
        OutputFull => H2_ERR_INTERNAL_ERROR,
    };
}

// Maps `ProtoError` to an HTTP/1.1 response status code for server error replies.
// Returns `0` for non-error states (`None`, `Incomplete`) and `PeerClosed`.
inline fn proto_err_to_http_status(err: ProtoError) -> i32 {
    return match err {
        None => 0,
        Incomplete => 0,
        BadFrame => HTTP_STATUS_BAD_REQUEST,
        FrameSize => HTTP_STATUS_BAD_REQUEST,
        FlowControl => HTTP_STATUS_BAD_REQUEST,
        ProtocolError => HTTP_STATUS_BAD_REQUEST,
        CompressionError => HTTP_STATUS_BAD_REQUEST,
        SmuggleClTe => HTTP_STATUS_BAD_REQUEST,
        DuplicateHost => HTTP_STATUS_BAD_REQUEST,
        InvalidHeader => HTTP_STATUS_BAD_REQUEST,
        HeadersTooLarge => HTTP_STATUS_HDRS_TOO_LARGE,
        BodyTooLarge => HTTP_STATUS_CONTENT_TOO_LARGE,
        RapidReset => HTTP_STATUS_TOO_MANY_REQUESTS,
        ContinuationFlood => HTTP_STATUS_HDRS_TOO_LARGE,
        Timeout => HTTP_STATUS_REQUEST_TIMEOUT,
        PeerClosed => 0,
        OutputFull => HTTP_STATUS_INTERNAL_ERROR,
    };
}

// Consumes pending error-then-close state and emits the terminal `Effect.Close`.
// Clears both fields so repeated calls cannot replay the same error.
inline fn effect_close_pending(pending_err: ProtoError&, pending_code: u32&) -> Effect {
    let err = pending_err;
    let code = pending_code;
    pending_err = ProtoError.None;
    pending_code = 0;
    return Effect.Close { err: err, wire_code: code };
}

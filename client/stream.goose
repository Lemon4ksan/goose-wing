// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Incremental streaming, chunked transfer encoding (RFC 9112 Section 7.1),
// and chunked upload/download progress pipeline.
// ============================================================================
// Client Streaming & Chunked Codec (client/stream.goose, RFC 9112 §7.1)
// ----------------------------------------------------------------------------
//   Upload: ChunkWriter -> write_chunk / add_trailer / finish_chunk_writer
//   Download: ChunkedStreamDecoder -> feed_chunked_stream -> is_complete/has_error
//     -> StreamReader -> read_chunk / read_all / trailer / stream_progress
//   Flow & cancel: ClientStreamWindow / AbortSignal (trigger_abort, reset_abort)
//
// Usage:
//   var reader = client::new_stream_reader(resp);
//   let prog = reader.stream_progress();
// ============================================================================
namespace wing_client;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.http;
import http.request;
import http.response;
import http.headers;
import http.headers.chunked;
import wire.h1_exchange;
import .stream_facade_internal;

namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// ---- Chunk Stream Writer (for Chunked Uploads) ---------------------------

struct ChunkWriter {
    trailers: http::HeaderMap = http::HeaderMap { .. },
    finished: bool            = false,
    buffer:   u8[>..]         = [],
}

fn write_chunk(writer: ChunkWriter&, data: const u8[:]) {
    guard !writer.finished && data.len > 0 else { return; }
    let _ = http::encode_chunk(data, writer.buffer);
}

fn add_trailer(writer: ChunkWriter&, name: const u8[:], val: const u8[:]) -> bool {
    guard !writer.finished && http::is_valid_header_name(name) && !rfc::is_disallowed_trailer_field(name) else {
        return false;
    }
    guard writer.trailers.entries.len < 16 else { return false; }
    return http::append_header(writer.trailers, name, val);
}

fn finish_chunk_writer(writer: ChunkWriter&) {
    guard !writer.finished else { return; }
    writer.finished = true;
    if writer.trailers.entries.len == 0 {
        let _ = http::encode_chunk_end(writer.buffer);
        return;
    }
    writer.buffer.append("0\r\n");
    for &e in writer.trailers.entries {
        let _ = http::encode_chunk_trailer(
            http::entry_name(writer.trailers, e),
            http::entry_value(writer.trailers, e),
            writer.buffer,
        );
    }
    writer.buffer.append("\r\n");
}

// ---- Incremental Chunked Stream Decoder (RFC 9112) -----------------------

// ChunkedStreamState tracks the incremental RFC 9112 Section 7.1 chunked
// transfer-decoding state machine inside `ChunkedStreamDecoder`.
// Default state is `ChunkSizeLine`.
enum ChunkedStreamState {
    // Reading the hex chunk-size line and optional chunk extensions through CRLF.
    ChunkSizeLine,
    // Reading `chunk_bytes_remaining` raw chunk payload octets into `out`.
    ChunkData,
    // Consuming the trailing CRLF that follows a chunk payload before the next size line.
    ChunkDataCrlf,
    // Reading optional trailer header lines after the terminating `0`-size chunk.
    Trailers,
    // Final terminating empty line was parsed; `is_complete` returns true.
    Complete,
    // Malformed framing, limit violation, or output buffer failure; `has_error` returns
    // true. `feed_chunked_stream` stops immediately and rolls back `out` on Error.
    Error,
}

struct ChunkedStreamDecoder {
    state:                 ChunkedStreamState = ChunkedStreamState.ChunkSizeLine,
    expected_chunk_size:   u64                = 0,
    chunk_bytes_remaining: u64                = 0,
    crlf_step:             i32                = 0,
    line_buf:              u8[..1024]         = [],
    trailers:              http::HeaderMap,
    trailer_count:         i32                      = 0,
    total_trailer_bytes:   i64                      = 0,
    bytes_consumed_total:  u64                      = 0,
    error_code:            http::ChunkedDecodeError = http::ChunkedDecodeError.None,
}

fn is_complete(dec: const ChunkedStreamDecoder&) -> bool {
    return dec.state == ChunkedStreamState.Complete;
}

fn has_error(dec: const ChunkedStreamDecoder&) -> bool {
    return dec.state == ChunkedStreamState.Error;
}

// Feeds incoming wire slice into incremental decoder and emits decoded payload bytes into `out`.
// When `max_emit >= 0`, pauses consumption once `max_emit` bytes have been emitted.
// Leaves `cursor` unchanged when `out.try_append` fails; sets `dec.state = Error`.
//
// Example:
//   input = "Hello\r\n", cursor = 0, dec.chunk_bytes_remaining = 5
//   returns: ok = true, cursor = 5 (out receives "Hello", dec.state = ChunkDataCrlf)
fn step_chunk_data<B>(
    dec:             ChunkedStreamDecoder&,
    input:           const u8[:],
    cursor:          i64&,
    out:             B&,
    initial_out_len: i64,
    max_emit:        i64,
) -> bool {
    let start_pos = cursor;
    guard start_pos >= 0 && start_pos <= input.len else {
        dec.state = ChunkedStreamState.Error;
        return false;
    }
    let avail = input.len - start_pos;
    let needed = if dec.chunk_bytes_remaining > (avail as u64) {
        avail
    } else {
        dec.chunk_bytes_remaining as i64
    };
    var to_take = min(avail, needed);
    if max_emit >= 0 {
        let emitted = goose_core::sub_sat_i64(out.len, initial_out_len);
        let cap_rem = max(goose_core::sub_sat_i64(max_emit, emitted), 0);
        to_take = min(to_take, cap_rem);
    }

    let end_pos = start_pos + to_take;
    guard start_pos >= 0 && start_pos <= end_pos && end_pos <= input.len else {
        dec.state = ChunkedStreamState.Error;
        return false;
    }
    guard out.try_append(input[start_pos..end_pos]) else {
        dec.state = ChunkedStreamState.Error;
        return false;
    }
    cursor = end_pos;
    dec.bytes_consumed_total = goose_core::add_sat_u64(dec.bytes_consumed_total, to_take as! u64);
    dec.chunk_bytes_remaining = goose_core::sub_sat_u64(dec.chunk_bytes_remaining, to_take as! u64);

    if dec.chunk_bytes_remaining == 0 {
        dec.state = ChunkedStreamState.ChunkDataCrlf;
        dec.crlf_step = 0;
    }
    return true;
}

// Feeds wire bytes into the streaming chunked decoder, writing decoded body bytes into `out`.
// Returns `(bytes_consumed_from_input, ok)`.
//
// Example:
//   input = "5\r\nHello\r\n0\r\n\r\n"
//   returns: consumed = 15, ok = true (out = "Hello", dec.state = Complete)
fn feed_chunked_stream<B>(
    dec:      ChunkedStreamDecoder&,
    input:    const u8[:],
    out:      B&,
    max_emit: i64 = -1,
) -> i64, bool {
    guard dec.state != ChunkedStreamState.Error && dec.state != ChunkedStreamState.Complete else {
        return 0, dec.state == ChunkedStreamState.Complete;
    }

    var cursor: i64 = 0;
    let initial_out_len = out.len;
    var committed = false;
    defer if !committed { out.resize(initial_out_len); };

    loop {
        guard cursor >= 0 && cursor < input.len &&
            dec.state != ChunkedStreamState.Complete && dec.state != ChunkedStreamState.Error else {
            break;
        }
        if max_emit >= 0 && (out.len - initial_out_len) >= max_emit {
            break;
        }

        if dec.state == ChunkedStreamState.ChunkSizeLine {
            let b = input[cursor];
            cursor++;
            guard client_internal::step_chunk_size_line(dec, b) else { return cursor, false; }
        } else if dec.state == ChunkedStreamState.ChunkDataCrlf {
            let b = input[cursor];
            cursor++;
            guard client_internal::step_chunk_data_crlf(dec, b) else { return cursor, false; }
        } else if dec.state == ChunkedStreamState.Trailers {
            let b = input[cursor];
            cursor++;
            guard client_internal::step_chunk_trailer(dec, b) else { return cursor, false; }
        } else if dec.state == ChunkedStreamState.ChunkData {
            guard step_chunk_data(dec, input, cursor, out, initial_out_len, max_emit) else {
                return cursor, false;
            }
        }
    }

    committed = true;
    return cursor, true;
}

// ---- Incremental Stream Reader & Progress Tracking -----------------------

// StreamReadStatus reports the outcome of a single `StreamReader.read_chunk` call on
// an already-buffered `http::Response`. Unlike `ResponseStreamReadStatus`, it has no
// `Aborted` variant because `StreamReader` does not take an `AbortSignal`.
enum StreamReadStatus {
    // One or more decoded body bytes were written into `out`; call `read_chunk` again.
    Data,
    // The response body ended cleanly; `reader.finished` is now true.
    Eof,
    // Chunked decoding failed or the output buffer rejected the write.
    Error,
}

struct StreamProgress {
    bytes_processed: u64  = 0,
    total_bytes:     i64  = -1,
    percent:         f64  = 0.0,
    is_finished:     bool = false,
}

struct StreamReader {
    cursor:         i64                  = 0,
    content_length: i64                  = -1,
    is_chunked:     bool                 = false,
    chunk_decoder:  ChunkedStreamDecoder = ChunkedStreamDecoder { .. },
    bytes_read:     u64                  = 0,
    finished:       bool                 = false,
    raw_data:       u8[>..]              = [],
}

// Parses a decimal Content-Length header value with 64-bit overflow validation (RFC 9110 Section 8.6).
//
// Example:
//   cl = "1024"
//   returns: 1024, ok = true
fn parse_content_length_value(cl: const u8[:]) -> i64, bool {
    let clean = cl.trim_lws();
    let val, ok = clean.parse_u64_dec();
    guard ok && val <= 9223372036854775807 else { return -1, false; }
    return val as! i64, true;
}

// Defense(stream-reader-framing): Matches chunked via header_has_token and clamps non-chunked
// raw_data to Content-Length; removing misses compound TEs (gzip, chunked) or exposes trailing
// bytes.
fn new_stream_reader(resp: const http::Response&) -> StreamReader {
    var reader = StreamReader { .. };
    let te = http::header(resp, "Transfer-Encoding");
    if http::header_has_token(te, "chunked") {
        reader.is_chunked = true;
    }

    let cl = http::header(resp, "Content-Length");
    if cl.len > 0 {
        let val, ok = parse_content_length_value(cl);
        reader.content_length = if ok { val } else { -1 };
    }
    let body_len = if !reader.is_chunked && reader.content_length >= 0 {
        min(resp.body.len, reader.content_length)
    } else {
        resp.body.len
    };
    if body_len > 0 && body_len <= resp.body.len {
        reader.raw_data.append(resp.body[..body_len]);
    }
    return reader;
}

// Reads the next chunk from the stream (up to max_bytes).
// Retains unconsumed chunk remainder across calls so small max_bytes reads
// do not truncate or discard chunk data.
// Returns (status, is_eof).
fn read_chunk<B>(reader: StreamReader&, max_bytes: i64, out: B&) -> StreamReadStatus, bool {
    guard !reader.finished else { return StreamReadStatus.Eof, true; }

    let remaining = reader.raw_data.len - reader.cursor;
    let dec_active = !is_complete(reader.chunk_decoder) && !has_error(reader.chunk_decoder);
    let has_chunk_work = reader.is_chunked && dec_active;
    guard remaining > 0 || has_chunk_work else {
        reader.finished = true;
        return StreamReadStatus.Eof, true;
    }

    out.clear();
    if reader.is_chunked {
        return client_internal::read_chunk_chunked(reader, max_bytes, out);
    }
    return client_internal::read_chunk_identity(reader, max_bytes, remaining, out);
}

// Reads all remaining data from the stream into `out`.
fn read_all<B>(reader: StreamReader&, out: B&) -> u64 {
    guard !reader.finished else { return 0; }
    let cur = reader.cursor;
    guard cur >= 0 && cur <= reader.raw_data.len else {
        reader.finished = true;
        return 0;
    }
    let remaining = reader.raw_data.len - cur;
    guard remaining > 0 || (reader.is_chunked && !is_complete(reader.chunk_decoder)) else {
        reader.finished = true;
        return 0;
    }

    if reader.is_chunked {
        let prev_len = out.len;
        var committed = false;
        defer if !committed { out.resize(prev_len); };
        let consumed, ok_dec = feed_chunked_stream(
            reader.chunk_decoder, reader.raw_data[cur..], out, -1,
        );
        reader.cursor = goose_core::add_sat_i64(cur, consumed);
        reader.finished = true;
        // RFC 9112 Section 7.1: Chunked Transfer Coding - Reject incomplete or malformed chunked stream and roll back out.
        guard ok_dec && is_complete(reader.chunk_decoder) else {
            reader.chunk_decoder.state = ChunkedStreamState.Error;
            return 0;
        }
        committed = true;
        let emitted = goose_core::sub_sat_i64(out.len, prev_len) as! u64;
        reader.bytes_read = goose_core::add_sat_u64(reader.bytes_read, emitted);
        return emitted;
    }

    guard out.try_append(reader.raw_data[cur..]) else {
        reader.finished = true;
        return 0;
    }
    reader.cursor = reader.raw_data.len;
    reader.bytes_read = goose_core::add_sat_u64(reader.bytes_read, remaining as! u64);
    reader.finished = true;
    return remaining as! u64;
}

// Looks up a decoded chunk trailer by case-insensitive name.
fn trailer(reader: const StreamReader&, name: const u8[:]) -> const u8[:] {
    return http::find_header(reader.chunk_decoder.trailers, name);
}

// Copies decoded chunk trailers to a target Response object.
fn copy_trailers_to_response(reader: const StreamReader&, resp: http::Response&) {
    http::append_all_headers(reader.chunk_decoder.trailers, resp.trailers);
}

// Calculates current stream progress.
fn stream_progress(reader: const StreamReader&) -> StreamProgress {
    var p = StreamProgress {
        bytes_processed: reader.bytes_read,
        total_bytes:     reader.content_length,
        is_finished:     reader.finished,
        ..
    };
    if reader.content_length > 0 {
        p.percent = min(100.0, (reader.bytes_read as! f64 / reader.content_length) * 100.0);
    }
    return p;
}

// ---- Client Pull-Rate Flow-Control Backpressure Window ---------------------

// Tracks bounded ingress credit for streaming downloads so slow consumers pause reads
// or defer H2 WINDOW_UPDATE / QUIC MAX_STREAM_DATA replenishment without growing buffers.
struct ClientStreamWindow {
    window_size:    u64 = 65536,
    bytes_received: u64 = 0,
    bytes_consumed: u64 = 0,
    advertised_max: u64 = 65536,
    unacked_bytes:  u64 = 0,
    threshold_pct:  u32 = 50,
}

fn make_client_stream_window(window_size: u64 = 65536, threshold_pct: u32 = 50) -> ClientStreamWindow {
    let eff_win = max(window_size, 1);
    let eff_pct = clamp(threshold_pct as i64, 1, 100) as u32;
    return ClientStreamWindow {
        window_size:    eff_win,
        advertised_max: eff_win,
        threshold_pct:  eff_pct,
        ..
    };
}

// Records bytes arriving from the network without granting new peer send credit.
fn client_window_on_ingress(win: ClientStreamWindow&, received: u64) -> bool {
    guard received > 0 else { return true; }
    let next_rx = goose_core::add_sat_u64(win.bytes_received, received);
    guard next_rx <= win.advertised_max else { return false; }
    win.bytes_received = next_rx;
    return true;
}

// Returns how many more bytes the peer may send before the client receive window closes.
fn client_window_can_receive(win: const ClientStreamWindow&) -> u64 {
    return goose_core::sub_sat_u64(win.advertised_max, win.bytes_received);
}

// Records application bytes pulled from the stream and returns `(credit_delta, should_replenish)`.
fn client_window_on_consume(win: ClientStreamWindow&, consumed: u64) -> u64, bool {
    guard consumed > 0 else { return 0, false; }
    let unread = goose_core::sub_sat_u64(win.bytes_received, win.bytes_consumed);
    let take = min(consumed, unread);
    guard take > 0 else { return 0, false; }
    win.bytes_consumed = goose_core::add_sat_u64(win.bytes_consumed, take);
    win.unacked_bytes = goose_core::add_sat_u64(win.unacked_bytes, take);
    let scaled, _ = goose_core::div_rem_u64(goose_core::mul_sat_u64(win.window_size, win.threshold_pct), 100);
    let thresh = max(scaled, 1);
    guard win.unacked_bytes >= thresh else { return 0, false; }
    let delta = win.unacked_bytes;
    win.advertised_max = goose_core::add_sat_u64(win.advertised_max, delta);
    win.unacked_bytes = 0;
    return delta, true;
}

// ---- Live Incremental Response Streaming & AbortSignal ---------------------

// Non-standard status code used by `http::Error` when a request is cancelled via `AbortSignal`.
const STATUS_ABORTED: i32 = 499;

// Cooperative cancellation token checked across DNS, dial, TLS, header wait, and body chunk reads.
struct AbortSignal {
    aborted: bool      = false,
    reason:  u8[..128] = [],
}

fn trigger_abort(signal: AbortSignal&, reason: const u8[:] = "aborted") {
    signal.aborted = true;
    let take = min(reason.len, signal.reason.cap);
    if take > 0 && take <= reason.len {
        let _ = signal.reason.try_set(reason[..take]);
    } else {
        signal.reason.clear();
    }
}

fn reset_abort(signal: AbortSignal&) {
    signal.aborted = false;
    signal.reason.clear();
}

// ResponseStreamProto identifies the wire protocol backing a live `ResponseStream`.
// Default on `ResponseStream` is `Http1`.
enum ResponseStreamProto {
    // HTTP/1.1 connection managed through `session.pool`.
    Http1,
    // HTTP/2 multiplexed stream using `h2_stream_id` and `h2_pending_*_wu` flow control.
    Http2,
    // HTTP/3 stream over QUIC using `h3_slot_idx`, `h3_slot_gen`, and `h3_stream_id`.
    Http3,
}

// ResponseBodyFraming selects which body-reading routine `read_response_stream_chunk`
// dispatches for a live `ResponseStream`. Default is `Empty`.
enum ResponseBodyFraming {
    // No response body is expected (e.g., HEAD, 204, 304). `read_response_stream_chunk`
    // falls through to returning `(0, Eof)` and marks the stream completed.
    Empty,
    // Fixed-length HTTP/1.1 body bounded by `content_length`.
    ContentLength,
    // HTTP/1.1 `Transfer-Encoding: chunked` body decoded via `chunk_decoder`.
    Chunked,
    // HTTP/1.1 body terminated by connection close; connection is not pooled afterward.
    CloseDelimited,
    // HTTP/2 DATA frames on `h2_stream_id` until `END_STREAM`.
    Http2Stream,
    // HTTP/3 DATA stream identified by `h3_slot_idx` and `h3_stream_id`.
    Http3Stream,
}

// ResponseStreamReadStatus reports the result of `read_response_stream_chunk` on a live
// socket-backed `ResponseStream`. Most non-`Data` statuses call `close_response_stream` before
// returning; early argument-validation failures (such as an empty `dst` on an active stream)
// return `Error` while leaving the stream active.
enum ResponseStreamReadStatus {
    // One or more body bytes were copied into `dst`; stream stays active.
    Data,
    // Stream reached clean end-of-body; `stream.completed` is set to true and closed.
    Eof,
    // Caller's `AbortSignal` fired before or during the read; `stream.aborted` is set to
    // true and the underlying stream/connection is cancelled and closed.
    Aborted,
    // Transport, framing, inactive-stream, or argument/buffer error occurred. Stream is closed
    // except on early argument-validation failures (for example, empty `dst` on an active stream).
    Error,
}

// Live incremental HTTP/1.1 or HTTP/2 response body stream over an acquired pooled connection.
// Returned by `client::open_response_stream` as soon as response headers arrive, without
// buffering the response body. Always pair with `client::close_response_stream`.
struct ResponseStream {
    active:             bool                 = false,
    completed:          bool                 = false,
    aborted:            bool                 = false,
    keep_alive:         bool                 = false,
    session_tag:        u64                  = 0,
    conn_id:            i32                  = -1,
    proto:              ResponseStreamProto  = ResponseStreamProto.Http1,
    framing:            ResponseBodyFraming  = ResponseBodyFraming.Empty,
    status_code:        i32                  = 0,
    redirect_count:     i32                  = 0,
    protocol:           u8[..16]             = [],
    effective_url:      u8[..2048]           = [],
    headers:            http::HeaderMap      = http::HeaderMap { .. },
    trailers:           http::HeaderMap      = http::HeaderMap { .. },
    content_length:     i64                  = -1,
    bytes_read:         u64                  = 0,
    max_body_bytes:     u64                  = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
    read_timeout_ms:    u32                  = 5000,
    h2_stream_id:       u32                  = 0,
    h2_is_head:         bool                 = false,
    h2_saw_goaway:      bool                 = false,
    h2_retire_conn:     bool                 = false,
    h2_pending_conn_wu: u32                  = 0,
    h2_pending_strm_wu: u32                  = 0,
    h3_slot_idx:        i64                  = -1,
    h3_slot_gen:        u64                  = 0,
    h3_stream_id:       u64                  = 0,
    h3_body_off:        i64                  = 0,
    h3_is_head:         bool                 = false,
    chunk_decoder:      ChunkedStreamDecoder = ChunkedStreamDecoder { .. },
    rx_buf:             u8[..65536]          = [],
    decoded_buf:        u8[..16384]          = [],
    decoded_pos:        i64                  = 0,
}

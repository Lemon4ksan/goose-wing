// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Outbound ServerCork Buffer Manager for TCP connections (uWebSockets 16 KB ServerCork Buffer pattern).
// Aggregates headers, frames, and small payload chunks into a single 16384-byte buffer
// before flushing via 1 system call.
// ============================================================================
// Outbound 16 KiB ServerCork Buffer Manager (server/cork.goose)
// ----------------------------------------------------------------------------
//   headers + frames + chunks -> ServerCork (16384-byte buffer)
//     -> cork_send_raw / server_cork_flush (single socket write)
//
// Usage:
//   var sc = server::new_server_cork(client_fd);
//   let _ = server::cork_begin_http1_chunked(sc, res, "goose-wing");
//   let _ = server::cork_write_sse_chunk(sc, "hello", "message", "1");
// ============================================================================
namespace wing_server;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import rfc.http;
import http.headers;
import net.tcp;
import net.transport;
import http.response;
import realtime.sse;
import .h1_codec;
import .internal;
import .stream_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace server_internal = wing_server_internal;

const CORK_WOULD_BLOCK: i32 = -2;

struct ServerCork {
    buffer:  core::CorkBuffer = core::new_cork_buffer(),
    sock_fd: i64              = -1,
}

fn new_server_cork(fd: i64) -> ServerCork {
    return ServerCork { sock_fd: fd, .. };
}

fn cork_ensure_flushed(sc: ServerCork&) -> i32 {
    let flushed = server_cork_flush(sc);
    if flushed >= 0 && sc.buffer.cork_is_empty() {
        return 0;
    }
    return server_internal::cork_flush_error_code(flushed, sc.buffer.cork_is_empty());
}

// Dispatches a raw write to either an in-memory virtual pipe FD or a live OS TCP socket,
// preserving non-blocking WouldBlock (`-2`).
fn cork_send_raw(fd: i64, data: const u8[:]) -> i32 {
    guard fd > 0 && data.len > 0 else { return 0; }
    if net::is_virtual_pipe_fd(fd) {
        return net::virtual_fd_send(fd, data);
    }
    return net::tcp_send(fd, data);
}

// Dispatches a two-slice vectored write to either a virtual pipe FD or live OS TCP socket (`tcp_send2`).
fn cork_send_raw2(fd: i64, head: const u8[:], body: const u8[:]) -> i32 {
    guard fd > 0 else { return 0; }
    if head.len == 0 { return cork_send_raw(fd, body); }
    if body.len == 0 { return cork_send_raw(fd, head); }
    if net::is_virtual_pipe_fd(fd) {
        let w1 = net::virtual_fd_send(fd, head);
        if w1 <= 0 { return w1; }
        if w1 < head.len { return w1; }
        let w2 = net::virtual_fd_send(fd, body);
        if w2 > 0 { return goose_core::add_sat_i64(w1, w2) as i32; }
        // Defense(cork-vfd-err): Propagates virtual-pipe body errors instead of returning partial w1 as success.
        if w2 < 0 { return w2; }
        return w1;
    }
    return net::tcp_send2(fd, head, body);
}

// Writes data into the cork buffer. If it fits, data is buffered without any syscall.
// If the buffer would overflow, pending data is flushed first, then data is buffered or sent directly.
// Returns bytes written (>= 0), `-2` on non-blocking WouldBlock, or `-1` on socket error.
fn server_cork_write(sc: ServerCork&, data: const u8[:]) -> i32 {
    guard sc.sock_fd > 0 && data.len > 0 else { return 0; }
    if data.len > sc.buffer.cork_available() {
        let fl = cork_ensure_flushed(sc);
        guard fl == 0 else { return fl; }
        if data.len >= core::CORK_BUFFER_CAP {
            return cork_send_raw(sc.sock_fd, data);
        }
    }
    let written, _ = sc.buffer.cork_write(data);
    return written as i32;
}

// Writes two contiguous slices (e.g. headers and body) directly into the cork buffer
// without combining them into an intermediate buffer first (zero-copy vectored buffering).
// Returns bytes written (>= 0), `-2` on non-blocking WouldBlock, or `-1` on socket error.
fn server_cork_write2(sc: ServerCork&, head: const u8[:], body: const u8[:]) -> i32 {
    guard sc.sock_fd > 0 else { return 0; }
    let total_len = goose_core::add_sat_i64(head.len, body.len);
    guard total_len > 0 else { return 0; }
    if total_len > sc.buffer.cork_available() {
        let fl = cork_ensure_flushed(sc);
        guard fl == 0 else { return fl; }
        if total_len >= core::CORK_BUFFER_CAP {
            return cork_send_raw2(sc.sock_fd, head, body);
        }
    }
    let _ = sc.buffer.cork_write(head);
    let _ = sc.buffer.cork_write(body);
    return total_len as i32;
}

// Serializes and writes an HTTP/1.1 response into the cork buffer.
// Zero-copy: formats headers in a small stack buffer and writes headers + body
// directly into the cork buffer or socket via vectored I/O without intermediate body copies.
fn server_cork_write_response<Res>(sc: ServerCork&, res: const Res&, server_name: const u8[:]) -> i32 {
    guard sc.sock_fd > 0 else { return 0; }
    let is_empty_status = rfc::is_empty_body_status(res.status_code);
    if !is_empty_status && (server_internal::response_has_chunked_te(res) || res.trailers.entries.len > 0) {
        return server_internal::write_cork_chunked_response_stream(sc, res, server_name);
    }

    var hdr_buf: u8[..8192] = [];
    guard server_internal::try_serialize_http1_headers(res, server_name, hdr_buf) else { return -1; }
    if res.body.len == 0 || is_empty_status {
        return server_cork_write(sc, hdr_buf[..]);
    }
    return server_cork_write2(sc, hdr_buf[..], res.body[..]);
}

// Flushes all pending data in the cork buffer to the socket in a single syscall.
// Returns bytes flushed (>= 0), `-2` on non-blocking WouldBlock, or `-1` on error.
fn server_cork_flush(sc: ServerCork&) -> i32 {
    guard sc.sock_fd > 0 && !sc.buffer.cork_is_empty() else { return 0; }
    let sent = cork_send_raw(sc.sock_fd, sc.buffer.cork_as_slice());
    if sent > 0 {
        sc.buffer.cork_consume(sent);
    }
    return sent;
}

// Configures an HTTP response for progressive UTF-8 text streaming with MIME-sniffing disabled.
fn init_text_stream_response(res: http::Response&) {
    res.status_code = rfc::STATUS_OK;
    http::set_header(res, rfc::HEADER_CONTENT_TYPE, "text/plain; charset=utf-8");
    http::set_header(res, "X-Content-Type-Options", "nosniff");
    http::set_header(res, "Cache-Control", "no-cache");
    http::set_header(res, rfc::HEADER_TRANSFER_ENCODING, "chunked");
    http::remove_header(res, rfc::HEADER_CONTENT_LENGTH);
    res.body.clear();
}

// Writes response status + headers for an open HTTP/1.1 chunked stream into `sc`
// without writing the terminating `0\r\n\r\n` chunk.
fn cork_begin_http1_chunked(
    sc:          ServerCork&,
    res:         http::Response&,
    server_name: const u8[:],
) -> i32 {
    // RFC 9112 Section 6.1: Transfer-Encoding - forbidden in 1xx/204/304 and HTTP/1.0 responses
    guard sc.sock_fd > 0
        && !rfc::is_empty_body_status(res.status_code)
        && res.protocol[..] != "HTTP/1.0" else {
        return -1;
    }
    http::set_header(res, rfc::HEADER_TRANSFER_ENCODING, "chunked");
    http::remove_header(res, rfc::HEADER_CONTENT_LENGTH);
    res.body.clear();
    var hdr_wire: u8[..8192] = [];
    guard server_internal::try_serialize_http1_chunked_response(res, server_name, 4096, hdr_wire) else {
        return -1;
    }
    let term_idx = goose_core::fast_find_crlfcrlf(hdr_wire[..]);
    guard term_idx >= 0 else { return -1; }
    let hdr_end = min(goose_core::add_sat_i64(term_idx, 4), hdr_wire.len);
    guard hdr_end >= 0 && hdr_end <= hdr_wire.len else { return -1; }
    return server_cork_write(sc, hdr_wire[..hdr_end]);
}

fn cork_send_chunk_direct(
    sc:            ServerCork&,
    chunk_hdr:     const u8[:],
    payload:       const u8[:],
    head_body_len: i64,
    frame_len:     i64,
) -> i32 {
    let w1 = cork_send_raw2(sc.sock_fd, chunk_hdr, payload);
    guard w1 >= 0 else { return w1; }
    // Defense(cork-chunk-partial): Buffers unsent chunk tail when it fits in sc.buffer so retries
    // never desync the HTTP/1.1 chunk stream; returns -1 on unrecoverable partial overflow.
    if w1 < head_body_len {
        let unsent_total = goose_core::add_sat_i64(head_body_len - w1, 2);
        guard unsent_total <= sc.buffer.cork_available() else { return -1; }
        var skip = w1 as i64;
        if skip < chunk_hdr.len {
            let _ = sc.buffer.cork_write(chunk_hdr[skip..]);
            skip = 0;
        } else {
            skip -= chunk_hdr.len;
        }
        if skip < payload.len {
            let _ = sc.buffer.cork_write(payload[skip..]);
        }
        let _ = sc.buffer.cork_write("\r\n");
        return frame_len as i32;
    }
    let w2 = cork_send_raw(sc.sock_fd, "\r\n");
    if w2 == 2 {
        return goose_core::add_sat_i64(w1, 2) as i32;
    }
    if w2 == CORK_WOULD_BLOCK || w2 == 0 {
        guard sc.buffer.cork_available() >= 2 else { return -1; }
        let _ = sc.buffer.cork_write("\r\n");
        return frame_len as i32;
    }
    if w2 == 1 {
        guard sc.buffer.cork_available() >= 1 else { return -1; }
        let _ = sc.buffer.cork_write("\n");
        return frame_len as i32;
    }
    return -1;
}

// RFC 9112 Section 7.1: Chunked Transfer Coding - writes `<hex>\r\n<payload>\r\n` into `sc`.
// Chunks fitting below `CORK_BUFFER_CAP` coalesce in `sc.buffer`; larger chunks bypass copy
// via vectored `cork_send_raw2` without any 16 KB ceiling. Empty `payload` is a no-op.
fn cork_write_http1_chunk(sc: ServerCork&, payload: const u8[:]) -> i32 {
    guard sc.sock_fd > 0 else { return -1; }
    guard payload.len > 0 else { return 0; }
    var chunk_hdr: u8[..24] = [];
    (payload.len as u64).format_u64_hex(chunk_hdr, false);
    guard chunk_hdr.try_append("\r\n") else { return -1; }
    let head_body_len = goose_core::add_sat_i64(chunk_hdr.len, payload.len);
    let frame_len = goose_core::add_sat_i64(head_body_len, 2);
    if frame_len > sc.buffer.cork_available() {
        let fl = cork_ensure_flushed(sc);
        guard fl == 0 else { return fl; }
        if frame_len >= core::CORK_BUFFER_CAP {
            return cork_send_chunk_direct(sc, chunk_hdr[..], payload, head_body_len, frame_len);
        }
    }
    let _ = sc.buffer.cork_write(chunk_hdr[..]);
    let _ = sc.buffer.cork_write(payload);
    let _ = sc.buffer.cork_write("\r\n");
    return frame_len as i32;
}

// RFC 9112 Section 7.1: Chunked Transfer Coding - writes terminating `0\r\n\r\n` and flushes `sc`.
fn cork_end_http1_chunked(sc: ServerCork&, flush_now: bool = true) -> i32 {
    let w = server_cork_write(sc, "0\r\n\r\n");
    guard w >= 0 else { return w; }
    if flush_now {
        let fl = cork_ensure_flushed(sc);
        guard fl == 0 else { return fl; }
    }
    return w;
}

// Formats a W3C SSE frame on the stack via `sse_format_event` and writes it as an
// HTTP/1.1 chunk into `sc`, flushing immediately for real-time delivery.
fn cork_write_sse_chunk(
    sc:         ServerCork&,
    event_type: const u8[:],
    data:       const u8[:],
    id:         const u8[:] = "",
    retry_ms:   u32         = 0,
    flush_now:  bool        = true,
) -> i32 {
    var frame: u8[..4096] = [];
    guard realtime::sse_format_event(frame, event_type, data, id, retry_ms) else { return -1; }
    guard frame.len > 0 else { return 0; }
    let written = cork_write_http1_chunk(sc, frame[..]);
    guard written >= 0 else { return -1; }
    if flush_now {
        let flushed = server_cork_flush(sc);
        guard flushed >= 0 else { return -1; }
    }
    return written;
}

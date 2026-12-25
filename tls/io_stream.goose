// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation generic TLS 1.3 stream wrapping any compile-time <Io> transport.
// Satisfies core::stream_send, core::stream_recv, and core::stream_close with zero net dependency.
// ============================================================================
// Generic TLS <Io> Stream Adapter (tls/io_stream.goose)
// ----------------------------------------------------------------------------
//   <Io> + TlsEndpoint -> TlsIoStream<Io>
//   stream ops         -> tls_io_open / handshake / send / recv_slice / close
//
// Usage:
//   var s, st = tls::tls_io_open(io, cfg);
//   let hs_st = tls::tls_io_handshake(s);
// ============================================================================
namespace wing_tls;

import std;
import core;
import .types;
import .backend;

namespace core = wing_core;

// Monomorphized TLS stream pairing a sans-IO TlsEndpoint with any <Io> transport
// implementing `send(io, data)`, `recv_slice(io, dst, timeout_ms)`, and `close(io)`.
struct TlsIoStream<Io> {
    io: Io,
    ep: TlsEndpoint = TlsEndpoint { .. },
}

// Drains all pending outbound ciphertext records from `s.ep` into `s.io`.
fn tls_io_flush_wire<Io>(s: TlsIoStream<Io>&) -> bool {
    var wire: u8[4096] = [0; 4096];
    for _ in 64 {
        let n, st = tls_endpoint_drain_wire(s.ep, wire[..]);
        guard st == TlsBackendStatus.Ok else { return false; }
        guard n > 0 else { return true; }
        guard n <= wire.len else { return false; }
        var off: i64 = 0;
        while off >= 0 && off < n {
            let sent = core::stream_send(s.io, wire[off..n]);
            guard sent > 0 && sent <= n - off else { return false; }
            off += sent;
        }
    }
    return tls_endpoint_pending_wire(s.ep) == 0;
}

// Pulls one ciphertext chunk from `s.io` and feeds it into `s.ep`.
// Returns > 0 on progress, 0 on clean EOF, -2 on timeout/WouldBlock, or -1 on error.
fn tls_io_pull_wire<Io>(s: TlsIoStream<Io>&, timeout_ms: u32 = 5000) -> i32 {
    var wire: u8[4096] = [0; 4096];
    let recvd = core::stream_recv(s.io, wire[..], timeout_ms);
    if recvd <= 0 { return recvd; }
    let n = recvd as i64;
    guard n <= wire.len else { return -1; }
    var off: i64 = 0;
    while off >= 0 && off < n {
        let fed, st = tls_endpoint_feed_wire(s.ep, wire[off..n]);
        guard st == TlsBackendStatus.Ok && fed > 0 && fed <= n - off else { return -1; }
        off += fed;
    }
    return recvd;
}

// Opens a sans-IO TlsEndpoint around `io` without performing the handshake yet.
fn tls_io_open<Io>(io: Io, cfg: const TlsBackendConfig&) -> TlsIoStream<Io>, TlsBackendStatus {
    let ep, st = tls_endpoint_open(cfg);
    return TlsIoStream<Io> { io: io, ep: ep }, st;
}

// Drives the TLS handshake on `s` to completion (or returns WantRead/WantWrite/Error).
fn tls_io_handshake<Io>(s: TlsIoStream<Io>&, timeout_ms: u32 = 5000) -> TlsBackendStatus {
    for _ in 64 {
        let st = tls_endpoint_step_handshake(s.ep);
        guard tls_io_flush_wire(s) else { return TlsBackendStatus.Error; }
        if st == TlsBackendStatus.Ok { return TlsBackendStatus.Ok; }
        if st == TlsBackendStatus.WantWrite { continue; }
        guard st == TlsBackendStatus.WantRead else { return st; }
        let pull = tls_io_pull_wire(s, timeout_ms);
        if pull == -2 { return TlsBackendStatus.WantRead; }
        guard pull > 0 else { return TlsBackendStatus.HandshakeError; }
    }
    return TlsBackendStatus.HandshakeError;
}

const MAX_TLS_IO_STREAM_BYTES: i64 = 0x7FFFFFFF;

// Encrypts `data` through `s.ep` and flushes ciphertext to `s.io`.
// Conforms to `core::stream_send<TlsIoStream<Io>>`.
fn send<Io>(s: TlsIoStream<Io>&, data: const u8[:]) -> i32 {
    let n = min(data.len, MAX_TLS_IO_STREAM_BYTES);
    guard n > 0 && n <= data.len else { return 0; }
    guard !s.ep.closed && s.ep.established else { return -1; }
    var off:    i64 = 0;
    var stalls: i32 = 0;
    while off >= 0 && off < n {
        let nw, st = tls_endpoint_write_app(s.ep, data[off..n]);
        guard tls_io_flush_wire(s) else { return -1; }
        if nw > 0 {
            guard nw <= n - off else { return -1; }
            off += nw;
            stalls = 0;
            continue;
        }
        guard st == TlsBackendStatus.WantWrite && stalls < 8 else { return -1; }
        stalls += 1;
    }
    guard off >= 0 && off <= MAX_TLS_IO_STREAM_BYTES else { return -1; }
    return off as i32;
}

// Decrypts application plaintext into `dst`, pulling ciphertext from `s.io` as needed.
// Conforms to `core::stream_recv<TlsIoStream<Io>>`.
fn recv_slice<Io>(s: TlsIoStream<Io>&, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    let dst_len = min(dst.len, MAX_TLS_IO_STREAM_BYTES);
    guard dst_len > 0 && dst_len <= dst.len && !s.ep.closed && s.ep.established else { return -1; }
    for _ in 64 {
        let nr, st = tls_endpoint_read_app(s.ep, dst[..dst_len]);
        if nr > 0 {
            guard nr <= dst_len else { return -1; }
            return nr as i32;
        }
        if st == TlsBackendStatus.Closed { return 0; }
        guard st == TlsBackendStatus.WantRead else { return -1; }
        let pull = tls_io_pull_wire(s, timeout_ms);
        if pull == -2 { return -2; }
        // RFC 8446 Section 6.1: Closure Alerts - Transport EOF before authenticated close_notify
        // indicates an unauthenticated truncation and MUST return error (-1).
        guard pull > 0 else { return -1; }
    }
    return -1;
}

// Sends a graceful TLS CloseNotify alert, wipes secrets, and closes `s.io` (idempotent).
// Conforms to `core::stream_close<TlsIoStream<Io>>`.
fn close<Io>(s: TlsIoStream<Io>&) {
    if !s.ep.closed {
        if s.ep.established {
            let _ = tls_endpoint_shutdown(s.ep);
            let _ = tls_io_flush_wire(s);
        }
        tls_endpoint_close(s.ep);
    }
    core::stream_close(s.io);
}

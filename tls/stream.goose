// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Non-blocking socket <-> sans-IO TlsEndpoint reactor stream pump.
// Drives live non-blocking TCP descriptors and virtual DST pipes uniformly across
// PureGoose, SystemOpenSsl (with client/server mTLS), SystemSchannel, and SecureTransport.
// ============================================================================
// Non-Blocking TLS Reactor Stream (tls/stream.goose)
// ----------------------------------------------------------------------------
//   fd + TlsBackendConfig -> tls_stream_open -> TlsStream
//   poll loop -> tls_stream_step_handshake / write / read / flush_wire
//   events    -> tls_stream_poll_events / shutdown / close
//
// Usage:
//   var s, st = tls::tls_stream_open(fd, cfg);
//   let ev = tls::tls_stream_poll_events(s);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import .internal;
import .session_net;
import .session_net_internal;
import core;
import net.tcp;
import net.transport;
import .backend;

namespace core = wing_core;
namespace net = wing_net;
namespace tls_internal = wing_tls_internal;

const MAX_TLS_STREAM_WIRE_BUFS: i32 = 16384;

// Lazy O(1)-pooled wire staging buffer allocated only on WantWrite or partial feed_wire.
struct TlsStreamWireBuf {
    pos:  i64         = 0,
    data: u8[..16640] = [],
}

var g_tls_stream_wire_pool: core::NestSlot<TlsStreamWireBuf>[>..] = [];
var g_tls_stream_wire_fs:   core::NestFreeState                   = core::NestFreeState { .. };

// Compact non-blocking TLS stream handle (~72 B inline; backpressure buffers are pooled lazily).
struct TlsStream {
    fd:            i64              = -1,
    ep:            TlsEndpoint      = TlsEndpoint { .. },
    tx_buf:        core::NestHandle = core::NestHandle { .. },
    rx_buf:        core::NestHandle = core::NestHandle { .. },
    rx_eof:        bool             = false,
    shutdown_sent: bool             = false,
}

fn release_stream_wire_locked(h: core::NestHandle&) {
    let cur = h;
    h = core::NestHandle { .. };
    guard cur.slot_idx >= 0 else { return; }
    let _ = core::nest_release_with(g_tls_stream_wire_pool[..], g_tls_stream_wire_fs, cur) { b =>
        core::secure_zeroize_slice(b.data[..]);
        b.data.clear();
        b.pos = 0;
    };
}

fn release_stream_wires(tx: core::NestHandle&, rx: core::NestHandle&) {
    guard tx.slot_idx >= 0 || rx.slot_idx >= 0 else { return; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    release_stream_wire_locked(tx);
    release_stream_wire_locked(rx);
}

fn stage_stream_wire(h: core::NestHandle&, wire: const u8[:]) -> bool {
    guard wire.len > 0 && wire.len <= 16640 else { return false; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    release_stream_wire_locked(h);
    var ok_copy = false;
    let nh, ok = core::nest_arena_acquire_with(g_tls_stream_wire_pool, g_tls_stream_wire_fs, MAX_TLS_STREAM_WIRE_BUFS) {
        b =>
        b.pos = 0;
        ok_copy = b.data.try_set(wire);
    };
    guard ok && ok_copy else {
        var drop_h = nh;
        release_stream_wire_locked(drop_h);
        return false;
    }
    h = nh;
    return true;
}

fn drain_stream_wire<F>(h: core::NestHandle&, scratch: u8[:]) -> i64 {
    guard h.slot_idx >= 0 else { return 0; }
    var rem: i64 = 0;
    block {
        tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        let idx = core::nest_lookup(g_tls_stream_wire_pool[..], h);
        guard idx >= 0 && idx < g_tls_stream_wire_pool.len else {
            h = core::NestHandle { .. };
            break;
        }
        let b .= g_tls_stream_wire_pool[idx].value;
        let pos = b.pos;
        let data = b.data[..];
        let ncopy = data.len - pos;
        guard pos >= 0 && pos < data.len && ncopy > 0 && ncopy <= scratch.len else {
            release_stream_wire_locked(h);
            break;
        }
        scratch[..ncopy].copy_from(data[pos..data.len]);
        rem = ncopy;
    };
    guard rem > 0 && rem <= scratch.len else { return 0; }
    let wire = scratch[..rem];
    defer core::secure_zeroize_slice(wire);
    let n = F(wire);
    guard n > 0 else { return 0; }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx2 = core::nest_lookup(g_tls_stream_wire_pool[..], h);
    guard idx2 >= 0 && idx2 < g_tls_stream_wire_pool.len else {
        h = core::NestHandle { .. };
        return n;
    }
    let b2 .= g_tls_stream_wire_pool[idx2].value;
    let next_pos = goose_core::add_sat_i64(b2.pos, n);
    if next_pos >= b2.data.len { release_stream_wire_locked(h); } else { b2.pos = next_pos; }
    return n;
}

// Opens a non-blocking TLS stream bound to an already-created socket or virtual pipe `fd`.
// The caller retains ownership of `fd` and closes it after `tls_stream_close`.
fn tls_stream_open(fd: i64, cfg: const TlsBackendConfig&) -> TlsStream, TlsBackendStatus {
    guard fd > 0 else { return TlsStream { .. }, TlsBackendStatus.Error; }
    let ep, st = tls_endpoint_open(cfg);
    guard st == TlsBackendStatus.Ok else { return TlsStream { .. }, st; }
    return TlsStream { fd: fd, ep: ep, .. }, TlsBackendStatus.Ok;
}

// Drains one ciphertext chunk from `s.ep` and sends it on `s.fd`, lazily staging any unsent tail.
fn tls_stream_send_one_chunk(s: TlsStream&, chunk: u8[:]) -> i64, bool, TlsBackendStatus {
    guard tls_endpoint_pending_wire(s.ep) > 0 else { return 0, false, TlsBackendStatus.Ok; }
    let drained, dst = tls_endpoint_drain_wire(s.ep, chunk);
    guard dst == TlsBackendStatus.Ok else { return 0, false, dst; }
    guard drained > 0 && drained <= chunk.len else { return 0, false, TlsBackendStatus.Ok; }

    let sent = net::fd_send(s.fd, chunk[..drained]);
    if sent == -2 {
        let ok_s = stage_stream_wire(s.tx_buf, chunk[..drained]);
        return 0, false, if ok_s { TlsBackendStatus.WantWrite } else { TlsBackendStatus.Error };
    }
    guard sent > 0 else { return 0, false, TlsBackendStatus.Error; }
    if sent < drained && sent <= chunk.len {
        let ok_s = stage_stream_wire(s.tx_buf, chunk[sent..drained]);
        return sent, false, if ok_s { TlsBackendStatus.WantWrite } else { TlsBackendStatus.Error };
    }
    return sent, true, TlsBackendStatus.Ok;
}

fn tls_stream_send_staged(s: TlsStream&, chunk: u8[:]) -> i64, TlsBackendStatus {
    var st = TlsBackendStatus.Ok;
    let n = drain_stream_wire(s.tx_buf, chunk) { wire =>
        let sent = net::fd_send(s.fd, wire);
        if sent <= 0 {
            st = if sent == -2 { TlsBackendStatus.WantWrite } else { TlsBackendStatus.Error };
            0
        } else {
            st = if sent < wire.len { TlsBackendStatus.WantWrite } else { TlsBackendStatus.Ok };
            sent
        }
    };
    return n, st;
}

// Drains pending outbound ciphertext from `s.ep` to `s.fd` without blocking.
// Preserves strict FIFO order across partial socket writes and `WouldBlock` (`WantWrite`).
fn tls_stream_flush_wire(s: TlsStream&) -> i64, TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed else { return 0, TlsBackendStatus.Closed; }
    guard s.tx_buf.slot_idx >= 0 || tls_endpoint_pending_wire(s.ep) > 0 else {
        return 0, TlsBackendStatus.Ok;
    }
    var chunk:      u8[16640] = [0; 16640];
    var total_sent: i64       = 0;

    if s.tx_buf.slot_idx >= 0 {
        let n0, st0 = tls_stream_send_staged(s, chunk[..]);
        total_sent = goose_core::add_sat_i64(total_sent, n0);
        guard st0 == TlsBackendStatus.Ok else { return total_sent, st0; }
    }

    for _ in 16 {
        let sent, more, st = tls_stream_send_one_chunk(s, chunk[..]);
        total_sent += sent;
        if !more { return total_sent, st; }
    }
    return total_sent, TlsBackendStatus.Ok;
}

// Non-blockingly reads ciphertext from `s.fd` and feeds it into `s.ep` without dropping bytes.
// RFC 8446 Section 6.1: Closure Alerts - transport EOF without close_notify yields UnexpectedEof.
fn tls_stream_pump_rx(s: TlsStream&) -> i64, TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed else { return 0, TlsBackendStatus.Closed; }
    var rx_buf: u8[16640] = [0; 16640];
    if s.rx_buf.slot_idx >= 0 {
        var fst0 = TlsBackendStatus.Ok;
        let fed0 = drain_stream_wire(s.rx_buf, rx_buf[..]) { wire =>
            let f, fs = tls_endpoint_feed_wire(s.ep, wire);
            fst0 = fs;
            f
        };
        if s.rx_buf.slot_idx >= 0 { return fed0, fst0; }
        if fed0 > 0 { return fed0, TlsBackendStatus.Ok; }
    }
    // Defense(tls-truncation): Surface raw TCP FIN without close_notify as UnexpectedEof, never Closed or Error.
    guard !s.rx_eof else { return 0, TlsBackendStatus.UnexpectedEof; }

    let recvd = net::fd_recv(s.fd, rx_buf[..], 0);
    if recvd == -2 { return 0, TlsBackendStatus.WantRead; }
    if recvd == 0 {
        s.rx_eof = true;
        return 0, TlsBackendStatus.UnexpectedEof;
    }
    guard recvd > 0 && recvd <= rx_buf.len else { return 0, TlsBackendStatus.Error; }

    let fed, fst = tls_endpoint_feed_wire(s.ep, rx_buf[..recvd]);
    if fed < recvd && fed >= 0 && fed <= rx_buf.len {
        guard stage_stream_wire(s.rx_buf, rx_buf[fed..recvd]) else {
            return fed, TlsBackendStatus.Error;
        }
    }
    return fed, fst;
}

// Executes one non-blocking handshake turn: flush flight, advance state machine, pump peer bytes.
fn tls_stream_handshake_turn(s: TlsStream&) -> bool, TlsBackendStatus {
    let _, fst0 = tls_stream_flush_wire(s);
    guard fst0 == TlsBackendStatus.Ok else { return false, fst0; }
    if tls_endpoint_is_established(s.ep) { return false, TlsBackendStatus.Ok; }

    let hst = tls_endpoint_step_handshake(s.ep);
    let _, fst1 = tls_stream_flush_wire(s);
    guard fst1 == TlsBackendStatus.Ok || fst1 == TlsBackendStatus.WantWrite else {
        return false, fst1;
    }
    if hst == TlsBackendStatus.Ok { return false, fst1; }
    guard hst == TlsBackendStatus.WantRead else { return false, hst; }

    let fed, pst = tls_stream_pump_rx(s);
    if fed > 0 { return true, TlsBackendStatus.Ok; }
    if pst == TlsBackendStatus.Closed ||
        pst == TlsBackendStatus.UnexpectedEof ||
        (pst == TlsBackendStatus.Error && s.rx_eof) {
        return false, TlsBackendStatus.HandshakeError;
    }
    return false, if fst1 == TlsBackendStatus.WantWrite { TlsBackendStatus.WantWrite } else { pst };
}

// Drives the TLS handshake non-blockingly over `s.fd`, flushing flights and pumping peer bytes.
fn tls_stream_step_handshake(s: TlsStream&) -> TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed else { return TlsBackendStatus.Closed; }
    for _ in 8 {
        let more, st = tls_stream_handshake_turn(s);
        if !more { return st; }
    }
    return TlsBackendStatus.WantRead;
}

// Encrypts `plaintext` and flushes ciphertext to `s.fd` without blocking.
// Returns `(plaintext_bytes_accepted, status)`. When `status == WantWrite` with `n > 0`,
// the bytes are already queued in TLS/wire buffers and the caller should arm `EPOLL_WRITE`.
fn tls_stream_write(s: TlsStream&, plaintext: const u8[:]) -> i64, TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed && !s.ep.peer_closed else { return 0, TlsBackendStatus.Closed; }
    guard s.ep.established else { return 0, TlsBackendStatus.HandshakeError; }

    let _, fst0 = tls_stream_flush_wire(s);
    guard fst0 == TlsBackendStatus.Ok else { return 0, fst0; }
    guard plaintext.len > 0 else { return 0, TlsBackendStatus.Ok; }

    let written, wst = tls_endpoint_write_app(s.ep, plaintext);
    guard written > 0 else { return 0, wst; }
    let _, fst1 = tls_stream_flush_wire(s);
    return written, fst1;
}

// Non-blockingly reads decrypted application bytes into `dst`, pumping `s.fd` as needed.
// Returns `WantRead` immediately when no complete TLS record is available, `Closed` on a
// verified `close_notify` alert, and `UnexpectedEof` on transport EOF without `close_notify`.
fn tls_stream_read(s: TlsStream&, dst: u8[:]) -> i64, TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed && !s.ep.peer_closed else { return 0, TlsBackendStatus.Closed; }
    guard s.ep.established else { return 0, TlsBackendStatus.HandshakeError; }
    guard dst.len > 0 else { return 0, TlsBackendStatus.Ok; }

    for _ in 4 {
        let n, rst = tls_endpoint_read_app(s.ep, dst);
        if n > 0 || rst != TlsBackendStatus.WantRead { return n, rst; }
        let fed, pst = tls_stream_pump_rx(s);
        if fed > 0 { continue; }
        if pst == TlsBackendStatus.Closed { return 0, TlsBackendStatus.Error; }
        return 0, pst;
    }
    return 0, TlsBackendStatus.WantRead;
}

// Computes exact reactor interest bitmask (`EPOLL_READ`, plus `EPOLL_WRITE` when outbound wire data is queued).
fn tls_stream_poll_events(s: const TlsStream&) -> u32 {
    var mask: u32 = net::EPOLL_READ;
    if s.tx_buf.slot_idx >= 0 || tls_endpoint_pending_wire(s.ep) > 0 {
        mask |= net::EPOLL_WRITE;
    }
    return mask;
}

// Initiates a graceful RFC 8446 CloseNotify alert and flushes it non-blockingly.
fn tls_stream_shutdown(s: TlsStream&) -> TlsBackendStatus {
    guard s.fd > 0 && !s.ep.closed else { return TlsBackendStatus.Closed; }
    if !s.shutdown_sent && tls_endpoint_is_established(s.ep) {
        let st = tls_endpoint_shutdown(s.ep);
        guard st == TlsBackendStatus.Ok else { return st; }
        s.shutdown_sent = true;
    }
    let _, fst = tls_stream_flush_wire(s);
    return fst;
}

// Idempotently sends best-effort CloseNotify, wipes pooled buffers, and closes the underlying TLS endpoint.
// Does not close `s.fd`; the caller owns the socket descriptor lifecycle.
fn tls_stream_close(s: TlsStream&) {
    if !s.ep.closed && s.fd > 0 && tls_endpoint_is_established(s.ep) {
        let _ = tls_stream_shutdown(s);
    }
    tls_endpoint_close(s.ep);
    release_stream_wires(s.tx_buf, s.rx_buf);
    s.rx_eof = false;
    s.shutdown_sent = false;
    s.fd = -1;
}

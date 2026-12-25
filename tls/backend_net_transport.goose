// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Socket/FD transport bridge driving sans-IO TlsEndpoint over net FDs.
// ============================================================================
// Blocking FD Bridge for TlsEndpoint (tls/backend_net_transport.goose)
// ----------------------------------------------------------------------------
//   fd + TlsBackendConfig -> endpoint_client/server_handshake_fd -> slot_id
//   slot_id -> endpoint_transport_send / recv_slice / close / active_kind
//
// Usage:
//   let slot_id, alpn, st = tls::endpoint_client_handshake_fd(fd, cfg, 5000);
//   let n = tls::endpoint_transport_recv_slice(fd, slot_id, buf[..], 5000);
// ============================================================================
namespace wing_tls;

import std;
import core;
import .types;
import .backend;
import .backend_transport_internal;
import net.tcp;
import net.transport;

namespace core = wing_core;
namespace net = wing_net;
namespace tls_internal = wing_tls_internal;

// Drives a client-side TLS handshake over live TCP or virtual pipe `fd` using `cfg`.
// Returns `(slot_id, negotiated_alpn, status)`; caller retains `fd` ownership on failure.
fn endpoint_client_handshake_fd(
    fd:         i64,
    cfg:        const TlsBackendConfig&,
    timeout_ms: u32 = 5000,
) -> i64, u8[..64], TlsBackendStatus {
    return tls_internal::endpoint_run_handshake_fd(fd, cfg, false, timeout_ms);
}

// Drives a server-side TLS handshake over live TCP or virtual pipe `fd` using `cfg`.
// Returns `(slot_id, negotiated_alpn, status)`; caller retains `fd` ownership on failure.
fn endpoint_server_handshake_fd(
    fd:         i64,
    cfg:        const TlsBackendConfig&,
    timeout_ms: u32 = 5000,
) -> i64, u8[..64], TlsBackendStatus {
    return tls_internal::endpoint_run_handshake_fd(fd, cfg, true, timeout_ms);
}

const MAX_BACKEND_TRANSPORT_IO_BYTES: i64 = 0x7FFFFFFF;

recursive fn endpoint_transport_send_loop(
    fd:       i64,
    slot_id:  i64,
    slot_gen: u64,
    ep:       TlsEndpoint&,
    data:     const u8[:],
) -> i32 {
    let n = data.len;
    var off:           i64 = 0;
    var zero_progress: i32 = 0;
    while off >= 0 && off < n {
        let nw, st = tls_endpoint_write_app(ep, data[off..n]);
        guard tls_internal::endpoint_drain_to_fd(ep, fd) else { return -1; }
        if nw > 0 {
            guard nw <= n - off else { return -1; }
            off += nw;
            zero_progress = 0;
            continue;
        }
        guard st == TlsBackendStatus.WantWrite && zero_progress < 8 else { return -1; }
        zero_progress += 1;
    }
    tls_internal::set_backend_transport_ep(slot_id, slot_gen, ep);
    guard off >= 0 && off <= MAX_BACKEND_TRANSPORT_IO_BYTES else { return -1; }
    return off as i32;
}

// Encrypts `data` via the backend `TlsEndpoint` at `slot_id` and flushes ciphertext to `fd`.
// Returns total plaintext bytes sent (> 0), 0 for empty slice, or -1 on error.
recursive fn endpoint_transport_send(fd: i64, slot_id: i64, data: const u8[:]) -> i32 {
    let n = min(data.len, MAX_BACKEND_TRANSPORT_IO_BYTES);
    guard n > 0 && n <= data.len else { return 0; }
    guard fd > 0 else { return -1; }
    var ep, slot_gen, ok_ep = tls_internal::get_backend_transport_ep(slot_id);
    guard ok_ep && !ep.closed && tls_endpoint_is_established(ep) else { return -1; }
    return endpoint_transport_send_loop(fd, slot_id, slot_gen, ep, data[..n]);
}

// Decrypts plaintext from the backend `TlsEndpoint` at `slot_id` into `dst`, pulling
// ciphertext from `fd` whenever the endpoint reports `WantRead`.
// Returns plaintext bytes read (> 0), 0 on clean EOF/CloseNotify, -2 on timeout, or -1 on error.
recursive fn endpoint_transport_recv_slice(
    fd:         i64,
    slot_id:    i64,
    dst:        u8[:],
    timeout_ms: u32 = 5000,
) -> i32 {
    let dst_len = min(dst.len, MAX_BACKEND_TRANSPORT_IO_BYTES);
    guard fd > 0 && dst_len > 0 && dst_len <= dst.len else { return -1; }
    var ep, slot_gen, ok_ep = tls_internal::get_backend_transport_ep(slot_id);
    guard ok_ep && !ep.closed && tls_endpoint_is_established(ep) else { return -1; }

    for _ in 32768 {
        let nr, st = tls_internal::endpoint_try_read_buffered(slot_id, slot_gen, ep, fd, dst[..dst_len]);
        if nr > 0 {
            tls_internal::set_backend_transport_ep(slot_id, slot_gen, ep);
            guard nr <= dst_len else { return -1; }
            return nr as i32;
        }
        if st == TlsBackendStatus.Closed {
            tls_internal::set_backend_transport_ep(slot_id, slot_gen, ep);
            return 0;
        }
        guard st == TlsBackendStatus.WantRead else { return -1; }

        let rx_st = tls_internal::endpoint_feed_slot_rx(slot_id, slot_gen, ep, fd, timeout_ms);
        if rx_st == -2 { return -2; }
        if rx_st <= 0 { return -1; }
    }
    return -1;
}

// Idempotently closes the backend endpoint slot and underlying socket/virtual pipe `fd`.
recursive fn endpoint_transport_close(fd: i64, slot_id: i64) {
    if slot_id >= 0 {
        if tls_internal::release_backend_transport_slot(slot_id) {
            net::fd_close(fd);
        }
        return;
    }
    net::fd_close(fd);
}

// Returns the active TLS backend serving `slot_id`, or `(PureGoose, false)` if closed/invalid.
fn endpoint_transport_active_kind(slot_id: i64) -> TlsBackendKind, bool {
    let ep, _, ok_ep = tls_internal::get_backend_transport_ep(slot_id);
    guard ok_ep && !ep.closed && tls_endpoint_is_established(ep) else {
        return TlsBackendKind.PureGoose, false;
    }
    return ep.active_kind, true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live TLS 1.3 Client Handshake Orchestrator over unified sans-IO TlsEndpoint engine.
// ============================================================================
// Blocking TLS 1.3 Client Handshake (tls/client_handshake.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   fd + ClientHandshakeConfig -> client_handshake
//     -> TlsEndpoint client handshake -> CipherSlot handle
//
// Usage:
//   let slot, ok = tls::client_handshake(fd, cfg);
//   if ok { tls::transport_close(fd, slot); }
// ============================================================================
namespace wing_tls;

import std;
import .backend_net_transport;
import .session_net;
import .session_net_internal;
import core;
import .types;
import .session;
import .backend;
import .backend_pure_internal;
import .backend_transport_internal;

namespace tls_internal = wing_tls_internal;

// Executes full TLS 1.3 client handshake over raw TCP socket, returning slot index (RFC 8446 §4).
fn client_handshake(fd: i64, config: const ClientHandshakeConfig&) -> u16, bool {
    let handle = alloc_cipher_slot_handle();
    let slot_idx = handle.slot_idx;
    guard slot_idx != 0xFFFF && handle.generation != 0 else { return 0xFFFF, false; }
    var committed = false;
    defer if !committed { let _ = free_cipher_slot_handle(handle); };
    guard fd > 0 else { return 0xFFFF, false; }

    var ep, ok_open = tls_internal::pure_open_blocking_client_endpoint(config, slot_idx);
    guard ok_open else { return 0xFFFF, false; }
    defer {
        let _ = tls_internal::pure_detach_cipher_slot(ep);
        tls_endpoint_close(ep);
    };

    guard tls_internal::tls_drive_blocking_endpoint_handshake(fd, ep, config.handshake_timeout_ms) else {
        return 0xFFFF, false;
    }
    let installed = tls_internal::pure_detach_cipher_slot(ep);
    guard installed == slot_idx && cipher_slot_generation(slot_idx) == handle.generation else {
        return 0xFFFF, false;
    }
    committed = true;
    return slot_idx, true;
}

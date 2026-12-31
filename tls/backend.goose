// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pluggable sans-IO TLS backend contract supporting PureGoose (RFC 8446 native TLS 1.3),
// dynamically-loaded OpenSSL/BoringSSL, and Windows Schannel without changing caller code.
// ============================================================================
// Pluggable Sans-IO TLS Backend (tls/backend.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   TlsBackendConfig -> tls_endpoint_open -> TlsEndpoint handle
//   wire bytes <-> feed_wire / step_handshake / drain_wire
//   app bytes  <-> write_app / read_app / shutdown / close
//
// Usage:
//   let ep, st = tls::tls_endpoint_open(cfg);
//   let step = tls::tls_endpoint_step_handshake(ep);
// ============================================================================
namespace wing_tls;

import std;
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake;
import .handshake_internal;
import .types;
import .x509;
import .pem;
import .ocsp;
import .ticket;
import .pq_ntt_internal;
import .pq_mlkem_internal;
import .session_internal;
import .session_codec_internal;
import .session;
import .handshake_io_client_internal;
import .handshake_io_server_internal;
import .handshake_wire_internal;
import .session_slot_internal;
import .session_wire_internal;
import .backend_native_internal;
import .backend_pure_internal;
import .backend_pure_hs_internal;
import .pki_nc_san_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// Reports whether `kind` is available in the current runtime environment.
fn tls_backend_available(kind: TlsBackendKind) -> bool {
    if kind == TlsBackendKind.PureGoose || kind == TlsBackendKind.Auto {
        return true;
    }
    if kind == TlsBackendKind.SystemOnly {
        return tls_internal::native_tls_backend_available(tls_internal::NATIVE_KIND_OPENSSL) != 0 ||
            tls_internal::native_tls_backend_available(tls_internal::NATIVE_KIND_SCHANNEL) != 0;
    }
    return tls_internal::native_tls_backend_available(tls_internal::kind_to_native_i32(kind)) != 0;
}

// Reports whether native EVP QUIC packet cryptography (AES-GCM, AES-ECB, HKDF, RAND_bytes) is available.
fn quic_crypto_native_available() -> bool {
    return tls_internal::native_quic_crypto_available() != 0;
}

// Reports whether the loaded native crypto library currently operates in FIPS mode.
fn quic_crypto_fips_active() -> bool {
    return tls_internal::native_quic_crypto_fips_active() != 0;
}

// Reports whether `kind` supports RFC 9001 QUIC-TLS 1.3 in the current runtime environment.
fn quic_tls_backend_available(kind: TlsBackendKind) -> bool {
    if kind == TlsBackendKind.PureGoose || kind == TlsBackendKind.Auto {
        return true;
    }
    if kind == TlsBackendKind.SystemOpenSsl || kind == TlsBackendKind.SystemOnly {
        return tls_internal::native_quic_tls_available() != 0;
    }
    return false;
}

// Opens a sans-IO TLS endpoint using the configured backend (`PureGoose`, `SystemOpenSsl`,
// `SystemSchannel`, or `Auto` with automatic fallback to `PureGoose`).
fn tls_endpoint_open(cfg: const TlsBackendConfig&) -> TlsEndpoint, TlsBackendStatus {
    return tls_internal::open_endpoint_with_role(cfg, cfg.is_server);
}

// Idempotently closes `ep`, zeroizing key material and freeing native handles.
fn tls_endpoint_close(ep: TlsEndpoint&) {
    guard !ep.closed else { return; }
    if ep.active_kind == TlsBackendKind.PureGoose {
        tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        let idx = ep.pure_slot as i64;
        if idx >= 0 && idx < tls_internal::g_pure_tls_slots.len {
            let ns .= tls_internal::g_pure_tls_slots[idx];
            if tls_internal::is_live_pure_slot(ns, ep.pure_gen) {
                tls_internal::reset_and_wipe_pure_slot_locked(idx);
            }
        }
    } else if ep.native_id > 0 {
        tls_internal::native_tls_backend_close(ep.native_id);
    }
    ep.pure_slot = -1;
    ep.pure_gen = 0;
    ep.native_id = -1;
    ep.established = false;
    ep.peer_closed = false;
    ep.closed = true;
}

// Feeds inbound wire ciphertext bytes into `ep`, returning `(bytes_accepted, status)`.
fn tls_endpoint_feed_wire(ep: TlsEndpoint&, ciphertext: const u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed else { return 0, TlsBackendStatus.Closed; }
    guard ciphertext.len > 0 else { return 0, TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var st_i32: i32 = 0;
        let n = tls_internal::native_tls_backend_feed_wire(ep.native_id, ciphertext, st_i32);
        return n, tls_internal::sync_endpoint_peer_close(ep, tls_internal::native_i32_to_status(st_i32));
    }
    let n, st = tls_internal::pure_endpoint_feed_wire(ep, ciphertext);
    return n, tls_internal::sync_endpoint_peer_close(ep, st);
}

// Drains pending outbound wire ciphertext bytes from `ep` into `dst`, returning `(bytes_drained, status)`.
fn tls_endpoint_drain_wire(ep: TlsEndpoint&, dst: u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed else { return 0, TlsBackendStatus.Closed; }
    guard dst.len > 0 else { return 0, TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var st_i32: i32 = 0;
        let n = tls_internal::native_tls_backend_drain_wire(ep.native_id, dst, st_i32);
        return n, tls_internal::native_i32_to_status(st_i32);
    }
    return tls_internal::pure_endpoint_drain_wire(ep, dst);
}

// Advances the sans-IO TLS handshake state machine until established or more I/O is needed.
fn tls_endpoint_step_handshake(ep: TlsEndpoint&) -> TlsBackendStatus {
    guard !ep.closed && !ep.peer_closed else { return TlsBackendStatus.Closed; }
    if ep.established { return TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return tls_internal::sync_endpoint_hs_status(
            ep, tls_internal::native_i32_to_status(tls_internal::native_tls_backend_step_handshake(ep.native_id)),
        );
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else {
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        return TlsBackendStatus.Closed;
    }
    guard tls_internal::is_live_pure_slot(tls_internal::g_pure_tls_slots[idx], ep.pure_gen) else {
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        return TlsBackendStatus.Closed;
    }
    guard !tls_internal::g_pure_tls_slots[idx].value.in_step else {
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        return TlsBackendStatus.WantRead;
    }
    tls_internal::g_pure_tls_slots[idx].value.in_step = true;
    tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer {
        tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        if idx >= 0 && idx < tls_internal::g_pure_tls_slots.len {
            tls_internal::g_pure_tls_slots[idx].value.in_step = false;
        }
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    };
    return tls_internal::sync_endpoint_hs_status(
        ep, tls_internal::pure_step_handshake_loop(tls_internal::g_pure_tls_slots[idx].value),
    );
}

// Encrypts application plaintext into `ep`'s outbound wire queue, returning `(bytes_written, status)`.
fn tls_endpoint_write_app(ep: TlsEndpoint&, plaintext: const u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed else { return 0, TlsBackendStatus.Closed; }
    guard ep.established else { return 0, TlsBackendStatus.HandshakeError; }
    guard plaintext.len > 0 else { return 0, TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var st_i32: i32 = 0;
        let n = tls_internal::native_tls_backend_write_app(ep.native_id, plaintext, st_i32);
        return n, tls_internal::sync_endpoint_peer_close(ep, tls_internal::native_i32_to_status(st_i32));
    }
    let n, st = tls_internal::pure_endpoint_write_app(ep, plaintext);
    return n, tls_internal::sync_endpoint_peer_close(ep, st);
}

// Decrypts inbound wire ciphertext into `dst`, returning `(bytes_read, status)`.
fn tls_endpoint_read_app(ep: TlsEndpoint&, dst: u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed else { return 0, TlsBackendStatus.Closed; }
    guard ep.established else { return 0, TlsBackendStatus.HandshakeError; }
    guard dst.len > 0 else { return 0, TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var st_i32: i32 = 0;
        let n = tls_internal::native_tls_backend_read_app(ep.native_id, dst, st_i32);
        return n, tls_internal::sync_endpoint_peer_close(ep, tls_internal::native_i32_to_status(st_i32));
    }
    let n, st = tls_internal::pure_endpoint_read_app(ep, dst);
    return n, tls_internal::sync_endpoint_peer_close(ep, st);
}

// Returns the normalized client-offered SNI hostname extracted from ClientHello (empty if omitted).
fn tls_endpoint_client_sni(ep: const TlsEndpoint&) -> u8[..255] {
    var out: u8[..255] = [];
    guard !ep.closed else { return out; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        guard ep.native_id > 0 else { return out; }
        var raw: u8[255] = [0; 255];
        let n = tls_internal::native_tls_backend_client_sni(ep.native_id, raw[..]);
        if n > 0 && n <= 255 {
            let _ = out.try_set(raw[..n]);
        }
        return out;
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else { return out; }
    let ns .= tls_internal::g_pure_tls_slots[idx];
    guard tls_internal::is_live_pure_slot(ns, ep.pure_gen) &&
        ns.value.is_server &&
        ns.value.client_hello_parsed else {
        return out;
    }
    let _ = out.try_set(ns.value.server_name[..]);
    return out;
}

// Reports whether `ep` resumed a previous TLS session via session ticket or PSK.
fn tls_endpoint_session_reused(ep: const TlsEndpoint&) -> bool {
    guard !ep.closed else { return false; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return ep.native_id > 0 && tls_internal::native_tls_backend_session_reused(ep.native_id) != 0;
    }
    return tls_internal::pure_endpoint_session_reused(ep);
}

// Installs PEM-encoded server certificate chain and matching private key on a deferred-SNI endpoint
// paused at `TlsBackendStatus.NeedSniCredentials`. Fails closed and releases temporary key material on error.
fn tls_endpoint_set_server_credentials_pem(
    ep:       TlsEndpoint&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> TlsBackendStatus {
    guard !ep.closed else { return TlsBackendStatus.Closed; }
    guard ep.active_kind == TlsBackendKind.PureGoose else { return TlsBackendStatus.Unavailable; }
    return tls_internal::pure_endpoint_set_server_credentials_pem(ep, cert_pem, key_pem);
}

// Rejects a deferred-SNI server endpoint paused at `TlsBackendStatus.NeedSniCredentials`
// by queuing a fatal TLS `unrecognized_name` (112) alert (RFC 6066 Section 3).
fn tls_endpoint_reject_sni(ep: TlsEndpoint&) -> TlsBackendStatus {
    guard !ep.closed else { return TlsBackendStatus.Closed; }
    guard ep.active_kind == TlsBackendKind.PureGoose else { return TlsBackendStatus.Unavailable; }
    return tls_internal::pure_endpoint_reject_sni(ep);
}

// Returns the negotiated ALPN protocol name (empty if none was negotiated).
fn tls_endpoint_selected_alpn(ep: const TlsEndpoint&) -> u8[..255] {
    var out: u8[..255] = [];
    guard !ep.closed else { return out; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var raw: u8[255] = [0; 255];
        let n = tls_internal::native_tls_backend_selected_alpn(ep.native_id, raw[..]);
        if n > 0 && n <= 255 {
            let _ = out.try_set(raw[..n]);
        }
        return out;
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else { return out; }
    let ns .= tls_internal::g_pure_tls_slots[idx];
    guard tls_internal::is_live_pure_slot(ns, ep.pure_gen) else { return out; }
    let _ = out.try_set(ns.value.selected_alpn[..]);
    return out;
}

// Returns the negotiated TLS key exchange group IANA ID, or 0 if unavailable.
fn tls_endpoint_selected_group(ep: const TlsEndpoint&) -> u16 {
    guard !ep.closed else { return 0; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        let gid = tls_internal::native_tls_backend_selected_group(ep.native_id);
        return if gid > 0 { gid as u16 } else { 0 };
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else { return 0; }
    let ns .= tls_internal::g_pure_tls_slots[idx];
    guard tls_internal::is_live_pure_slot(ns, ep.pure_gen) else { return 0; }
    return ns.value.selected_group;
}

// Extracts the authenticated peer leaf X.509 certificate in DER form.
fn tls_endpoint_peer_cert_der(ep: const TlsEndpoint&) -> u8[..8192], bool {
    var out: u8[..8192] = [];
    guard !ep.closed && tls_endpoint_is_established(ep) else { return out, false; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        var raw: u8[8192] = [0; 8192];
        let n = tls_internal::native_tls_backend_peer_cert_der(ep.native_id, raw[..]);
        guard n > 0 && n <= 8192 && out.try_set(raw[..n]) else { return out, false; }
        return out, true;
    }
    return tls_internal::pure_endpoint_peer_cert_der(ep);
}

// Decodes length-prefixed native peer certificate chain wire bytes into `out`.
//
// Example:
//   raw = [0,0,0,1, 0,0,0,4, ...cert], out = PeerCertChain {}
//   returns: ok = true, out.leaf_der set
fn decode_native_peer_cert_chain_wire(raw: const u8[:], out: PeerCertChain&) -> bool {
    out = PeerCertChain { .. };
    var cur = core::cursor_from(raw);
    let count, ok_cnt = cur.read_u32();
    guard ok_cnt && count >= 1 && count <= 4 else { return false; }
    let leaf_len, ok_ll = cur.read_u32();
    guard ok_ll && leaf_len > 0 && leaf_len <= 8192 else { return false; }
    let leaf_slice, ok_leaf = cur.read_bytes(leaf_len);
    guard ok_leaf && out.leaf_der.try_set(leaf_slice) else {
        out = PeerCertChain { .. };
        return false;
    }
    var extra_idx: u32 = 1;
    while extra_idx < count {
        let ext_len, ok_el = cur.read_u32();
        guard ok_el && ext_len > 0 && ext_len <= 4096 else {
            out = PeerCertChain { .. };
            return false;
        }
        let ext_slice, ok_ext = cur.read_bytes(ext_len);
        var ext_buf: u8[..4096] = [];
        guard ok_ext && ext_buf.try_set(ext_slice) && out.extra_certs_der.try_push(ext_buf) else {
            out = PeerCertChain { .. };
            return false;
        }
        extra_idx++;
    }
    return true;
}

// Extracts the peer leaf certificate and up to three extra chain certificates in DER order.
fn tls_endpoint_peer_cert_chain_der(ep: const TlsEndpoint&, out: PeerCertChain&) -> bool {
    out = PeerCertChain { .. };
    guard !ep.closed && tls_endpoint_is_established(ep) else { return false; }
    if ep.active_kind == TlsBackendKind.PureGoose {
        return tls_internal::pure_endpoint_peer_cert_chain_der(ep, out);
    }
    var raw: u8[24576] = [0; 24576];
    let n = tls_internal::native_tls_backend_peer_cert_chain_der(ep.native_id, raw[..]);
    guard n > 8 && n <= 24576 else { return false; }
    return decode_native_peer_cert_chain_wire(raw[..n], out);
}

// Reports whether a server endpoint authenticated the client (leaf cert verified or mTLS session resumed).
fn tls_endpoint_client_authenticated(ep: const TlsEndpoint&) -> bool {
    guard ep.is_server && !ep.closed && tls_endpoint_is_established(ep) else { return false; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return tls_internal::native_tls_backend_has_peer_cert(ep.native_id) != 0;
    }
    return tls_internal::pure_endpoint_client_authenticated(ep);
}

// Replaces or clears the stapled DER OCSP response used by a server endpoint during the handshake.
fn tls_endpoint_set_stapled_ocsp(ep: TlsEndpoint&, ocsp: OcspStapleHandle) -> TlsBackendStatus {
    guard !ep.closed else { return TlsBackendStatus.Closed; }
    guard ep.is_server else { return TlsBackendStatus.HandshakeError; }
    if ep.active_kind == TlsBackendKind.PureGoose {
        return if tls_internal::pure_endpoint_set_stapled_ocsp(ep, ocsp) {
            TlsBackendStatus.Ok
        } else {
            TlsBackendStatus.Error
        };
    }
    if ocsp.slot_idx < 0 {
        let st = tls_internal::native_tls_backend_set_ocsp_response(ep.native_id, "");
        return tls_internal::native_i32_to_status(st);
    }
    guard tls_ocsp_staple_is_valid(ocsp) else { return TlsBackendStatus.Error; }
    if tls_ocsp_staple_len(ocsp) == 0 {
        let st = tls_internal::native_tls_backend_set_ocsp_response(ep.native_id, "");
        return tls_internal::native_i32_to_status(st);
    }
    var der: u8[..4096] = [];
    guard tls_ocsp_staple_read_into(ocsp, der) else { return TlsBackendStatus.Error; }
    let st = tls_internal::native_tls_backend_set_ocsp_response(ep.native_id, der[..]);
    return tls_internal::native_i32_to_status(st);
}

// Verifies that the established peer's leaf certificate includes an exact URI SAN matching `expected_uri`
// (for SPIFFE workload identity pinning such as `spiffe://trust-domain/workload`).
fn tls_endpoint_verify_spiffe_uri(ep: const TlsEndpoint&, expected_uri: const u8[:]) -> bool {
    guard expected_uri.len > 9 && expected_uri.starts_with("spiffe://") else { return false; }
    guard expected_uri[9] != '/' &&
        !expected_uri.contains_byte(0) &&
        !expected_uri.contains_byte('%') else {
        return false;
    }
    let peer_der, ok_der = tls_endpoint_peer_cert_der(ep);
    guard ok_der && peer_der.len > 0 else { return false; }

    var cert = ParsedCert { .. };
    guard parse_x509_certificate(peer_der[..], cert) && cert.has_san else { return false; }
    var names_seq = core::cursor_from(peer_der[..0]);
    guard tls_internal::x509_open_san_sequence(span_slice(peer_der[..], cert.san_raw), names_seq) else {
        return false;
    }
    var matched = false;
    while names_seq.cursor_len() > 0 {
        let entry, ok_entry = tls_internal::x509_next_san_entry(names_seq);
        guard ok_entry else { return false; }
        if entry.san_type == SanType.Uri && entry.val == expected_uri {
            matched = true;
        }
    }
    return matched;
}

// Reports whether `ep` has completed the TLS handshake and is ready for application data.
fn tls_endpoint_is_established(ep: const TlsEndpoint&) -> bool {
    guard !ep.closed else { return false; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return tls_internal::native_tls_backend_is_established(ep.native_id) != 0;
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < tls_internal::g_pure_tls_slots.len else { return false; }
    let ns .= tls_internal::g_pure_tls_slots[idx];
    guard tls_internal::is_live_pure_slot(ns, ep.pure_gen) else { return false; }
    return ep.established &&
        ns.value.stage == tls_internal::PureHsStage.Established &&
        !ns.value.peer_closed;
}

// Returns the number of outbound wire ciphertext bytes currently buffered in `ep`.
fn tls_endpoint_pending_wire(ep: const TlsEndpoint&) -> i64 {
    guard !ep.closed else { return 0; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return tls_internal::native_tls_backend_pending_wire(ep.native_id);
    }
    return tls_internal::pure_endpoint_pending_wire(ep);
}

// Queues an RFC 8446 Section 6.1 graceful CloseNotify alert into `ep`'s outbound wire queue.
// Call `tls_endpoint_drain_wire` afterwards to flush the alert before closing the socket.
fn tls_endpoint_shutdown(ep: TlsEndpoint&) -> TlsBackendStatus {
    guard !ep.closed else { return TlsBackendStatus.Closed; }
    guard ep.established else { return TlsBackendStatus.Ok; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        return tls_internal::sync_endpoint_peer_close(
            ep, tls_internal::native_i32_to_status(tls_internal::native_tls_backend_shutdown(ep.native_id)),
        );
    }
    return tls_internal::sync_endpoint_peer_close(ep, tls_internal::pure_endpoint_shutdown(ep));
}

// Queues an RFC 8446 Section 4.6.3 TLS 1.3 KeyUpdate message and ratchets the TX key.
fn tls_endpoint_key_update(ep: TlsEndpoint&, request_peer_update: bool = false) -> TlsBackendStatus {
    guard !ep.closed else { return TlsBackendStatus.Closed; }
    guard ep.established else { return TlsBackendStatus.HandshakeError; }
    if ep.active_kind != TlsBackendKind.PureGoose {
        let req_i32: i32 = if request_peer_update { 1 } else { 0 };
        return tls_internal::sync_endpoint_peer_close(
            ep, tls_internal::native_i32_to_status(tls_internal::native_tls_backend_key_update(ep.native_id, req_i32)),
        );
    }
    return tls_internal::sync_endpoint_peer_close(ep, tls_internal::pure_endpoint_key_update(ep, request_peer_update));
}

// Returns the last TLS alert code received from or emitted to the peer, or Alert.CloseNotify if none.
fn tls_endpoint_last_alert(ep: const TlsEndpoint&) -> Alert {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else { return Alert.CloseNotify; }
    return tls_internal::pure_endpoint_last_alert(ep);
}

// Reports whether Encrypted Client Hello (ECH) was accepted by the peer.
fn tls_endpoint_ech_accepted(ep: const TlsEndpoint&) -> bool {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else { return false; }
    return tls_internal::pure_endpoint_ech_accepted(ep);
}

// Returns raw ECH retry_configs bytes received by a client after server ECH rejection.
fn tls_endpoint_ech_retry_configs(ep: const TlsEndpoint&) -> u8[..2048], bool {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else {
        var empty: u8[..2048] = [];
        return empty, false;
    }
    return tls_internal::pure_endpoint_ech_retry_configs(ep);
}

// Reports whether TLS 1.3 0-RTT early data was accepted for `ep`.
fn tls_endpoint_early_data_accepted(ep: const TlsEndpoint&) -> bool {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else { return false; }
    return tls_internal::pure_endpoint_early_data_accepted(ep);
}

// Seals 0-RTT early application data on a client endpoint before handshake completion.
fn tls_endpoint_write_early_data(ep: TlsEndpoint&, plaintext: const u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else { return 0, TlsBackendStatus.Unavailable; }
    return tls_internal::pure_endpoint_write_early_data(ep, plaintext);
}

// Drains decrypted 0-RTT early application data received on a server endpoint.
fn tls_endpoint_read_early_data(ep: TlsEndpoint&, dst: u8[:]) -> i64, TlsBackendStatus {
    guard !ep.closed && ep.active_kind == TlsBackendKind.PureGoose else { return 0, TlsBackendStatus.Unavailable; }
    return tls_internal::pure_endpoint_read_early_data(ep, dst);
}

// Reports whether the dynamically loaded OpenSSL runtime supports X25519MLKEM768 (>= 3.5.0).
fn tls_openssl_supports_mlkem() -> bool {
    return tls_internal::native_tls_openssl_supports_mlkem() != 0;
}

// Installs explicit 48-byte or 80-byte process-wide session ticket keys for OpenSSL and PureGoose resumption.
fn tls_set_process_ticket_keys(keys: const u8[:]) -> bool {
    guard keys.len == 48 || keys.len == 80 else { return false; }
    let ok_pure = tls_internal::install_pure_process_ticket_keys(keys);
    let ok_native = tls_internal::native_tls_set_process_ticket_keys(keys) != 0;
    return ok_pure || ok_native;
}

// Rotates the process-wide PureGoose STEK while keeping the previous STEK active during its grace window.
fn tls_rotate_process_stek() -> bool {
    return tls_internal::rotate_pure_server_stek();
}

// Creates a shared refcounted OpenSSL server context with process-wide ticket keys and SNI/ACME dispatch.
fn tls_server_ctx_create(cfg: const TlsServerCtxConfig&) -> TlsServerCtx, TlsBackendStatus {
    var groups_wire: u8[..128] = [];
    if cfg.allowed_groups.len > 0 {
        guard format_ossl_groups_list(cfg.allowed_groups[..], groups_wire) else {
            return TlsServerCtx { .. }, TlsBackendStatus.Error;
        }
    }
    var st_i32: i32 = 0;
    let id = tls_internal::native_tls_server_ctx_create(
        tls_internal::min_version_to_native_i32(cfg.min_version),
        tls_internal::pack_server_ctx_flags(cfg),
        cfg.alpn_wire[..],
        cfg.ca_file[..],
        cfg.cert_pem_file[..],
        cfg.key_pem_file[..],
        cfg.keylog_file[..],
        st_i32,
    );
    guard id > 0 && st_i32 == 0 else {
        return TlsServerCtx { .. }, tls_internal::native_i32_to_status(st_i32);
    }
    if groups_wire.len > 0 {
        // Invariant(ossl-set-groups-pre-publish): Configure groups before any endpoint publishes `sctx`.
        let grp_st = tls_internal::native_tls_server_ctx_set_groups(id, groups_wire[..]);
        guard grp_st == 0 else {
            tls_internal::native_tls_server_ctx_close(id);
            return TlsServerCtx { .. }, tls_internal::native_i32_to_status(grp_st);
        }
    }
    return TlsServerCtx { native_id: id, closed: false }, TlsBackendStatus.Ok;
}

// Installs or replaces the default PEM certificate chain and private key on `ctx`.
fn tls_server_ctx_set_default_cert_pem(
    ctx:      const TlsServerCtx&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard cert_pem.len > 0 && key_pem.len > 0 else { return TlsBackendStatus.HandshakeError; }
    let st = tls_internal::native_tls_server_ctx_set_default_cert_pem(ctx.native_id, cert_pem, key_pem);
    return tls_internal::native_i32_to_status(st);
}

// Registers a pre-built OpenSSL certificate context for `domain` (exact or `*.domain` wildcard) from PEM bytes.
fn tls_server_ctx_add_sni_cert_pem(
    ctx:      const TlsServerCtx&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard domain.len > 0 && cert_pem.len > 0 && key_pem.len > 0 else {
        return TlsBackendStatus.HandshakeError;
    }
    let st = tls_internal::native_tls_server_ctx_add_sni_cert_pem(ctx.native_id, domain, cert_pem, key_pem);
    return tls_internal::native_i32_to_status(st);
}

// Registers a pre-built OpenSSL certificate context for `domain` (exact or `*.domain` wildcard) from PEM files.
fn tls_server_ctx_add_sni_cert_file(
    ctx:       const TlsServerCtx&,
    domain:    const u8[:],
    cert_file: const u8[:],
    key_file:  const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard domain.len > 0 && cert_file.len > 0 && key_file.len > 0 else {
        return TlsBackendStatus.HandshakeError;
    }
    let st = tls_internal::native_tls_server_ctx_add_sni_cert_file(ctx.native_id, domain, cert_file, key_file);
    return tls_internal::native_i32_to_status(st);
}

// Installs a temporary RFC 8737 ACME TLS-ALPN-01 (`acme-tls/1`) challenge certificate for `domain`.
fn tls_server_ctx_set_acme_cert_pem(
    ctx:      const TlsServerCtx&,
    domain:   const u8[:],
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard domain.len > 0 && cert_pem.len > 0 && key_pem.len > 0 else {
        return TlsBackendStatus.HandshakeError;
    }
    let st = tls_internal::native_tls_server_ctx_set_acme_cert_pem(ctx.native_id, domain, cert_pem, key_pem);
    return tls_internal::native_i32_to_status(st);
}

// Removes the active ACME TLS-ALPN-01 challenge certificate for `domain`.
fn tls_server_ctx_clear_acme_cert(ctx: const TlsServerCtx&, domain: const u8[:]) -> bool {
    guard !ctx.closed && ctx.native_id > 0 && domain.len > 0 else { return false; }
    return tls_internal::native_tls_server_ctx_clear_acme_cert(ctx.native_id, domain) != 0;
}

// Installs or clears the fallback DER OCSP response stapled when no per-SNI OCSP response matches.
fn tls_server_ctx_set_default_ocsp_response(
    ctx:      const TlsServerCtx&,
    ocsp_der: const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard ocsp_der.len <= 4096 else { return TlsBackendStatus.HandshakeError; }
    let st = tls_internal::native_tls_server_ctx_set_default_ocsp_response(ctx.native_id, ocsp_der);
    return tls_internal::native_i32_to_status(st);
}

// Installs or clears a DER OCSP response stapled for `domain` (exact or `*.domain` wildcard).
fn tls_server_ctx_set_sni_ocsp_response(
    ctx:      const TlsServerCtx&,
    domain:   const u8[:],
    ocsp_der: const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard domain.len > 0 && ocsp_der.len <= 4096 else { return TlsBackendStatus.HandshakeError; }
    let st = tls_internal::native_tls_server_ctx_set_sni_ocsp_response(ctx.native_id, domain, ocsp_der);
    return tls_internal::native_i32_to_status(st);
}

// Opens a server TLS endpoint from shared `ctx` via `SSL_new(ctx)` without reloading certificates.
fn tls_server_ctx_open_endpoint(ctx: const TlsServerCtx&) -> TlsEndpoint, TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else {
        return TlsEndpoint { .. }, TlsBackendStatus.Closed;
    }
    var st_i32: i32 = 0;
    let nid = tls_internal::native_tls_server_ctx_open_endpoint(ctx.native_id, st_i32);
    guard nid > 0 && st_i32 == 0 else {
        return TlsEndpoint { .. }, tls_internal::native_i32_to_status(st_i32);
    }
    return TlsEndpoint {
        kind:        TlsBackendKind.SystemOpenSsl,
        active_kind: TlsBackendKind.SystemOpenSsl,
        is_server:   true,
        native_id:   nid,
        ..
    }, TlsBackendStatus.Ok;
}

// Increments the refcount of `ctx` and returns an independently closeable handle.
fn tls_server_ctx_retain(ctx: const TlsServerCtx&) -> TlsServerCtx {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsServerCtx { closed: true, .. }; }
    let id = tls_internal::native_tls_server_ctx_retain(ctx.native_id);
    guard id > 0 else { return TlsServerCtx { closed: true, .. }; }
    return TlsServerCtx { native_id: id, closed: false };
}

// Releases one handle reference to `ctx` (underlying OpenSSL contexts stay alive until active endpoints close).
fn tls_server_ctx_close(ctx: TlsServerCtx&) {
    guard !ctx.closed else { return; }
    if ctx.native_id > 0 {
        tls_internal::native_tls_server_ctx_close(ctx.native_id);
    }
    ctx.native_id = -1;
    ctx.closed = true;
}

// Creates a shared refcounted OpenSSL client context with per-SNI session ticket caching.
fn tls_client_ctx_create(cfg: const TlsClientCtxConfig&) -> TlsClientCtx, TlsBackendStatus {
    var groups_wire: u8[..128] = [];
    if cfg.allowed_groups.len > 0 {
        guard format_ossl_groups_list(cfg.allowed_groups[..], groups_wire) else {
            return TlsClientCtx { .. }, TlsBackendStatus.Error;
        }
    }
    var st_i32: i32 = 0;
    let id = tls_internal::native_tls_client_ctx_create(
        tls_internal::min_version_to_native_i32(cfg.min_version),
        tls_internal::pack_client_ctx_flags(cfg),
        cfg.alpn_wire[..],
        cfg.ca_file[..],
        cfg.cert_pem_file[..],
        cfg.key_pem_file[..],
        cfg.keylog_file[..],
        st_i32,
    );
    guard id > 0 && st_i32 == 0 else {
        return TlsClientCtx { .. }, tls_internal::native_i32_to_status(st_i32);
    }
    if groups_wire.len > 0 {
        let grp_st = tls_internal::native_tls_client_ctx_set_groups(id, groups_wire[..]);
        guard grp_st == 0 else {
            tls_internal::native_tls_client_ctx_close(id);
            return TlsClientCtx { .. }, tls_internal::native_i32_to_status(grp_st);
        }
    }
    return TlsClientCtx { native_id: id, closed: false }, TlsBackendStatus.Ok;
}

// Adds PEM-encoded trusted CA certificates to `ctx`'s verification store.
fn tls_client_ctx_add_ca_pem(ctx: const TlsClientCtx&, ca_pem: const u8[:]) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard ca_pem.len > 0 else { return TlsBackendStatus.VerifyError; }
    let st = tls_internal::native_tls_client_ctx_add_ca_pem(ctx.native_id, ca_pem);
    return tls_internal::native_i32_to_status(st);
}

// Installs a PEM-encoded client mTLS certificate chain and private key on `ctx`.
fn tls_client_ctx_set_client_cert_pem(
    ctx:      const TlsClientCtx&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsBackendStatus.Closed; }
    guard cert_pem.len > 0 && key_pem.len > 0 else { return TlsBackendStatus.HandshakeError; }
    let st = tls_internal::native_tls_client_ctx_set_client_cert_pem(ctx.native_id, cert_pem, key_pem);
    return tls_internal::native_i32_to_status(st);
}

// Opens a client TLS endpoint from shared `ctx` via `SSL_new(ctx)`, reusing cached session tickets when available.
fn tls_client_ctx_open_endpoint(
    ctx:         const TlsClientCtx&,
    server_name: const u8[:],
    alpn_wire:   const u8[:] = "",
) -> TlsEndpoint, TlsBackendStatus {
    guard !ctx.closed && ctx.native_id > 0 else {
        return TlsEndpoint { .. }, TlsBackendStatus.Closed;
    }
    let clean_name, is_ip, ok_name = tls_internal::normalize_native_server_name(server_name);
    guard ok_name else {
        return TlsEndpoint { .. }, TlsBackendStatus.VerifyError;
    }
    var st_i32: i32 = 0;
    let ip_flag: i32 = if is_ip { 1 } else { 0 };
    let nid = tls_internal::native_tls_client_ctx_open_endpoint(
        ctx.native_id,
        clean_name,
        ip_flag,
        alpn_wire,
        st_i32,
    );
    guard nid > 0 && st_i32 == 0 else {
        return TlsEndpoint { .. }, tls_internal::native_i32_to_status(st_i32);
    }
    return TlsEndpoint {
        kind:        TlsBackendKind.SystemOpenSsl,
        active_kind: TlsBackendKind.SystemOpenSsl,
        native_id:   nid,
        ..
    }, TlsBackendStatus.Ok;
}

// Increments the refcount of `ctx` and returns an independently closeable handle.
fn tls_client_ctx_retain(ctx: const TlsClientCtx&) -> TlsClientCtx {
    guard !ctx.closed && ctx.native_id > 0 else { return TlsClientCtx { closed: true, .. }; }
    let id = tls_internal::native_tls_client_ctx_retain(ctx.native_id);
    guard id > 0 else { return TlsClientCtx { closed: true, .. }; }
    return TlsClientCtx { native_id: id, closed: false };
}

// Releases one handle reference to `ctx` (underlying OpenSSL context stays alive until active endpoints close).
fn tls_client_ctx_close(ctx: TlsClientCtx&) {
    guard !ctx.closed else { return; }
    if ctx.native_id > 0 {
        tls_internal::native_tls_client_ctx_close(ctx.native_id);
    }
    ctx.native_id = -1;
    ctx.closed = true;
}

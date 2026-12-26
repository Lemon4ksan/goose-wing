// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal socket-bridged transport adapter slots and fd handshake loops for TlsEndpoint.
// ============================================================================
// Endpoint Transport Slot Loops (tls/backend_transport_internal.goose)
// ----------------------------------------------------------------------------
//   slot_id -> get/set/release_backend_transport_ep (generation checked)
//   fd + ep -> endpoint_run_handshake_fd -> tls_drive_blocking_endpoint_handshake
//   pure    -> pure_open_blocking_client/server_endpoint
//
// Usage:
//   let ep, gen, ok = get_backend_transport_ep(slot_id);
//   let st = endpoint_run_handshake_fd(ep, fd, 5000);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import .session_net_internal;
import core;
import .types;
import .x509;
import .ocsp;
import .crl;
import .record;
import .backend;
import .backend_native_internal;
import .backend_pure_internal;
import .backend_pure_hs_internal;
import .handshake_io_server_internal;
import .session_internal;
import net.tcp;
import net.transport;

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const MAX_BACKEND_TRANSPORT_SLOTS: i64 = 4096;

struct TlsBackendTransportSlot {
    ep:         tls::TlsEndpoint = tls::TlsEndpoint { .. },
    rx_pending: u8[..16640]      = [],
    rx_pos:     i64              = 0,
}

var g_backend_transport_slots:    core::NestSlot<TlsBackendTransportSlot>[>..] = [];
var g_backend_transport_slots_fs: core::NestFreeState                          = core::NestFreeState { .. };

fn alloc_backend_transport_slot(ep: tls::TlsEndpoint) -> i64 {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let h, ok = core::nest_arena_acquire(
        g_backend_transport_slots,
        g_backend_transport_slots_fs,
        MAX_BACKEND_TRANSPORT_SLOTS as! i32,
        TlsBackendTransportSlot { ep: ep, .. },
    );
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_backend_transport_slots.len else { return -1; }
    return h.slot_idx;
}

fn release_backend_transport_slot(slot_id: i64, expected_gen: u64 = 0) -> bool {
    var ep = tls::TlsEndpoint { closed: true, .. };
    var was_in_use = false;
    defer if was_in_use { tls::tls_endpoint_close(ep); };
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    guard slot_id >= 0 && slot_id < g_backend_transport_slots.len else { return false; }
    let ns .= g_backend_transport_slots[slot_id];
    let gen = ns.molt.generation;
    guard ns.molt.phase == core::MoltPhase.Live && (expected_gen == 0 || gen == expected_gen) else {
        return false;
    }
    let captured_ep = ns.value.ep;
    let h = core::NestHandle { slot_idx: slot_id, generation: gen };
    let released = core::nest_release_with(
        g_backend_transport_slots[..], g_backend_transport_slots_fs, h,
    ) { slot =>
        core::secure_zeroize_slice(slot.rx_pending[..]);
        slot.rx_pending.clear();
        slot.rx_pos = 0;
        slot.ep = tls::TlsEndpoint { closed: true, .. };
    };
    guard released else { return false; }
    ep = captured_ep;
    was_in_use = true;
    if g_backend_transport_slots_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_backend_transport_slots, g_backend_transport_slots_fs);
    }
    return true;
}

fn get_backend_transport_ep(slot_id: i64) -> tls::TlsEndpoint, u64, bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    guard slot_id >= 0 && slot_id < g_backend_transport_slots.len else {
        return tls::TlsEndpoint { closed: true, .. }, 0, false;
    }
    let ns .= g_backend_transport_slots[slot_id];
    guard ns.molt.phase == core::MoltPhase.Live && ns.molt.generation != 0 else {
        return tls::TlsEndpoint { closed: true, .. }, 0, false;
    }
    return ns.value.ep, ns.molt.generation, true;
}

fn set_backend_transport_ep(slot_id: i64, expected_gen: u64, ep: tls::TlsEndpoint) {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = core::nest_lookup(
        g_backend_transport_slots[..],
        core::NestHandle { slot_idx: slot_id, generation: expected_gen },
    );
    guard idx >= 0 && idx < g_backend_transport_slots.len else { return; }
    g_backend_transport_slots[idx].value.ep = ep;
}

recursive fn endpoint_fd_send_all(fd: i64, data: const u8[:]) -> bool {
    guard fd > 0 else { return false; }
    let n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < n {
        let sent = net::fd_send(fd, data[off..n]);
        guard sent > 0 && sent <= n - off else { return false; }
        off += sent;
    }
    return true;
}

recursive fn endpoint_drain_to_fd(ep: tls::TlsEndpoint&, fd: i64) -> bool {
    var wire: u8[16640] = [0; 16640];
    for _ in 64 {
        let n, st = tls::tls_endpoint_drain_wire(ep, wire[..]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 { return true; }
        guard n <= wire.len && endpoint_fd_send_all(fd, wire[..n]) else { return false; }
    }
    return true;
}

fn take_backend_staged_rx(slot_id: i64, expected_gen: u64, out_buf: u8[:]) -> i64 {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = core::nest_lookup(
        g_backend_transport_slots[..],
        core::NestHandle { slot_idx: slot_id, generation: expected_gen },
    );
    guard idx >= 0 && idx < g_backend_transport_slots.len else { return 0; }
    let slot .= g_backend_transport_slots[idx].value;
    let pos = slot.rx_pos;
    let total = slot.rx_pending.len;
    guard pos >= 0 && pos < total && total <= slot.rx_pending.cap else {
        slot.rx_pending.clear();
        slot.rx_pos = 0;
        return 0;
    }
    let avail = total - pos;
    let take = min(avail, out_buf.len);
    let end_pos = pos + take;
    guard take >= 0 && take <= out_buf.len && end_pos >= pos && end_pos <= slot.rx_pending.len else {
        return 0;
    }
    core::ct_copy_bytes(out_buf[..take], slot.rx_pending[pos..end_pos]);
    return take;
}

fn advance_backend_staged_rx(slot_id: i64, expected_gen: u64, fed: i64) {
    guard fed > 0 && expected_gen != 0 else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = core::nest_lookup(
        g_backend_transport_slots[..],
        core::NestHandle { slot_idx: slot_id, generation: expected_gen },
    );
    guard idx >= 0 && idx < g_backend_transport_slots.len else { return; }
    let slot .= g_backend_transport_slots[idx].value;
    let next_pos = goose_core::add_sat_i64(slot.rx_pos, fed);
    if next_pos >= slot.rx_pending.len {
        slot.rx_pending.clear();
        slot.rx_pos = 0;
    } else {
        slot.rx_pos = next_pos;
    }
}

fn save_backend_staged_rx(slot_id: i64, expected_gen: u64, leftover: const u8[:]) {
    guard expected_gen != 0 else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = core::nest_lookup(
        g_backend_transport_slots[..],
        core::NestHandle { slot_idx: slot_id, generation: expected_gen },
    );
    guard idx >= 0 && idx < g_backend_transport_slots.len else { return; }
    let slot .= g_backend_transport_slots[idx].value;
    let _ = slot.rx_pending.try_set(leftover);
    slot.rx_pos = 0;
}

fn endpoint_feed_staged_rx(
    slot_id:      i64,
    expected_gen: u64,
    ep:           tls::TlsEndpoint&,
) -> i64, tls::TlsBackendStatus {
    var tmp: u8[16640] = [0; 16640];
    let staged_n = take_backend_staged_rx(slot_id, expected_gen, tmp[..]);
    guard staged_n > 0 && staged_n <= tmp.len else { return 0, tls::TlsBackendStatus.Ok; }
    let fed, fst = tls::tls_endpoint_feed_wire(ep, tmp[..staged_n]);
    advance_backend_staged_rx(slot_id, expected_gen, fed);
    return fed, fst;
}

recursive fn endpoint_feed_slot_rx(
    slot_id:      i64,
    expected_gen: u64,
    ep:           tls::TlsEndpoint&,
    fd:           i64,
    timeout_ms:   u32,
) -> i32 {
    var probe_buf: u8[1] = [0; 1];
    if take_backend_staged_rx(slot_id, expected_gen, probe_buf[..]) > 0 {
        let fed0, fst0 = endpoint_feed_staged_rx(slot_id, expected_gen, ep);
        guard fst0 == tls::TlsBackendStatus.Ok || fst0 == tls::TlsBackendStatus.WantWrite else { return -1; }
        if fed0 > 0 || fst0 == tls::TlsBackendStatus.WantWrite { return 1; }
    }
    var rx: u8[16640] = [0; 16640];
    let recvd = tls_fd_recv_deadline(fd, rx[..], core::monotonic_now(), timeout_ms);
    if recvd == -2 { return -2; }
    // RFC 8446 Section 6.1: Closure Alerts - TCP EOF before close_notify is a truncation/error, not clean close.
    guard recvd > 0 && recvd <= rx.len else { return -1; }
    let fed, fst = tls::tls_endpoint_feed_wire(ep, rx[..recvd]);
    guard fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantWrite else { return -1; }
    if fed >= 0 && fed < recvd {
        save_backend_staged_rx(slot_id, expected_gen, rx[fed..recvd]);
    }
    return 1;
}

fn endpoint_try_read_buffered(
    slot_id:      i64,
    expected_gen: u64,
    ep:           tls::TlsEndpoint&,
    fd:           i64,
    dst:          u8[:],
) -> i64, tls::TlsBackendStatus {
    for _ in 4 {
        let nr, st = tls::tls_endpoint_read_app(ep, dst);
        guard endpoint_drain_to_fd(ep, fd) else { return 0, tls::TlsBackendStatus.Error; }
        if nr > 0 { return nr, tls::TlsBackendStatus.Ok; }
        if st == tls::TlsBackendStatus.WantWrite {
            continue;
        }
        if st != tls::TlsBackendStatus.WantRead { return 0, st; }
        var probe: u8[1] = [0; 1];
        if take_backend_staged_rx(slot_id, expected_gen, probe[..]) > 0 {
            let _, fst = endpoint_feed_staged_rx(slot_id, expected_gen, ep);
            guard fst == tls::TlsBackendStatus.Ok || fst == tls::TlsBackendStatus.WantWrite else {
                return 0, fst;
            }
        }
    }
    return 0, tls::TlsBackendStatus.WantRead;
}

fn endpoint_run_handshake_fd(
    fd:         i64,
    cfg:        const tls::TlsBackendConfig&,
    is_server:  bool,
    timeout_ms: u32,
) -> i64, u8[..64], tls::TlsBackendStatus {
    var alpn: u8[..64] = [];
    guard fd > 0 else { return -1, alpn, tls::TlsBackendStatus.Error; }
    var ep, open_st = open_endpoint_with_role(cfg, is_server);
    guard open_st == tls::TlsBackendStatus.Ok else { return -1, alpn, open_st; }

    let slot_id = alloc_backend_transport_slot(ep);
    guard slot_id >= 0 else {
        tls::tls_endpoint_close(ep);
        return -1, alpn, tls::TlsBackendStatus.Error;
    }
    let _, slot_gen, ok_gen = get_backend_transport_ep(slot_id);
    guard ok_gen else {
        let _ = release_backend_transport_slot(slot_id);
        return -1, alpn, tls::TlsBackendStatus.Error;
    }
    var committed = false;
    defer if !committed { let _ = release_backend_transport_slot(slot_id, slot_gen); };

    let start_inst = core::monotonic_now();
    for _ in 32768 {
        let st = tls::tls_endpoint_step_handshake(ep);
        let flushed = endpoint_drain_to_fd(ep, fd);
        if st == tls::TlsBackendStatus.Ok {
            guard flushed else { return -1, alpn, tls::TlsBackendStatus.Error; }
            let sel_alpn = tls::tls_endpoint_selected_alpn(ep);
            guard alpn.try_set(sel_alpn[..]) else {
                return -1, alpn, tls::TlsBackendStatus.HandshakeError;
            }
            set_backend_transport_ep(slot_id, slot_gen, ep);
            committed = true;
            return slot_id, alpn, tls::TlsBackendStatus.Ok;
        }
        guard flushed else { return -1, alpn, tls::TlsBackendStatus.Error; }
        if st == tls::TlsBackendStatus.WantWrite { continue; }
        guard st == tls::TlsBackendStatus.WantRead else { return -1, alpn, st; }
        let rem_ms, ok_t = pure_remaining_timeout_ms(start_inst, timeout_ms);
        guard ok_t else { return -1, alpn, tls::TlsBackendStatus.HandshakeError; }
        let fed = endpoint_feed_slot_rx(slot_id, slot_gen, ep, fd, rem_ms);
        guard fed > 0 else { return -1, alpn, tls::TlsBackendStatus.HandshakeError; }
    }
    return -1, alpn, tls::TlsBackendStatus.HandshakeError;
}

fn pure_queue_endpoint_alert(ep: tls::TlsEndpoint&, alert: tls::Alert) {
    guard !ep.closed && ep.active_kind == tls::TlsBackendKind.PureGoose else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 &&
        idx < g_pure_tls_slots.len &&
        is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return;
    }
    pure_queue_fatal_alert(g_pure_tls_slots[idx].value, alert);
}

fn pure_open_blocking_client_endpoint(
    cfg:             const tls::ClientHandshakeConfig&,
    pre_cipher_slot: u16,
) -> tls::TlsEndpoint, bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx, gen = alloc_pure_tls_slot();
    let slot_i = idx as i64;
    var committed = false;
    defer if !committed && slot_i >= 0 {
        if slot_i < g_pure_tls_slots.len {
            g_pure_tls_slots[slot_i].value.cipher_slot = 0xFFFF;
        }
        reset_and_wipe_pure_slot_locked(slot_i);
    };
    guard slot_i >= 0 && slot_i < g_pure_tls_slots.len else { return tls::TlsEndpoint { .. }, false; }
    let slot .= g_pure_tls_slots[slot_i].value;
    slot.is_server = false;
    slot.cipher_slot = pre_cipher_slot;
    slot.stage = PureHsStage.ClientInit;
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else { return tls::TlsEndpoint { .. }, false; }
    let hs .= g_pure_tls_hs_pool[hs_i].value;
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsEndpoint { .. }, false; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    ext.client_cfg_set = true;
    ext.owns_client_rsa_key_slot = false;
    ext.client_cfg = cfg;
    ext.client_cfg.trust_store = if tls::trust_store_retain(cfg.trust_store) {
        cfg.trust_store
    } else {
        tls::TrustStoreHandle { .. }
    };
    ext.client_cfg.crl = if tls::crl_retain(cfg.crl) {
        cfg.crl
    } else {
        tls::CrlHandle { .. }
    };
    guard slot.server_name.try_set(cfg.server_name[..]) &&
        hs.alpn_csv.try_set(cfg.alpn[..]) &&
        hs.keylog_file.try_set(cfg.keylog_file[..]) else {
        return tls::TlsEndpoint { .. }, false;
    }
    committed = true;
    return tls::TlsEndpoint { pure_slot: idx, pure_gen: gen, .. }, true;
}

inline fn pure_retain_blocking_srv_handles(
    slot: PureTlsSlot&,
    ext:  PureTlsHsExt&,
    cfg:  const tls::ServerHandshakeConfig&,
) -> bool {
    if cfg.stapled_ocsp.slot_idx >= 0 {
        guard tls::tls_ocsp_staple_retain(cfg.stapled_ocsp) else { return false; }
        slot.stapled_ocsp = cfg.stapled_ocsp;
    }
    if tls::trust_store_len(cfg.client_trust_store) > 0 && tls::trust_store_retain(cfg.client_trust_store) {
        ext.client_cfg_set = true;
        ext.client_cfg.trust_store = cfg.client_trust_store;
    }
    slot.ca_policy_hash = tls::trust_store_policy_hash(ext.client_cfg.trust_store);
    return true;
}

fn pure_open_blocking_server_endpoint(
    cfg:             const tls::ServerHandshakeConfig&,
    ch_msg:          const u8[:],
    pre_cipher_slot: u16,
) -> tls::TlsEndpoint, bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx, gen = alloc_pure_tls_slot();
    let slot_i = idx as i64;
    var committed = false;
    defer if !committed && slot_i >= 0 {
        if slot_i < g_pure_tls_slots.len {
            g_pure_tls_slots[slot_i].value.cipher_slot = 0xFFFF;
        }
        reset_and_wipe_pure_slot_locked(slot_i);
    };
    guard slot_i >= 0 && slot_i < g_pure_tls_slots.len else { return tls::TlsEndpoint { .. }, false; }
    let slot .= g_pure_tls_slots[slot_i].value;
    slot.is_server = true;
    slot.defer_sni_credentials = false;
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    slot.client_auth_mode = eff_auth;
    slot.require_client_cert = eff_auth == tls::TlsClientAuthMode.Required;
    slot.require_alpn_match = cfg.require_alpn_match;
    slot.psk_policy = ServerPskPolicy.AllowResumption;
    slot.cipher_slot = pre_cipher_slot;
    slot.stage = PureHsStage.ServerWaitClientHello;
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else { return tls::TlsEndpoint { .. }, false; }
    let hs .= g_pure_tls_hs_pool[hs_i].value;
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsEndpoint { .. }, false; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    guard ext.cert_der.try_set(cfg.cert_der[..]) &&
        hs.alpn_csv.try_set(cfg.alpn[..]) &&
        ext.compressed_cert_data.try_set(cfg.compressed_cert_data[..]) &&
        ext.stapled_sct_list.try_set(cfg.stapled_sct_list[..]) &&
        hs.keylog_file.try_set(cfg.keylog_file[..]) else {
        return tls::TlsEndpoint { .. }, false;
    }
    if ch_msg.len > 0 {
        guard pure_set_pending_ch_locked(hs, ch_msg) else { return tls::TlsEndpoint { .. }, false; }
    }
    ext.extra_certs_der = copy(cfg.extra_certs_der);
    slot.priv_seed = cfg.priv_seed;
    slot.key_kind = cfg.key_kind;
    slot.rsa_key_slot = cfg.rsa_key_slot;
    slot.rsa_key_gen = cfg.rsa_key_gen;
    slot.owns_rsa_key_slot = false;
    slot.compressed_cert_algo = cfg.compressed_cert_algo;
    guard pure_retain_blocking_srv_handles(slot, ext, cfg) else { return tls::TlsEndpoint { .. }, false; }
    committed = true;
    return tls::TlsEndpoint { is_server: true, pure_slot: idx, pure_gen: gen, .. }, true;
}

recursive fn pure_blocking_drain_to_fd(fd: i64, ep: tls::TlsEndpoint&) -> bool {
    var wire: u8[16640] = [0; 16640];
    for _ in 64 {
        let n, st = tls::tls_endpoint_drain_wire(ep, wire[..]);
        guard st == tls::TlsBackendStatus.Ok else { return false; }
        if n <= 0 { return true; }
        guard n <= wire.len && tls_write_all(fd, wire[..n]) else { return false; }
    }
    return true;
}

fn pure_remaining_timeout_ms(
    start_inst: core::MonotonicInstant,
    timeout_ms: u32,
) -> u32, bool {
    guard timeout_ms > 0 else { return 0, false; }
    let elapsed_ms = core::as_millis(core::duration_since(core::monotonic_now(), start_inst));
    let budget_ms = timeout_ms as i64;
    guard elapsed_ms < budget_ms else { return 0, false; }
    let rem_ms = goose_core::sub_sat_i64(budget_ms, elapsed_ms);
    return max(1, rem_ms) as u32, true;
}

recursive fn pure_read_exact_deadline(
    fd:         i64,
    dst:        u8[:],
    start_inst: core::MonotonicInstant,
    timeout_ms: u32,
) -> bool {
    let n = dst.len;
    guard fd > 0 && n > 0 else { return false; }
    var total_read: i64 = 0;
    while total_read >= 0 && total_read < n {
        let recvd = tls_fd_recv_deadline(fd, dst[total_read..n], start_inst, timeout_ms);
        guard recvd > 0 && recvd <= n - total_read else { return false; }
        total_read += recvd;
    }
    return true;
}

recursive fn pure_blocking_feed_one_record(
    fd:         i64,
    ep:         tls::TlsEndpoint&,
    start_inst: core::MonotonicInstant,
    timeout_ms: u32,
) -> bool {
    var rec: u8[16645] = [0; 16645];
    guard pure_read_exact_deadline(fd, rec[..5], start_inst, timeout_ms) else { return false; }
    let _, _, plen_u16, alert, ok_hdr = tls::parse_record_header(rec[..5]);
    guard ok_hdr else {
        if alert != tls::Alert.CloseNotify {
            pure_queue_endpoint_alert(ep, alert);
        }
        return false;
    }
    let plen = plen_u16 as i64;
    guard plen <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        pure_queue_endpoint_alert(ep, tls::Alert.RecordOverflow);
        return false;
    }
    let total = 5 + plen;
    guard total <= rec.len else { return false; }
    if plen > 0 {
        guard pure_read_exact_deadline(fd, rec[5..total], start_inst, timeout_ms) else { return false; }
    }
    let fed, fst = tls::tls_endpoint_feed_wire(ep, rec[..total]);
    return fst == tls::TlsBackendStatus.Ok && fed == total;
}

recursive fn tls_drive_blocking_endpoint_handshake(
    fd:         i64,
    ep:         tls::TlsEndpoint&,
    timeout_ms: u32,
) -> bool {
    guard fd > 0 && !ep.closed else { return false; }
    let start_inst = core::monotonic_now();
    for _ in 64 {
        let st = tls::tls_endpoint_step_handshake(ep);
        let flushed = pure_blocking_drain_to_fd(fd, ep);
        if st == tls::TlsBackendStatus.Ok || tls::tls_endpoint_is_established(ep) {
            return flushed;
        }
        if st == tls::TlsBackendStatus.WantWrite {
            guard flushed else { return false; }
            continue;
        }
        if st != tls::TlsBackendStatus.WantRead {
            return false;
        }
        guard flushed && pure_blocking_feed_one_record(fd, ep, start_inst, timeout_ms) else {
            let _ = pure_blocking_drain_to_fd(fd, ep);
            return false;
        }
    }
    return false;
}

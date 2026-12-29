// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Socket/FD TLS 1.3 transport operations and Linux kTLS offload over net FDs.
// ============================================================================
// Socket TLS 1.3 Transport and kTLS (tls/session_net.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   fd + slot -> transport_send / transport_recv_slice / transport_close
//   control   -> send_key_update / send_new_session_ticket
//   offload   -> try_enable_ktls (Linux SmartNIC snapshot and commit)
//
// Usage:
//   let n = tls::transport_send(fd, slot, payload);
//   tls::transport_close(fd, slot);
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake;
import .handshake_internal;
import .types;
import .ticket;
import .ticket_internal;
import .session_internal;
import .session_slot_internal;
import .session_net_internal;
import .session;
import net.tcp;
import net.transport;
import net.driver.smartnic;

namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

struct KtlsAttachSnapshot {
    ok:         bool                              = false,
    gen:        u64                               = 0,
    nic_cipher: net_internal::SmartNicCipherSuite = net_internal::SmartNicCipherSuite.AesGcm128,
    klen:       i64                               = 0,
    tx_key:     u8[32]                            = [0; 32],
    tx_iv:      u8[12]                            = [0; 12],
    tx_seq_be:  u8[8]                             = [0; 8],
    rx_key:     u8[32]                            = [0; 32],
    rx_iv:      u8[12]                            = [0; 12],
    rx_seq_be:  u8[8]                             = [0; 8],
}

fn zeroize_ktls_snapshot(snap: KtlsAttachSnapshot&) {
    core::secure_zeroize_32(snap.tx_key);
    core::secure_zeroize_32(snap.rx_key);
    core::secure_zeroize_slice(snap.tx_iv[..]);
    core::secure_zeroize_slice(snap.rx_iv[..]);
    core::secure_zeroize_slice(snap.tx_seq_be[..]);
    core::secure_zeroize_slice(snap.rx_seq_be[..]);
}

fn snapshot_ktls_keys_locked(idx: i64) -> KtlsAttachSnapshot {
    var snap = KtlsAttachSnapshot { .. };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return snap; }
    let ns .= g_tls_cipher_slots[idx];
    let slot .= ns.value;
    guard ns.molt.phase == core::MoltPhase.Live && !slot.peer_closed &&
        !tls_internal::cipher_slot_rx_plain_pending_locked(slot) else {
        return snap;
    }
    if slot.cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 {
        snap.nic_cipher = net_internal::SmartNicCipherSuite.AesGcm128;
    } else if slot.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        snap.nic_cipher = net_internal::SmartNicCipherSuite.AesGcm256;
    } else {
        return snap;
    }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len && klen <= snap.tx_key.len else { return snap; }
    snap.gen = tls_internal::cipher_slot_ensure_gen_locked(idx);
    snap.klen = klen;
    snap.tx_key = slot.tx_key;
    snap.tx_iv = slot.tx_iv;
    snap.rx_key = slot.rx_key;
    snap.rx_iv = slot.rx_iv;
    goose_core::write_be_u64_at(snap.tx_seq_be[..], 0, slot.tx_seq);
    goose_core::write_be_u64_at(snap.rx_seq_be[..], 0, slot.rx_seq);
    snap.ok = true;
    return snap;
}

fn commit_ktls_flags_locked(idx: i64, expected_gen: u64, sess: const net_internal::SmartNicSession&) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return false;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    slot.ktls_tx_active = sess.tx_offloaded;
    slot.ktls_rx_active = sess.rx_offloaded;
    return true;
}

fn try_enable_ktls(slot_idx: u16, fd: i64) -> net_internal::SmartNicSession, bool {
    guard fd > 0 && !net::is_virtual_pipe_fd(fd) && !net::is_tunnel_fd(fd) else {
        return net_internal::new_smartnic_session(fd), false;
    }
    let idx = slot_idx as i64;
    var snap = snapshot_ktls_keys_locked(idx);
    defer zeroize_ktls_snapshot(snap);
    let klen = snap.klen;
    guard snap.ok && klen >= 0 && klen <= snap.tx_key.len && klen <= snap.rx_key.len else {
        return net_internal::new_smartnic_session(fd), false;
    }

    let sess, err = net_internal::smartnic_attach_hardware_tls(
        fd,
        snap.nic_cipher,
        snap.tx_key[..klen],
        snap.tx_iv[4..12],
        snap.tx_iv[0..4],
        snap.tx_seq_be[..],
        snap.rx_key[..klen],
        snap.rx_iv[4..12],
        snap.rx_iv[0..4],
        snap.rx_seq_be[..],
    );
    guard err == 0 && sess.ktls_active else { return sess, false; }
    guard commit_ktls_flags_locked(idx, snap.gen, sess) else { return sess, false; }
    return sess, true;
}

struct SendSlotCursor {
    ok:         bool = false,
    gen:        u64  = 0,
    bytes_sent: u64  = 0,
}

fn read_send_slot_cursor_locked(idx: i64, expected_gen: u64) -> SendSlotCursor {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return SendSlotCursor { .. };
    }
    let slot .= g_tls_cipher_slots[idx].value;
    guard !slot.peer_closed else { return SendSlotCursor { .. }; }
    let gen = if expected_gen != 0 { expected_gen } else { tls_internal::cipher_slot_ensure_gen_locked(idx) };
    return SendSlotCursor { ok: true, gen: gen, bytes_sent: slot.bytes_sent };
}

fn update_send_slot_bytes_locked(idx: i64, expected_gen: u64, next_bytes: u64) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return false;
    }
    g_tls_cipher_slots[idx].value.bytes_sent = next_bytes;
    return true;
}

fn mark_send_app_data_locked(idx: i64, expected_gen: u64) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return;
    }
    tls_internal::on_key_update_app_data(g_tls_cipher_slots[idx].value.key_update_tracker);
}

const MAX_TRANSPORT_SEND_BYTES: i64 = 0x7FFFFFFF;

// (`TLS_DYNAMIC_RESIZE_THRESHOLD_BYTES`) to eliminate multi-packet TCP head-of-line blocking during Slow Start.
// Defense(i32-send-cap): Clamps transmit slice to MAX_TRANSPORT_SEND_BYTES (i32::MAX) before
// sending so returned byte count never wraps on >=2 GiB slices.
recursive fn transport_send(fd: i64, slot_idx: u16, data: const u8[:]) -> i32 {
    let n = min(data.len, MAX_TRANSPORT_SEND_BYTES);
    guard fd > 0 && n > 0 && n <= data.len else { return 0; }
    let idx = slot_idx as i64;
    var cur = read_send_slot_cursor_locked(idx, 0);
    guard cur.ok else { return -1; }
    let gen = cur.gen;

    var rem = data[..n];
    while rem.len > 0 {
        let chunk_len, next_bytes = tls_internal::select_tls_outbound_chunk_len(
            rem.len, cur.bytes_sent,
        );
        guard chunk_len > 0 && chunk_len <= rem.len else { return -1; }
        let ok_s = tls_internal::send_encrypted_record(
            fd,
            slot_idx,
            rfc::TLS_CONTENT_APPLICATION_DATA,
            rem[..chunk_len],
        );
        guard ok_s else { return -1; }
        guard update_send_slot_bytes_locked(idx, gen, next_bytes) else { return -1; }
        cur.bytes_sent = next_bytes;
        rem = rem[chunk_len..];
    }
    mark_send_app_data_locked(idx, gen);
    return n as i32;
}

struct ServerNstSnapshot {
    ok:                   bool      = false,
    server_name:          u8[..256] = [],
    hash_id:              u8        = 1,
    hash_len:             u8        = 32,
    resumption_secret:    u8[48]    = [0; 48],
    cipher_suite:         u16       = 0,
    client_authenticated: bool      = false,
    ca_policy_hash:       u64       = 0,
}

fn check_server_slot_for_nst_locked(idx: i64) -> u64, bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return 0, false; }
    let ns .= g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live && ns.value.is_server else { return 0, false; }
    return tls_internal::cipher_slot_ensure_gen_locked(idx), true;
}

fn snapshot_server_nst_locked(idx: i64, expected_gen: u64) -> ServerNstSnapshot {
    var snap = ServerNstSnapshot { .. };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return snap;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    guard slot.is_server && slot.server_name.len > 0 else { return snap; }
    let _ = snap.server_name.try_set(slot.server_name[..]);
    snap.hash_id = slot.hash_id;
    snap.hash_len = slot.hash_len;
    snap.resumption_secret = slot.resumption_secret;
    snap.cipher_suite = slot.cipher_suite;
    snap.client_authenticated = slot.client_authenticated;
    snap.ca_policy_hash = slot.ca_policy_hash;
    snap.ok = true;
    return snap;
}

// Sends a post-handshake NewSessionTicket message over an active TLS 1.3 channel (RFC 8446 §4.6.1).
fn send_new_session_ticket(
    fd:                  i64,
    slot_idx:            u16,
    ticket_lifetime:     u32,
    ticket_nonce:        const u8[:],
    ticket:              const u8[:],
    max_early_data_size: u32 = 0,
) -> bool {
    let idx = slot_idx as i64;
    let gen, ok_srv = check_server_slot_for_nst_locked(idx);
    guard ok_srv else { return false; }

    var age_bytes: u8[4] = [0; 4];
    guard core::csprng_fill(age_bytes[..]) else { return false; }
    let ticket_age_add = goose_core::read_be_u32(age_bytes[..], 0);

    var nst_body: u8[..2048] = [];
    guard tls_internal::encode_new_session_ticket(
        nst_body,
        ticket_lifetime,
        ticket_age_add,
        ticket_nonce,
        ticket,
        max_early_data_size,
    ) else { return false; }
    var hs_msg: u8[..2056] = [];
    let nst_len = nst_body.len as u32;
    let hdr: u8[4] = [
        rfc::TLS_HS_NEW_SESSION_TICKET,
        ((nst_len >> 16) & 0xFF) as u8,
        ((nst_len >> 8) & 0xFF) as u8,
        (nst_len & 0xFF) as u8,
    ];
    guard hs_msg.try_append(hdr[..]) && hs_msg.try_append(nst_body[..]) else {
        return false;
    }
    guard tls_internal::send_encrypted_record(fd, slot_idx, rfc::TLS_CONTENT_HANDSHAKE, hs_msg[..]) else {
        return false;
    }

    guard ticket_lifetime > 0 && ticket.len > 0 && ticket.len <= 1536 else { return true; }
    var snap = snapshot_server_nst_locked(idx, gen);
    defer core::secure_zeroize_48(snap.resumption_secret);
    guard snap.ok else { return true; }
    let h_len = snap.hash_len as i64;
    guard (h_len == 32 || h_len == 48) && h_len <= 48 else { return true; }
    var ks_res = tls_internal::KeySchedule {
        hash_id:           snap.hash_id,
        hash_len:          snap.hash_len,
        stage:             tls_internal::KS_STAGE_RESUMPTION,
        resumption_secret: snap.resumption_secret,
        ..
    };
    defer tls_internal::ks_zeroize(ks_res);
    var psk_full: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk_full);
    let psk_dst = psk_full[..h_len];
    if tls_internal::ks_derive_resumption_psk(ks_res, ticket_nonce, psk_dst) {
        tls_internal::store_server_session_ticket(
            snap.server_name[..],
            ticket,
            psk_dst,
            ticket_age_add,
            ticket_lifetime,
            snap.cipher_suite,
            snap.client_authenticated,
            0,
            snap.ca_policy_hash,
        );
    }
    return true;
}

struct KeyUpdateSnapshot {
    ok:                bool   = false,
    gen:               u64    = 0,
    hash_id:           u8     = 1,
    hash_len:          u8     = 32,
    key_len:           u16    = 16,
    cipher_suite:      u16    = 0,
    tx_traffic_secret: u8[48] = [0; 48],
}

fn snapshot_key_update_locked(idx: i64, expected_gen: u64 = 0) -> KeyUpdateSnapshot {
    var snap = KeyUpdateSnapshot { .. };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
        return snap;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    guard !slot.ktls_tx_active && !slot.peer_closed else { return snap; }
    snap.gen = tls_internal::cipher_slot_ensure_gen_locked(idx);
    snap.hash_id = slot.hash_id;
    snap.hash_len = slot.hash_len;
    snap.key_len = slot.key_len;
    snap.cipher_suite = slot.cipher_suite;
    snap.tx_traffic_secret = slot.tx_traffic_secret;
    snap.ok = true;
    return snap;
}

fn install_updated_tx_keys_locked(
    idx:          i64,
    expected_gen: u64,
    k_len_i64:    i64,
    next_secret:  const u8[48]&,
    next_key:     const u8[32]&,
    next_iv:      const u8[12]&,
) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        tls_internal::slot_matches_gen_locked(idx, expected_gen) &&
        k_len_i64 >= 0 && k_len_i64 <= 32 else {
        return false;
    }
    let slot .= g_tls_cipher_slots[idx].value;
    slot.tx_traffic_secret = next_secret;
    slot.tx_key = next_key;
    slot.tx_iv = next_iv;
    tls_internal::prepare_cipher_aes_key(
        slot.cipher_suite,
        slot.tx_key[..k_len_i64],
        slot.tx_aes_key,
    );
    slot.tx_seq = 0;
    return true;
}

// Sends a post-handshake KeyUpdate message and rotates transmitter traffic keys (RFC 8446 §4.6.3).
recursive fn send_key_update(
    fd:             i64,
    slot_idx:       u16,
    request_update: u8,
    expected_gen:   u64 = 0,
) -> bool {
    let idx = slot_idx as i64;
    var snap = snapshot_key_update_locked(idx, expected_gen);
    defer core::secure_zeroize_48(snap.tx_traffic_secret);
    guard snap.ok else { return false; }

    var ku_body: u8[..4] = [];
    guard tls_internal::encode_key_update(ku_body, request_update) else { return false; }
    var hs_msg: u8[..8] = [];
    let hdr: u8[4] = [rfc::TLS_HS_KEY_UPDATE, 0x00, 0x00, 0x01];
    guard hs_msg.try_append(hdr[..]) && hs_msg.try_append(ku_body[..]) else {
        return false;
    }

    let h_len_i64 = snap.hash_len as i64;
    let k_len_i64 = snap.key_len as i64;
    guard (h_len_i64 == 32 || h_len_i64 == 48) && h_len_i64 <= 48 &&
        (k_len_i64 == 16 || k_len_i64 == 32) && k_len_i64 <= 32 else { return false; }

    var next_secret: u8[48] = snap.tx_traffic_secret;
    var next_key:    u8[32] = [0; 32];
    var next_iv:     u8[12] = [0; 12];
    defer core::secure_zeroize_48(next_secret);
    defer core::secure_zeroize_32(next_key);
    defer core::secure_zeroize_slice(next_iv[..]);
    guard tls_internal::ks_update_traffic_secret(snap.hash_id, snap.hash_len, next_secret[..h_len_i64]) &&
        tls_internal::ks_derive_key_iv(
            snap.hash_id, next_secret[..h_len_i64], snap.key_len, next_key[..k_len_i64], next_iv,
        ) else {
            return false;
        }

    let ok_s = tls_internal::send_encrypted_record_raw(
        fd, slot_idx, rfc::TLS_CONTENT_HANDSHAKE, hs_msg[..], snap.gen,
    );
    guard ok_s else { return false; }
    return install_updated_tx_keys_locked(idx, snap.gen, k_len_i64, next_secret, next_key, next_iv);
}

// Snapshot of a cipher slot's receive readiness returned by `check_recv_slot_state_locked`
// before attempting buffered drain or socket read in `transport_recv_slice`.
enum SlotRecvState {
    // Slot index is out of bounds or not `MoltPhase.Live`; caller returns -1.
    Invalid,
    // Slot is live but `peer_closed` is already set; caller returns clean EOF (0).
    Closed,
    // Slot is live and open for reading.
    Active,
}

fn check_recv_slot_state_locked(idx: i64) -> SlotRecvState {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len &&
        g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else {
        return SlotRecvState.Invalid;
    }
    return if g_tls_cipher_slots[idx].value.peer_closed {
        SlotRecvState.Closed
    } else {
        SlotRecvState.Active
    };
}

// Receives decrypted application data bytes from TLS 1.3 socket, handling residual buffers,
// post-handshake NewSessionTicket, KeyUpdate, and CloseNotify alerts (RFC 8446 §5.2, §4.6).
recursive fn transport_recv_slice(fd: i64, slot_idx: u16, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard fd > 0 && dst.len > 0 else { return -1; }
    let idx = slot_idx as i64;
    let init_st = check_recv_slot_state_locked(idx);
    if init_st == SlotRecvState.Invalid { return -1; }
    if init_st == SlotRecvState.Closed { return 0; }

    let drained = tls_internal::tls_drain_rx_buf(idx, dst);
    if drained > 0 { return drained; }

    for _ in 16 {
        let res = tls_internal::tls_recv_app_record(fd, slot_idx, idx, dst, timeout_ms);
        if res != 0 { return res; }
        if check_recv_slot_state_locked(idx) == SlotRecvState.Closed { return 0; }
    }
    return -1;
}

// Action returned by `claim_close_slot_locked` after freeing the cipher slot under lock,
// telling `transport_close` whether to emit `close_notify` before closing the FD.
enum CloseNotifyMode {
    // Do not send `close_notify` (invalid FD, peer already closed, AEAD limit hit, or seal failed).
    None,
    // Slot used Linux kTLS TX; send `[1, 0]` (`close_notify`) via `smartnic_send_record`.
    SendKtls,
    // `close_notify` record was pre-sealed into `out_rec`; transmit it via `tls_write_all`.
    SendEncrypted,
}

fn seal_close_notify_record_locked(slot: const CipherSlot&, out_rec: u8[..64]&) -> bool {
    guard !aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return false; }
    let alert_data: u8[2] = [1, 0];
    var rec_buf: u8[64] = [0; 64];
    let sealed_len, _, ok_seal = tls_internal::record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        rfc::TLS_CONTENT_ALERT,
        alert_data[..],
        rec_buf[..],
    );
    guard ok_seal && sealed_len > 0 && sealed_len <= rec_buf.len else { return false; }
    return out_rec.try_append(rec_buf[..sealed_len]);
}

fn claim_close_slot_locked(
    idx:          i64,
    fd:           i64,
    expected_gen: u64,
    out_rec:      u8[..64]&,
) -> bool, CloseNotifyMode {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return false, CloseNotifyMode.None; }
    let ns .= g_tls_cipher_slots[idx];
    let slot .= ns.value;
    if expected_gen != 0 {
        guard tls_internal::slot_matches_gen_locked(idx, expected_gen) else {
            return false, CloseNotifyMode.None;
        }
    } else {
        guard ns.molt.phase == core::MoltPhase.Live else { return false, CloseNotifyMode.None; }
    }
    var mode = CloseNotifyMode.None;
    if fd > 0 && !slot.peer_closed {
        if slot.ktls_tx_active {
            mode = CloseNotifyMode.SendKtls;
        } else if seal_close_notify_record_locked(slot, out_rec) {
            mode = CloseNotifyMode.SendEncrypted;
        }
    }
    free_cipher_slot_locked(idx as u16);
    return true, mode;
}

// Sends a CloseNotify alert, wipes secrets, and closes socket idempotently (RFC 8446 Section 6.1).
// Defense(tls-slot-gen-close): When expected_gen != 0, verifies slot generation before wiping keys
// or closing fd so a stale close after slot reuse cannot destroy a newer connection.
recursive fn transport_close(fd: i64, slot_idx: u16, expected_gen: u64 = 0) {
    var alert_rec: u8[..64] = [];
    let was_in_use, mode = claim_close_slot_locked(slot_idx, fd, expected_gen, alert_rec);
    guard was_in_use && fd > 0 else { return; }
    if mode == CloseNotifyMode.SendKtls {
        let alert_data: u8[2] = [1, 0];
        let _ = net_internal::smartnic_send_record(fd, alert_data[..], rfc::TLS_CONTENT_ALERT);
    } else if mode == CloseNotifyMode.SendEncrypted && alert_rec.len > 0 {
        let _ = tls_internal::tls_write_all(fd, alert_rec[..]);
    }
    net::fd_close(fd);
}

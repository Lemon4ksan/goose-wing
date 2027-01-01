// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal socket/FD and kTLS transport helpers bridging sans-IO TLS cipher slots to net FDs.
// ============================================================================
// Internal Socket Record Transport (tls/session_net_internal.goose)
// ----------------------------------------------------------------------------
//   fd -> tls_fd_recv_deadline / tls_read_exact_status / tls_write_all
//   HS -> read_plaintext_handshake_record / send_encrypted_record*
//   rx -> tls_recv_app_record (unseal into caller buffer)
//
// Usage:
//   let ok = read_plaintext_handshake_record(fd, timeout_ms, out, alert);
//   let n = tls_recv_app_record(fd, slot_idx, idx, dst, timeout_ms);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake_internal;
import .handshake_wire_internal;
import .handshake;
import .asn1;
import .types;
import .ticket;
import .ticket_internal;
import .session_internal;
import .session_slot_internal;
import .session;
import net.tcp;
import net.transport;
import net.driver.smartnic;

namespace core = wing_core;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// Reads bytes from `fd` into `dst`, retrying transient OS WouldBlock (`-2`) with bounded backoff until `timeout_ms`.
// Virtual pipes, simulated clocks (DST), and non-blocking (`timeout_ms == 0`) calls perform a single non-spinning read.
recursive fn tls_fd_recv_deadline(
    fd:         i64,
    dst:        u8[:],
    start_inst: core::MonotonicInstant,
    timeout_ms: u32,
) -> i32 {
    guard fd > 0 && dst.len > 0 else { return -1; }
    if timeout_ms == 0 || net::is_virtual_fd(fd) || core::sim_clock_is_active() {
        return net::fd_recv(fd, dst, timeout_ms);
    }
    let budget_ms = timeout_ms as i64;
    for retry in 64 {
        let elapsed_ms = core::as_millis(core::duration_since(core::monotonic_now(), start_inst));
        if elapsed_ms >= budget_ms { return -2; }
        let rem_ms = max(1, budget_ms - elapsed_ms) as u32;
        let recvd = net::fd_recv(fd, dst, rem_ms);
        if recvd != -2 { return recvd; }
        if retry >= 2 { sleep_ms(1); }
    }
    return -2;
}

// Reads exactly dst.len bytes from socket, returning:
//    1 : full read succeeded
//    0 : clean EOF before any byte was read
//   -2 : timeout / WouldBlock before any byte was read
//   -1 : socket error or mid-record truncation
recursive fn tls_read_exact_status(fd: i64, dst: u8[:], timeout_ms: u32) -> i32 {
    guard fd > 0 && dst.len > 0 else { return -1; }
    let start_inst = core::monotonic_now();
    var rem = dst;
    while rem.len > 0 {
        let recvd = tls_fd_recv_deadline(fd, rem, start_inst, timeout_ms);
        if recvd <= 0 {
            if rem.len == dst.len && (recvd == 0 || recvd == -2) { return recvd; }
            return -1;
        }
        let step = recvd as i64;
        if step >= rem.len { return 1; }
        rem = rem[step..];
    }
    return 1;
}

// Reads exactly dst.len bytes from socket, returning false on error, timeout, or EOF before full read.
recursive fn tls_read_exact(fd: i64, dst: u8[:], timeout_ms: u32) -> bool {
    return tls_read_exact_status(fd, dst, timeout_ms) == 1;
}

fn wait_wouldblock_retry(retries: i32&) -> bool {
    guard retries < 2000 else { return false; }
    retries += 1;
    if retries > 64 { sleep_ms(1); }
    return true;
}

// Writes entire `data` buffer over plain FD (`ktls_inner_type < 0`) or Linux kTLS (`ktls_inner_type >= 0`),
// retrying transient WouldBlock (`-2`) with bounded backoff.
recursive fn write_all_transport(fd: i64, data: const u8[:], ktls_inner_type: i32) -> bool {
    guard fd > 0 && data.len > 0 else { return false; }
    var rem = data;
    var retries: i32 = 0;
    while rem.len > 0 {
        let sent = if ktls_inner_type >= 0 {
            net_internal::smartnic_send_record(fd, rem, ktls_inner_type as u8)
        } else {
            net::fd_send(fd, rem)
        };
        if sent <= 0 {
            guard sent == -2 && wait_wouldblock_retry(retries) else { return false; }
            continue;
        }
        let step = sent as i64;
        if step >= rem.len { return true; }
        rem = rem[step..];
        retries = 0;
    }
    return true;
}

// Writes entire data buffer to socket, retrying transient WouldBlock (-2) on non-blocking FDs.
recursive fn tls_write_all(fd: i64, data: const u8[:]) -> bool {
    return write_all_transport(fd, data, -1);
}

// Sends a plaintext TLS record containing a handshake message (RFC 8446 §5.1).
// Initial ClientHello MAY use 0x0301; ServerHello and post-HRR ClientHello2 MUST use 0x0303.
fn send_plaintext_handshake_record(
    fd:         i64,
    hs_msg:     const u8[:],
    legacy_ver: u16 = rfc::TLS_LEGACY_VERSION_1_0,
) -> bool {
    guard hs_msg.len > 0 && hs_msg.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else { return false; }
    var rec_buf: u8[..16640] = [];
    rec_buf.push(rfc::TLS_CONTENT_HANDSHAKE);
    rec_buf.append_u16_be(legacy_ver);
    rec_buf.append_u16_be(hs_msg.len as u16);
    rec_buf.append(hs_msg);
    return tls_write_all(fd, rec_buf[..]);
}

fn read_plaintext_handshake_record(
    fd:          i64,
    out_payload: u8[..16384]&,
    timeout_ms:  u32 = 5000,
) -> bool {
    var raw_msg: u8[..16384] = [];
    var seen_ccs = false;
    var found = false;
    while !found {
        var hdr: u8[5] = [0; 5];
        guard tls_read_exact(fd, hdr[..], timeout_ms) else { return false; }
        let ct, ver, p_len_u16, alert, ok_hdr = tls::parse_record_header(hdr[..]);
        guard ok_hdr else { return false; }
        let p_len = p_len_u16 as i64;
        guard p_len >= 0 && p_len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else { return false; }

        var body: u8[..16384] = [];
        body.resize(p_len, 0);
        guard tls_read_exact(fd, body[..], timeout_ms) else { return false; }

        if ct == rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC {
            guard !seen_ccs &&
                raw_msg.len == 0 &&
                ver == rfc::TLS_LEGACY_VERSION_1_2 &&
                tls::validate_change_cipher_spec_record(body[..]) == tls::Alert.CloseNotify else {
                return false;
            }
            seen_ccs = true;
            continue;
        }
        guard ct == rfc::TLS_CONTENT_HANDSHAKE && raw_msg.try_append(body[..]) else { return false; }
        found = has_complete_plaintext_handshake_msg(raw_msg[..]);
    }
    guard found else { return false; }
    return out_payload.try_set(raw_msg[..]);
}

// Dispatch action returned by `prepare_encrypted_fatal_alert_locked` so socket I/O runs after
// releasing `TLS_LOCK_CIPHER_SLOTS`.
enum AlertSendAction {
    // Slot was invalid/stale, hard AEAD limit was reached, or sealing failed; send nothing.
    None,
    // Slot uses Linux kTLS TX; send the 2-byte fatal alert via `smartnic_send_record`.
    SendKtls,
    // Fatal alert ciphertext was sealed into `rec_buf` and `tx_seq` advanced; transmit it on the FD.
    SendCiphertext,
}

fn prepare_encrypted_fatal_alert_locked(
    slot_idx:     u16,
    alert:        tls::Alert,
    rec_buf:      u8[:],
    expected_gen: u64 = 0,
) -> i64, AlertSendAction {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return 0, AlertSendAction.None;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    if slot.ktls_tx_active {
        slot.peer_closed = true;
        slot.fatal_closed = true;
        return 0, AlertSendAction.SendKtls;
    }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
        slot.peer_closed = true;
        slot.fatal_closed = true;
        return 0, AlertSendAction.None;
    }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else {
        slot.peer_closed = true;
        slot.fatal_closed = true;
        return 0, AlertSendAction.None;
    }
    let alert_data: u8[2] = [2, tls::alert_to_u8(alert)];
    let sealed_len, _, ok_seal = record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        rfc::TLS_CONTENT_ALERT,
        alert_data[..],
        rec_buf,
    );
    var out_len: i64 = 0;
    if ok_seal && sealed_len > 0 && sealed_len <= rec_buf.len {
        tls::increment_record_seq_num(slot.tx_seq);
        out_len = sealed_len;
    }
    slot.peer_closed = true;
    slot.fatal_closed = true;
    return out_len, if out_len > 0 { AlertSendAction.SendCiphertext } else { AlertSendAction.None };
}

// Seals and sends an RFC 8446 Section 6.2 encrypted fatal alert on an active TLS 1.3 cipher slot.
fn send_encrypted_fatal_alert(
    fd:           i64,
    slot_idx:     u16,
    alert:        tls::Alert,
    expected_gen: u64 = 0,
) {
    guard fd > 0 else { return; }
    var rec_buf: u8[64] = [0; 64];
    let sealed_len, action = prepare_encrypted_fatal_alert_locked(slot_idx, alert, rec_buf[..], expected_gen);
    if action == AlertSendAction.SendKtls {
        let alert_data: u8[2] = [2, tls::alert_to_u8(alert)];
        let _ = net_internal::smartnic_send_record(fd, alert_data[..], rfc::TLS_CONTENT_ALERT);
    } else if action == AlertSendAction.SendCiphertext && sealed_len > 0 && sealed_len <= rec_buf.len {
        let _ = net::tcp_send(fd, rec_buf[..sealed_len]);
    }
}

// Dispatch action returned by `prepare_encrypted_record_locked` so socket writes run outside
// `TLS_LOCK_CIPHER_SLOTS`.
enum RecordSendPrep {
    // Slot invalid/stale, payload too large, AEAD hard limit hit, or sealing failed; abort send.
    Invalid,
    // Slot uses Linux kTLS TX; transmit plaintext via `write_all_transport` with `inner_type`.
    SendKtls,
    // Record was sealed into `ct_buf` and `tx_seq` advanced; write `ct_buf[..sealed_len]` to the FD.
    SendCiphertext,
}

fn prepare_encrypted_record_locked(
    slot_idx:     u16,
    expected_gen: u64,
    inner_type:   u8,
    payload:      const u8[:],
    ct_buf:       u8[..16640]&,
) -> i64, RecordSendPrep {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) &&
        payload.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
        return 0, RecordSendPrep.Invalid;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    if slot.ktls_tx_active { return 0, RecordSendPrep.SendKtls; }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
        return 0, RecordSendPrep.Invalid;
    }
    let klen = slot.key_len as i64;
    let needed = payload.len + 22;
    guard klen >= 0 && klen <= slot.tx_key.len && needed <= ct_buf.cap else {
        return 0, RecordSendPrep.Invalid;
    }
    ct_buf.resize(needed, 0);
    let sealed_len, _, ok_seal = record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        inner_type,
        payload,
        ct_buf[..],
    );
    guard ok_seal && sealed_len > 0 && sealed_len <= ct_buf.len else {
        ct_buf.clear();
        return 0, RecordSendPrep.Invalid;
    }
    tls::increment_record_seq_num(slot.tx_seq);
    return sealed_len, RecordSendPrep.SendCiphertext;
}

// Seals and transmits a single TLS 1.3 record using active slot keys, enforcing the
// RFC 8446 Section 5.5 hard AEAD record limit without triggering automatic KeyUpdate.
recursive fn send_encrypted_record_raw(
    fd:           i64,
    slot_idx:     u16,
    inner_type:   u8,
    payload:      const u8[:],
    expected_gen: u64 = 0,
) -> bool {
    var ct_buf: u8[..16640] = [];
    let sealed_len, prep = prepare_encrypted_record_locked(
        slot_idx, expected_gen, inner_type, payload, ct_buf,
    );
    if prep == RecordSendPrep.SendKtls {
        return write_all_transport(fd, payload, inner_type);
    }
    guard prep == RecordSendPrep.SendCiphertext && sealed_len > 0 && sealed_len <= ct_buf.len else {
        return false;
    }
    return tls_write_all(fd, ct_buf[..sealed_len]);
}

struct SlotSendPrep {
    ok:       bool = false,
    gen:      u64  = 0,
    ktls_tx:  bool = false,
    needs_ku: bool = false,
}

fn prepare_send_encrypted_state_locked(fd: i64, slot_idx: u16, inner_type: u8) -> SlotSendPrep {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        tls::g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else {
        return SlotSendPrep { .. };
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let gen = cipher_slot_ensure_gen_locked(idx);
    if slot.ktls_tx_active {
        return SlotSendPrep { ok: true, gen: gen, ktls_tx: true, needs_ku: false };
    }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
        return SlotSendPrep { .. };
    }
    let needs_ku = inner_type == rfc::TLS_CONTENT_APPLICATION_DATA &&
        fd > 0 &&
        (slot.key_update_tracker.pending_response ||
            tls::aead_needs_key_update(slot.cipher_suite, slot.tx_seq));
    if needs_ku {
        slot.key_update_tracker.pending_response = false;
    }
    return SlotSendPrep { ok: true, gen: gen, ktls_tx: false, needs_ku: needs_ku };
}

// Encrypts and transmits a single TLS 1.3 record over socket using slot keys.
// Automatically triggers an RFC 8446 Section 5.5 KeyUpdate before sealing application
// data when the TX sequence number reaches the AEAD key-update ceiling.
recursive fn send_encrypted_record(
    fd:         i64,
    slot_idx:   u16,
    inner_type: u8,
    payload:    const u8[:],
) -> bool {
    let prep = prepare_send_encrypted_state_locked(fd, slot_idx, inner_type);
    guard prep.ok else { return false; }
    if prep.ktls_tx {
        return send_encrypted_record_raw(fd, slot_idx, inner_type, payload, prep.gen);
    }
    if prep.needs_ku {
        guard tls::send_key_update(fd, slot_idx, rfc::KEY_UPDATE_NOT_REQUESTED, prep.gen) else {
            return false;
        }
    }
    return send_encrypted_record_raw(fd, slot_idx, inner_type, payload, prep.gen);
}

fn process_received_key_update(
    slot:     tls::CipherSlot&,
    msg_body: const u8[:],
    is_tail:  bool,
) -> tls::Alert {
    guard !slot.ktls_rx_active && is_tail else { return tls::Alert.UnexpectedMessage; }
    let needs_resp, ok_ku = track_received_key_update(
        slot.key_update_tracker, tls::HsState.Connected, msg_body,
    );
    guard ok_ku else { return tls::Alert.UnexpectedMessage; }
    guard ratchet_slot_rx_traffic_keys(slot) else { return tls::Alert.InternalError; }
    if needs_resp {
        slot.key_update_tracker.pending_response = true;
    }
    return tls::Alert.CloseNotify;
}

// Defense(role-confusion): Rejects NewSessionTicket on server slots; accepting client-sent
// tickets violates RFC 8446 Section 4.6.1 and corrupts ticket state.
fn process_received_nst_locked(idx: i64, msg_body: const u8[:]) -> bool {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        tls::g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else {
        return false;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    guard !slot.is_server else { return false; }
    var nst = tls::NewSessionTicketMsg { .. };
    guard tls::parse_new_session_ticket(msg_body, nst) else { return false; }
    let aux_i = ensure_cipher_slot_aux_locked(slot);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len &&
        tls::cache_session_ticket(g_tls_cipher_aux_pool[aux_i].ticket_cache, nst) else {
        return false;
    }
    store_slot_nst_global(slot, nst);
    return true;
}

fn process_received_nst(idx: i64, msg_body: const u8[:]) -> bool {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    return process_received_nst_locked(idx, msg_body);
}

inline fn dispatch_single_post_hs_msg_locked(
    idx:      i64,
    slot:     tls::CipherSlot&,
    msg_type: u8,
    rem:      const u8[:],
    full_len: i64,
) -> tls::Alert {
    let msg_body = rem[4..full_len];
    if msg_type == rfc::TLS_HS_NEW_SESSION_TICKET {
        if process_received_nst_locked(idx, msg_body) { return tls::Alert.CloseNotify; }
        return classify_nst_failure_alert(msg_body);
    }
    if msg_type == rfc::TLS_HS_KEY_UPDATE {
        return process_received_key_update(slot, msg_body, rem.len == full_len);
    }
    return tls::Alert.UnexpectedMessage;
}

fn dispatch_post_handshake_record(
    slot_idx:     u16,
    hs_bytes:     const u8[:],
    expected_gen: u64 = 0,
) -> tls::Alert {
    guard hs_bytes.len > 0 else { return tls::Alert.DecodeError; }
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return tls::Alert.InternalError;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let aux_i = ensure_cipher_slot_aux_locked(slot);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return tls::Alert.InternalError; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    guard aux.post_hs_buf.try_append(hs_bytes) else {
        core::secure_zeroize_slice(aux.post_hs_buf[..]);
        aux.post_hs_buf.clear();
        return tls::Alert.DecodeError;
    }
    let buf_n = aux.post_hs_buf.len;
    var pos: i64 = 0;
    while pos < buf_n {
        guard pos >= 0 && pos < aux.post_hs_buf.len else { break; }
        let rem = aux.post_hs_buf[pos..];
        if rem.len < 4 { break; }
        let msg_type = rem[0];
        let msg_len = goose_core::read_be_u24(rem, 1);
        let full_len = 4 + (msg_len as i64);
        guard full_len <= aux.post_hs_buf.cap else {
            core::secure_zeroize_slice(aux.post_hs_buf[..]);
            aux.post_hs_buf.clear();
            return tls::Alert.DecodeError;
        }
        if rem.len < full_len { break; }
        let msg_alert = dispatch_single_post_hs_msg_locked(idx, slot, msg_type, rem, full_len);
        guard msg_alert == tls::Alert.CloseNotify else {
            core::secure_zeroize_slice(aux.post_hs_buf[..]);
            aux.post_hs_buf.clear();
            return msg_alert;
        }
        pos += full_len;
    }
    if pos > 0 {
        aux.post_hs_buf.compact_wire_buffer(pos);
    }
    return tls::Alert.CloseNotify;
}

struct SlotRxCheck {
    ok:      bool = false,
    gen:     u64  = 0,
    ktls_rx: bool = false,
}

fn check_slot_rx_ready_locked(idx: i64, expected_gen: u64) -> SlotRxCheck {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return SlotRxCheck { .. };
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else {
        return SlotRxCheck { .. };
    }
    let gen = if expected_gen != 0 { expected_gen } else { cipher_slot_ensure_gen_locked(idx) };
    return SlotRxCheck { ok: true, gen: gen, ktls_rx: slot.ktls_rx_active };
}

fn mark_slot_peer_closed_locked(idx: i64, expected_gen: u64) {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return;
    }
    tls::g_tls_cipher_slots[idx].value.peer_closed = true;
    tls::g_tls_cipher_slots[idx].value.fatal_closed = true;
}

fn unseal_rx_record_locked(
    idx:            i64,
    expected_gen:   u64,
    hdr_buf:        const u8[:],
    ct_payload:     const u8[:],
    plain_dec:      u8[:],
    out_inner_type: u8&,
    out_alert:      tls::Alert&,
) -> i64 {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        out_alert = tls::Alert.InternalError;
        return -1;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.rx_key.len else {
        out_alert = tls::Alert.InternalError;
        return -1;
    }
    let dec_len, inner_type, alert_dec, ok_dec = record_decrypt_prepared_into(
        slot.cipher_suite,
        slot.rx_key[..klen],
        slot.rx_aes_key,
        slot.rx_iv,
        slot.rx_seq,
        hdr_buf,
        ct_payload,
        plain_dec,
    );
    guard ok_dec else {
        slot.peer_closed = true;
        slot.fatal_closed = true;
        out_alert = alert_dec;
        return -1;
    }
    tls::increment_record_seq_num(slot.rx_seq);
    out_inner_type = inner_type;
    return dec_len;
}

// Reads a kernel-decrypted TLS 1.3 record from a Linux kTLS socket with bounded timeout.
fn ktls_read_app_record_unlocked(
    fd:             i64,
    idx:            i64,
    expected_gen:   u64,
    timeout_ms:     u32,
    plain_dec:      u8[:],
    out_inner_type: u8&,
) -> i64 {
    let recvd, rtype = net_internal::smartnic_recv_record_timeout(fd, plain_dec, timeout_ms);
    if recvd == -2 { return -2; }
    guard recvd > 0 else {
        if recvd < 0 { mark_slot_peer_closed_locked(idx, expected_gen); }
        return -1;
    }
    out_inner_type = rtype;
    return recvd;
}

// Reads and decrypts a single application-layer TLS 1.3 ciphertext record from `fd`.
// Returns: >0 (decrypted payload length in `plain_dec`), -2 (timeout), -1 (error or unclean TCP EOF).
fn fetch_and_unseal_rx_record(
    fd:             i64,
    slot_idx:       u16,
    idx:            i64,
    expected_gen:   u64,
    ktls_rx:        bool,
    timeout_ms:     u32,
    plain_dec:      u8[:],
    out_inner_type: u8&,
) -> i64 {
    if ktls_rx {
        return ktls_read_app_record_unlocked(
            fd, idx, expected_gen, timeout_ms, plain_dec, out_inner_type,
        );
    }
    var hdr_buf: u8[5] = [0; 5];
    let hdr_st = tls_read_exact_status(fd, hdr_buf[..], timeout_ms);
    if hdr_st == -2 { return -2; }
    // RFC 8446 Section 6.1: Closure Alerts - TCP EOF before receiving encrypted close_notify is an unclean EOF.
    guard hdr_st == 1 else { return -1; }

    let ct, _, payload_len_u16, alert, ok_p = tls::parse_record_header(hdr_buf[..]);
    guard ok_p else {
        send_encrypted_fatal_alert(fd, slot_idx, alert, expected_gen);
        return -1;
    }
    var ct_payload: u8[16640] = [0; 16640];
    let payload_len = payload_len_u16 as i64;
    guard payload_len >= 0 &&
        payload_len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN &&
        payload_len <= ct_payload.len &&
        payload_len <= plain_dec.len else {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.RecordOverflow, expected_gen);
        return -1;
    }

    guard tls_read_exact(fd, ct_payload[..payload_len], timeout_ms) else { return -1; }
    guard ct == rfc::TLS_CONTENT_APPLICATION_DATA else {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.UnexpectedMessage, expected_gen);
        return -1;
    }

    var alert_dec = tls::Alert.InternalError;
    let dec_len = unseal_rx_record_locked(
        idx,
        expected_gen,
        hdr_buf[..],
        ct_payload[..payload_len],
        plain_dec[..payload_len],
        out_inner_type,
        alert_dec,
    );
    guard dec_len >= 0 else {
        if alert_dec != tls::Alert.InternalError {
            send_encrypted_fatal_alert(fd, slot_idx, alert_dec, expected_gen);
        }
        return -1;
    }
    return dec_len;
}

// Action returned by `apply_rx_alert_locked` after updating cipher-slot state for an incoming
// decrypted TLS 1.3 alert record.
enum RxAlertAction {
    // Non-fatal warning `user_canceled` within the 4-alert cap; keep reading records.
    Continue,
    // Valid `close_notify` received; slot marked `peer_closed` for clean EOF return (0).
    CloseClean,
    // Terminate read with -1 without sending a return alert (stale slot or peer-sent fatal alert).
    FatalLocal,
    // Terminate read with -1 after sending the returned fatal alert (malformed/unexpected alert).
    FatalSend,
}

fn apply_rx_alert_locked(
    idx:          i64,
    expected_gen: u64,
    alert_bytes:  const u8[:],
) -> tls::Alert, RxAlertAction {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return tls::Alert.CloseNotify, RxAlertAction.FatalLocal;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let alert_level, alert_code, is_fatal, ok_a = tls::parse_alert_message(alert_bytes);
    if ok_a && !is_fatal && alert_code == tls::Alert.CloseNotify {
        slot.peer_closed = true;
        return tls::Alert.CloseNotify, RxAlertAction.CloseClean;
    }
    if ok_a && !is_fatal && alert_level == 1 &&
        alert_code == tls::Alert.UserCanceled && slot.warning_alerts < 4 {
        slot.warning_alerts += 1;
        return tls::Alert.CloseNotify, RxAlertAction.Continue;
    }
    slot.peer_closed = true;
    slot.fatal_closed = true;
    if !ok_a {
        return alert_code, RxAlertAction.FatalSend;
    }
    if alert_level == 1 && alert_code == tls::Alert.UserCanceled {
        return tls::Alert.UnexpectedMessage, RxAlertAction.FatalSend;
    }
    if alert_level != 2 {
        return tls::Alert.DecodeError, RxAlertAction.FatalSend;
    }
    return tls::Alert.CloseNotify, RxAlertAction.FatalLocal;
}

// Handles a decrypted TLS 1.3 Alert record. Returns 1 to continue reading, 0 on CloseNotify, -1 on error.
fn tls_handle_rx_alert_record(
    fd:           i64,
    slot_idx:     u16,
    alert_bytes:  const u8[:],
    expected_gen: u64 = 0,
) -> i32 {
    let send_alert, action = apply_rx_alert_locked(slot_idx, expected_gen, alert_bytes);
    if action == RxAlertAction.CloseClean { return 0; }
    if action == RxAlertAction.Continue { return 1; }
    if action == RxAlertAction.FatalSend {
        send_encrypted_fatal_alert(fd, slot_idx, send_alert, expected_gen);
    }
    return -1;
}

fn commit_rx_app_data_locked(slot: tls::CipherSlot&, plain: const u8[:], dst: u8[:], to_user: i64) -> i32 {
    guard to_user >= 0 && to_user <= dst.len && to_user <= plain.len else { return -1; }
    if plain.len > dst.len {
        guard tls_stage_rx_buf_locked(slot, plain[to_user..]) else { return -1; }
    }
    slot.empty_app_records = 0;
    slot.warning_alerts = 0;
    core::ct_copy_bytes(dst[..to_user], plain[..to_user]);
    on_key_update_app_data(slot.key_update_tracker);
    return to_user as i32;
}

// Copies decrypted application data into `dst` and stages overflow into the slot buffer.
fn tls_deliver_rx_app_data(
    slot_idx:     u16,
    plain:        const u8[:],
    dst:          u8[:],
    expected_gen: u64 = 0,
) -> i32 {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return -1;
    }
    return commit_rx_app_data_locked(
        tls::g_tls_cipher_slots[idx].value, plain, dst, min(plain.len, dst.len),
    );
}

fn bump_empty_app_records_locked(idx: i64, expected_gen: u64) -> bool {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        slot_matches_gen_locked(idx, expected_gen) else {
        return false;
    }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    if slot.empty_app_records < 32 {
        slot.empty_app_records += 1;
        return true;
    }
    slot.peer_closed = true;
    slot.fatal_closed = true;
    return false;
}

fn handle_rx_control_step(
    fd:           i64,
    slot_idx:     u16,
    idx:          i64,
    expected_gen: u64,
    inner_type:   u8,
    plain:        const u8[:],
) -> i32, bool {
    var alert = tls::Alert.UnexpectedMessage;
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        if bump_empty_app_records_locked(idx, expected_gen) {
            return 0, true;
        }
    } else if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_rc = tls_handle_rx_alert_record(fd, slot_idx, plain, expected_gen);
        return alert_rc, alert_rc == 1;
    } else if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        alert = dispatch_post_handshake_record(slot_idx, plain, expected_gen);
        if alert == tls::Alert.CloseNotify { return 0, true; }
    }
    mark_slot_peer_closed_locked(idx, expected_gen);
    send_encrypted_fatal_alert(fd, slot_idx, alert, expected_gen);
    return -1, false;
}

const MAX_POST_HANDSHAKE_CTRL_RECORDS_PER_READ: i64 = 64;

fn tls_recv_app_record(fd: i64, slot_idx: u16, idx: i64, dst: u8[:], timeout_ms: u32) -> i32 {
    let init_chk = check_slot_rx_ready_locked(idx, 0);
    guard init_chk.ok else { return -1; }
    let expected_gen = init_chk.gen;
    var plain_dec: u8[16640] = [0; 16640];
    defer core::secure_zeroize_slice(plain_dec[..]);

    for _ in MAX_POST_HANDSHAKE_CTRL_RECORDS_PER_READ {
        let rx_chk = check_slot_rx_ready_locked(idx, expected_gen);
        guard rx_chk.ok else { return -1; }
        var inner_type: u8 = 0;
        let dec_len = fetch_and_unseal_rx_record(
            fd, slot_idx, idx, expected_gen, rx_chk.ktls_rx, timeout_ms, plain_dec[..], inner_type,
        );
        if dec_len <= 0 && inner_type == 0 { return dec_len as i32; }
        guard dec_len >= 0 && dec_len <= plain_dec.len else { return -1; }
        let plain = plain_dec[..dec_len];
        if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA && dec_len > 0 {
            return tls_deliver_rx_app_data(slot_idx, plain, dst, expected_gen);
        }
        let ctrl_rc, cont = handle_rx_control_step(
            fd, slot_idx, idx, expected_gen, inner_type, plain,
        );
        if !cont { return ctrl_rc; }
    }
    mark_slot_peer_closed_locked(idx, expected_gen);
    send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.UnexpectedMessage, expected_gen);
    return -1;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal socket/FD and kTLS transport helpers bridging sans-IO TLS cipher slots to net FDs.
namespace wing_tls_internal;

import std;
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

// Seals and sends an RFC 8446 Section 6.2 encrypted fatal alert on an active TLS 1.3 cipher slot.
fn send_encrypted_fatal_alert(fd: i64, slot_idx: u16, alert: tls::Alert) {
    let idx = slot_idx as i64;
    guard fd > 0 && idx >= 0 && idx < tls::g_tls_cipher_slots.len else { return; }
    let slot .= tls::g_tls_cipher_slots[idx];
    guard slot.in_use else { return; }
    let alert_data: u8[2] = [2, tls::alert_to_u8(alert)];
    if slot.ktls_tx_active {
        let _ = net_internal::smartnic_send_record(fd, alert_data[..], rfc::TLS_CONTENT_ALERT);
        slot.peer_closed = true;
        return;
    }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return; }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return; }
    var rec_buf: u8[64] = [0; 64];
    let sealed_len, _, ok_seal = record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        rfc::TLS_CONTENT_ALERT,
        alert_data[..],
        rec_buf[..],
    );
    if ok_seal && sealed_len > 0 && sealed_len <= rec_buf.len {
        tls::increment_record_seq_num(slot.tx_seq);
        let _ = net::tcp_send(fd, rec_buf[..sealed_len]);
    }
    slot.peer_closed = true;
}

// Seals and transmits a single TLS 1.3 record using active slot keys, enforcing the
// RFC 8446 Section 5.5 hard AEAD record limit without triggering automatic KeyUpdate.
recursive fn send_encrypted_record_raw(
    fd:         i64,
    slot_idx:   u16,
    inner_type: u8,
    payload:    const u8[:],
) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len else { return false; }
    let slot .= tls::g_tls_cipher_slots[idx];
    guard slot.in_use && payload.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else { return false; }
    if slot.ktls_tx_active {
        return write_all_transport(fd, payload, inner_type);
    }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return false; }

    var ct_buf: u8[..16640] = [];
    let needed = payload.len + 22;
    guard needed <= ct_buf.cap else { return false; }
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
    guard ok_seal && sealed_len > 0 && sealed_len <= ct_buf.len else { return false; }
    tls::increment_record_seq_num(slot.tx_seq);
    return tls_write_all(fd, ct_buf[..sealed_len]);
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
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else {
        return false;
    }
    let slot .= tls::g_tls_cipher_slots[idx];
    if slot.ktls_tx_active {
        return send_encrypted_record_raw(fd, slot_idx, inner_type, payload);
    }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA &&
        fd > 0 &&
        (slot.key_update_tracker.pending_response ||
         tls::aead_needs_key_update(slot.cipher_suite, slot.tx_seq)) {
            slot.key_update_tracker.pending_response = false;
            guard tls::send_key_update(fd, slot_idx, rfc::KEY_UPDATE_NOT_REQUESTED) else { return false; }
        }
    return send_encrypted_record_raw(fd, slot_idx, inner_type, payload);
}

fn tls_apply_rx_key_update(slot_idx: u16, needs_resp: bool) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else {
        return false;
    }
    let slot .= tls::g_tls_cipher_slots[idx];
    guard ratchet_slot_rx_traffic_keys(slot) else { return false; }
    if needs_resp {
        slot.key_update_tracker.pending_response = true;
    }
    return true;
}

fn process_received_nst(idx: i64, msg_body: const u8[:]) -> bool {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else {
        return false;
    }
    let slot .= tls::g_tls_cipher_slots[idx];
    guard !slot.is_server else { return false; }
    var nst = tls::NewSessionTicketMsg { .. };
    guard tls::parse_new_session_ticket(msg_body, nst) else { return false; }
    let aux_i = ensure_cipher_slot_aux(slot);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len &&
        tls::cache_session_ticket(g_tls_cipher_aux_pool[aux_i].ticket_cache, nst) else {
        return false;
    }
    store_slot_nst_global(slot, nst);
    return true;
}

fn dispatch_post_handshake_record(slot_idx: u16, hs_bytes: const u8[:]) -> tls::Alert {
    guard hs_bytes.len >= 4 else { return tls::Alert.DecodeError; }
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else {
        return tls::Alert.InternalError;
    }
    let slot .= tls::g_tls_cipher_slots[idx];
    var rem = hs_bytes;
    while rem.len > 0 {
        guard rem.len >= 4 else { return tls::Alert.DecodeError; }
        let msg_type, msg_len, ok_m = tls::parse_handshake_header(rem);
        guard ok_m else { return tls::Alert.DecodeError; }
        rem = rem[4..];
        let msg_len_i64 = msg_len as i64;
        guard msg_len_i64 <= rem.len else { return tls::Alert.DecodeError; }
        let msg_body = rem[..msg_len_i64];
        if msg_type == rfc::TLS_HS_NEW_SESSION_TICKET {
            guard process_received_nst(idx, msg_body) else {
                return classify_nst_failure_alert(msg_body);
            }
        } else if msg_type == rfc::TLS_HS_KEY_UPDATE {
            guard !slot.ktls_rx_active && rem.len == msg_len_i64 else {
                return tls::Alert.UnexpectedMessage;
            }
            let needs_resp, ok_ku = track_received_key_update(
                slot.key_update_tracker, tls::HsState.Connected, msg_body,
            );
            guard ok_ku else { return tls::Alert.UnexpectedMessage; }
            guard tls_apply_rx_key_update(slot_idx, needs_resp) else { return tls::Alert.InternalError; }
        } else {
            return tls::Alert.UnexpectedMessage;
        }
        rem = rem[msg_len_i64..];
    }
    return tls::Alert.CloseNotify;
}

// Reads a kernel-decrypted TLS 1.3 record from a Linux kTLS socket with bounded timeout.
fn ktls_read_app_record(
    fd:             i64,
    slot:           tls::CipherSlot&,
    timeout_ms:     u32,
    plain_dec:      u8[:],
    out_inner_type: u8&,
) -> i64 {
    let recvd, rtype = net_internal::smartnic_recv_record_timeout(fd, plain_dec, timeout_ms);
    if recvd == -2 { return -2; }
    guard recvd > 0 else {
        if recvd < 0 { slot.peer_closed = true; }
        return -1;
    }
    out_inner_type = rtype;
    return recvd;
}

// Reads and decrypts a single application-layer TLS 1.3 ciphertext record from `fd`.
// Returns: >0 (decrypted payload length in `plain_dec`), -2 (timeout), -1 (error or unclean TCP EOF).
fn tls_read_and_unseal_app_record(
    fd:             i64,
    slot_idx:       u16,
    slot:           tls::CipherSlot&,
    timeout_ms:     u32,
    plain_dec:      u8[:],
    out_inner_type: u8&,
) -> i64 {
    if slot.ktls_rx_active {
        return ktls_read_app_record(fd, slot, timeout_ms, plain_dec, out_inner_type);
    }
    var hdr_buf: u8[5] = [0; 5];
    let hdr_st = tls_read_exact_status(fd, hdr_buf[..], timeout_ms);
    if hdr_st == -2 { return -2; }
    // RFC 8446 Section 6.1: Closure Alerts - TCP EOF before receiving encrypted close_notify is an unclean EOF.
    guard hdr_st == 1 else { return -1; }

    let ct, _, payload_len_u16, alert, ok_p = tls::parse_record_header(hdr_buf[..]);
    guard ok_p else {
        send_encrypted_fatal_alert(fd, slot_idx, alert);
        return -1;
    }
    var ct_payload: u8[16640] = [0; 16640];
    let payload_len = payload_len_u16 as i64;
    guard payload_len >= 0 &&
        payload_len <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN &&
        payload_len <= ct_payload.len &&
        payload_len <= plain_dec.len else {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.RecordOverflow);
        return -1;
    }

    guard tls_read_exact(fd, ct_payload[..payload_len], timeout_ms) else { return -1; }
    guard ct == rfc::TLS_CONTENT_APPLICATION_DATA else {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.UnexpectedMessage);
        return -1;
    }

    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.rx_key.len else { return -1; }
    let dec_len, inner_type, alert_dec, ok_dec = record_decrypt_prepared_into(
        slot.cipher_suite,
        slot.rx_key[..klen],
        slot.rx_aes_key,
        slot.rx_iv,
        slot.rx_seq,
        hdr_buf[..],
        ct_payload[..payload_len],
        plain_dec[..payload_len],
    );
    guard ok_dec else {
        slot.peer_closed = true;
        send_encrypted_fatal_alert(fd, slot_idx, alert_dec);
        return -1;
    }
    tls::increment_record_seq_num(slot.rx_seq);
    out_inner_type = inner_type;
    return dec_len;
}

// Handles a decrypted TLS 1.3 Alert record. Returns 1 to continue reading, 0 on CloseNotify, -1 on error.
fn tls_handle_rx_alert_record(
    fd:          i64,
    slot_idx:    u16,
    slot:        tls::CipherSlot&,
    alert_bytes: const u8[:],
) -> i32 {
    let alert_level, alert_code, _, ok_a = tls::parse_alert_message(alert_bytes);
    if ok_a && alert_code == tls::Alert.CloseNotify {
        slot.peer_closed = true;
        return 0;
    }
    if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled && slot.warning_alerts < 4 {
        slot.warning_alerts += 1;
        return 1;
    }
    slot.peer_closed = true;
    if !ok_a {
        send_encrypted_fatal_alert(fd, slot_idx, alert_code);
    } else if alert_level == 1 && alert_code == tls::Alert.UserCanceled {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.UnexpectedMessage);
    } else if alert_level != 2 {
        send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.DecodeError);
    }
    return -1;
}

// Copies decrypted application data into `dst` and stages overflow into the slot buffer.
fn tls_deliver_rx_app_data(slot: tls::CipherSlot&, plain: const u8[:], dst: u8[:]) -> i32 {
    slot.empty_app_records = 0;
    slot.warning_alerts = 0;
    let to_user = min(plain.len, dst.len);
    core::ct_copy_bytes(dst[..to_user], plain[..to_user]);
    if plain.len > dst.len {
        let aux_i = ensure_cipher_slot_aux(slot);
        if aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len {
            let _ = g_tls_cipher_aux_pool[aux_i].rx_plain_buf.try_set(plain[dst.len..]);
            g_tls_cipher_aux_pool[aux_i].rx_plain_pos = 0;
        }
    }
    on_key_update_app_data(slot.key_update_tracker);
    return to_user as i32;
}

fn tls_handle_rx_control_record(
    fd:         i64,
    slot_idx:   u16,
    slot:       tls::CipherSlot&,
    inner_type: u8,
    plain:      const u8[:],
) -> i32, bool {
    var alert = tls::Alert.UnexpectedMessage;
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        if slot.empty_app_records < 32 {
            slot.empty_app_records += 1;
            return 0, true;
        }
    } else if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_rc = tls_handle_rx_alert_record(fd, slot_idx, slot, plain);
        return alert_rc, alert_rc == 1;
    } else if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        alert = dispatch_post_handshake_record(slot_idx, plain);
        if alert == tls::Alert.CloseNotify { return 0, true; }
    }
    slot.peer_closed = true;
    send_encrypted_fatal_alert(fd, slot_idx, alert);
    return -1, false;
}

const MAX_POST_HANDSHAKE_CTRL_RECORDS_PER_READ: i64 = 64;

fn tls_recv_app_record(fd: i64, slot_idx: u16, idx: i64, dst: u8[:], timeout_ms: u32) -> i32 {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else {
        return -1;
    }
    let slot .= tls::g_tls_cipher_slots[idx];
    var plain_dec: u8[16640] = [0; 16640];
    defer core::secure_zeroize_slice(plain_dec[..]);

    for _ in MAX_POST_HANDSHAKE_CTRL_RECORDS_PER_READ {
        guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else { return -1; }
        var inner_type: u8 = 0;
        let dec_len = tls_read_and_unseal_app_record(fd, slot_idx, slot, timeout_ms, plain_dec[..], inner_type);
        if dec_len <= 0 && inner_type == 0 { return dec_len as i32; }
        guard dec_len >= 0 && dec_len <= plain_dec.len else { return -1; }
        let plain = plain_dec[..dec_len];
        if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA && dec_len > 0 {
            return tls_deliver_rx_app_data(slot, plain, dst);
        }
        let ctrl_rc, cont = tls_handle_rx_control_record(fd, slot_idx, slot, inner_type, plain);
        if !cont { return ctrl_rc; }
    }
    slot.peer_closed = true;
    send_encrypted_fatal_alert(fd, slot_idx, tls::Alert.UnexpectedMessage);
    return -1;
}

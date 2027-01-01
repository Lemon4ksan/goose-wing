// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal TLS 1.3 cipher-slot record sealing, unsealing, key-ratchet, and post-handshake helpers.
// ============================================================================
// Internal Cipher Slot Record Engine (tls/session_slot_internal.goose)
// ----------------------------------------------------------------------------
//   gen   -> cipher_slot_ensure_gen_locked / slot_matches_gen_locked
//   seal  -> tls_seal_app_data_direct / seal_key_update_record_direct
//   open  -> tls_unseal_records_direct / apply_unsealed_slot_handshake_control
//   keys  -> prepare_cipher_aes_key / ratchet_slot_rx_traffic_keys
//
// Usage:
//   let ok = slot_matches_gen_locked(idx, expected_gen);
//   let ok2 = ratchet_slot_rx_traffic_keys(slot);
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
import .session;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// Indicates whether the caller already holds `TLS_LOCK_CIPHER_SLOTS` when invoking
// internal cipher-slot record helpers.
// Passing `Unlocked` while holding the lock deadlocks; passing `Locked` without holding
// it causes unsynchronized access to global slot pools.
enum SlotLockMode {
    // Caller does not hold `TLS_LOCK_CIPHER_SLOTS`. Handshake-control processing acquires and
    // releases it; `unseal_single_record_direct` reads keys and updates `slot.rx_seq` without
    // acquiring `TLS_LOCK_CIPHER_SLOTS`.
    Unlocked,
    // Caller already holds `TLS_LOCK_CIPHER_SLOTS`; the callee must not re-acquire it.
    Locked,
}

inline fn cipher_slot_ensure_gen_locked(idx: i64) -> u64 {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && idx < tls::MAX_CIPHER_SLOTS else { return 0; }
    let ns .= tls::g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live && ns.molt.generation != 0 else { return 0; }
    return ns.molt.generation;
}

inline fn slot_matches_gen_locked(idx: i64, expected_gen: u64) -> bool {
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len else { return false; }
    let ns .= tls::g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live && ns.molt.generation != 0 else { return false; }
    if expected_gen == 0 { return true; }
    return ns.molt.generation == expected_gen;
}

inline fn prepare_cipher_aes_key(cipher_suite: u16, key: const u8[:], ctx: core::AesGcmKey&) {
    if cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 || cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        let _ = core::aes_gcm_prepare_key(key, ctx);
    } else {
        core::zeroize_aes_gcm_key(ctx);
    }
}

fn init_cipher_slot_for_test(
    slot_idx:     u16,
    cipher_suite: u16,
    tx_key:       const u8[:],
    tx_iv:        const u8[12]&,
    rx_key:       const u8[:],
    rx_iv:        const u8[12]&,
) {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len &&
        tls::g_tls_cipher_slots[idx].molt.phase == core::MoltPhase.Live else { return; }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let klen: i64 = if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 ||
        cipher_suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        32
    } else {
        16
    };
    guard tx_key.len >= klen && rx_key.len >= klen else { return; }
    slot.cipher_suite = cipher_suite;
    slot.key_len = klen as u16;
    slot.hash_id = if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        HASH_SHA384
    } else {
        HASH_SHA256
    };
    slot.hash_len = if cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 { 48 } else { 32 };
    slot.ktls_tx_active = false;
    slot.ktls_rx_active = false;
    slot.peer_closed = false;
    slot.fatal_closed = false;
    slot.tx_seq = 0;
    slot.rx_seq = 0;
    core::secure_zeroize_32(slot.tx_key);
    core::secure_zeroize_32(slot.rx_key);
    for i in klen { slot.tx_key[i] = tx_key[i]; }
    prepare_cipher_aes_key(cipher_suite, tx_key[..klen], slot.tx_aes_key);
    for i in 12 { slot.tx_iv[i] = tx_iv[i]; }
    for i in klen { slot.rx_key[i] = rx_key[i]; }
    prepare_cipher_aes_key(cipher_suite, rx_key[..klen], slot.rx_aes_key);
    for i in 12 { slot.rx_iv[i] = rx_iv[i]; }
}

fn ratchet_slot_traffic_dir(
    cipher_suite: u16,
    h_id:         u8,
    h_len:        u8,
    k_len:        u16,
    secret:       u8[48]&,
    key:          u8[32]&,
    iv:           u8[12]&,
    aes_key:      core::AesGcmKey&,
    seq:          u64&,
) -> bool {
    let h_len_i64 = h_len as i64;
    let k_len_i64 = k_len as i64;
    guard (h_len_i64 == 32 || h_len_i64 == 48) && h_len_i64 <= 48 &&
        (k_len_i64 == 16 || k_len_i64 == 32) && k_len_i64 <= 32 else { return false; }

    var next_secret: u8[48] = secret;
    var next_key:    u8[32] = [0; 32];
    var next_iv:     u8[12] = [0; 12];
    defer core::secure_zeroize_48(next_secret);
    defer core::secure_zeroize_32(next_key);
    defer core::secure_zeroize_slice(next_iv[..]);
    guard ks_update_traffic_secret(h_id, h_len, next_secret[..h_len_i64]) &&
        ks_derive_key_iv(h_id, next_secret[..h_len_i64], k_len, next_key[..k_len_i64], next_iv) else {
        return false;
    }

    secret = next_secret;
    key = next_key;
    iv = next_iv;
    prepare_cipher_aes_key(cipher_suite, key[..k_len_i64], aes_key);
    seq = 0;
    return true;
}

fn ratchet_slot_rx_traffic_keys(slot: tls::CipherSlot&) -> bool {
    return ratchet_slot_traffic_dir(
        slot.cipher_suite, slot.hash_id, slot.hash_len, slot.key_len,
        slot.rx_traffic_secret, slot.rx_key, slot.rx_iv, slot.rx_aes_key, slot.rx_seq,
    );
}

fn ratchet_slot_tx_traffic_keys(slot: tls::CipherSlot&) -> bool {
    return ratchet_slot_traffic_dir(
        slot.cipher_suite, slot.hash_id, slot.hash_len, slot.key_len,
        slot.tx_traffic_secret, slot.tx_key, slot.tx_iv, slot.tx_aes_key, slot.tx_seq,
    );
}

// Defense(sha384-psk-cap): Sizes resumption PSK buffer to 48 bytes and slices to hash_len; a
// 32-byte buffer fails all TLS_AES_256_GCM_SHA384 tickets (RFC 8446 Section 4.6.1).
fn store_slot_nst_global(slot: const tls::CipherSlot&, nst: const tls::NewSessionTicketMsg&) {
    guard slot.enable_session_tickets && slot.server_name.len > 0 && nst.ticket_lifetime > 0 else { return; }
    var ks_res = KeySchedule {
        hash_id:           slot.hash_id,
        hash_len:          slot.hash_len,
        stage:             KS_STAGE_RESUMPTION,
        resumption_secret: slot.resumption_secret,
        ..
    };
    defer ks_zeroize(ks_res);
    let h_len = slot.hash_len as i64;
    guard (h_len == 32 || h_len == 48) && h_len <= 48 else { return; }
    var psk_full: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk_full);
    let psk_dst = psk_full[..h_len];
    if ks_derive_resumption_psk(ks_res, nst.ticket_nonce[..], psk_dst) {
        tls::store_session_ticket(
            slot.server_name[..],
            nst.ticket[..],
            psk_dst,
            nst.ticket_age_add,
            nst.ticket_lifetime,
            slot.cipher_suite,
            0,
            slot.port,
            slot.tenant_hash,
            slot.alpn_hash,
            slot.policy_hash,
            if nst.has_early_data { nst.max_early_data_size } else { 0 },
        );
    }
}

inline fn handle_post_hs_single_msg(
    slot:     tls::CipherSlot&,
    aux:      CipherSlotAux&,
    msg_type: u8,
    full_msg: const u8[:],
    rem_len:  i64,
) -> bool {
    let msg_body = full_msg[4..];
    if msg_type == rfc::TLS_HS_KEY_UPDATE {
        // RFC 8446 Section 5.1: Record Layer - KeyUpdate MUST end on a record boundary.
        guard rem_len == full_msg.len else { return false; }
        let needs_resp, ok_ku = track_received_key_update(
            slot.key_update_tracker, tls::HsState.Connected, msg_body,
        );
        guard ok_ku && ratchet_slot_rx_traffic_keys(slot) else { return false; }
        if needs_resp {
            slot.key_update_tracker.pending_response = true;
        }
        return true;
    }
    if msg_type == rfc::TLS_HS_NEW_SESSION_TICKET {
        guard !slot.is_server else { return false; }
        var nst = tls::NewSessionTicketMsg { .. };
        guard tls::parse_new_session_ticket(msg_body, nst) &&
            tls::cache_session_ticket(aux.ticket_cache, nst) else {
            return false;
        }
        store_slot_nst_global(slot, nst);
        return true;
    }
    if msg_type == rfc::TLS_HS_CERTIFICATE_REQUEST {
        guard !slot.is_server && aux.pha_offered else { return false; }
        var cr = tls::CertificateRequestMsg { .. };
        guard tls::parse_certificate_request(msg_body, true, cr) else { return false; }
        var hs_flight: u8[..16384] = [];
        defer core::secure_zeroize_slice(hs_flight[..]);
        guard build_pha_cert_flight_hs_bytes(aux, slot, full_msg, cr, hs_flight) else { return false; }
        return seal_slot_handshake_bytes(slot, hs_flight[..], aux.pha_out_records);
    }
    return false;
}

inline fn apply_unsealed_slot_handshake_control_with_aux(
    slot:     tls::CipherSlot&,
    aux_i:    i64,
    hs_bytes: const u8[:],
) -> tls::SliceUnsealStatus {
    guard hs_bytes.len > 0 else { return tls::SliceUnsealStatus.Error; }
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return tls::SliceUnsealStatus.Error; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    guard aux.post_hs_buf.try_append(hs_bytes) else {
        core::secure_zeroize_slice(aux.post_hs_buf[..]);
        aux.post_hs_buf.clear();
        return tls::SliceUnsealStatus.Error;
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
            return tls::SliceUnsealStatus.Error;
        }
        if rem.len < full_len { break; }
        guard handle_post_hs_single_msg(slot, aux, msg_type, rem[..full_len], rem.len) else {
            core::secure_zeroize_slice(aux.post_hs_buf[..]);
            aux.post_hs_buf.clear();
            return tls::SliceUnsealStatus.Error;
        }
        pos += full_len;
    }
    if pos > 0 {
        aux.post_hs_buf.compact_wire_buffer(pos);
    }
    return tls::SliceUnsealStatus.ControlHandled;
}

inline fn apply_unsealed_slot_handshake_control(
    slot:      tls::CipherSlot&,
    hs_bytes:  const u8[:],
    lock_mode: SlotLockMode = SlotLockMode.Unlocked,
) -> tls::SliceUnsealStatus {
    if lock_mode == SlotLockMode.Locked {
        let aux_i = ensure_cipher_slot_aux_locked(slot);
        return apply_unsealed_slot_handshake_control_with_aux(slot, aux_i, hs_bytes);
    }
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let aux_i = ensure_cipher_slot_aux_locked(slot);
    return apply_unsealed_slot_handshake_control_with_aux(slot, aux_i, hs_bytes);
}

fn dispatch_unsealed_control_record(
    slot:       tls::CipherSlot&,
    inner_type: u8,
    payload:    const u8[:],
    lock_mode:  SlotLockMode = SlotLockMode.Unlocked,
) -> tls::SliceUnsealStatus {
    if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_level, alert_code, is_fatal, ok_a = tls::parse_alert_message(payload);
        if ok_a && !is_fatal && alert_code == tls::Alert.CloseNotify {
            slot.peer_closed = true;
            return tls::SliceUnsealStatus.Closed;
        }
        if ok_a && !is_fatal && alert_level == 1 &&
            alert_code == tls::Alert.UserCanceled && slot.warning_alerts < 4 {
            slot.warning_alerts += 1;
            return tls::SliceUnsealStatus.ControlHandled;
        }
        return tls::SliceUnsealStatus.Error;
    }
    if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        let hs_st = apply_unsealed_slot_handshake_control(slot, payload, lock_mode);
        if hs_st == tls::SliceUnsealStatus.Closed {
            slot.peer_closed = true;
        }
        return hs_st;
    }
    return tls::SliceUnsealStatus.Error;
}

inline fn handle_unsealed_app_record_len(slot: tls::CipherSlot&, dec_len: i64) -> tls::SliceUnsealStatus {
    if dec_len > 0 {
        slot.empty_app_records = 0;
        slot.warning_alerts = 0;
        on_key_update_app_data(slot.key_update_tracker);
        return tls::SliceUnsealStatus.Ok;
    }
    guard slot.empty_app_records < 32 else { return tls::SliceUnsealStatus.Error; }
    slot.empty_app_records += 1;
    return tls::SliceUnsealStatus.ControlHandled;
}

fn unseal_single_slot_record<B>(
    slot:      tls::CipherSlot&,
    rec_hdr:   const u8[:],
    rec_body:  const u8[:],
    scratch:   u8[:],
    out_plain: B&,
) -> tls::SliceUnsealStatus {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else {
        return tls::SliceUnsealStatus.Error;
    }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.rx_key.len && rec_body.len <= scratch.len else {
        return tls::SliceUnsealStatus.Error;
    }
    let dec_len, inner_type, _, ok_dec = record_decrypt_prepared_into(
        slot.cipher_suite,
        slot.rx_key[..klen],
        slot.rx_aes_key,
        slot.rx_iv,
        slot.rx_seq,
        rec_hdr,
        rec_body,
        scratch[..rec_body.len],
    );
    guard ok_dec && dec_len >= 0 && dec_len <= scratch.len else { return tls::SliceUnsealStatus.Error; }
    tls::increment_record_seq_num(slot.rx_seq);
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        guard out_plain.try_append(scratch[..dec_len]) else { return tls::SliceUnsealStatus.Error; }
        return handle_unsealed_app_record_len(slot, dec_len);
    }
    return dispatch_unsealed_control_record(
        slot, inner_type, scratch[..dec_len], SlotLockMode.Locked,
    );
}

inline fn unseal_single_record_direct<B>(
    slot:      tls::CipherSlot&,
    rec_hdr:   const u8[:],
    rec_body:  const u8[:],
    out_plain: B&,
    lock_mode: SlotLockMode = SlotLockMode.Unlocked,
) -> tls::SliceUnsealStatus {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else {
        return tls::SliceUnsealStatus.Error;
    }
    let avail = goose_core::sub_sat_i64(out_plain.cap, out_plain.len);
    guard avail >= rec_body.len else { return tls::SliceUnsealStatus.Error; }
    let start = out_plain.len;
    let cap_end = start + rec_body.len;
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.rx_key.len else { return tls::SliceUnsealStatus.Error; }
    out_plain.resize(cap_end, 0);
    guard start >= 0 && start <= cap_end && cap_end <= out_plain.len else {
        return tls::SliceUnsealStatus.Error;
    }
    let slot_buf = out_plain[start..cap_end];
    let dec_len, inner_type, _, ok_dec = record_decrypt_prepared_into(
        slot.cipher_suite,
        slot.rx_key[..klen],
        slot.rx_aes_key,
        slot.rx_iv,
        slot.rx_seq,
        rec_hdr,
        rec_body,
        slot_buf,
    );
    guard ok_dec && dec_len >= 0 && dec_len <= slot_buf.len else {
        core::secure_zeroize_slice(slot_buf);
        out_plain.resize(start);
        return tls::SliceUnsealStatus.Error;
    }
    tls::increment_record_seq_num(slot.rx_seq);
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        if dec_len < slot_buf.len {
            core::secure_zeroize_slice(slot_buf[dec_len..]);
        }
        out_plain.resize(start + dec_len);
        return handle_unsealed_app_record_len(slot, dec_len);
    }
    let st = dispatch_unsealed_control_record(slot, inner_type, slot_buf[..dec_len], lock_mode);
    core::secure_zeroize_slice(slot_buf);
    out_plain.resize(start);
    return st;
}

fn unseal_abort_error<B>(
    slot:      tls::CipherSlot&,
    saved_len: i64,
    consumed:  i64,
    out_plain: B&,
) -> i64, tls::SliceUnsealStatus {
    if saved_len >= 0 && out_plain.len > saved_len {
        core::secure_zeroize_slice(out_plain[saved_len..out_plain.len]);
    }
    out_plain.resize(saved_len);
    slot.peer_closed = true;
    slot.fatal_closed = true;
    return consumed, tls::SliceUnsealStatus.Error;
}

fn step_unseal_record_direct<B>(
    slot:      tls::CipherSlot&,
    rem:       const u8[:],
    consumed:  i64,
    out_plain: B&,
    lock_mode: SlotLockMode,
) -> i64, tls::SliceUnsealStatus {
    let total_rec, hdr_st = peek_ciphertext_record_len(rem);
    if hdr_st == tls::SliceUnsealStatus.NeedMore { return 0, tls::SliceUnsealStatus.NeedMore; }
    guard hdr_st == tls::SliceUnsealStatus.Ok &&
        total_rec >= rfc::TLS_RECORD_HEADER_LEN &&
        total_rec <= rem.len else {
        return 0, tls::SliceUnsealStatus.Error;
    }
    let rec_body_len = goose_core::sub_sat_i64(total_rec, rfc::TLS_RECORD_HEADER_LEN);
    let avail = goose_core::sub_sat_i64(out_plain.cap, out_plain.len);
    if avail < rec_body_len {
        if consumed > 0 || rec_body_len <= out_plain.cap { return 0, tls::SliceUnsealStatus.NeedMore; }
        slot.peer_closed = true;
        slot.fatal_closed = true;
        return 0, tls::SliceUnsealStatus.Error;
    }
    let st = unseal_single_record_direct(
        slot,
        rem[..rfc::TLS_RECORD_HEADER_LEN],
        rem[rfc::TLS_RECORD_HEADER_LEN..total_rec],
        out_plain,
        lock_mode,
    );
    return total_rec, st;
}

fn tls_unseal_records_direct<B>(
    slot:      tls::CipherSlot&,
    cipher_in: const u8[:],
    out_plain: B&,
    lock_mode: SlotLockMode = SlotLockMode.Unlocked,
) -> i64, tls::SliceUnsealStatus {
    let saved_len = out_plain.len;
    var rem = cipher_in;
    var consumed: i64 = 0;
    var final_status = tls::SliceUnsealStatus.ControlHandled;
    while rem.len > 0 {
        let total_rec, st = step_unseal_record_direct(slot, rem, consumed, out_plain, lock_mode);
        if st == tls::SliceUnsealStatus.Error {
            return unseal_abort_error(slot, saved_len, consumed, out_plain);
        }
        if total_rec <= 0 || total_rec > rem.len { break; }
        consumed += total_rec;
        rem = rem[total_rec..];
        if st == tls::SliceUnsealStatus.Closed { return consumed, tls::SliceUnsealStatus.Closed; }
        if st == tls::SliceUnsealStatus.Ok { final_status = tls::SliceUnsealStatus.Ok; }
    }
    if consumed == 0 { return 0, tls::SliceUnsealStatus.NeedMore; }
    return consumed, final_status;
}

inline fn slot_needs_sans_io_key_update(slot: const tls::CipherSlot&) -> bool {
    if slot.key_update_tracker.pending_response {
        return true;
    }
    guard tls::aead_needs_key_update(slot.cipher_suite, slot.tx_seq) else { return false; }
    let h_len = slot.hash_len as i64;
    guard (h_len == 32 || h_len == 48) && h_len <= 48 else { return false; }
    return !is_all_zero_slice(slot.tx_traffic_secret[..h_len]);
}

fn seal_slot_handshake_bytes<B>(
    slot:       tls::CipherSlot&,
    hs_bytes:   const u8[:],
    out_cipher: B&,
) -> bool {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return false; }
    var rem = hs_bytes;
    while rem.len > 0 {
        guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
        let chunk_len = min(rem.len, rfc::TLS_MAX_RECORD_PLAINTEXT_LEN);
        let rec_len = chunk_len + 22;
        let start = out_cipher.len;
        guard start >= 0 && start <= out_cipher.cap && out_cipher.cap - start >= rec_len else { return false; }
        let cap_end = start + rec_len;
        out_cipher.resize(cap_end, 0);
        guard start >= 0 && start <= cap_end && cap_end <= out_cipher.len
            && chunk_len >= 0 && chunk_len <= rem.len else {
            out_cipher.resize(start);
            return false;
        }
        let sealed_len, _, ok_s = record_seal_prepared_into(
            slot.cipher_suite, slot.tx_key[..klen], slot.tx_aes_key, slot.tx_iv, slot.tx_seq,
            rfc::TLS_CONTENT_HANDSHAKE, rem[..chunk_len], out_cipher[start..cap_end],
        );
        guard ok_s && sealed_len > 0 && sealed_len <= rec_len else {
            out_cipher.resize(start);
            return false;
        }
        out_cipher.resize(start + sealed_len);
        tls::increment_record_seq_num(slot.tx_seq);
        rem = rem[chunk_len..];
    }
    return true;
}

fn seal_key_update_record_direct<B>(
    slot:                tls::CipherSlot&,
    out_cipher:          B&,
    request_peer_update: bool,
) -> bool {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let req_val = if request_peer_update { rfc::KEY_UPDATE_REQUESTED } else { rfc::KEY_UPDATE_NOT_REQUESTED };
    let ku_msg: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0x00, 0x00, 0x01, req_val];
    guard seal_slot_handshake_bytes(slot, ku_msg[..], out_cipher) &&
        ratchet_slot_tx_traffic_keys(slot) else {
        return false;
    }
    if !request_peer_update {
        slot.key_update_tracker.pending_response = false;
    }
    return true;
}

inline fn seal_sans_io_key_update_if_needed<B>(
    slot:       tls::CipherSlot&,
    rec_buf:    u8[:],
    out_cipher: B&,
) -> bool {
    guard slot_needs_sans_io_key_update(slot) else { return true; }
    let _ = rec_buf;
    return seal_key_update_record_direct(slot, out_cipher, false);
}

fn tls_seal_app_data_direct<B>(
    slot:       tls::CipherSlot&,
    plain_in:   const u8[:],
    out_cipher: B&,
) -> bool {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let needs_ku = slot_needs_sans_io_key_update(slot);
    let ku_wire_len: i64 = if needs_ku { 27 } else { 0 };
    let rec_cnt = if plain_in.len == 0 {
        0
    } else {
        goose_core::add_sat_i64(plain_in.len, 16383) >> 14
    };
    let app_wire_len = goose_core::add_sat_i64(plain_in.len, goose_core::mul_sat_u64(rec_cnt as u64, 22) as i64);
    let avail = goose_core::sub_sat_i64(out_cipher.cap, out_cipher.len);
    guard avail >= goose_core::add_sat_i64(ku_wire_len, app_wire_len) else { return false; }

    let saved_len = out_cipher.len;
    let saved_seq = slot.tx_seq;
    var committed = false;
    defer if !committed {
        out_cipher.resize(saved_len);
        slot.tx_seq = saved_seq;
    };

    if needs_ku {
        var ku_buf: u8[64] = [0; 64];
        guard seal_sans_io_key_update_if_needed(slot, ku_buf[..], out_cipher) else { return false; }
    }

    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= slot.tx_key.len else { return false; }
    var rem = plain_in;
    while rem.len > 0 {
        guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
            return false;
        }
        let chunk_len = min(rem.len, rfc::TLS_MAX_RECORD_PLAINTEXT_LEN);
        let rec_len = chunk_len + 22;
        let start = out_cipher.len;
        let cap_end = start + rec_len;
        out_cipher.resize(cap_end, 0);
        guard start >= 0 && start <= cap_end && cap_end <= out_cipher.len else { return false; }
        let sealed_len, _, ok_seal = record_seal_prepared_into(
            slot.cipher_suite,
            slot.tx_key[..klen],
            slot.tx_aes_key,
            slot.tx_iv,
            slot.tx_seq,
            rfc::TLS_CONTENT_APPLICATION_DATA,
            rem[..chunk_len],
            out_cipher[start..cap_end],
        );
        guard ok_seal && sealed_len > 0 && sealed_len <= rec_len else {
            return false;
        }
        out_cipher.resize(start + sealed_len);
        tls::increment_record_seq_num(slot.tx_seq);
        rem = rem[chunk_len..];
    }
    on_key_update_app_data(slot.key_update_tracker);
    committed = true;
    return true;
}

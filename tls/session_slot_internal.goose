// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal TLS 1.3 cipher-slot record sealing, unsealing, key-ratchet, and post-handshake helpers.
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
import .session;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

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
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len && tls::g_tls_cipher_slots[idx].in_use else { return; }
    let slot .= tls::g_tls_cipher_slots[idx];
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

fn ratchet_slot_rx_traffic_keys(slot: tls::CipherSlot&) -> bool {
    let h_id = slot.hash_id;
    let h_len = slot.hash_len;
    let k_len = slot.key_len;
    let h_len_i64 = h_len as i64;
    let k_len_i64 = k_len as i64;
    guard (h_len_i64 == 32 || h_len_i64 == 48) && (k_len_i64 == 16 || k_len_i64 == 32) else { return false; }

    var next_secret: u8[48] = slot.rx_traffic_secret;
    var next_key:    u8[32] = [0; 32];
    var next_iv:     u8[12] = [0; 12];
    defer core::secure_zeroize_48(next_secret);
    defer core::secure_zeroize_32(next_key);
    defer core::secure_zeroize_slice(next_iv[..]);
    guard ks_update_traffic_secret(h_id, h_len, next_secret[..h_len_i64]) &&
        ks_derive_key_iv(h_id, next_secret[..h_len_i64], k_len, next_key[..k_len_i64], next_iv) else {
        return false;
    }

    slot.rx_traffic_secret = next_secret;
    slot.rx_key = next_key;
    slot.rx_iv = next_iv;
    prepare_cipher_aes_key(slot.cipher_suite, slot.rx_key[..k_len_i64], slot.rx_aes_key);
    slot.rx_seq = 0;
    return true;
}

fn ratchet_slot_tx_traffic_keys(slot: tls::CipherSlot&) -> bool {
    let h_id = slot.hash_id;
    let h_len = slot.hash_len;
    let k_len = slot.key_len;
    let h_len_i64 = h_len as i64;
    let k_len_i64 = k_len as i64;
    guard (h_len_i64 == 32 || h_len_i64 == 48) && (k_len_i64 == 16 || k_len_i64 == 32) else { return false; }

    var next_secret: u8[48] = slot.tx_traffic_secret;
    var next_key:    u8[32] = [0; 32];
    var next_iv:     u8[12] = [0; 12];
    defer core::secure_zeroize_48(next_secret);
    defer core::secure_zeroize_32(next_key);
    defer core::secure_zeroize_slice(next_iv[..]);
    guard ks_update_traffic_secret(h_id, h_len, next_secret[..h_len_i64]) &&
        ks_derive_key_iv(h_id, next_secret[..h_len_i64], k_len, next_key[..k_len_i64], next_iv) else {
        return false;
    }

    slot.tx_traffic_secret = next_secret;
    slot.tx_key = next_key;
    slot.tx_iv = next_iv;
    prepare_cipher_aes_key(slot.cipher_suite, slot.tx_key[..k_len_i64], slot.tx_aes_key);
    slot.tx_seq = 0;
    return true;
}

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
    var psk_full: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk_full);
    if (h_len == 32 || h_len == 48) &&
        ks_derive_resumption_psk(ks_res, nst.ticket_nonce[..], psk_full[..h_len]) {
        tls::store_session_ticket(
            slot.server_name[..],
            nst.ticket[..],
            psk_full[..h_len],
            nst.ticket_age_add,
            nst.ticket_lifetime,
            slot.cipher_suite,
            0,
            slot.port,
            slot.tenant_hash,
            slot.alpn_hash,
            slot.policy_hash,
        );
    }
}

inline fn apply_unsealed_slot_handshake_control(
    slot:     tls::CipherSlot&,
    hs_bytes: const u8[:],
) -> tls::SliceUnsealStatus {
    guard hs_bytes.len >= 4 else { return tls::SliceUnsealStatus.Error; }
    var rem = hs_bytes;
    while rem.len > 0 {
        guard rem.len >= 4 else { return tls::SliceUnsealStatus.Error; }
        let msg_type, msg_len, ok_m = tls::parse_handshake_header(rem);
        guard ok_m else { return tls::SliceUnsealStatus.Error; }
        let full_len = core::add_sat_i64(4, msg_len);
        guard rem.len >= full_len else { return tls::SliceUnsealStatus.Error; }
        let msg_body = rem[4..full_len];
        if msg_type == rfc::TLS_HS_KEY_UPDATE {
            // RFC 8446 Section 5.1: Record Layer - KeyUpdate MUST end on a record boundary.
            guard rem.len == full_len else { return tls::SliceUnsealStatus.Error; }
            let needs_resp, ok_ku = track_received_key_update(
                slot.key_update_tracker, tls::HsState.Connected, msg_body,
            );
            guard ok_ku && ratchet_slot_rx_traffic_keys(slot) else { return tls::SliceUnsealStatus.Error; }
            if needs_resp {
                slot.key_update_tracker.pending_response = true;
            }
        } else if msg_type == rfc::TLS_HS_NEW_SESSION_TICKET {
            guard !slot.is_server else { return tls::SliceUnsealStatus.Error; }
            var nst = tls::NewSessionTicketMsg { .. };
            let aux_i = ensure_cipher_slot_aux(slot);
            guard aux_i >= 0 &&
                tls::parse_new_session_ticket(msg_body, nst) &&
                tls::cache_session_ticket(g_tls_cipher_aux_pool[aux_i].ticket_cache, nst) else {
                return tls::SliceUnsealStatus.Error;
            }
            store_slot_nst_global(slot, nst);
        } else {
            return tls::SliceUnsealStatus.Error;
        }
        rem = rem[full_len..];
    }
    return tls::SliceUnsealStatus.ControlHandled;
}

fn unseal_single_slot_record<B>(
    slot:      tls::CipherSlot&,
    rec_hdr:   const u8[:],
    rec_body:  const u8[:],
    scratch:   u8[:],
    out_plain: B&,
) -> tls::SliceUnsealStatus {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else {
        return tls::SliceUnsealStatus.Error;
    }
    let klen = slot.key_len as i64;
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
    guard ok_dec else { return tls::SliceUnsealStatus.Error; }
    tls::increment_record_seq_num(slot.rx_seq);

    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        guard out_plain.try_append(scratch[..dec_len]) else { return tls::SliceUnsealStatus.Error; }
        if dec_len > 0 {
            slot.empty_app_records = 0;
            slot.warning_alerts = 0;
            on_key_update_app_data(slot.key_update_tracker);
            return tls::SliceUnsealStatus.Ok;
        }
        let empty_cnt = core::add_sat_u64(slot.empty_app_records, 1);
        guard empty_cnt <= 32 else { return tls::SliceUnsealStatus.Error; }
        slot.empty_app_records = empty_cnt as u8;
        return tls::SliceUnsealStatus.ControlHandled;
    }
    if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_level, alert_code, _, ok_a = tls::parse_alert_message(scratch[..dec_len]);
        if ok_a && alert_code == tls::Alert.CloseNotify {
            slot.peer_closed = true;
            return tls::SliceUnsealStatus.Closed;
        }
        if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled {
            let warn_cnt = core::add_sat_u64(slot.warning_alerts, 1);
            guard warn_cnt <= 4 else { return tls::SliceUnsealStatus.Error; }
            slot.warning_alerts = warn_cnt as u8;
            return tls::SliceUnsealStatus.ControlHandled;
        }
        return tls::SliceUnsealStatus.Error;
    }
    if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        let hs_st = apply_unsealed_slot_handshake_control(slot, scratch[..dec_len]);
        if hs_st == tls::SliceUnsealStatus.Closed {
            slot.peer_closed = true;
        }
        return hs_st;
    }
    return tls::SliceUnsealStatus.Error;
}

inline fn finish_direct_control_record<B>(
    slot:       tls::CipherSlot&,
    inner_type: u8,
    start:      i64,
    dec_len:    i64,
    cap_end:    i64,
    out_plain:  B&,
) -> tls::SliceUnsealStatus {
    let ctrl_end = core::add_sat_i64(start, dec_len);
    var st = tls::SliceUnsealStatus.Error;
    if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_level, alert_code, _, ok_a = tls::parse_alert_message(out_plain[start..ctrl_end]);
        if ok_a && alert_code == tls::Alert.CloseNotify {
            slot.peer_closed = true;
            st = tls::SliceUnsealStatus.Closed;
        } else if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled {
            let warn_cnt = core::add_sat_u64(slot.warning_alerts, 1);
            if warn_cnt <= 4 {
                slot.warning_alerts = warn_cnt as u8;
                st = tls::SliceUnsealStatus.ControlHandled;
            }
        }
    } else if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        st = apply_unsealed_slot_handshake_control(slot, out_plain[start..ctrl_end]);
        if st == tls::SliceUnsealStatus.Closed {
            slot.peer_closed = true;
        }
    }
    core::secure_zeroize_slice(out_plain[start..cap_end]);
    out_plain.resize(start);
    return st;
}

inline fn unseal_single_record_direct<B>(
    slot:      tls::CipherSlot&,
    rec_hdr:   const u8[:],
    rec_body:  const u8[:],
    out_plain: B&,
) -> tls::SliceUnsealStatus {
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.rx_seq) else {
        return tls::SliceUnsealStatus.Error;
    }
    let avail = core::sub_sat_i64(out_plain.cap, out_plain.len);
    guard avail >= rec_body.len else { return tls::SliceUnsealStatus.Error; }
    let start = out_plain.len;
    let cap_end = core::add_sat_i64(start, rec_body.len);
    out_plain.resize(cap_end, 0);
    let klen = slot.key_len as i64;
    let dec_len, inner_type, _, ok_dec = record_decrypt_prepared_into(
        slot.cipher_suite,
        slot.rx_key[..klen],
        slot.rx_aes_key,
        slot.rx_iv,
        slot.rx_seq,
        rec_hdr,
        rec_body,
        out_plain[start..cap_end],
    );
    guard ok_dec && dec_len <= rec_body.len else {
        core::secure_zeroize_slice(out_plain[start..cap_end]);
        out_plain.resize(start);
        return tls::SliceUnsealStatus.Error;
    }
    tls::increment_record_seq_num(slot.rx_seq);
    if inner_type == rfc::TLS_CONTENT_APPLICATION_DATA {
        let plain_end = core::add_sat_i64(start, dec_len);
        if cap_end > plain_end {
            core::secure_zeroize_slice(out_plain[plain_end..cap_end]);
        }
        out_plain.resize(plain_end);
        if dec_len > 0 {
            slot.empty_app_records = 0;
            slot.warning_alerts = 0;
            on_key_update_app_data(slot.key_update_tracker);
            return tls::SliceUnsealStatus.Ok;
        }
        let empty_cnt = core::add_sat_u64(slot.empty_app_records, 1);
        guard empty_cnt <= 32 else { return tls::SliceUnsealStatus.Error; }
        slot.empty_app_records = empty_cnt as u8;
        return tls::SliceUnsealStatus.ControlHandled;
    }
    return finish_direct_control_record(slot, inner_type, start, dec_len, cap_end, out_plain);
}

fn tls_unseal_records_direct<B>(
    slot:      tls::CipherSlot&,
    cipher_in: const u8[:],
    out_plain: B&,
) -> i64, tls::SliceUnsealStatus {
    let saved_len = out_plain.len;
    var rem = cipher_in;
    var consumed: i64 = 0;
    var final_status = tls::SliceUnsealStatus.ControlHandled;
    while rem.len > 0 {
        let total_rec, hdr_st = peek_ciphertext_record_len(rem);
        guard hdr_st == tls::SliceUnsealStatus.Ok else { break; }
        let rec_slice = rem[..total_rec];
        let st = unseal_single_record_direct(
            slot,
            rec_slice[..rfc::TLS_RECORD_HEADER_LEN],
            rec_slice[rfc::TLS_RECORD_HEADER_LEN..],
            out_plain,
        );
        if st == tls::SliceUnsealStatus.Error {
            if out_plain.len > saved_len {
                core::secure_zeroize_slice(out_plain[saved_len..out_plain.len]);
            }
            out_plain.resize(saved_len);
            slot.peer_closed = true;
            return consumed, tls::SliceUnsealStatus.Error;
        }
        consumed = core::add_sat_i64(consumed, total_rec);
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
    guard h_len == 32 || h_len == 48 else { return false; }
    return !is_all_zero_slice(slot.tx_traffic_secret[..h_len]);
}

inline fn seal_sans_io_key_update_if_needed<B>(
    slot:       tls::CipherSlot&,
    rec_buf:    u8[:],
    out_cipher: B&,
) -> bool {
    guard slot_needs_sans_io_key_update(slot) else { return true; }
    guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else { return false; }
    let ku_msg: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0x00, 0x00, 0x01, rfc::KEY_UPDATE_NOT_REQUESTED];
    let klen = slot.key_len as i64;
    let sealed_len, _, ok_ku = record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        rfc::TLS_CONTENT_HANDSHAKE,
        ku_msg[..],
        rec_buf,
    );
    guard ok_ku && sealed_len > 0 && out_cipher.try_append(rec_buf[..sealed_len]) else { return false; }
    tls::increment_record_seq_num(slot.tx_seq);
    guard ratchet_slot_tx_traffic_keys(slot) else { return false; }
    slot.key_update_tracker.pending_response = false;
    return true;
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
        core::add_sat_i64(plain_in.len, 16383) >> 14
    };
    let app_wire_len = core::add_sat_i64(plain_in.len, core::mul_sat_u64(rec_cnt as u64, 22) as i64);
    guard core::sub_sat_i64(out_cipher.cap, out_cipher.len) >= core::add_sat_i64(ku_wire_len, app_wire_len) else {
        return false;
    }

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
    var rem = plain_in;
    while rem.len > 0 {
        guard !tls::aead_exceeds_hard_limit(slot.cipher_suite, slot.tx_seq) else {
            return false;
        }
        let chunk_len = min(rem.len, rfc::TLS_MAX_RECORD_PLAINTEXT_LEN);
        let rec_len = core::add_sat_i64(chunk_len, 22);
        let start = out_cipher.len;
        let cap_end = core::add_sat_i64(start, rec_len);
        out_cipher.resize(cap_end, 0);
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
        out_cipher.resize(core::add_sat_i64(start, sealed_len));
        tls::increment_record_seq_num(slot.tx_seq);
        rem = rem[chunk_len..];
    }
    on_key_update_app_data(slot.key_update_tracker);
    committed = true;
    return true;
}

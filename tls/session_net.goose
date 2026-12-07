// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Socket/FD TLS 1.3 transport operations and Linux kTLS offload over net FDs.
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

fn try_enable_ktls(slot_idx: u16, fd: i64) -> net_internal::SmartNicSession, bool {
    guard fd > 0 && !net::is_virtual_pipe_fd(fd) && !net::is_tunnel_fd(fd) else {
        return net_internal::new_smartnic_session(fd), false;
    }
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else {
        return net_internal::new_smartnic_session(fd), false;
    }
    let slot .= g_tls_cipher_slots[idx];
    guard slot.in_use && !slot.peer_closed && !tls_internal::cipher_slot_rx_plain_pending(slot) else {
        return net_internal::new_smartnic_session(fd), false;
    }
    var nic_cipher = net_internal::SmartNicCipherSuite.AesGcm128;
    if slot.cipher_suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 {
        nic_cipher = net_internal::SmartNicCipherSuite.AesGcm128;
    } else if slot.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        nic_cipher = net_internal::SmartNicCipherSuite.AesGcm256;
    } else {
        return net_internal::new_smartnic_session(fd), false;
    }
    let klen = slot.key_len as i64;
    var tx_seq_be: u8[8] = [0; 8];
    var rx_seq_be: u8[8] = [0; 8];
    core::write_be_u64_at(tx_seq_be[..], 0, slot.tx_seq);
    core::write_be_u64_at(rx_seq_be[..], 0, slot.rx_seq);
    defer core::secure_zeroize_slice(tx_seq_be[..]);
    defer core::secure_zeroize_slice(rx_seq_be[..]);

    let sess, err = net_internal::smartnic_attach_hardware_tls(
        fd,
        nic_cipher,
        slot.tx_key[..klen],
        slot.tx_iv[4..12],
        slot.tx_iv[0..4],
        tx_seq_be[..],
        slot.rx_key[..klen],
        slot.rx_iv[4..12],
        slot.rx_iv[0..4],
        rx_seq_be[..],
    );
    guard err == 0 && sess.ktls_active else { return sess, false; }
    slot.ktls_tx_active = sess.tx_offloaded;
    slot.ktls_rx_active = sess.rx_offloaded;
    return sess, true;
}

// (`TLS_DYNAMIC_RESIZE_THRESHOLD_BYTES`) to eliminate multi-packet TCP head-of-line blocking during Slow Start.
recursive fn transport_send(fd: i64, slot_idx: u16, data: const u8[:]) -> i32 {
    let ret_len = (data.len & 0x7FFFFFFF) as i32;
    guard fd > 0 && data.len > 0 else { return 0; }
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return -1; }
    guard g_tls_cipher_slots[idx].in_use && !g_tls_cipher_slots[idx].peer_closed else { return -1; }

    var offset: i64 = 0;
    while offset < data.len {
        let rem = core::sub_sat_i64(data.len, offset);
        let chunk_len, next_bytes = tls_internal::select_tls_outbound_chunk_len(
            rem, g_tls_cipher_slots[idx].bytes_sent,
        );
        let next_offset = core::add_sat_i64(offset, chunk_len);
        let ok_s = tls_internal::send_encrypted_record(
            fd,
            slot_idx,
            rfc::TLS_CONTENT_APPLICATION_DATA,
            data[offset..next_offset],
        );
        guard ok_s else { return -1; }
        g_tls_cipher_slots[idx].bytes_sent = next_bytes;
        offset = next_offset;
    }
    tls_internal::on_key_update_app_data(g_tls_cipher_slots[idx].key_update_tracker);
    return ret_len;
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
    guard idx >= 0 && idx < g_tls_cipher_slots.len && g_tls_cipher_slots[idx].in_use else { return false; }

    var age_bytes: u8[4] = [0; 4];
    guard core::csprng_fill(age_bytes[..]) else { return false; }
    let ticket_age_add = core::read_be_u32(age_bytes[..], 0);

    var nst_body: u8[..512] = [];
    guard tls_internal::encode_new_session_ticket(
        nst_body,
        ticket_lifetime,
        ticket_age_add,
        ticket_nonce,
        ticket,
        max_early_data_size,
    ) else { return false; }
    var hs_msg: u8[..516] = [];
    hs_msg.push(rfc::TLS_HS_NEW_SESSION_TICKET);
    hs_msg.append_u24_be(nst_body.len as u32);
    hs_msg.append(nst_body[..]);
    guard tls_internal::send_encrypted_record(fd, slot_idx, rfc::TLS_CONTENT_HANDSHAKE, hs_msg[..]) else {
        return false;
    }

    if ticket_lifetime > 0 && ticket.len > 0 && ticket.len <= 1536 {
        var ks_res = tls_internal::KeySchedule {
            hash_id:           g_tls_cipher_slots[idx].hash_id,
            hash_len:          g_tls_cipher_slots[idx].hash_len,
            stage:             tls_internal::KS_STAGE_RESUMPTION,
            resumption_secret: g_tls_cipher_slots[idx].resumption_secret,
            ..
        };
        defer tls_internal::ks_zeroize(ks_res);
        let h_len = g_tls_cipher_slots[idx].hash_len as i64;
        var psk_full: u8[48] = [0; 48];
        defer core::secure_zeroize_48(psk_full);
        if (h_len == 32 || h_len == 48) &&
            tls_internal::ks_derive_resumption_psk(ks_res, ticket_nonce, psk_full[..h_len]) {
            let sni = if g_tls_cipher_slots[idx].server_name.len > 0 {
                g_tls_cipher_slots[idx].server_name[..]
            } else {
                "server"
            };
            tls_internal::store_server_session_ticket(
                sni,
                ticket,
                psk_full[..h_len],
                ticket_age_add,
                ticket_lifetime,
                g_tls_cipher_slots[idx].cipher_suite,
                g_tls_cipher_slots[idx].client_authenticated,
                0,
                g_tls_cipher_slots[idx].ca_policy_hash,
            );
        }
    }
    return true;
}

// Sends a post-handshake KeyUpdate message and rotates transmitter traffic keys (RFC 8446 §4.6.3).
recursive fn send_key_update(fd: i64, slot_idx: u16, request_update: u8) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return false; }
    guard g_tls_cipher_slots[idx].in_use else { return false; }

    var ku_body: u8[..4] = [];
    guard tls_internal::encode_key_update(ku_body, request_update) else { return false; }
    var hs_msg: u8[..8] = [];
    hs_msg.push(rfc::TLS_HS_KEY_UPDATE);
    hs_msg.push(0x00); hs_msg.push(0x00); hs_msg.push(0x01);
    hs_msg.append(ku_body[..]);

    let h_id = g_tls_cipher_slots[idx].hash_id;
    let h_len = g_tls_cipher_slots[idx].hash_len;
    let k_len = g_tls_cipher_slots[idx].key_len;
    let h_len_i64 = h_len as i64;
    let k_len_i64 = k_len as i64;
    guard (h_len_i64 == 32 || h_len_i64 == 48) && (k_len_i64 == 16 || k_len_i64 == 32) else { return false; }

    var next_secret: u8[48] = g_tls_cipher_slots[idx].tx_traffic_secret;
    var next_key:    u8[32] = [0; 32];
    var next_iv:     u8[12] = [0; 12];
    defer core::secure_zeroize_48(next_secret);
    defer core::secure_zeroize_32(next_key);
    defer core::secure_zeroize_slice(next_iv[..]);
    guard tls_internal::ks_update_traffic_secret(h_id, h_len, next_secret[..h_len_i64]) &&
        tls_internal::ks_derive_key_iv(h_id, next_secret[..h_len_i64], k_len, next_key[..k_len_i64], next_iv) else {
        return false;
    }

    let ok_s = tls_internal::send_encrypted_record_raw(fd, slot_idx, rfc::TLS_CONTENT_HANDSHAKE, hs_msg[..]);
    guard ok_s else { return false; }

    g_tls_cipher_slots[idx].tx_traffic_secret = next_secret;
    g_tls_cipher_slots[idx].tx_key = next_key;
    g_tls_cipher_slots[idx].tx_iv = next_iv;
    tls_internal::prepare_cipher_aes_key(
        g_tls_cipher_slots[idx].cipher_suite,
        g_tls_cipher_slots[idx].tx_key[..k_len_i64],
        g_tls_cipher_slots[idx].tx_aes_key,
    );
    g_tls_cipher_slots[idx].tx_seq = 0;
    return true;
}

// Receives decrypted application data bytes from TLS 1.3 socket, handling residual buffers,
// post-handshake NewSessionTicket, KeyUpdate, and CloseNotify alerts (RFC 8446 §5.2, §4.6).
recursive fn transport_recv_slice(fd: i64, slot_idx: u16, dst: u8[:], timeout_ms: u32 = 5000) -> i32 {
    guard fd > 0 && dst.len > 0 else { return -1; }
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < g_tls_cipher_slots.len else { return -1; }
    guard g_tls_cipher_slots[idx].in_use else { return -1; }
    if g_tls_cipher_slots[idx].peer_closed { return 0; }

    let drained = tls_internal::tls_drain_rx_buf(idx, dst);
    if drained > 0 { return drained; }

    for _ in 16 {
        let res = tls_internal::tls_recv_app_record(fd, slot_idx, idx, dst, timeout_ms);
        if res != 0 { return res; }
        if g_tls_cipher_slots[idx].peer_closed { return 0; }
    }
    return -1;
}

// Sends a CloseNotify alert, wipes secrets, and closes socket (RFC 8446 §6.1).
recursive fn transport_close(fd: i64, slot_idx: u16) {
    if fd > 0 {
        let idx = slot_idx as i64;
        let valid_slot = idx >= 0 && idx < g_tls_cipher_slots.len &&
            g_tls_cipher_slots[idx].in_use && !g_tls_cipher_slots[idx].peer_closed;
        if valid_slot {
            let alert_data: u8[2] = [1, 0];
            if g_tls_cipher_slots[idx].ktls_tx_active {
                let _ = net_internal::smartnic_send_record(fd, alert_data[..], rfc::TLS_CONTENT_ALERT);
            } else {
                tls_internal::send_encrypted_record(fd, slot_idx, rfc::TLS_CONTENT_ALERT, alert_data[..]);
            }
        }
        net::fd_close(fd);
    }
    free_cipher_slot(slot_idx);
}

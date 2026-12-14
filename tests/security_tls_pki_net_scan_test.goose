// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for tls_pki session_net security alerts (#397, #399, #402, #408).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

fn all_zero_bytes(buf: const u8[:]) -> bool {
    for b in buf {
        if b != 0 {
            return false;
        }
    }
    return true;
}

fn setup_tls_pipe_pair() -> u16, i64, i64, u16, u16 {
    let vslot, ok_vp = net::alloc_virtual_pipe_slot();
    assert(ok_vp);
    let fd_c = net::virtual_pipe_to_fd(vslot, false);
    let fd_s = net::virtual_pipe_to_fd(vslot, true);
    let slot_c = tls::alloc_cipher_slot();
    let slot_s = tls::alloc_cipher_slot();
    assert(slot_c != 0xFFFF && slot_s != 0xFFFF);

    let c2s_sec: u8[32] = [0x31; 32];
    let s2c_sec: u8[32] = [0x57; 32];
    let res_sec: u8[32] = [0x73; 32];
    var c2s_key: u8[16] = [0; 16];
    var c2s_iv:  u8[12] = [0; 12];
    var s2c_key: u8[16] = [0; 16];
    var s2c_iv:  u8[12] = [0; 12];
    assert(tls_internal::ks_derive_key_iv(
        tls_internal::HASH_SHA256, c2s_sec[..], 16, c2s_key[..], c2s_iv,
    ));
    assert(tls_internal::ks_derive_key_iv(
        tls_internal::HASH_SHA256, s2c_sec[..], 16, s2c_key[..], s2c_iv,
    ));

    tls_internal::init_cipher_slot_for_test(
        slot_c, rfc::TLS_CIPHER_AES_128_GCM_SHA256, c2s_key[..], c2s_iv, s2c_key[..], s2c_iv,
    );
    tls_internal::init_cipher_slot_for_test(
        slot_s, rfc::TLS_CIPHER_AES_128_GCM_SHA256, s2c_key[..], s2c_iv, c2s_key[..], c2s_iv,
    );

    let c_idx = slot_c as i64;
    let s_idx = slot_s as i64;
    tls::g_tls_cipher_slots[s_idx].is_server = true;
    for i in 32 {
        tls::g_tls_cipher_slots[c_idx].tx_traffic_secret[i] = c2s_sec[i];
        tls::g_tls_cipher_slots[c_idx].rx_traffic_secret[i] = s2c_sec[i];
        tls::g_tls_cipher_slots[c_idx].resumption_secret[i] = res_sec[i];
        tls::g_tls_cipher_slots[s_idx].tx_traffic_secret[i] = s2c_sec[i];
        tls::g_tls_cipher_slots[s_idx].rx_traffic_secret[i] = c2s_sec[i];
        tls::g_tls_cipher_slots[s_idx].resumption_secret[i] = res_sec[i];
    }
    return vslot, fd_c, fd_s, slot_c, slot_s;
}

// ----------------------------------------------------------------------------
// 1. Alert #399: NewSessionTicket server check, SNI isolation & 1536B capacity
// ----------------------------------------------------------------------------
fn test_alert_399_new_session_ticket(t: lit::T&) {
    t.run("Alert #399: reject non-server slots, drop 'server' SNI fallback, support 1536B tickets") { sub =>
        tls::clear_session_tickets();
        let vslot, fd_c, fd_s, slot_c, slot_s = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot);
        defer tls::free_cipher_slot(slot_c);
        defer tls::free_cipher_slot(slot_s);
        defer tls::clear_session_tickets();

        let c_idx = slot_c as i64;
        let s_idx = slot_s as i64;
        assert(tls::g_tls_cipher_slots[c_idx].server_name.try_set("client-only.example"));

        var out_psk: u8[..48] = [];
        var out_cs:  u16      = 0;

        // Client slot MUST NOT send NewSessionTicket or populate server ticket table.
        sub.assert_false(
            tls::send_new_session_ticket(fd_c, slot_c, 3600, "n1", "cli-forged-tkt"),
            "non-server slot must reject send_new_session_ticket",
        );
        var wire_probe: u8[32] = [0; 32];
        sub.assert_eq(
            net::fd_recv(fd_s, wire_probe[..]),
            -2,
            "rejected client NewSessionTicket must write zero bytes",
        );
        sub.assert_false(
            tls_internal::lookup_server_ticket_by_identity(
                "cli-forged-tkt", false, out_psk, out_cs, 0, "client-only.example",
            ),
            "rejected client NewSessionTicket must not populate g_tls13_server_tickets",
        );

        // Server with empty SNI transmits NST on wire without registering under literal 'server'.
        tls::g_tls_cipher_slots[s_idx].server_name.clear();
        sub.assert_true(
            tls::send_new_session_ticket(fd_s, slot_s, 3600, "n2", "empty-sni-tkt"),
            "server without SNI can emit wire NewSessionTicket",
        );
        sub.assert_false(
            tls_internal::lookup_server_ticket_by_identity(
                "empty-sni-tkt", false, out_psk, out_cs, 0, "server",
            ),
            "empty server_name must never store ticket under literal 'server'",
        );
        sub.assert_false(
            tls_internal::lookup_server_ticket_by_identity(
                "empty-sni-tkt", false, out_psk, out_cs, 0, "",
            ),
            "empty server_name must not store unauthenticated empty-SNI server entry",
        );

        // Drain wire NST via client app read.
        sub.assert_eq(tls::transport_send(fd_s, slot_s, "ACK1"), 4, "server ack after empty-SNI NST");
        var rx_ack: u8[16] = [0; 16];
        sub.assert_eq(tls::transport_recv_slice(fd_c, slot_c, rx_ack[..], 1000), 4, "client receives ACK1");

        // Server with validated SNI and max 1536-byte ticket succeeds and binds exact SNI.
        assert(tls::g_tls_cipher_slots[s_idx].server_name.try_set("tickets.api.internal"));
        assert(tls::g_tls_cipher_slots[c_idx].server_name.try_set("tickets.api.internal"));
        let max_tkt:  u8[1536] = [0xAB; 1536];
        let nonce_16: u8[16]   = [0x5C; 16];
        sub.assert_true(
            tls::send_new_session_ticket(fd_s, slot_s, 3600, nonce_16[..], max_tkt[..], 4096),
            "1536-byte NewSessionTicket must fit nst_body and hs_msg bounds",
        );
        sub.assert_eq(tls::transport_send(fd_s, slot_s, "ACK2"), 4, "server ack after 1536B NST");
        sub.assert_eq(tls::transport_recv_slice(fd_c, slot_c, rx_ack[..], 1000), 4, "client consumes 1536B NST");
        sub.assert_true(
            tls_internal::lookup_server_ticket_by_identity(
                max_tkt[..], false, out_psk, out_cs, 0, "tickets.api.internal",
            ),
            "1536-byte ticket must be stored under exact validated server SNI",
        );
        sub.assert_false(
            tls_internal::lookup_server_ticket_by_identity(
                max_tkt[..], false, out_psk, out_cs, 0, "server",
            ),
            "1536-byte ticket must not match literal 'server'",
        );

        // Oversized ticket exceeding nst_body capacity fails closed cleanly.
        let over_tkt: u8[2100] = [0xCD; 2100];
        sub.assert_false(
            tls::send_new_session_ticket(fd_s, slot_s, 3600, "n3", over_tkt[..]),
            "oversized ticket exceeding 2048B body capacity must fail closed",
        );
    };
}

// ----------------------------------------------------------------------------
// 2. Alert #397: send_key_update rejects kTLS TX-offloaded slots
// ----------------------------------------------------------------------------
fn test_alert_397_send_key_update_ktls(t: lit::T&) {
    t.run("Alert #397: send_key_update fails closed when ktls_tx_active is true") { sub =>
        let vslot, fd_c, fd_s, slot_c, slot_s = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot);
        defer tls::free_cipher_slot(slot_c);
        defer tls::free_cipher_slot(slot_s);

        let c_idx = slot_c as i64;
        let orig_secret = tls::g_tls_cipher_slots[c_idx].tx_traffic_secret;
        let orig_key = tls::g_tls_cipher_slots[c_idx].tx_key;
        let orig_iv = tls::g_tls_cipher_slots[c_idx].tx_iv;
        tls::g_tls_cipher_slots[c_idx].tx_seq = 7;
        tls::g_tls_cipher_slots[c_idx].ktls_tx_active = true;

        sub.assert_false(
            tls::send_key_update(fd_c, slot_c, rfc::KEY_UPDATE_NOT_REQUESTED),
            "send_key_update must reject slot with ktls_tx_active=true",
        );
        var wire_probe: u8[32] = [0; 32];
        sub.assert_eq(
            net::fd_recv(fd_s, wire_probe[..]),
            -2,
            "rejected kTLS send_key_update must transmit zero bytes",
        );
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[c_idx].tx_traffic_secret[..], orig_secret[..]),
            "rejected kTLS send_key_update must not mutate tx_traffic_secret",
        );
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[c_idx].tx_key[..], orig_key[..]),
            "rejected kTLS send_key_update must not mutate tx_key",
        );
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[c_idx].tx_iv[..], orig_iv[..]),
            "rejected kTLS send_key_update must not mutate tx_iv",
        );
        sub.assert_eq(tls::g_tls_cipher_slots[c_idx].tx_seq, 7, "tx_seq must remain untouched");

        // Non-kTLS slot still rotates keys and round-trips encrypted traffic cleanly.
        tls::g_tls_cipher_slots[c_idx].ktls_tx_active = false;
        tls::g_tls_cipher_slots[c_idx].peer_closed = true;
        sub.assert_false(
            tls::send_key_update(fd_c, slot_c, rfc::KEY_UPDATE_NOT_REQUESTED),
            "send_key_update must reject slot with peer_closed=true",
        );
        tls::g_tls_cipher_slots[c_idx].peer_closed = false;

        sub.assert_true(
            tls::send_key_update(fd_c, slot_c, rfc::KEY_UPDATE_NOT_REQUESTED),
            "software TLS send_key_update must succeed",
        );
        sub.assert_eq(tls::g_tls_cipher_slots[c_idx].tx_seq, 0, "tx_seq resets to 0 after KeyUpdate");
        sub.assert_false(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[c_idx].tx_key[..16], orig_key[..16]),
            "software TLS KeyUpdate must rotate tx_key",
        );
        sub.assert_eq(tls::transport_send(fd_c, slot_c, "POST-KU"), 7, "send after KeyUpdate succeeds");
        var rx: u8[32] = [0; 32];
        let n_rx = tls::transport_recv_slice(fd_s, slot_s, rx[..], 1000);
        sub.assert_eq(n_rx, 7, "peer must process KeyUpdate and decrypt post-update data");
        sub.assert_bytes_eq(rx[..7], "POST-KU", "decrypted post-KeyUpdate payload matches");
    };
}

// ----------------------------------------------------------------------------
// 3. Alert #408: tls_handle_rx_alert_record enforces is_fatal on CloseNotify
// ----------------------------------------------------------------------------
fn test_alert_408_fatal_close_notify(t: lit::T&) {
    t.run("Alert #408: fatal close_notify [0x02, 0x00] must fail (-1), not return clean EOF (0)") { sub =>
        let vslot, fd_c, fd_s, slot_c, slot_s = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot);
        defer tls::free_cipher_slot(slot_c);
        defer tls::free_cipher_slot(slot_s);

        let s_idx = slot_s as i64;
        let fatal_cn: u8[2] = [0x02, 0x00];
        let fatal_uc: u8[2] = [0x02, 0x5A];
        let warn_de:  u8[2] = [0x01, 0x32];
        let warn_uc:  u8[2] = [0x01, 0x5A];

        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, fatal_cn[..]),
            -1,
            "fatal close_notify must return -1 error",
        );
        sub.assert_true(tls::g_tls_cipher_slots[s_idx].peer_closed, "fatal close_notify marks slot closed");
        tls::g_tls_cipher_slots[s_idx].peer_closed = false;

        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, fatal_uc[..]),
            -1,
            "fatal user_canceled must return -1",
        );
        tls::g_tls_cipher_slots[s_idx].peer_closed = false;

        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, warn_de[..]),
            -1,
            "warning decode_error treated as fatal (-1) in TLS 1.3",
        );
        tls::g_tls_cipher_slots[s_idx].peer_closed = false;

        // Warning user_canceled continues reading (1) up to 4 times, 5th fails (-1).
        for _ in 4 {
            sub.assert_eq(
                tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, warn_uc[..]),
                1,
                "warning user_canceled continues reading",
            );
        }
        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, warn_uc[..]),
            -1,
            "excess warning user_canceled fails closed",
        );
        tls::g_tls_cipher_slots[s_idx].peer_closed = false;
        tls::g_tls_cipher_slots[s_idx].warning_alerts = 0;

        // Wire roundtrip: encrypted fatal close_notify [0x02, 0x00] causes transport_recv_slice -> -1.
        sub.assert_true(
            tls_internal::send_encrypted_record(fd_c, slot_c, rfc::TLS_CONTENT_ALERT, fatal_cn[..]),
            "send encrypted fatal close_notify",
        );
        var rx_buf: u8[32] = [0; 32];
        sub.assert_eq(
            tls::transport_recv_slice(fd_s, slot_s, rx_buf[..], 1000),
            -1,
            "wire fatal close_notify must return -1 instead of 0 clean EOF",
        );

        // Fresh pair: encrypted warning close_notify [0x01, 0x00] returns clean EOF (0).
        let vslot2, fd_c2, fd_s2, slot_c2, slot_s2 = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot2);
        defer tls::free_cipher_slot(slot_c2);
        defer tls::free_cipher_slot(slot_s2);
        let warn_cn: u8[2] = [0x01, 0x00];
        sub.assert_true(
            tls_internal::send_encrypted_record(fd_c2, slot_c2, rfc::TLS_CONTENT_ALERT, warn_cn[..]),
            "send encrypted warning close_notify",
        );
        sub.assert_eq(
            tls::transport_recv_slice(fd_s2, slot_s2, rx_buf[..], 1000),
            0,
            "wire warning close_notify must return clean EOF (0)",
        );
    };
}

// ----------------------------------------------------------------------------
// 4. Alert #402: rx_plain_buf capacity & error propagation in deliver_rx_app_data
// ----------------------------------------------------------------------------
fn test_alert_402_rx_overflow_error_propagation(t: lit::T&) {
    t.run("Alert #402: propagate rx_plain_buf / aux errors instead of dropping excess plaintext") { sub =>
        let vslot, fd_c, fd_s, slot_c, slot_s = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot);
        defer tls::free_cipher_slot(slot_c);
        defer tls::free_cipher_slot(slot_s);

        let c_idx = slot_c as i64;
        let s_idx = slot_s as i64;

        // 4a. Exact 16640B record into 1B user dst fits 16639B rx_plain_buf without data loss.
        var max_plain: u8[16640] = [0; 16640];
        for i in 16640 {
            max_plain[i] = ((i * 13 + 7) & 0xFF) as u8;
        }
        var one_dst: u8[1] = [0; 1];
        let rc_ok = tls_internal::tls_deliver_rx_app_data(
            slot_s, max_plain[..], one_dst[..],
        );
        sub.assert_eq(rc_ok, 1, "deliver 1B and stage 16639B overflow in rx_plain_buf");
        sub.assert_eq(one_dst[0], max_plain[0], "first delivered byte matches");

        // Unread staged data prevents overwriting rx_plain_buf on second overflowing delivery.
        var small_dst: u8[64] = [0; 64];
        let rc_busy = tls_internal::tls_deliver_rx_app_data(
            slot_s, "NEW_OVERFLOW_DATA_REJECTED_WHEN_PENDING", small_dst[..2],
        );
        sub.assert_eq(rc_busy, -1, "refuse to clobber unread rx_plain_buf");
        sub.assert_true(all_zero_bytes(small_dst[..]), "dst untouched on staging error");

        var rem_dst: u8[16639] = [0; 16639];
        let drained = tls_internal::tls_drain_rx_buf(s_idx, rem_dst[..]);
        sub.assert_eq(drained, 16639, "all 16639 overflow bytes preserved and drained");
        sub.assert_true(
            core::ct_eq_bytes(rem_dst[..], max_plain[1..]),
            "drained overflow bytes match exact original plaintext",
        );

        // 4b. Oversized plaintext exceeding 16640B rx_plain_buf cap MUST fail closed (-1).
        var over_plain: u8[17000] = [0x5A; 17000];
        let rc_over = tls_internal::tls_deliver_rx_app_data(
            slot_s, over_plain[..], small_dst[..],
        );
        sub.assert_eq(rc_over, -1, "rx_plain_buf overflow must return -1 instead of to_user");
        sub.assert_true(all_zero_bytes(small_dst[..]), "dst must stay clean on rx_plain_buf overflow");

        // 4c. Wire 2048B TLS record (within 4096B virtual pipe) split across short user reads delivers every byte.
        sub.assert_eq(
            tls::transport_send(fd_c, slot_c, max_plain[..2048]),
            2048,
            "send 2048B TLS 1.3 record over virtual pipe",
        );
        var wire_out: u8[2048] = [0; 2048];
        var total_rx: i64      = 0;
        while total_rx < 2048 {
            let take = min(256, 2048 - total_rx);
            let n = tls::transport_recv_slice(fd_s, slot_s, wire_out[total_rx..total_rx + take], 1000);
            sub.assert_true(n > 0, "wire chunk recv succeeds");
            guard n > 0 else { break; }
            total_rx += n as i64;
        }
        sub.assert_eq(total_rx, 2048, "chunked wire recv totals 2048B");
        sub.assert_true(
            core::ct_eq_bytes(wire_out[..], max_plain[..2048]),
            "chunked wire recv matches 2048B plaintext",
        );

        // 4d. Exhausted aux pool (ensure_cipher_slot_aux < 0) propagates -1 instead of dropping overflow.
        let slot_ex = tls::alloc_cipher_slot();
        assert(slot_ex != 0xFFFF);
        defer tls::free_cipher_slot(slot_ex);
        let ex_idx = slot_ex as i64;

        let orig_aux_len = tls_internal::g_tls_cipher_aux_pool.len;
        var saved_in_use: bool[..16384] = [];
        for &a in tls_internal::g_tls_cipher_aux_pool {
            assert(saved_in_use.try_push(a.in_use));
            a.in_use = true;
        }
        while tls_internal::g_tls_cipher_aux_pool.len < tls::MAX_CIPHER_SLOTS {
            tls_internal::g_tls_cipher_aux_pool.push(tls_internal::CipherSlotAux { in_use: true, .. });
        }
        defer {
            for &a, i in tls_internal::g_tls_cipher_aux_pool {
                a.in_use = if i < orig_aux_len { saved_in_use[i] } else { false };
            }
        };

        let rc_ex = tls_internal::tls_deliver_rx_app_data(
            slot_ex, max_plain[..128], small_dst[..],
        );
        sub.assert_eq(rc_ex, -1, "aux pool exhaustion must return -1 instead of dropping overflow");
        sub.assert_true(all_zero_bytes(small_dst[..]), "dst untouched on aux pool exhaustion");
    };
}

fn test_cipher_slot_handle_generation_guard(t: lit::T&) {
    t.run("CipherSlotHandle: generation tag blocks stale handle seal, unseal, and free") { sub =>
        let h_tx = tls::alloc_cipher_slot_handle();
        let h_rx = tls::alloc_cipher_slot_handle();
        sub.assert_true(h_tx.slot_idx != 0xFFFF && h_tx.generation != 0, "tx handle allocated");
        sub.assert_true(h_rx.slot_idx != 0xFFFF && h_rx.generation != 0, "rx handle allocated");
        sub.assert_eq(tls::cipher_slot_generation(h_tx.slot_idx), h_tx.generation, "generation matches");

        let key16: u8[16] = [0x44; 16];
        let iv12:  u8[12] = [0x99; 12];
        tls_internal::init_cipher_slot_for_test(
            h_tx.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
        );
        tls_internal::init_cipher_slot_for_test(
            h_rx.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
        );

        var sealed: u8[..128] = [];
        sub.assert_true(tls::cipher_slot_seal_app_data_handle(h_tx, "HANDLE-OK", sealed), "seal via handle");
        var plain: u8[..128] = [];
        let consumed, st = tls::cipher_slot_unseal_records_handle(h_rx, sealed[..], plain);
        sub.assert_eq(st, tls::SliceUnsealStatus.Ok, "unseal via handle succeeds");
        sub.assert_eq(consumed, sealed.len, "consumed full record");
        sub.assert_bytes_eq(plain[..], "HANDLE-OK", "plaintext matches");

        sub.assert_true(tls::free_cipher_slot_handle(h_tx), "free tx handle succeeds");
        sub.assert_false(tls::free_cipher_slot_handle(h_tx), "double-free stale handle rejected");
        sub.assert_eq(tls::cipher_slot_generation(h_tx.slot_idx), 0, "freed slot reports 0 generation");

        // Reallocate same underlying index and verify stale handle cannot touch new slot.
        let h_new = tls::alloc_cipher_slot_handle();
        defer tls::free_cipher_slot_handle(h_new);
        defer tls::free_cipher_slot_handle(h_rx);
        tls_internal::init_cipher_slot_for_test(
            h_new.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
        );
        var sealed_stale: u8[..128] = [];
        sub.assert_false(
            tls::cipher_slot_seal_app_data_handle(h_tx, "STALE", sealed_stale),
            "stale handle seal rejected after slot reuse",
        );
        let c_stale, st_stale = tls::cipher_slot_unseal_records_handle(h_tx, sealed[..], plain);
        sub.assert_eq(c_stale, 0, "stale handle unseal consumes 0 bytes");
        sub.assert_eq(st_stale, tls::SliceUnsealStatus.Error, "stale handle unseal returns Error");
    };
}

fn test_stale_gen_blocks_control_alert_and_key_update(t: lit::T&) {
    t.run("PR #35 Security: stale generation rejected in control, fatal alert, and key update") { sub =>
        let vslot, fd_c, fd_s, slot_c, slot_s = setup_tls_pipe_pair();
        defer net::free_virtual_pipe_slot(vslot);
        defer tls::free_cipher_slot(slot_s);

        let stale_gen = tls::cipher_slot_generation(slot_c);
        sub.assert_true(stale_gen != 0, "captured active slot generation");
        let orig_c_idx = slot_c as i64;
        tls::free_cipher_slot(slot_c);

        // Allocate slots until slot_c's index is reused with a fresh generation.
        var temp_slots:  u16[>..] = [];
        var reused_slot: u16      = 0xFFFF;
        for _ in 64 {
            let s = tls::alloc_cipher_slot();
            if s == slot_c {
                reused_slot = s;
                break;
            }
            temp_slots.push(s);
        }
        for s in temp_slots {
            tls::free_cipher_slot(s);
        }
        sub.assert_eq(reused_slot, slot_c, "reallocated same slot index");
        defer tls::free_cipher_slot(reused_slot);

        let new_gen = tls::cipher_slot_generation(reused_slot);
        sub.assert_true(new_gen != 0 && new_gen != stale_gen, "reallocated slot has distinct generation");
        let key16: u8[16] = [0x55; 16];
        let iv12:  u8[12] = [0xAA; 12];
        tls_internal::init_cipher_slot_for_test(
            reused_slot, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
        );
        let new_rx_key = tls::g_tls_cipher_slots[orig_c_idx].rx_key;
        let new_tx_key = tls::g_tls_cipher_slots[orig_c_idx].tx_key;

        let ku_hs: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0x00, 0x00, 0x01, rfc::KEY_UPDATE_REQUESTED];
        let dis_alert = tls_internal::dispatch_post_handshake_record(reused_slot, ku_hs[..], stale_gen);
        sub.assert_eq(dis_alert, tls::Alert.InternalError, "stale gen rejected in dispatch_post_handshake_record");
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[orig_c_idx].rx_key[..], new_rx_key[..]),
            "stale post-handshake dispatch must not ratchet new session rx_key",
        );

        var rec_buf: u8[64] = [0; 64];
        let slen, act = tls_internal::prepare_encrypted_fatal_alert_locked(
            reused_slot, tls::Alert.UnexpectedMessage, rec_buf[..], stale_gen,
        );
        sub.assert_eq(slen, 0, "stale gen fatal alert seals 0 bytes");
        sub.assert_eq(act, tls_internal::AlertSendAction.None, "stale gen fatal alert action is None");
        sub.assert_false(tls::g_tls_cipher_slots[orig_c_idx].peer_closed, "new session not closed by stale alert");
        sub.assert_eq(tls::g_tls_cipher_slots[orig_c_idx].tx_seq, 0, "new session tx_seq untouched by stale alert");

        sub.assert_false(
            tls::send_key_update(fd_c, reused_slot, rfc::KEY_UPDATE_NOT_REQUESTED, stale_gen),
            "stale gen rejected in send_key_update",
        );
        var wire_probe: u8[32] = [0; 32];
        sub.assert_eq(net::fd_recv(fd_s, wire_probe[..]), -2, "stale key update emits 0 wire bytes");
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[orig_c_idx].tx_key[..], new_tx_key[..]),
            "stale send_key_update must not rotate new session tx_key",
        );
    };
}

fn main() {
    var runner = lit::new_runner("TLS PKI SessionNet Security Alerts Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "Alert #399: NewSessionTicket server, SNI & capacity guards", test_alert_399_new_session_ticket);
    lit::run_case(runner, "Alert #397: send_key_update kTLS TX offload guard", test_alert_397_send_key_update_ktls);
    lit::run_case(runner, "Alert #408: fatal close_notify [0x02, 0x00] error handling", test_alert_408_fatal_close_notify);
    lit::run_case(runner, "Alert #402: rx_plain_buf capacity & error propagation", test_alert_402_rx_overflow_error_propagation);
    lit::run_case(runner, "CipherSlotHandle: generation guard against stale reuse", test_cipher_slot_handle_generation_guard);
    lit::run_case(
        runner,
        "PR #35 Security: stale generation blocked in control, alert, and KeyUpdate",
        test_stale_gen_blocks_control_alert_and_key_update,
    );

    let ok = lit::finish(runner);
    assert(ok);
}

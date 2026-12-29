// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated TLS PKI Security Alerts Suite (SessionNet, Cert/CRL/OCSP, CipherSlot, Tickets/STEK/Policy).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe

// --- security_tls_pki_net_scan_test.goose ---
// Regression suite for tls_pki session_net security alerts (#397, #399, #402, #408).
//
// --- security_tls_pki_scan_test.goose ---
// Security Scan Regression Tests: TLS PKI Cert/CRL/OCSP Alerts (#400, #409, #410, #418).
//
// --- security_tls_pki_slot_scan_test.goose ---
// Regression suite for tls_pki cipher-slot & record-unseal alerts (#391, #398, #403, #407).
//
// --- security_tls_pki_ticket_scan_test.goose ---
// Regression suite for tls_pki ticket, STEK, and policy alerts (#394, #404, #405).
//

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// =============================================================================
// Merged from security_tls_pki_net_scan_test.goose
// =============================================================================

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
    tls::g_tls_cipher_slots[s_idx].value.is_server = true;
    for i in 32 {
        tls::g_tls_cipher_slots[c_idx].value.tx_traffic_secret[i] = c2s_sec[i];
        tls::g_tls_cipher_slots[c_idx].value.rx_traffic_secret[i] = s2c_sec[i];
        tls::g_tls_cipher_slots[c_idx].value.resumption_secret[i] = res_sec[i];
        tls::g_tls_cipher_slots[s_idx].value.tx_traffic_secret[i] = s2c_sec[i];
        tls::g_tls_cipher_slots[s_idx].value.rx_traffic_secret[i] = c2s_sec[i];
        tls::g_tls_cipher_slots[s_idx].value.resumption_secret[i] = res_sec[i];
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
        assert(tls::g_tls_cipher_slots[c_idx].value.server_name.try_set("client-only.example"));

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
        tls::g_tls_cipher_slots[s_idx].value.server_name.clear();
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
        assert(tls::g_tls_cipher_slots[s_idx].value.server_name.try_set("tickets.api.internal"));
        assert(tls::g_tls_cipher_slots[c_idx].value.server_name.try_set("tickets.api.internal"));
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
        let c_slot .= tls::g_tls_cipher_slots[c_idx].value;
        let orig_secret = c_slot.tx_traffic_secret;
        let orig_key = c_slot.tx_key;
        let orig_iv = c_slot.tx_iv;
        c_slot.tx_seq = 7;
        c_slot.ktls_tx_active = true;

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
            core::ct_eq_bytes(c_slot.tx_traffic_secret[..], orig_secret[..]),
            "rejected kTLS send_key_update must not mutate tx_traffic_secret",
        );
        sub.assert_true(
            core::ct_eq_bytes(c_slot.tx_key[..], orig_key[..]),
            "rejected kTLS send_key_update must not mutate tx_key",
        );
        sub.assert_true(
            core::ct_eq_bytes(c_slot.tx_iv[..], orig_iv[..]),
            "rejected kTLS send_key_update must not mutate tx_iv",
        );
        sub.assert_eq(c_slot.tx_seq, 7, "tx_seq must remain untouched");

        // Non-kTLS slot still rotates keys and round-trips encrypted traffic cleanly.
        c_slot.ktls_tx_active = false;
        c_slot.peer_closed = true;
        sub.assert_false(
            tls::send_key_update(fd_c, slot_c, rfc::KEY_UPDATE_NOT_REQUESTED),
            "send_key_update must reject slot with peer_closed=true",
        );
        c_slot.peer_closed = false;

        sub.assert_true(
            tls::send_key_update(fd_c, slot_c, rfc::KEY_UPDATE_NOT_REQUESTED),
            "software TLS send_key_update must succeed",
        );
        sub.assert_eq(c_slot.tx_seq, 0, "tx_seq resets to 0 after KeyUpdate");
        sub.assert_false(
            core::ct_eq_bytes(c_slot.tx_key[..16], orig_key[..16]),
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
        sub.assert_true(tls::g_tls_cipher_slots[s_idx].value.peer_closed, "fatal close_notify marks slot closed");
        tls::g_tls_cipher_slots[s_idx].value.peer_closed = false;

        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, fatal_uc[..]),
            -1,
            "fatal user_canceled must return -1",
        );
        tls::g_tls_cipher_slots[s_idx].value.peer_closed = false;

        sub.assert_eq(
            tls_internal::tls_handle_rx_alert_record(fd_s, slot_s, warn_de[..]),
            -1,
            "warning decode_error treated as fatal (-1) in TLS 1.3",
        );
        tls::g_tls_cipher_slots[s_idx].value.peer_closed = false;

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
        tls::g_tls_cipher_slots[s_idx].value.peer_closed = false;
        tls::g_tls_cipher_slots[s_idx].value.warning_alerts = 0;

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
        let new_rx_key = tls::g_tls_cipher_slots[orig_c_idx].value.rx_key;
        let new_tx_key = tls::g_tls_cipher_slots[orig_c_idx].value.tx_key;

        let ku_hs: u8[5] = [rfc::TLS_HS_KEY_UPDATE, 0x00, 0x00, 0x01, rfc::KEY_UPDATE_REQUESTED];
        let dis_alert = tls_internal::dispatch_post_handshake_record(reused_slot, ku_hs[..], stale_gen);
        sub.assert_eq(dis_alert, tls::Alert.InternalError, "stale gen rejected in dispatch_post_handshake_record");
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[orig_c_idx].value.rx_key[..], new_rx_key[..]),
            "stale post-handshake dispatch must not ratchet new session rx_key",
        );

        var rec_buf: u8[64] = [0; 64];
        let slen, act = tls_internal::prepare_encrypted_fatal_alert_locked(
            reused_slot, tls::Alert.UnexpectedMessage, rec_buf[..], stale_gen,
        );
        sub.assert_eq(slen, 0, "stale gen fatal alert seals 0 bytes");
        sub.assert_eq(act, tls_internal::AlertSendAction.None, "stale gen fatal alert action is None");
        sub.assert_false(tls::g_tls_cipher_slots[orig_c_idx].value.peer_closed, "new session not closed by stale alert");
        sub.assert_eq(tls::g_tls_cipher_slots[orig_c_idx].value.tx_seq, 0, "new session tx_seq untouched by stale alert");

        sub.assert_false(
            tls::send_key_update(fd_c, reused_slot, rfc::KEY_UPDATE_NOT_REQUESTED, stale_gen),
            "stale gen rejected in send_key_update",
        );
        var wire_probe: u8[32] = [0; 32];
        sub.assert_eq(net::fd_recv(fd_s, wire_probe[..]), -2, "stale key update emits 0 wire bytes");
        sub.assert_true(
            core::ct_eq_bytes(tls::g_tls_cipher_slots[orig_c_idx].value.tx_key[..], new_tx_key[..]),
            "stale send_key_update must not rotate new session tx_key",
        );
    };
}

// =============================================================================
// Merged from security_tls_pki_scan_test.goose
// =============================================================================

const TEST_NOW_UNIX:   i64         = 1770000000;
const OID_REASON_CODE: const u8[3] = [0x55, 0x1D, 0x15];
const OID_DELTA_CRL:   const u8[3] = [0x55, 0x1D, 0x1B];
const OID_IDP:         const u8[3] = [0x55, 0x1D, 0x1C];

struct CertSpec {
    serial:     const u8[:],
    issuer_cn:  const u8[:],
    subject_cn: const u8[:],
    is_ca:      bool        = false,
    san_dns:    const u8[:] = "",
}

enum CrlExtAnomaly {
    None,
    ValidEntryExt,
    DeltaCrlNonCrit,
    IdpNonCrit,
    DupCrlNumber,
    DupCustomCrlExt,
    DupEntryExt,
}

struct CrlSpec {
    issuer_cn:      const u8[:]   = "ValidCA",
    crl_num:        const u8[:]   = "\x01",
    revoked_serial: const u8[:]   = "",
    extra_serial:   const u8[:]   = "",
    anomaly:        CrlExtAnomaly = CrlExtAnomaly.None,
}

fn push_der_len<B>(out: B&, len: i64) {
    if len < 128 {
        assert(out.try_push(len as u8));
    } else if len < 256 {
        assert(out.try_push(0x81) && out.try_push(len as u8));
    } else {
        assert(
            out.try_push(0x82) &&
            out.try_push(((len >> 8) & 0xFF) as u8) &&
            out.try_push((len & 0xFF) as u8),
        );
    }
}

fn append_tlv<B>(out: B&, tag: u8, body: const u8[:]) {
    assert(out.try_push(tag));
    push_der_len(out, body.len);
    assert(out.try_append(body));
}

fn make_tlv<B>(tag: u8, body: const u8[:], out: B&) {
    out.clear();
    append_tlv(out, tag, body);
}

fn append_alg_id<B>(out: B&, oid: const u8[:], with_null: bool) {
    var inner: u8[..64] = [];
    append_tlv(inner, rfc::ASN1_TAG_OID, oid);
    if with_null {
        append_tlv(inner, rfc::ASN1_TAG_NULL, "");
    }
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, inner[..]);
}

fn append_ext<B>(out: B&, oid: const u8[:], critical: bool, val: const u8[:]) {
    var inner: u8[..128] = [];
    append_tlv(inner, rfc::ASN1_TAG_OID, oid);
    if critical {
        append_tlv(inner, rfc::ASN1_TAG_BOOLEAN, "\xFF");
    }
    append_tlv(inner, rfc::ASN1_TAG_OCTET_STRING, val);
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, inner[..]);
}

fn append_cn_dn<B>(out: B&, cn: const u8[:]) {
    if cn.len == 0 {
        append_tlv(out, rfc::ASN1_TAG_SEQUENCE, "");
        return;
    }
    var atv: u8[..64] = [];
    append_tlv(atv, rfc::ASN1_TAG_OID, rfc::OID_COMMON_NAME[..]);
    append_tlv(atv, rfc::ASN1_TAG_UTF8_STRING, cn);
    var rdn_set: u8[..80] = [];
    append_tlv(rdn_set, rfc::ASN1_TAG_SEQUENCE, atv[..]);
    var dn_body: u8[..96] = [];
    append_tlv(dn_body, rfc::ASN1_TAG_SET, rdn_set[..]);
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, dn_body[..]);
}

fn make_p256_spki<B>(priv_key: const u8[32]&, out: B&) {
    let pub = core::ecdsa_p256_public_key(priv_key);
    var alg_in: u8[..32] = [];
    append_tlv(alg_in, rfc::ASN1_TAG_OID, rfc::OID_EC_PUBLIC_KEY[..]);
    append_tlv(alg_in, rfc::ASN1_TAG_OID, rfc::OID_SECP256R1[..]);
    var bits: u8[..70] = [];
    assert(bits.try_push(0x00) && bits.try_append(pub[..]));
    var spki_in: u8[..128] = [];
    append_tlv(spki_in, rfc::ASN1_TAG_SEQUENCE, alg_in[..]);
    append_tlv(spki_in, rfc::ASN1_TAG_BIT_STRING, bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, spki_in[..], out);
}

fn make_signed_p256_cert(
    spec:        CertSpec,
    subj_priv:   const u8[32]&,
    issuer_priv: const u8[32]&,
    out:         u8[..4096]&,
) {
    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, 0xA0, "\x02\x01\x02");
    append_tlv(tbs_in, rfc::ASN1_TAG_INTEGER, spec.serial);
    append_alg_id(tbs_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_cn_dn(tbs_in, spec.issuer_cn);

    var val_in: u8[..48] = [];
    append_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "250101000000Z");
    append_tlv(val_in, rfc::ASN1_TAG_UTC_TIME, "300101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, val_in[..]);
    append_cn_dn(tbs_in, spec.subject_cn);

    var spki: u8[..160] = [];
    make_p256_spki(subj_priv, spki);
    assert(tbs_in.try_append(spki[..]));

    var exts_in: u8[..256] = [];
    if spec.is_ca {
        append_ext(exts_in, rfc::OID_BASIC_CONSTRAINTS[..], true, "\x30\x03\x01\x01\xFF");
    }
    if spec.san_dns.len > 0 {
        var gn: u8[..128] = [];
        append_tlv(gn, rfc::ASN1_TAG_GENERAL_NAME_DNS, spec.san_dns);
        var san_seq: u8[..160] = [];
        append_tlv(san_seq, rfc::ASN1_TAG_SEQUENCE, gn[..]);
        append_ext(exts_in, rfc::OID_SUBJECT_ALT_NAME[..], false, san_seq[..]);
    }
    if exts_in.len > 0 {
        var ext_seq: u8[..300] = [];
        append_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, exts_in[..]);
        append_tlv(tbs_in, 0xA3, ext_seq[..]);
    }

    var tbs_tlv: u8[..1200] = [];
    make_tlv(rfc::ASN1_TAG_SEQUENCE, tbs_in[..], tbs_tlv);
    let raw_sig = core::ecdsa_p256_sign(issuer_priv, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));

    var cert_in: u8[..1600] = [];
    assert(cert_in.try_append(tbs_tlv[..]));
    append_alg_id(cert_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(cert_in, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, cert_in[..], out);
}

fn append_crl_revoked_entry<B>(out: B&, serial: const u8[:], anomaly: CrlExtAnomaly) {
    var entry_in: u8[..160] = [];
    append_tlv(entry_in, rfc::ASN1_TAG_INTEGER, serial);
    append_tlv(entry_in, rfc::ASN1_TAG_UTC_TIME, "250601000000Z");
    if anomaly == CrlExtAnomaly.ValidEntryExt || anomaly == CrlExtAnomaly.DupEntryExt {
        var e_exts: u8[..96] = [];
        append_ext(e_exts, OID_REASON_CODE[..], false, "\x0A\x01\x01");
        if anomaly == CrlExtAnomaly.DupEntryExt {
            append_ext(e_exts, OID_REASON_CODE[..], false, "\x0A\x01\x02");
        }
        append_tlv(entry_in, rfc::ASN1_TAG_SEQUENCE, e_exts[..]);
    }
    append_tlv(out, rfc::ASN1_TAG_SEQUENCE, entry_in[..]);
}

fn append_crl_v2_exts<B>(out: B&, crl_num: const u8[:], anomaly: CrlExtAnomaly) {
    var num_tlv: u8[..32] = [];
    append_tlv(num_tlv, rfc::ASN1_TAG_INTEGER, crl_num);
    var exts_in: u8[..256] = [];
    append_ext(exts_in, rfc::OID_CRL_NUMBER[..], false, num_tlv[..]);
    if anomaly == CrlExtAnomaly.DeltaCrlNonCrit {
        append_ext(exts_in, OID_DELTA_CRL[..], false, "\x02\x01\x01");
    } else if anomaly == CrlExtAnomaly.IdpNonCrit {
        append_ext(exts_in, OID_IDP[..], false, "\x30\x00");
    } else if anomaly == CrlExtAnomaly.DupCrlNumber {
        append_ext(exts_in, rfc::OID_CRL_NUMBER[..], false, num_tlv[..]);
    } else if anomaly == CrlExtAnomaly.DupCustomCrlExt {
        append_ext(exts_in, rfc::OID_AUTH_KEY_IDENTIFIER[..], false, "\x30\x00");
        append_ext(exts_in, rfc::OID_AUTH_KEY_IDENTIFIER[..], false, "\x30\x00");
    }
    var ext_seq: u8[..300] = [];
    append_tlv(ext_seq, rfc::ASN1_TAG_SEQUENCE, exts_in[..]);
    append_tlv(out, 0xA0, ext_seq[..]);
}

fn make_signed_v2_crl(priv_key: const u8[32]&, spec: CrlSpec, out: u8[..4096]&) {
    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, rfc::ASN1_TAG_INTEGER, "\x01");
    append_alg_id(tbs_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_cn_dn(tbs_in, spec.issuer_cn);
    append_tlv(tbs_in, rfc::ASN1_TAG_UTC_TIME, "250101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_UTC_TIME, "300101000000Z");

    if spec.revoked_serial.len > 0 {
        var rev_in: u8[..400] = [];
        append_crl_revoked_entry(rev_in, spec.revoked_serial, spec.anomaly);
        if spec.extra_serial.len > 0 {
            append_crl_revoked_entry(rev_in, spec.extra_serial, CrlExtAnomaly.None);
        }
        append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, rev_in[..]);
    }
    append_crl_v2_exts(tbs_in, spec.crl_num, spec.anomaly);

    var tbs_tlv: u8[..1200] = [];
    make_tlv(rfc::ASN1_TAG_SEQUENCE, tbs_in[..], tbs_tlv);
    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_tlv[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var sig_bits: u8[..80] = [];
    assert(sig_bits.try_push(0x00) && sig_bits.try_append(der_sig[..]));

    var crl_in: u8[..1500] = [];
    assert(crl_in.try_append(tbs_tlv[..]));
    append_alg_id(crl_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(crl_in, rfc::ASN1_TAG_BIT_STRING, sig_bits[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, crl_in[..], out);
}

fn make_ocsp_resp(serial: const u8[:], out: u8[..4096]&) {
    let nh = core::sha256("ocsp-issuer-name");
    let kh = core::sha256("ocsp-issuer-key");

    var cid_in: u8[..256] = [];
    append_alg_id(cid_in, rfc::OID_OCSP_SHA256[..], true);
    append_tlv(cid_in, rfc::ASN1_TAG_OCTET_STRING, nh[..]);
    append_tlv(cid_in, rfc::ASN1_TAG_OCTET_STRING, kh[..]);
    append_tlv(cid_in, rfc::ASN1_TAG_INTEGER, serial);

    var sr_in: u8[..512] = [];
    append_tlv(sr_in, rfc::ASN1_TAG_SEQUENCE, cid_in[..]);
    append_tlv(sr_in, 0x80, "");
    append_tlv(sr_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20260101000000Z");
    var nu_in: u8[..32] = [];
    append_tlv(nu_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20300101000000Z");
    append_tlv(sr_in, 0xA0, nu_in[..]);

    var resps_in: u8[..600] = [];
    append_tlv(resps_in, rfc::ASN1_TAG_SEQUENCE, sr_in[..]);

    var tbs_in: u8[..1024] = [];
    append_tlv(tbs_in, 0xA0, "\x02\x01\x00");
    var kh_tlv: u8[..32] = [];
    append_tlv(kh_tlv, rfc::ASN1_TAG_OCTET_STRING, kh[..20]);
    append_tlv(tbs_in, 0xA2, kh_tlv[..]);
    append_tlv(tbs_in, rfc::ASN1_TAG_GENERALIZED_TIME, "20260101000000Z");
    append_tlv(tbs_in, rfc::ASN1_TAG_SEQUENCE, resps_in[..]);

    var basic_in: u8[..1200] = [];
    append_tlv(basic_in, rfc::ASN1_TAG_SEQUENCE, tbs_in[..]);
    append_alg_id(basic_in, rfc::OID_SIG_ECDSA_SHA256[..], false);
    append_tlv(basic_in, rfc::ASN1_TAG_BIT_STRING, "\x00\x30\x06\x02\x01\x01\x02\x01\x01");

    var oct_body: u8[..1300] = [];
    append_tlv(oct_body, rfc::ASN1_TAG_SEQUENCE, basic_in[..]);
    var rb_in: u8[..1400] = [];
    append_tlv(rb_in, rfc::ASN1_TAG_OID, rfc::OID_OCSP_BASIC[..]);
    append_tlv(rb_in, rfc::ASN1_TAG_OCTET_STRING, oct_body[..]);

    var ctx0: u8[..1500] = [];
    append_tlv(ctx0, rfc::ASN1_TAG_SEQUENCE, rb_in[..]);
    var top_in: u8[..1600] = [];
    append_tlv(top_in, rfc::ASN1_TAG_ENUMERATED, "\x00");
    append_tlv(top_in, 0xA0, ctx0[..]);
    make_tlv(rfc::ASN1_TAG_SEQUENCE, top_in[..], out);
}

fn test_alert_418_serial_zero_handling(t: lit::T&) {
    let priv_root: u8[32] = [0x11; 32];
    let priv_int:  u8[32] = [0x22; 32];
    let priv_leaf: u8[32] = [0x33; 32];

    var root_der:  u8[..4096] = [];
    var int_der:   u8[..4096] = [];
    var leaf1_der: u8[..4096] = [];
    var leaf0_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "RootCA", subject_cn: "RootCA", is_ca: true },
        priv_root, priv_root, root_der,
    );
    make_signed_p256_cert(
        CertSpec { serial: "\x00", issuer_cn: "RootCA", subject_cn: "IntCA", is_ca: true },
        priv_int, priv_root, int_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x01", issuer_cn: "IntCA", subject_cn: "Leaf1",
            san_dns: "leaf1.example.com",
        },
        priv_leaf, priv_int, leaf1_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x00", issuer_cn: "IntCA", subject_cn: "Leaf0",
            san_dns: "leaf0.example.com",
        },
        priv_leaf, priv_int, leaf0_der,
    );

    var store = tls::TrustAnchorStore {};
    assert(tls::add_trust_anchor_cert_der(store, root_der[..]));

    var int_parsed = tls::ParsedCert { .. };
    var leaf1_parsed = tls::ParsedCert { .. };
    var leaf0_parsed = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(int_der[..], int_parsed));
    assert(tls::parse_x509_certificate(leaf1_der[..], leaf1_parsed));
    assert(tls::parse_x509_certificate(leaf0_der[..], leaf0_parsed));

    var ok_certs: tls::ParsedCert[..8] = [];
    assert(ok_certs.try_push(leaf1_parsed) && ok_certs.try_push(int_parsed));
    var ok_raws: (const u8[:])[..8] = [];
    assert(ok_raws.try_push(leaf1_der[..]) && ok_raws.try_push(int_der[..]));
    assert(tls::verify_certificate_chain(ok_certs, ok_raws, store, TEST_NOW_UNIX) == tls::Alert.CloseNotify);

    var bad_certs: tls::ParsedCert[..8] = [];
    assert(bad_certs.try_push(leaf0_parsed) && bad_certs.try_push(int_parsed));
    var bad_raws: (const u8[:])[..8] = [];
    assert(bad_raws.try_push(leaf0_der[..]) && bad_raws.try_push(int_der[..]));
    assert(
        tls::verify_certificate_chain(bad_certs, bad_raws, store, TEST_NOW_UNIX) ==
            tls::Alert.BadCertificate,
    );

    var crl_buf: u8[..4096] = [];
    make_signed_v2_crl(
        priv_int,
        CrlSpec { issuer_cn: "IntCA", crl_num: "\x00", revoked_serial: "\x00", extra_serial: "\x05" },
        crl_buf,
    );
    var parsed_crl = tls::ParsedCrl { .. };
    assert(tls::parse_x509_crl(crl_buf[..], parsed_crl));
    assert(tls::crl_is_revoked(parsed_crl, 0) && tls::crl_is_revoked(parsed_crl, 5));
    assert(!tls::crl_is_revoked(parsed_crl, 9));
    assert(tls_internal::validate_crl_serial_length("\x00"));
    assert(!tls_internal::validate_crl_serial_length("\x00\x01"));

    var ocsp_zero: u8[..4096] = [];
    var ocsp_one:  u8[..4096] = [];
    var ocsp_bad:  u8[..4096] = [];
    make_ocsp_resp("\x00", ocsp_zero);
    make_ocsp_resp("\x05", ocsp_one);
    make_ocsp_resp("\x00\x05", ocsp_bad);

    var out_zero = tls::ParsedOcspResponse {};
    var out_one = tls::ParsedOcspResponse {};
    var out_bad = tls::ParsedOcspResponse {};
    assert(tls::parse_ocsp_response(ocsp_zero[..], out_zero));
    assert(tls::span_slice(ocsp_zero[..], out_zero.serial_number) == "\x00");
    t.assert_true(tls::parse_ocsp_response(ocsp_one[..], out_one));
    t.assert_true(tls::span_slice(ocsp_one[..], out_one.serial_number) == "\x05");
    t.assert_false(tls::parse_ocsp_response(ocsp_bad[..], out_bad));
}

fn test_alert_410_crl_extensions_and_duplicates(t: lit::T&) {
    let priv_ca: u8[32] = [0x44; 32];
    var ca_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "CrlCA", subject_cn: "CrlCA", is_ca: true },
        priv_ca, priv_ca, ca_der,
    );
    var ca_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(ca_der[..], ca_cert));

    var valid_crl: u8[..4096] = [];
    make_signed_v2_crl(
        priv_ca,
        CrlSpec { issuer_cn: "CrlCA", revoked_serial: "\x07", anomaly: CrlExtAnomaly.ValidEntryExt },
        valid_crl,
    );
    var parsed = tls::ParsedCrl { .. };
    assert(tls::parse_x509_crl(valid_crl[..], parsed));
    assert(
        tls::check_crl_der_revocation(valid_crl[..], 99, ca_cert, ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CloseNotify,
    );

    let bad_anomalies: CrlExtAnomaly[5] = [
        CrlExtAnomaly.DeltaCrlNonCrit,
        CrlExtAnomaly.IdpNonCrit,
        CrlExtAnomaly.DupCrlNumber,
        CrlExtAnomaly.DupCustomCrlExt,
        CrlExtAnomaly.DupEntryExt,
    ];
    var bad_crl: u8[..4096] = [];
    for anom in bad_anomalies {
        bad_crl.clear();
        make_signed_v2_crl(
            priv_ca,
            CrlSpec { issuer_cn: "CrlCA", revoked_serial: "\x07", anomaly: anom },
            bad_crl,
        );
        assert(!tls::parse_x509_crl(bad_crl[..], parsed));
        assert(
            tls::check_crl_der_revocation(bad_crl[..], 99, ca_cert, ca_der[..], TEST_NOW_UNIX) !=
                tls::Alert.CloseNotify,
        );
    }

    var idp_scope = tls_internal::CrlIdpScope { .. };
    var ext_delta: u8[..64] = [];
    append_ext(ext_delta, rfc::OID_CRL_NUMBER[..], false, "\x02\x01\x01");
    append_ext(ext_delta, OID_DELTA_CRL[..], false, "\x02\x01\x01");
    assert(!tls_internal::validate_v2_crl_extensions(ext_delta[..], idp_scope));

    var ext_idp: u8[..64] = [];
    append_ext(ext_idp, rfc::OID_CRL_NUMBER[..], false, "\x02\x01\x01");
    append_ext(ext_idp, OID_IDP[..], false, "\x30\x00");
    assert(!tls_internal::validate_v2_crl_extensions(ext_idp[..], idp_scope));

    var ext_dup_entry: u8[..64] = [];
    append_ext(ext_dup_entry, OID_REASON_CODE[..], false, "\x0A\x01\x01");
    append_ext(ext_dup_entry, OID_REASON_CODE[..], false, "\x0A\x01\x02");
    t.assert_false(tls_internal::validate_no_critical_x509_extensions(ext_dup_entry[..]));
}

fn test_alert_409_crl_issuer_subject_and_ca(t: lit::T&) {
    let priv_ca: u8[32] = [0x55; 32];
    var valid_ca_der:   u8[..4096] = [];
    var empty_subj_der: u8[..4096] = [];
    var non_ca_der:     u8[..4096] = [];

    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "IssuerCA", subject_cn: "IssuerCA", is_ca: true },
        priv_ca, priv_ca, valid_ca_der,
    );
    make_signed_p256_cert(
        CertSpec { serial: "\x02", issuer_cn: "IssuerCA", subject_cn: "", is_ca: true },
        priv_ca, priv_ca, empty_subj_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x03", issuer_cn: "IssuerCA", subject_cn: "IssuerCA",
            san_dns: "not-a-ca.example.com",
        },
        priv_ca, priv_ca, non_ca_der,
    );

    var valid_ca = tls::ParsedCert { .. };
    var empty_subj_ca = tls::ParsedCert { .. };
    var non_ca_cert = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(valid_ca_der[..], valid_ca));
    assert(tls::parse_x509_certificate(empty_subj_der[..], empty_subj_ca));
    assert(tls::parse_x509_certificate(non_ca_der[..], non_ca_cert));
    assert(empty_subj_ca.subject_raw.length == 0);
    assert(!non_ca_cert.is_ca);

    var crl_der: u8[..4096] = [];
    make_signed_v2_crl(
        priv_ca,
        CrlSpec { issuer_cn: "IssuerCA", revoked_serial: "\x42" },
        crl_der,
    );

    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, empty_subj_ca, empty_subj_der[..], TEST_NOW_UNIX) ==
            tls::Alert.UnknownCa,
    );
    let pub_ca = core::ecdsa_p256_public_key(priv_ca);
    assert(
        tls_internal::crl_check_der_revocation_core(
            crl_der[..], 99, "", "", pub_ca[..], false, 0, TEST_NOW_UNIX,
        ) == tls::Alert.UnknownCa,
    );
    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, non_ca_cert, non_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.BadCertificate,
    );
    assert(
        tls::check_crl_der_revocation(crl_der[..], 99, valid_ca, valid_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CloseNotify,
    );
    t.assert_true(
        tls::check_crl_der_revocation(crl_der[..], 0x42, valid_ca, valid_ca_der[..], TEST_NOW_UNIX) ==
            tls::Alert.CertificateRevoked,
    );
}

fn test_alert_400_spki_raw_full_tlv(t: lit::T&) {
    let priv_ca:   u8[32] = [0x66; 32];
    let priv_leaf: u8[32] = [0x77; 32];

    var expected_ca_spki: u8[..160] = [];
    make_p256_spki(priv_ca, expected_ca_spki);
    assert(expected_ca_spki.len > 2 && expected_ca_spki[0] == rfc::ASN1_TAG_SEQUENCE);

    var ca_der:   u8[..4096] = [];
    var leaf_der: u8[..4096] = [];
    make_signed_p256_cert(
        CertSpec { serial: "\x01", issuer_cn: "SpkiRoot", subject_cn: "SpkiRoot", is_ca: true },
        priv_ca, priv_ca, ca_der,
    );
    make_signed_p256_cert(
        CertSpec {
            serial:  "\x02", issuer_cn: "SpkiRoot", subject_cn: "SpkiLeaf",
            san_dns: "spki.example.com",
        },
        priv_leaf, priv_ca, leaf_der,
    );

    var ca_parsed = tls::ParsedCert { .. };
    var leaf_parsed = tls::ParsedCert { .. };
    assert(tls::parse_x509_certificate(ca_der[..], ca_parsed));
    assert(tls::parse_x509_certificate(leaf_der[..], leaf_parsed));

    let ca_spki_slice = tls::span_slice(ca_der[..], ca_parsed.spki_raw);
    assert(ca_spki_slice.len > 0 && ca_spki_slice[0] == rfc::ASN1_TAG_SEQUENCE);
    assert(ca_spki_slice == expected_ca_spki[..]);

    let ca_subj_slice = tls::span_slice(ca_der[..], ca_parsed.subject_raw);
    var store_manual = tls::TrustAnchorStore {};
    var store_cert = tls::TrustAnchorStore {};
    assert(tls::add_trust_anchor(store_manual, ca_subj_slice, ca_spki_slice));
    assert(tls::add_trust_anchor_cert_der(store_cert, ca_der[..]));

    let expected_spki_hash = core::sha256(expected_ca_spki[..]);
    assert(store_manual.anchors[0].has_pub_material);
    assert(store_manual.anchors[0].spki_sha256 == expected_spki_hash);
    assert(store_cert.anchors[0].spki_sha256 == expected_spki_hash);

    var certs_2: tls::ParsedCert[..8] = [];
    assert(certs_2.try_push(leaf_parsed) && certs_2.try_push(ca_parsed));
    var raws_2: (const u8[:])[..8] = [];
    assert(raws_2.try_push(leaf_der[..]) && raws_2.try_push(ca_der[..]));
    var hash_from_chain: u8[32] = [0; 32];
    assert(tls_internal::resolve_leaf_issuer_key_hash(certs_2, raws_2, store_manual, hash_from_chain));
    assert(hash_from_chain == expected_spki_hash);

    var certs_1: tls::ParsedCert[..8] = [];
    assert(certs_1.try_push(leaf_parsed));
    var raws_1: (const u8[:])[..8] = [];
    assert(raws_1.try_push(leaf_der[..]));
    var hash_from_anchor: u8[32] = [0; 32];
    assert(tls_internal::resolve_leaf_issuer_key_hash(certs_1, raws_1, store_manual, hash_from_anchor));
    assert(hash_from_anchor == expected_spki_hash);
    assert(tls::verify_certificate_chain(certs_1, raws_1, store_manual, TEST_NOW_UNIX) == tls::Alert.CloseNotify);

    var sct_key: u8[..600] = [];
    t.assert_true(tls::extract_sct_log_pubkey(ca_spki_slice, expected_spki_hash, rfc::SCT_SIG_ALG_ECDSA, sct_key));
    t.assert_true(sct_key[..] == core::ecdsa_p256_public_key(priv_ca)[..]);
}

// =============================================================================
// Merged from security_tls_pki_slot_scan_test.goose
// =============================================================================

fn setup_slot_handle_pair(seed_tag: u8) -> tls::CipherSlotHandle, tls::CipherSlotHandle {
    let h_tx = tls::alloc_cipher_slot_handle();
    let h_rx = tls::alloc_cipher_slot_handle();
    assert(h_tx.slot_idx != 0xFFFF && h_tx.generation > 0);
    assert(h_rx.slot_idx != 0xFFFF && h_rx.generation > 0);

    let key16: u8[16] = [seed_tag; 16];
    let iv12:  u8[12] = [seed_tag ^ 0x1F; 12];
    tls_internal::init_cipher_slot_for_test(
        h_tx.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
    );
    tls_internal::init_cipher_slot_for_test(
        h_rx.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key16[..], iv12, key16[..], iv12,
    );
    return h_tx, h_rx;
}

fn seal_slot_control_record<B>(
    slot_idx:   u16,
    inner_type: u8,
    payload:    const u8[:],
    out_cipher: B&,
) -> bool {
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len else { return false; }
    let slot .= tls::g_tls_cipher_slots[idx].value;
    let klen = slot.key_len as i64;
    var rec_buf: u8[256] = [0; 256];
    let sealed_len, _, ok = tls_internal::record_seal_prepared_into(
        slot.cipher_suite,
        slot.tx_key[..klen],
        slot.tx_aes_key,
        slot.tx_iv,
        slot.tx_seq,
        inner_type,
        payload,
        rec_buf[..],
    );
    guard ok && sealed_len > 0 && out_cipher.try_append(rec_buf[..sealed_len]) else {
        return false;
    }
    tls::increment_record_seq_num(slot.tx_seq);
    return true;
}

fn verify_active_slot_aux_and_ekm(
    sub:  lit::T&,
    h_tx: tls::CipherSlotHandle,
    h_rx: tls::CipherSlotHandle,
) {
    // Sealed NewSessionTicket through handle unseal exercises locked aux allocation without deadlock.
    let nst_hs: u8[20] = [
        rfc::TLS_HS_NEW_SESSION_TICKET, 0x00, 0x00, 0x10,
        0x00, 0x00, 0x00, 0x3C, 0x11, 0x22, 0x33, 0x44,
        0x01, 0xAA, 0x00, 0x02, 0xBB, 0xCC, 0x00, 0x00,
    ];
    var nst_rec: u8[..128] = [];
    sub.assert_true(
        seal_slot_control_record(h_tx.slot_idx, rfc::TLS_CONTENT_HANDSHAKE, nst_hs[..], nst_rec),
        "seal NST control record",
    );
    var plain: u8[..128] = [];
    let c_nst, st_nst = tls::cipher_slot_unseal_records_handle(h_rx, nst_rec[..], plain);
    sub.assert_eq(st_nst, tls::SliceUnsealStatus.ControlHandled, "locked NST handled cleanly");
    sub.assert_eq(c_nst, nst_rec.len, "NST consumed");

    let cert_seed: u8[32] = [0x33; 32];
    var cert_der: u8[..2048] = [];
    sub.assert_true(
        tls::build_test_ed25519_cert_der(cert_seed, "slot.example", "slot.example", "", cert_der),
        "build test cert DER",
    );
    sub.assert_true(
        tls::populate_slot_san_hosts_from_der(h_tx.slot_idx, cert_der[..]),
        "populate_slot_san_hosts_from_der succeeds on active slot",
    );
    var sans: u8[..128][..8] = [];
    tls::copy_slot_san_hosts(h_tx.slot_idx, sans);
    sub.assert_eq(sans.len, 1, "copied 1 SAN host");
    sub.assert_bytes_eq(sans[0][..], "slot.example", "SAN matches");

    let tx_idx = h_tx.slot_idx as i64;
    tls::g_tls_cipher_slots[tx_idx].value.exporter_secret[0] = 0x99;
    var ekm: u8[..256] = [];
    sub.assert_true(
        tls::session_export_keying_material(h_tx.slot_idx, "EXPORTER-Test", "", 32, ekm),
        "EKM export succeeds on active slot",
    );
    sub.assert_eq(ekm.len, 32, "EKM length is 32");
    sub.assert_false(all_zero_bytes(ekm[..]), "EKM output non-zero");
    sub.assert_false(
        tls::session_export_keying_material(h_tx.slot_idx, "EXPORTER-Test", "", 0, ekm),
        "EKM rejects length 0",
    );
}

fn test_alert_391_handle_generation_and_locks(t: lit::T&) {
    t.run("stale handles, generation tags, and locked slot helpers") { sub =>
        let h1, h_rx = setup_slot_handle_pair(0x41);
        defer tls::free_cipher_slot_handle(h_rx);
        sub.assert_eq(tls::cipher_slot_generation(h1.slot_idx), h1.generation, "active gen matches");

        var sealed1: u8[..128] = [];
        sub.assert_true(tls::cipher_slot_seal_app_data_handle(h1, "ACTIVE-1", sealed1), "seal via handle");
        var plain: u8[..128] = [];
        let c1, st1 = tls::cipher_slot_unseal_records_handle(h_rx, sealed1[..], plain);
        sub.assert_eq(st1, tls::SliceUnsealStatus.Ok, "unseal via handle");
        sub.assert_eq(c1, sealed1.len, "consumed full record");
        sub.assert_bytes_eq(plain[..], "ACTIVE-1", "plaintext matches");

        verify_active_slot_aux_and_ekm(sub, h1, h_rx);

        // Free via raw slot index and reallocate same slot index: stale h1 must be rejected.
        tls::free_cipher_slot(h1.slot_idx);
        sub.assert_eq(tls::cipher_slot_generation(h1.slot_idx), 0, "freed slot reports gen 0");
        let h2 = tls::alloc_cipher_slot_handle();
        defer tls::free_cipher_slot_handle(h2);
        sub.assert_eq(h2.slot_idx, h1.slot_idx, "reuses freed slot index");
        sub.assert_true(h2.generation != 0 && h2.generation != h1.generation, "generation bumped on reuse");

        let key2: u8[16] = [0x77; 16];
        let iv2:  u8[12] = [0x66; 12];
        tls_internal::init_cipher_slot_for_test(
            h2.slot_idx, rfc::TLS_CIPHER_AES_128_GCM_SHA256, key2[..], iv2, key2[..], iv2,
        );
        var sealed2: u8[..128] = [];
        sub.assert_true(tls::cipher_slot_seal_app_data_handle(h2, "ACTIVE-2", sealed2), "seal via h2");

        sub.assert_false(tls::free_cipher_slot_handle(h1), "stale handle free rejected");
        sub.assert_eq(tls::cipher_slot_generation(h2.slot_idx), h2.generation, "h2 remains active");

        var stale_out: u8[..128] = [];
        sub.assert_false(
            tls::cipher_slot_seal_app_data_handle(h1, "STALE", stale_out),
            "stale handle seal rejected",
        );
        sub.assert_eq(stale_out.len, 0, "stale seal writes nothing");

        let cs, sts = tls::cipher_slot_unseal_records_handle(h1, sealed2[..], stale_out);
        sub.assert_eq(cs, 0, "stale handle unseal consumes 0");
        sub.assert_eq(sts, tls::SliceUnsealStatus.Error, "stale handle unseal errors");
        let h2_idx = h2.slot_idx as i64;
        sub.assert_eq(tls::g_tls_cipher_slots[h2_idx].value.rx_seq, 0, "h2 rx_seq untouched");
        sub.assert_false(tls::g_tls_cipher_slots[h2_idx].value.peer_closed, "h2 not closed by stale handle");

        let h_zero = tls::CipherSlotHandle { slot_idx: h2.slot_idx, generation: 0 };
        let h_oob = tls::CipherSlotHandle { slot_idx: 0xFFFF, generation: h2.generation };
        sub.assert_false(tls::free_cipher_slot_handle(h_zero), "zero-gen free rejected");
        sub.assert_false(tls::free_cipher_slot_handle(h_oob), "oob handle free rejected");
        sub.assert_false(tls::cipher_slot_seal_app_data_handle(h_zero, "X", stale_out), "zero-gen seal rejected");
        let cz, stz = tls::cipher_slot_unseal_records_handle(h_oob, sealed2[..], stale_out);
        sub.assert_eq(cz, 0, "oob handle unseal consumes 0");
        sub.assert_eq(stz, tls::SliceUnsealStatus.Error, "oob handle unseal errors");

        sub.assert_true(tls::free_cipher_slot_handle(h2), "free h2 succeeds");
        var ekm_free: u8[..256] = [];
        sub.assert_false(
            tls::session_export_keying_material(h2.slot_idx, "EXPORTER-Test", "", 32, ekm_free),
            "EKM rejected after free",
        );
        let cert_seed_free: u8[32] = [0x33; 32];
        var cert_der: u8[..2048] = [];
        let _ = tls::build_test_ed25519_cert_der(cert_seed_free, "slot.example", "slot.example", "", cert_der);
        sub.assert_false(
            tls::populate_slot_san_hosts_from_der(h2.slot_idx, cert_der[..]),
            "populate SAN rejected after free",
        );
    };
}

fn test_alert_407_fatal_close_notify(t: lit::T&) {
    t.run("unseal_single_slot_record and direct unseal reject fatal close_notify") { sub =>
        let h_tx, h_rx = setup_slot_handle_pair(0x52);
        defer tls::free_cipher_slot_handle(h_tx);
        defer tls::free_cipher_slot_handle(h_rx);
        let rx_idx = h_rx.slot_idx as i64;
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

        // 1. Warning user_canceled [0x01, 0x5A] -> ControlHandled; warning close_notify [0x01, 0x00] -> Closed.
        let warn_uc: u8[2] = [0x01, 0x5A];
        let warn_cn: u8[2] = [0x01, 0x00];
        var uc_rec: u8[..128] = [];
        var cn_rec: u8[..128] = [];
        sub.assert_true(seal_slot_control_record(h_tx.slot_idx, rfc::TLS_CONTENT_ALERT, warn_uc[..], uc_rec), "seal uc");
        sub.assert_true(seal_slot_control_record(h_tx.slot_idx, rfc::TLS_CONTENT_ALERT, warn_cn[..], cn_rec), "seal cn");

        var scratch: u8[128]   = [0; 128];
        var out_p:   u8[..128] = [];
        let st_uc = tls_internal::unseal_single_slot_record(
            rx_slot, uc_rec[..5], uc_rec[5..], scratch[..], out_p,
        );
        sub.assert_eq(st_uc, tls::SliceUnsealStatus.ControlHandled, "warning user_canceled handled");
        sub.assert_false(rx_slot.peer_closed, "warning user_canceled does not close");

        let st_cn = tls_internal::unseal_single_slot_record(
            rx_slot, cn_rec[..5], cn_rec[5..], scratch[..], out_p,
        );
        sub.assert_eq(st_cn, tls::SliceUnsealStatus.Closed, "warning close_notify returns Closed");
        sub.assert_true(rx_slot.peer_closed, "warning close_notify sets peer_closed");
    };

    t.run("fatal close_notify [0x02, 0x00] returns Error and scrubs coalesced plaintext") { sub =>
        let h_tx, h_rx = setup_slot_handle_pair(0x53);
        defer tls::free_cipher_slot_handle(h_tx);
        defer tls::free_cipher_slot_handle(h_rx);
        let rx_idx = h_rx.slot_idx as i64;
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

        let fatal_cn: u8[2] = [0x02, 0x00];
        var fcn_rec1: u8[..128] = [];
        sub.assert_true(
            seal_slot_control_record(h_tx.slot_idx, rfc::TLS_CONTENT_ALERT, fatal_cn[..], fcn_rec1),
            "seal fatal close_notify 1",
        );

        var scratch: u8[128]   = [0; 128];
        var out_p:   u8[..128] = [];
        let st_single = tls_internal::unseal_single_slot_record(
            rx_slot, fcn_rec1[..5], fcn_rec1[5..], scratch[..], out_p,
        );
        sub.assert_eq(st_single, tls::SliceUnsealStatus.Error, "unseal_single_slot_record rejects fatal close_notify");

        // Reset rx_seq=1 to coalesce a valid app record followed by fatal close_notify via direct unseal.
        var wire: u8[..256] = [];
        sub.assert_true(tls::cipher_slot_seal_app_data(h_tx.slot_idx, "SECRET-407", wire), "seal app data");
        let app_len = wire.len;
        sub.assert_true(
            seal_slot_control_record(h_tx.slot_idx, rfc::TLS_CONTENT_ALERT, fatal_cn[..], wire),
            "seal coalesced fatal close_notify",
        );

        var direct_plain: u8[..256] = [];
        direct_plain.append("PRE_");
        let saved_len = direct_plain.len;
        let c_dir, st_dir = tls::cipher_slot_unseal_records(h_rx.slot_idx, wire[..], direct_plain);
        sub.assert_eq(st_dir, tls::SliceUnsealStatus.Error, "coalesced fatal close_notify returns Error");
        sub.assert_eq(c_dir, app_len, "consumed stops at fatal alert after first record");
        sub.assert_true(rx_slot.peer_closed, "fatal close_notify closes slot");
        sub.assert_eq(direct_plain.len, saved_len, "out_plain rolled back to saved_len");
        sub.assert_bytes_eq(direct_plain[..], "PRE_", "pre-existing prefix preserved");
        sub.assert_eq(rx_slot.rx_seq, 2, "record 1 and fatal alert decrypted before rollback");
    };
}

fn test_alert_403_short_out_plain_capacity(t: lit::T&) {
    t.run("short remaining out_plain preserves prior record and avoids peer_closed") { sub =>
        let h_tx, h_rx = setup_slot_handle_pair(0x61);
        defer tls::free_cipher_slot_handle(h_tx);
        defer tls::free_cipher_slot_handle(h_rx);
        let rx_idx = h_rx.slot_idx as i64;
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

        var wire: u8[..256] = [];
        sub.assert_true(
            tls::cipher_slot_seal_app_data(h_tx.slot_idx, "AAAAAAAAAAAAAAAAAAAA", wire),
            "seal record 1",
        );
        let r1_len = wire.len;
        sub.assert_true(
            tls::cipher_slot_seal_app_data(h_tx.slot_idx, "BBBBBBBBBBBBBBBBBBBB", wire),
            "seal record 2",
        );

        // Each 20-byte app record has 37-byte ciphertext body; cap=48 fits record 1, not record 2.
        var small_out: u8[..48] = [];
        let c1, st1 = tls::cipher_slot_unseal_records(h_rx.slot_idx, wire[..], small_out);
        sub.assert_eq(st1, tls::SliceUnsealStatus.Ok, "partial coalesced batch returns Ok");
        sub.assert_eq(c1, r1_len, "consumed only record 1");
        sub.assert_bytes_eq(small_out[..], "AAAAAAAAAAAAAAAAAAAA", "record 1 plaintext intact");
        sub.assert_false(rx_slot.peer_closed, "short out_plain does not set peer_closed");
        sub.assert_eq(rx_slot.rx_seq, 1, "rx_seq advanced only for record 1");

        small_out.clear();
        let c2, st2 = tls::cipher_slot_unseal_records(h_rx.slot_idx, wire[r1_len..], small_out);
        sub.assert_eq(st2, tls::SliceUnsealStatus.Ok, "remaining record unseals after drain");
        sub.assert_eq(c2, wire.len - r1_len, "consumed record 2");
        sub.assert_bytes_eq(small_out[..], "BBBBBBBBBBBBBBBBBBBB", "record 2 plaintext intact");
        sub.assert_eq(rx_slot.rx_seq, 2, "rx_seq advanced for record 2");
    };

    t.run("consumed == 0 returns NeedMore when rec_body <= cap, Error when rec_body > cap") { sub =>
        let h_tx, h_rx = setup_slot_handle_pair(0x62);
        defer tls::free_cipher_slot_handle(h_tx);
        defer tls::free_cipher_slot_handle(h_rx);
        let rx_idx = h_rx.slot_idx as i64;
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

        var rec3: u8[..128] = [];
        sub.assert_true(
            tls::cipher_slot_seal_app_data(h_tx.slot_idx, "CCCCCCCCCCCCCCCCCCCC", rec3),
            "seal record 3",
        );

        // cap=64, len=40 => avail=24 < 37, while rec_body_len (37) <= cap (64) => NeedMore.
        var mid_out: u8[..64] = [];
        for _ in 40 { mid_out.push(0x50); }
        let c_need, st_need = tls::cipher_slot_unseal_records(h_rx.slot_idx, rec3[..], mid_out);
        sub.assert_eq(c_need, 0, "NeedMore consumes 0 bytes");
        sub.assert_eq(st_need, tls::SliceUnsealStatus.NeedMore, "returns NeedMore when buffer merely full");
        sub.assert_eq(mid_out.len, 40, "pre-existing bytes preserved");
        sub.assert_false(rx_slot.peer_closed, "NeedMore keeps connection open");
        sub.assert_eq(rx_slot.rx_seq, 0, "rx_seq untouched on NeedMore");

        mid_out.clear();
        let c_ok, st_ok = tls::cipher_slot_unseal_records(h_rx.slot_idx, rec3[..], mid_out);
        sub.assert_eq(st_ok, tls::SliceUnsealStatus.Ok, "unseals cleanly once buffer drained");
        sub.assert_eq(c_ok, rec3.len, "consumed full record");
        sub.assert_bytes_eq(mid_out[..], "CCCCCCCCCCCCCCCCCCCC", "plaintext matches");

        // cap=16 < 37 => record can never fit => Error + peer_closed.
        var tiny_out: u8[..16] = [];
        let c_err, st_err = tls::cipher_slot_unseal_records(h_rx.slot_idx, rec3[..], tiny_out);
        sub.assert_eq(c_err, 0, "oversized-for-cap record consumes 0");
        sub.assert_eq(st_err, tls::SliceUnsealStatus.Error, "returns Error when rec_body > out_plain.cap");
        sub.assert_true(rx_slot.peer_closed, "sets peer_closed when record exceeds buffer cap");
    };
}

fn check_solo_malformed_header(
    sub:     lit::T&,
    bad_rec: const u8[:],
    label:   const u8[:],
) {
    let h_tx, h_rx = setup_slot_handle_pair(0x71);
    defer tls::free_cipher_slot_handle(h_tx);
    defer tls::free_cipher_slot_handle(h_rx);
    let rx_idx = h_rx.slot_idx as i64;
    let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

    var out_plain: u8[..128] = [];
    let c, st = tls::cipher_slot_unseal_records(h_rx.slot_idx, bad_rec, out_plain);
    sub.assert_eq(c, 0, label);
    sub.assert_eq(st, tls::SliceUnsealStatus.Error, label);
    sub.assert_true(rx_slot.peer_closed, label);
    sub.assert_eq(out_plain.len, 0, label);
}

fn check_coalesced_malformed_header(
    sub:     lit::T&,
    bad_hdr: const u8[:],
    label:   const u8[:],
) {
    let h_tx, h_rx = setup_slot_handle_pair(0x72);
    defer tls::free_cipher_slot_handle(h_tx);
    defer tls::free_cipher_slot_handle(h_rx);
    let rx_idx = h_rx.slot_idx as i64;
    let rx_slot .= tls::g_tls_cipher_slots[rx_idx].value;

    var wire: u8[..256] = [];
    sub.assert_true(tls::cipher_slot_seal_app_data(h_tx.slot_idx, "SENSITIVE-398", wire), label);
    let r1_len = wire.len;
    wire.append(bad_hdr);

    var out_plain: u8[..256] = [];
    out_plain.append("PRE__");
    let saved_len = out_plain.len;
    let c, st = tls::cipher_slot_unseal_records(h_rx.slot_idx, wire[..], out_plain);
    sub.assert_eq(c, r1_len, label);
    sub.assert_eq(st, tls::SliceUnsealStatus.Error, label);
    sub.assert_true(rx_slot.peer_closed, label);
    sub.assert_eq(out_plain.len, saved_len, label);
    sub.assert_bytes_eq(out_plain[..], "PRE__", label);
    sub.assert_eq(rx_slot.rx_seq, 1, label);
}

fn test_alert_398_malformed_record_header_error(t: lit::T&) {
    t.run("bad version, non-0x17 content type, and len > 16640 error (consumed == 0)") { sub =>
        // Legacy version 0x0304 and 0x0300 rejected.
        check_solo_malformed_header(sub, "\x17\x03\x04\x00\x20AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "bad version 0x0304");
        check_solo_malformed_header(sub, "\x17\x03\x00\x00\x20AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "bad version 0x0300");
        // Non-0x17 outer content types (0x16 Handshake, 0x15 Alert) rejected even at 5-byte header boundary.
        check_solo_malformed_header(sub, "\x16\x03\x03\x00\x20", "non-0x17 content type 0x16");
        check_solo_malformed_header(sub, "\x15\x03\x03\x00\x20AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "non-0x17 content type 0x15");
        // Ciphertext record length 16641 (0x4101) > 16640 rejected.
        check_solo_malformed_header(sub, "\x17\x03\x03\x41\x01AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "len 16641 > 16640");

        // Valid truncated headers still return NeedMore.
        let h_tx, h_rx = setup_slot_handle_pair(0x73);
        defer tls::free_cipher_slot_handle(h_tx);
        defer tls::free_cipher_slot_handle(h_rx);
        var out_p: u8[..64] = [];
        let c_t1, st_t1 = tls::cipher_slot_unseal_records(h_rx.slot_idx, "\x17\x03\x03\x00", out_p);
        sub.assert_eq(c_t1, 0, "4-byte partial header consumes 0");
        sub.assert_eq(st_t1, tls::SliceUnsealStatus.NeedMore, "4-byte valid header returns NeedMore");
        let c_t2, st_t2 = tls::cipher_slot_unseal_records(h_rx.slot_idx, "\x17\x03\x03\x00\x20", out_p);
        sub.assert_eq(c_t2, 0, "truncated valid body consumes 0");
        sub.assert_eq(st_t2, tls::SliceUnsealStatus.NeedMore, "truncated valid body returns NeedMore");
    };

    t.run("malformed record header after coalesced record errors and scrubs (consumed > 0)") { sub =>
        check_coalesced_malformed_header(sub, "\x17\x03\x04\x00\x20", "coalesced bad legacy version");
        check_coalesced_malformed_header(sub, "\x16\x03\x03\x00\x20", "coalesced non-0x17 content type");
        check_coalesced_malformed_header(sub, "\x17\x03\x03\x41\x01", "coalesced len > 16640");
    };
}

// =============================================================================
// Merged from security_tls_pki_ticket_scan_test.goose
// =============================================================================

fn test_alert_394_scoped_lookup_isolation(t: lit::T&) {
    t.run("Alert #394: lookup_session_ticket isolates port, tenant, ALPN, and policy") { sub =>
        tls::clear_session_tickets();
        defer tls::clear_session_tickets();

        var strict_cfg = tls::ClientHandshakeConfig { .. };
        var insecure_cfg = tls::ClientHandshakeConfig { insecure_skip_verify: true, .. };
        let strict_pol = tls_internal::compute_client_policy_hash(strict_cfg);
        let insecure_pol = tls_internal::compute_client_policy_hash(insecure_cfg);
        sub.assert_true(strict_pol != insecure_pol, "strict vs insecure policy hashes differ");

        var psk_insec:  u8[32] = [0x21; 32];
        var psk_strict: u8[32] = [0x43; 32];
        defer core::secure_zeroize_32(psk_insec);
        defer core::secure_zeroize_32(psk_strict);

        let alpn_h2 = tls_internal::compute_alpn_scope_hash("h2");
        let alpn_h1 = tls_internal::compute_alpn_scope_hash("http/1.1");

        tls::store_session_ticket(
            "api.example", "TKT-INSECURE", psk_insec[..], 0x11112222, 3600,
            rfc::TLS_CIPHER_AES_128_GCM_SHA256, 10000, 443, 0xAA01, alpn_h2, insecure_pol,
        );
        tls::store_session_ticket(
            "api.example", "TKT-STRICT", psk_strict[..], 0x33334444, 3600,
            rfc::TLS_CIPHER_AES_128_GCM_SHA256, 10000, 443, 0xAA01, alpn_h2, strict_pol,
        );

        var out_tkt: u8[..256] = [];
        var out_psk: u8[32]    = [0; 32];
        var out_age: u32       = 0;
        defer core::secure_zeroize_32(out_psk);

        sub.assert_false(
            tls::lookup_session_ticket("api.example", out_tkt, out_psk, out_age, 20000),
            "default unscoped lookup rejects scoped tickets",
        );
        sub.assert_false(
            tls::lookup_session_ticket(
                "api.example", out_tkt, out_psk, out_age, 20000, 8443, 0xAA01, alpn_h2, strict_pol,
            ),
            "port mismatch rejects ticket",
        );
        sub.assert_false(
            tls::lookup_session_ticket(
                "api.example", out_tkt, out_psk, out_age, 20000, 443, 0xAA02, alpn_h2, strict_pol,
            ),
            "tenant mismatch rejects ticket",
        );
        sub.assert_false(
            tls::lookup_session_ticket(
                "api.example", out_tkt, out_psk, out_age, 20000, 443, 0xAA01, alpn_h1, strict_pol,
            ),
            "ALPN mismatch rejects ticket",
        );
        sub.assert_false(
            tls::lookup_session_ticket(
                "other.example", out_tkt, out_psk, out_age, 20000, 443, 0xAA01, alpn_h2, strict_pol,
            ),
            "hostname mismatch rejects ticket",
        );

        sub.assert_true(
            tls::lookup_session_ticket(
                "api.example", out_tkt, out_psk, out_age, 20000, 443, 0xAA01, alpn_h2, strict_pol,
            ),
            "exact strict scope matches strict ticket",
        );
        sub.assert_bytes_eq(out_tkt[..], "TKT-STRICT", "strict lookup gets strict ticket");
        sub.assert_true(core::ct_eq_bytes(out_psk[..], psk_strict[..]), "strict PSK matches");
        sub.assert_eq(out_age, 0x33334444 as u32, "strict age_add matches");

        sub.assert_true(
            tls::lookup_session_ticket(
                "api.example", out_tkt, out_psk, out_age, 20000, 443, 0xAA01, alpn_h2, insecure_pol,
            ),
            "insecure scope matches insecure ticket",
        );
        sub.assert_bytes_eq(out_tkt[..], "TKT-INSECURE", "insecure lookup gets insecure ticket");
        sub.assert_true(core::ct_eq_bytes(out_psk[..], psk_insec[..]), "insecure PSK matches");
    };
}

fn test_alert_394_sha384_psk_rejection(t: lit::T&) {
    t.run("Alert #394: lookup_session_ticket rejects 48-byte SHA-384 PSK without truncation") { sub =>
        tls::clear_session_tickets();
        defer tls::clear_session_tickets();

        var strict_cfg = tls::ClientHandshakeConfig { .. };
        let strict_pol = tls_internal::compute_client_policy_hash(strict_cfg);
        let alpn_h2 = tls_internal::compute_alpn_scope_hash("h2");

        var psk48: u8[48] = [0x6B; 48];
        defer core::secure_zeroize_slice(psk48[..]);
        tls::store_session_ticket(
            "sha384.example", "TKT-SHA384", psk48[..], 0x55667788, 3600,
            rfc::TLS_CIPHER_AES_256_GCM_SHA384, 10000, 443, 0xCC01, alpn_h2, strict_pol,
        );

        var out_tkt: u8[..256] = [];
        sub.assert_true(out_tkt.try_set("DIRTY"), "pre-seed dirty ticket buffer");
        var out_psk32: u8[32] = [0x99; 32];
        var out_age:   u32    = 0xDEAD;
        defer core::secure_zeroize_32(out_psk32);

        sub.assert_false(
            tls::lookup_session_ticket(
                "sha384.example", out_tkt, out_psk32, out_age, 20000, 443, 0xCC01, alpn_h2, strict_pol,
            ),
            "32-byte lookup must reject 48-byte SHA-384 PSK",
        );
        sub.assert_eq(out_tkt.len, 0, "failed lookup clears out_ticket");
        sub.assert_true(all_zero_bytes(out_psk32[..]), "failed lookup zeroizes out_psk");
        sub.assert_eq(out_age, 0 as u32, "failed lookup resets out_age_add");

        var out_psk_full: u8[..48] = [];
        var out_cs:       u16      = 0;
        defer core::secure_zeroize_slice(out_psk_full[..]);
        sub.assert_true(
            tls::lookup_session_ticket_full(
                "sha384.example", out_tkt, out_psk_full, out_age, out_cs,
                20000, 443, 0xCC01, alpn_h2, strict_pol,
            ),
            "lookup_session_ticket_full returns full 48-byte SHA-384 PSK",
        );
        sub.assert_bytes_eq(out_tkt[..], "TKT-SHA384", "full lookup ticket matches");
        sub.assert_eq(out_psk_full.len, 48, "full lookup preserves 48-byte PSK");
        sub.assert_true(core::ct_eq_bytes(out_psk_full[..], psk48[..]), "48-byte PSK matches");
        sub.assert_eq(out_cs, rfc::TLS_CIPHER_AES_256_GCM_SHA384, "cipher suite matches");
    };
}

fn verify_stek_ring_cleared(sub: lit::T&) {
    sub.assert_false(tls_internal::g_pure_server_stek_ready, "STEK ring marked not ready");
    sub.assert_true(tls_internal::g_pure_server_stek_cleared, "STEK ring marked cleared");
    sub.assert_eq(tls_internal::g_pure_server_stek_ring.current_idx, 0 as u8, "current_idx reset");
    for i in 2 {
        let slot .= tls_internal::g_pure_server_stek_ring.keys[i];
        sub.assert_false(slot.active, "cleared STEK slot inactive");
        sub.assert_true(all_zero_bytes(slot.aead_key[..]), "cleared STEK aead_key zeroized");
        sub.assert_true(all_zero_bytes(slot.key_name[..]), "cleared STEK key_name zeroized");
    }
}

fn test_alert_404_stek_rotation_and_lifetime(t: lit::T&) {
    t.run("Alert #404: STEK rotation, lifetime enforcement, and clear wipe") { sub =>
        tls::clear_session_tickets();
        defer tls::clear_session_tickets();
        verify_stek_ring_cleared(sub);

        var psk32:   u8[32]   = [0x5A; 32];
        var out_psk: u8[..48] = [];
        defer core::secure_zeroize_32(psk32);
        defer core::secure_zeroize_slice(out_psk[..]);

        var tkt1:  u8[..256] = [];
        var life1: u32       = 0;
        sub.assert_true(
            tls_internal::seal_pure_server_stateless_ticket(
                psk32[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, "stek.example", false, 0x1234, 0, tkt1, life1,
            ),
            "initial seal populates STEK slot 0",
        );
        sub.assert_eq(tkt1.len, tls_internal::PURE_STEK_WIRE_LEN, "sealed ticket wire length");
        sub.assert_true(life1 > 0 && life1 <= tls_internal::PURE_STEK_LIFETIME_SEC, "valid STEK lifetime");
        sub.assert_eq(tls_internal::g_pure_server_stek_ring.current_idx, 0 as u8, "initial current_idx is 0");

        let created0 = tls_internal::g_pure_server_stek_ring.keys[0].created_sec;
        sub.assert_true(
            tls_internal::is_pure_stek_fresh_for_sealing(tls_internal::g_pure_server_stek_ring.keys[0], created0),
            "fresh STEK passes at created_sec",
        );
        sub.assert_false(
            tls_internal::is_pure_stek_fresh_for_sealing(
                tls_internal::g_pure_server_stek_ring.keys[0],
                created0 + (tls_internal::PURE_STEK_LIFETIME_SEC as i64),
            ),
            "STEK expires for sealing at created_sec + 7200s",
        );
        sub.assert_false(
            tls_internal::is_pure_stek_fresh_for_sealing(
                tls_internal::g_pure_server_stek_ring.keys[0], created0 - 1,
            ),
            "STEK rejects clock skew before created_sec",
        );

        var out_cs:     u16 = 0;
        var out_age:    u32 = 0;
        var out_issued: i64 = 0;
        var out_early:  u32 = 0;
        let now_ms = max(1, core::unix_milli(core::now()));
        sub.assert_true(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt1[..], false, now_ms, "stek.example", 0x1234, out_psk, out_cs, out_age, out_issued, out_early,
            ),
            "open succeeds within STEK lifetime",
        );
        sub.assert_true(core::ct_eq_bytes(out_psk[..], psk32[..]), "opened PSK matches");

        // Enforce stek.created_sec / stek.lifetime_sec even when ticket embedded lifetime (7200s) is longer.
        tls_internal::g_pure_server_stek_ring.keys[0].lifetime_sec = 60;
        sub.assert_false(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt1[..], false, (created0 + 61) * 1000, "stek.example", 0x1234, out_psk, out_cs, out_age,
                out_issued, out_early,
            ),
            "open rejects ticket when STEK lifetime_sec elapsed",
        );
        sub.assert_false(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt1[..], false, max(0, created0 - 1) * 1000, "stek.example", 0x1234, out_psk, out_cs, out_age,
                out_issued, out_early,
            ),
            "open rejects timestamp prior to stek.created_sec",
        );
        tls_internal::g_pure_server_stek_ring.keys[0].lifetime_sec = tls_internal::PURE_STEK_LIFETIME_SEC;

        // Rotate keys[0] -> keys[1] after PURE_STEK_LIFETIME_SEC.
        tls_internal::g_pure_server_stek_ring.keys[0].created_sec =
            max(0, core::now().wall_sec - (tls_internal::PURE_STEK_LIFETIME_SEC as i64) - 1);
        var tkt2:  u8[..256] = [];
        var life2: u32       = 0;
        sub.assert_true(
            tls_internal::seal_pure_server_stateless_ticket(
                psk32[..], rfc::TLS_CIPHER_AES_128_GCM_SHA256, "stek.example", false, 0x1234, 0, tkt2, life2,
            ),
            "seal after 7200s rotates STEK keys[0] -> keys[1]",
        );
        sub.assert_eq(tls_internal::g_pure_server_stek_ring.current_idx, 1 as u8, "current_idx rotated to 1");
        sub.assert_true(tls_internal::g_pure_server_stek_ring.keys[1].active, "keys[1] active");
        sub.assert_false(tls_internal::g_pure_server_stek_ring.keys[0].active, "expired keys[0] deactivated");
        sub.assert_true(
            all_zero_bytes(tls_internal::g_pure_server_stek_ring.keys[0].aead_key[..]),
            "expired keys[0] key material wiped",
        );
        sub.assert_false(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt1[..], false, now_ms, "stek.example", 0x1234, out_psk, out_cs, out_age, out_issued, out_early,
            ),
            "old ticket sealed under wiped keys[0] rejected",
        );
        let now_ms2 = max(1, core::unix_milli(core::now()));
        sub.assert_true(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt2[..], false, now_ms2, "stek.example", 0x1234, out_psk, out_cs, out_age, out_issued, out_early,
            ),
            "new ticket sealed under keys[1] opens cleanly",
        );

        // Clear wipes STEK ring and blocks subsequent opens of old stateless tickets.
        tls::clear_session_tickets();
        verify_stek_ring_cleared(sub);
        sub.assert_false(
            tls_internal::open_pure_server_stateless_ticket_full(
                tkt2[..], false, now_ms2, "stek.example", 0x1234, out_psk, out_cs, out_age, out_issued, out_early,
            ),
            "clear_session_tickets invalidates previously sealed stateless ticket",
        );
    };
}

fn test_alert_405_policy_hash_coverage(t: lit::T&) {
    t.run("Alert #405: compute_client_policy_hash distinguishes all auth/pin/ECH fields") { sub =>
        tls::clear_session_tickets();
        defer tls::clear_session_tickets();

        let base_cfg = tls::ClientHandshakeConfig { .. };
        let h_base = tls_internal::compute_client_policy_hash(base_cfg);
        sub.assert_eq(h_base, tls_internal::compute_client_policy_hash(base_cfg), "policy hash deterministic");

        // 1. verify_mode variants must never collide.
        let cfg_insec = tls::ClientHandshakeConfig {
            verify_mode: tls::QuicClientVerifyMode.InsecureSkipVerify,
            ..
        };
        let cfg_rpk_match = tls::ClientHandshakeConfig {
            verify_mode: tls::QuicClientVerifyMode.VerifyRawPublicKeyMatch,
            ..
        };
        let cfg_rpk_any = tls::ClientHandshakeConfig {
            verify_mode: tls::QuicClientVerifyMode.VerifyRawPublicKeyAny,
            ..
        };
        let h_insec = tls_internal::compute_client_policy_hash(cfg_insec);
        let h_rpk_match = tls_internal::compute_client_policy_hash(cfg_rpk_match);
        let h_rpk_any = tls_internal::compute_client_policy_hash(cfg_rpk_any);
        sub.assert_true(h_base != h_insec && h_base != h_rpk_match && h_base != h_rpk_any, "verify_mode differs");
        sub.assert_true(h_insec != h_rpk_match && h_insec != h_rpk_any && h_rpk_match != h_rpk_any, "all verify_mode distinct");

        // 2. expected_peer_spki pins must never collide.
        var cfg_spki_a = tls::ClientHandshakeConfig { .. };
        var cfg_spki_b = tls::ClientHandshakeConfig { .. };
        let spki_a: u8[32] = [0x11; 32];
        let spki_b: u8[32] = [0x22; 32];
        sub.assert_true(cfg_spki_a.expected_peer_spki.try_append(spki_a[..]), "set spki_a");
        sub.assert_true(cfg_spki_b.expected_peer_spki.try_append(spki_b[..]), "set spki_b");
        let h_spki_a = tls_internal::compute_client_policy_hash(cfg_spki_a);
        let h_spki_b = tls_internal::compute_client_policy_hash(cfg_spki_b);
        sub.assert_true(h_spki_a != h_base && h_spki_b != h_base && h_spki_a != h_spki_b, "expected_peer_spki differs");

        // 3. server_cert_type & client_cert_type & sni_mode must differ.
        let cfg_srv_rpk = tls::ClientHandshakeConfig {
            server_cert_type: tls::CertificateType.RawPublicKey,
            ..
        };
        let cfg_cli_rpk = tls::ClientHandshakeConfig {
            client_cert_type: tls::CertificateType.RawPublicKey,
            ..
        };
        let cfg_sni_omit = tls::ClientHandshakeConfig {
            sni_mode: tls::TlsSniMode.Omit,
            ..
        };
        let h_srv_rpk = tls_internal::compute_client_policy_hash(cfg_srv_rpk);
        let h_cli_rpk = tls_internal::compute_client_policy_hash(cfg_cli_rpk);
        let h_sni_omit = tls_internal::compute_client_policy_hash(cfg_sni_omit);
        sub.assert_true(h_srv_rpk != h_base && h_cli_rpk != h_base && h_srv_rpk != h_cli_rpk, "cert types differ");
        sub.assert_true(h_sni_omit != h_base, "sni_mode differs");

        // 4. client_chain_der & ech_config_list must differ.
        var cfg_chain1 = tls::ClientHandshakeConfig { .. };
        var cert1: u8[..4096] = [];
        let cert1_bytes: u8[4] = [0x30, 0x82, 0x01, 0x01];
        sub.assert_true(cert1.try_append(cert1_bytes[..]), "append cert1");
        sub.assert_true(cfg_chain1.client_chain_der.try_push(cert1), "push chain cert1");
        let h_chain1 = tls_internal::compute_client_policy_hash(cfg_chain1);
        sub.assert_true(h_chain1 != h_base, "client_chain_der differs");

        var cfg_ech1 = tls::ClientHandshakeConfig { .. };
        var cfg_ech2 = tls::ClientHandshakeConfig { .. };
        let ech1_bytes: u8[4] = [0xFE, 0x0D, 0x00, 0x10];
        let ech2_bytes: u8[4] = [0xFE, 0x0D, 0x00, 0x20];
        sub.assert_true(cfg_ech1.ech_config_list.try_append(ech1_bytes[..]), "append ech1");
        sub.assert_true(cfg_ech2.ech_config_list.try_append(ech2_bytes[..]), "append ech2");
        let h_ech1 = tls_internal::compute_client_policy_hash(cfg_ech1);
        let h_ech2 = tls_internal::compute_client_policy_hash(cfg_ech2);
        sub.assert_true(h_ech1 != h_base && h_ech2 != h_base && h_ech1 != h_ech2, "ech_config_list differs");

        // 5. End-to-end negative resumption check across SPKI pin mismatch.
        var psk_pin: u8[32] = [0x7E; 32];
        defer core::secure_zeroize_32(psk_pin);
        tls::store_session_ticket(
            "pinned.example", "TKT-PIN-A", psk_pin[..], 0x99887766, 3600,
            rfc::TLS_CIPHER_AES_128_GCM_SHA256, 10000, 443, 0, 0, h_spki_a,
        );
        var out_tkt: u8[..256] = [];
        var out_psk: u8[32]    = [0; 32];
        var out_age: u32       = 0;
        defer core::secure_zeroize_32(out_psk);
        sub.assert_false(
            tls::lookup_session_ticket("pinned.example", out_tkt, out_psk, out_age, 20000, 443, 0, 0, h_spki_b),
            "SPKI pin B must not resume ticket cached for SPKI pin A",
        );
        sub.assert_true(
            tls::lookup_session_ticket("pinned.example", out_tkt, out_psk, out_age, 20000, 443, 0, 0, h_spki_a),
            "SPKI pin A resumes its own ticket",
        );
    };
}

fn main() {
    var runner = lit::new_runner("TLS PKI Security Alerts Suite", lit::Verbosity.Verbose);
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
    lit::run_case(runner, "1. Alert #418: Serial 0x00 intermediate/CRL/OCSP vs leaf", test_alert_418_serial_zero_handling);
    lit::run_case(runner, "2. Alert #410: CRL delta/IDP and duplicate extensions", test_alert_410_crl_extensions_and_duplicates);
    lit::run_case(runner, "3. Alert #409: CRL empty subject and non-CA issuer", test_alert_409_crl_issuer_subject_and_ca);
    lit::run_case(runner, "4. Alert #400: ParsedCert.spki_raw full TLV and SPKI hashes", test_alert_400_spki_raw_full_tlv);
    lit::run_case(runner, "Alert #391: CipherSlotHandle generation & lock safety", test_alert_391_handle_generation_and_locks);
    lit::run_case(runner, "Alert #407: fatal close_notify [0x02, 0x00] error handling", test_alert_407_fatal_close_notify);
    lit::run_case(runner, "Alert #403: short out_plain capacity NeedMore vs Error", test_alert_403_short_out_plain_capacity);
    lit::run_case(runner, "Alert #398: peek_ciphertext_record_len Error propagation", test_alert_398_malformed_record_header_error);
    lit::run_case(runner, "Alert #394: scoped lookup isolation", test_alert_394_scoped_lookup_isolation);
    lit::run_case(runner, "Alert #394: 48-byte SHA-384 PSK rejection", test_alert_394_sha384_psk_rejection);
    lit::run_case(runner, "Alert #404: STEK rotation, lifetime & wipe", test_alert_404_stek_rotation_and_lifetime);
    lit::run_case(runner, "Alert #405: client policy hash coverage", test_alert_405_policy_hash_coverage);
    let ok = lit::finish(runner);
    assert(ok);
}

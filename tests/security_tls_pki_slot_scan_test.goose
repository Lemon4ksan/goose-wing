// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for tls_pki cipher-slot & record-unseal alerts (#391, #398, #403, #407).
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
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
    let slot .= tls::g_tls_cipher_slots[idx];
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
    tls::g_tls_cipher_slots[tx_idx].exporter_secret[0] = 0x99;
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
        sub.assert_eq(tls::g_tls_cipher_slots[h2_idx].rx_seq, 0, "h2 rx_seq untouched");
        sub.assert_false(tls::g_tls_cipher_slots[h2_idx].peer_closed, "h2 not closed by stale handle");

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
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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
        let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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
    let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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
    let rx_slot .= tls::g_tls_cipher_slots[rx_idx];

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

fn main() {
    var runner = lit::new_runner("TLS PKI CipherSlot & Record Unseal Security Alerts Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "Alert #391: CipherSlotHandle generation & lock safety", test_alert_391_handle_generation_and_locks);
    lit::run_case(runner, "Alert #407: fatal close_notify [0x02, 0x00] error handling", test_alert_407_fatal_close_notify);
    lit::run_case(runner, "Alert #403: short out_plain capacity NeedMore vs Error", test_alert_403_short_out_plain_capacity);
    lit::run_case(runner, "Alert #398: peek_ciphertext_record_len Error propagation", test_alert_398_malformed_record_header_error);

    let ok = lit::finish(runner);
    assert(ok);
}

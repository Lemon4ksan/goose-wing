// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for tls_pki ticket, STEK, and policy alerts (#394, #404, #405).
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
    var runner = lit::new_runner("TLS PKI Ticket, STEK & Policy Alerts Suite", lit::Verbosity.Verbose);

    lit::run_case(runner, "Alert #394: scoped lookup isolation", test_alert_394_scoped_lookup_isolation);
    lit::run_case(runner, "Alert #394: 48-byte SHA-384 PSK rejection", test_alert_394_sha384_psk_rejection);
    lit::run_case(runner, "Alert #404: STEK rotation, lifetime & wipe", test_alert_404_stek_rotation_and_lifetime);
    lit::run_case(runner, "Alert #405: client policy hash coverage", test_alert_405_policy_hash_coverage);

    let ok = lit::finish(runner);
    assert(ok);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal PureGoose sans-IO client and server handshake state machine steps.
// ============================================================================
// PureGoose Handshake Engine (tls/backend_pure_hs_internal.goose, RFC 8446)
// ----------------------------------------------------------------------------
//   TlsBackendConfig -> open_endpoint_with_role -> PureTlsSlot
//   PureTlsSlot -> pure_step_handshake_loop (client and server FSM)
//   0-RTT ticket_id -> pure_check_zero_rtt_replay (strike register)
//
// Usage:
//   let ep, st = open_endpoint_with_role(cfg, false);
//   let next_st = pure_step_handshake_loop(slot);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake_internal;
import .handshake_wire_internal;
import .handshake;
import .types;
import .x509;
import .ocsp;
import .crl;
import .pem;
import .pki_slot_internal;
import .cert_compression;
import .ech;
import .ech_internal;
import .ticket;
import .ticket_internal;
import .pq_ntt_internal;
import .pq_mlkem_internal;
import .session_internal;
import .session_slot_internal;
import .session_codec_internal;
import .session_wire_internal;
import .session;
import .handshake_io_client_internal;
import .handshake_io_server_internal;
import .backend_native_internal;
import .backend_pure_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn pure_init_client_early_tx_keys(slot: PureTlsSlot&, ch_msg: const u8[:]) -> bool {
    let suite = if rfc::is_supported_tls13_cipher_suite(slot.psk_suite) {
        slot.psk_suite
    } else {
        rfc::TLS_CIPHER_AES_128_GCM_SHA256
    };
    var ks_e, ok_k = ks_init(suite);
    defer ks_zeroize(ks_e);
    guard ok_k && ks_init_early_secret(ks_e, slot.psk_secret[..]) else { return false; }
    var ch_tr = tls::Transcript { .. };
    transcript_update_for_hash(ch_tr, ks_e.hash_id, ch_msg);
    var ch_hash: u8[..48] = [];
    transcript_current_hash(ch_tr, ks_e.hash_id, ch_hash);
    guard ks_derive_early_traffic(ks_e, ch_hash[..]) else { return false; }
    let klen_u16 = rfc::tls13_cipher_suite_key_len(suite);
    let klen = klen_u16 as i64;
    let hlen = ks_e.hash_len as i64;
    guard klen > 0 && klen <= 32 && hlen > 0 && hlen <= 48 else { return false; }
    guard ks_derive_key_iv(
        ks_e.hash_id, ks_e.client_early_traffic[..hlen], klen_u16, slot.early_tx_key[..klen], slot.early_tx_iv,
    ) else {
        return false;
    }
    slot.early_tx_seq = 0;
    slot.early_keys_active = true;
    return true;
}

fn pure_client_build_initial_ch(
    slot:   PureTlsSlot&,
    hs:     PureTlsHsScratch&,
    ext:    PureTlsHsExt&,
    out_ch: u8[..4096]&,
) -> bool {
    guard random_bytes_32_checked(slot.legacy_sid) else { return false; }
    ext.psk_ticket.clear();
    slot.psk_age_add = 0;
    slot.psk_suite = 0;
    slot.psk_max_early = 0;
    slot.psk_secret.clear();
    let use_ech = ext.client_cfg.ech_config_list.len > 0;
    slot.port = ext.client_cfg.port;
    slot.tenant_hash = ext.client_cfg.tenant_hash;
    slot.alpn_hash = compute_alpn_scope_hash(hs.alpn_csv[..]);
    slot.policy_hash = compute_client_policy_hash(ext.client_cfg);
    slot.has_psk_ticket = !use_ech &&
        ext.client_cfg.enable_session_tickets &&
        lookup_client_ticket_for_ch_with_early(
            ext.client_cfg.server_name[..], ext.psk_ticket, slot.psk_secret,
            slot.psk_age_add, slot.psk_suite, slot.psk_max_early,
            0, slot.port, slot.tenant_hash, slot.alpn_hash, slot.policy_hash,
        );
    slot.psk_hash_len = if slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(slot.psk_suite) == 48 {
        48
    } else {
        32
    };
    let pq_pub_slice = if slot.offered_pq_ch { ext.pq_pub[..] } else { "" };
    if use_ech {
        // RFC 8446 Section 4.2.6 / RFC 9849: build_ech_sealed_client_hello omits post_handshake_auth.
        slot.pha_offered = false;
        return build_ech_sealed_client_hello(
            ext.client_cfg, slot.client_random, slot.eph_pub, slot.offered_pq_ch,
            pq_pub_slice, "", "", false, ext.ech_state, out_ch, slot.legacy_sid[..],
        );
    }
    var grease_ech: u8[..640] = [];
    if ext.client_cfg.ech_grease {
        guard build_ech_grease_extension(grease_ech) else { return false; }
        slot.ech_grease_sent = true;
    }
    // RFC 9113 Section 9.2.3: Post-Handshake Authentication - Suppress post_handshake_auth when "h2" is offered.
    slot.pha_offered = ext.client_cfg.client_cert_der.len > 0 && !alpn_csv_contains_proto(hs.alpn_csv[..], "h2");
    let request_sct = ext.client_cfg.ct_policy != tls::CtPolicy.Disabled;
    let offer_early_data = slot.has_psk_ticket && ext.client_cfg.enable_early_data && slot.psk_max_early > 0;
    var ch_payload: u8[..4096] = [];
    build_client_hello_payload(
        slot.client_random,
        slot.eph_pub,
        ext.client_cfg.server_name[..],
        hs.alpn_csv[..],
        ch_payload,
        ClientHelloBuildOpts {
            psk_ticket:       ext.psk_ticket[..],
            psk_age_add:      slot.psk_age_add,
            enable_pq:        slot.offered_pq_ch,
            pq_pub:           pq_pub_slice,
            ech_ext_raw:      grease_ech[..],
            offer_pha:        slot.pha_offered,
            psk_binder_len:   slot.psk_hash_len,
            request_sct:      request_sct,
            share_sel:        ChShareSelection.Standard,
            legacy_sid:       slot.legacy_sid[..],
            offer_early_data: offer_early_data,
            allowed_groups:   slot.allowed_groups,
            ..
        },
    );
    guard frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch_payload[..], out_ch) else {
        return false;
    }
    if slot.has_psk_ticket {
        patch_client_hello_psk_binder(out_ch, slot.psk_secret[..], slot.psk_suite);
        if offer_early_data {
            guard pure_init_client_early_tx_keys(slot, out_ch[..]) else { return false; }
            slot.early_data = tls::EarlyDataController {
                state:               tls::EarlyDataState.Offered,
                max_early_data_size: slot.psk_max_early,
                psk_cipher_suite:    slot.psk_suite,
                ..
            };
        }
    }
    return true;
}

fn pure_client_step_init(slot: PureTlsSlot&, hs: PureTlsHsScratch&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    guard generate_client_handshake_keys(
        ext.client_cfg.enable_pq_hybrid, slot.client_random,
        slot.eph_priv, slot.eph_pub, ext.pq_priv, ext.pq_pub,
    ) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    let allow_pq = ext.client_cfg.enable_pq_hybrid &&
        (slot.allowed_groups.len == 0 || slot.allowed_groups[..].contains(rfc::GROUP_X25519_MLKEM768));
    let offer_x25519 = slot.allowed_groups.len == 0 || slot.allowed_groups[..].contains(rfc::GROUP_X25519);
    slot.offered_group = if offer_x25519 { rfc::GROUP_X25519 } else { 0 };
    slot.offered_pq_ch = allow_pq;

    var ch_msg: u8[..4096] = [];
    guard pure_client_build_initial_ch(slot, hs, ext, ch_msg) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    let ccs: u8[6] = [rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    guard pure_append_plaintext_hs(io.wire_out, ch_msg[..], 0x01) && io.wire_out.try_append(ccs[..]) else {
        return tls::TlsBackendStatus.Error;
    }
    transcript_update(slot.transcript, ch_msg[..]);
    slot.stage = PureHsStage.ClientWaitServerHello;
    return tls::TlsBackendStatus.WantRead;
}

fn pure_compute_client_pq_ecdhe(
    slot:       PureTlsSlot&,
    ext:        PureTlsHsExt&,
    sh:         const tls::ParsedServerHello&,
    out_secret: u8[..80]&,
) -> bool {
    var srv_share_raw: u8[..2048] = [];
    srv_share_raw.append_u16_be(sh.selected_group);
    srv_share_raw.append_u16_be(sh.server_share.len as u16);
    guard srv_share_raw.try_append(sh.server_share[..]) else { return false; }
    var srv_pq = PostQuantumServerShare { .. };
    guard parse_hybrid_server_key_share(srv_pq, srv_share_raw[..]) else { return false; }
    var classic_ss, ok_c = core::x25519_shared_secret(slot.eph_priv, srv_pq.x25519_public);
    defer core::secure_zeroize_32(classic_ss);
    var pq_ss: u8[32] = [0; 32];
    defer core::secure_zeroize_32(pq_ss);
    guard ok_c && mlkem768_decapsulate(srv_pq.mlkem768_ciphertext[..], ext.pq_priv[..], pq_ss[..]) else {
        return false;
    }
    var pq_comb: u8[64] = [0; 64];
    defer core::secure_zeroize_64(pq_comb);
    guard derive_x25519_mlkem768_shared_secret_checked(classic_ss[..], pq_ss[..], pq_comb[..]) else {
        return false;
    }
    return out_secret.try_set(pq_comb[..]);
}

fn pure_compute_client_ecdhe(
    slot:       PureTlsSlot&,
    ext:        PureTlsHsExt&,
    sh:         const tls::ParsedServerHello&,
    out_secret: u8[..80]&,
) -> bool {
    defer core::secure_zeroize_32(slot.eph_priv);
    defer core::secure_zeroize_48(slot.p384_priv);
    defer if slot.offered_pq_ch { core::secure_zeroize_slice(ext.pq_priv[..]); };
    out_secret.clear();
    if sh.selected_group == rfc::GROUP_X25519_MLKEM768 && slot.offered_pq_ch {
        return pure_compute_client_pq_ecdhe(slot, ext, sh, out_secret);
    }
    if sh.selected_group == rfc::GROUP_SECP256R1 &&
        slot.offered_group == rfc::GROUP_SECP256R1 &&
        sh.server_share.len == 65 {
        var ss256, ok_ss256 = core::p256_ecdh_shared_secret(slot.eph_priv, sh.server_share[..]);
        defer core::secure_zeroize_32(ss256);
        guard ok_ss256 else { return false; }
        return out_secret.try_set(ss256[..]);
    }
    if sh.selected_group == rfc::GROUP_SECP384R1 &&
        slot.offered_group == rfc::GROUP_SECP384R1 &&
        sh.server_share.len == 97 {
        var ss384, ok_ss384 = core::p384_ecdh_shared_secret(slot.p384_priv, sh.server_share[..]);
        defer core::secure_zeroize_48(ss384);
        guard ok_ss384 else { return false; }
        return out_secret.try_set(ss384[..]);
    }
    guard sh.selected_group == rfc::GROUP_X25519 &&
        slot.offered_group == rfc::GROUP_X25519 &&
        sh.server_share.len == 32 else {
        return false;
    }
    var srv_pub: u8[32] = [0; 32];
    core::ct_copy_bytes(srv_pub[..], sh.server_share[..]);
    var ss, ok_ss = core::x25519_shared_secret(slot.eph_priv, srv_pub);
    defer core::secure_zeroize_32(ss);
    guard ok_ss else { return false; }
    return out_secret.try_set(ss[..]);
}

fn pure_client_build_hrr_ch2(
    slot:        PureTlsSlot&,
    hs:          PureTlsHsScratch&,
    ext:         PureTlsHsExt&,
    sh:          const tls::ParsedServerHello&,
    hrr_raw_msg: const u8[:],
    nist_pub:    const u8[:],
    out_ch2:     u8[..4096]&,
) -> bool {
    // RFC 8446 Section 4.4.1: The Transcript Hash - Replace CH1 with synthetic message_hash before appending HRR.
    var ks_hrr, ok_kshr = ks_init(sh.cipher_suite);
    defer ks_zeroize(ks_hrr);
    guard ok_kshr && transcript_replace_with_message_hash(slot.transcript, ks_hrr.hash_id, ks_hrr.hash_len) else {
        return false;
    }
    transcript_update(slot.transcript, hrr_raw_msg);

    let pq_pub_slice = if slot.offered_pq_ch { ext.pq_pub[..] } else { "" };
    let share_sel = if sh.selected_group == 0 {
        ChShareSelection.Standard
    } else {
        ChShareSelection.PqOnly
    };
    if ext.ech_state.active {
        var exp_hrr: u8[8] = [0; 8];
        var ok_hc = true;
        if sh.has_ech_ext {
            exp_hrr, ok_hc = compute_ech_confirm_from_transcript(
                ext.ech_state.inner_random, ext.ech_state.inner_tr, hrr_raw_msg, true, ks_hrr.hash_id,
            );
        }
        guard ok_hc && ech_fsm_on_server_hello(
            ext.ech_state.fsm, tls::EchServerHelloType.HelloRetryRequest,
            sh.has_ech_ext, sh.ech_ext_data[..], exp_hrr, ext.ech_state.retry_configs,
        ) else { return false; }
        if ext.ech_state.fsm.mode == tls::EchHandshakeMode.Offered {
            guard transcript_replace_with_message_hash(ext.ech_state.inner_tr, ks_hrr.hash_id, ks_hrr.hash_len) else {
                return false;
            }
            transcript_update(ext.ech_state.inner_tr, hrr_raw_msg);
            return build_ech_sealed_client_hello(
                ext.client_cfg, slot.client_random, slot.eph_pub, slot.offered_pq_ch,
                pq_pub_slice, sh.hrr_cookie[..], nist_pub, true, ext.ech_state, out_ch2, slot.legacy_sid[..],
                share_sel,
            );
        }
        var bypass_ch2: u8[..4096] = [];
        build_client_hello_payload(
            slot.client_random,
            slot.eph_pub,
            ext.ech_state.cfg.public_name[..],
            "",
            bypass_ch2,
            ClientHelloBuildOpts {
                enable_pq:      slot.offered_pq_ch,
                pq_pub:         pq_pub_slice,
                hrr_cookie:     sh.hrr_cookie[..],
                p256_pub:       nist_pub,
                share_sel:      share_sel,
                legacy_sid:     slot.legacy_sid[..],
                allowed_groups: slot.allowed_groups,
                ..
            },
        );
        return frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, bypass_ch2[..], out_ch2);
    }

    // RFC 9113 Section 9.2.3: Post-Handshake Authentication - Suppress post_handshake_auth when "h2" is offered.
    let offer_pha = ext.client_cfg.client_cert_der.len > 0 && !alpn_csv_contains_proto(hs.alpn_csv[..], "h2");
    let request_sct = ext.client_cfg.ct_policy != tls::CtPolicy.Disabled;
    let psk_tkt = if slot.has_psk_ticket { ext.psk_ticket[..] } else { "" };
    let psk_age = if slot.has_psk_ticket { slot.psk_age_add } else { 0 };
    var ch2_payload: u8[..4096] = [];
    build_client_hello_payload(
        slot.client_random,
        slot.eph_pub,
        ext.client_cfg.server_name[..],
        hs.alpn_csv[..],
        ch2_payload,
        ClientHelloBuildOpts {
            psk_ticket:     psk_tkt,
            psk_age_add:    psk_age,
            enable_pq:      slot.offered_pq_ch,
            pq_pub:         pq_pub_slice,
            hrr_cookie:     sh.hrr_cookie[..],
            offer_pha:      offer_pha,
            psk_binder_len: slot.psk_hash_len,
            p256_pub:       nist_pub,
            request_sct:    request_sct,
            share_sel:      share_sel,
            legacy_sid:     slot.legacy_sid[..],
            allowed_groups: slot.allowed_groups,
            ..
        },
    );
    guard frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch2_payload[..], out_ch2) else {
        return false;
    }
    if slot.has_psk_ticket {
        patch_client_hello_psk_binder(out_ch2, slot.psk_secret[..], slot.psk_suite, true, slot.transcript);
    }
    return true;
}

fn pure_client_handle_hrr(
    slot:   PureTlsSlot&,
    hs:     PureTlsHsScratch&,
    ext:    PureTlsHsExt&,
    sh_msg: const u8[:],
    sh:     const tls::ParsedServerHello&,
) -> tls::TlsBackendStatus {
    guard !slot.hrr_sent else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    if sh.psk_resumed || (sh.has_ech_ext && !ext.ech_state.active && !slot.ech_grease_sent) {
        return pure_fail_with_alert(slot, tls::Alert.UnsupportedExtension, tls::TlsBackendStatus.HandshakeError);
    }
    guard validate_live_client_sh(sh, slot.legacy_sid) &&
        (sh.selected_group != 0 || sh.hrr_cookie.len > 0) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }
    if sh.selected_group != 0 {
        let all_groups: u16[4] = [
            rfc::GROUP_X25519_MLKEM768,
            rfc::GROUP_X25519,
            rfc::GROUP_SECP256R1,
            rfc::GROUP_SECP384R1,
        ];
        var init_shares: u16[..2] = [];
        if slot.offered_pq_ch { let _ = init_shares.try_push(rfc::GROUP_X25519_MLKEM768); }
        if slot.offered_group != 0 { let _ = init_shares.try_push(slot.offered_group); }
        let grp_start = if slot.offered_pq_ch { 0 } else { 1 };
        let offered_grps = if slot.allowed_groups.len > 0 {
            slot.allowed_groups[..]
        } else {
            all_groups[grp_start..]
        };
        guard validate_hrr_selected_group(sh.selected_group, offered_grps, init_shares[..]) else {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
    }

    if slot.early_keys_active || slot.early_data.state == tls::EarlyDataState.Offered {
        core::secure_zeroize_32(slot.early_tx_key);
        core::secure_zeroize_slice(slot.early_tx_iv[..]);
        slot.early_keys_active = false;
        slot.early_data.keys_discarded = true;
        slot.early_data.state = tls::EarlyDataState.Rejected;
    }
    if slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(sh.cipher_suite) != slot.psk_hash_len {
        slot.has_psk_ticket = false;
        core::secure_zeroize_slice(slot.psk_secret[..]);
        slot.psk_secret.clear();
        ext.psk_ticket.clear();
    }

    var nist_pub: u8[..97] = [];
    let enable_pq_ch2, ch2_group, ok_regen = regenerate_client_hrr_keyshare(
        sh.selected_group, ext.client_cfg.enable_pq_hybrid,
        slot.eph_priv, slot.eph_pub, ext.pq_priv, ext.pq_pub, slot.p384_priv, nist_pub,
    );
    guard ok_regen else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }
    slot.offered_pq_ch = enable_pq_ch2;
    slot.offered_group = ch2_group;

    var ch2_msg: u8[..4096] = [];
    guard pure_client_build_hrr_ch2(slot, hs, ext, sh, sh_msg, nist_pub[..], ch2_msg) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len &&
        pure_append_plaintext_hs(g_pure_tls_io_pool[io_i].wire_out, ch2_msg[..], 0x03) else {
        return tls::TlsBackendStatus.Error;
    }
    transcript_update(slot.transcript, ch2_msg[..]);
    slot.hrr_sent = true;
    slot.hrr_cipher = sh.cipher_suite;
    slot.hrr_group = sh.selected_group;
    return tls::TlsBackendStatus.WantRead;
}

// Defense(tls13-key-epoch-boundary): Rejects leftover plaintext/handshake bytes after CH, SH, or
// Finished so messages cannot cross key epochs (RFC 8446 Section 5.1).
fn pure_client_step_sh(slot: PureTlsSlot&, hs: PureTlsHsScratch&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var sh_msg: u8[..16384] = [];
    let st = pure_pop_plaintext_hs_msg_buf(slot, ext.hs_plain, sh_msg);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    // RFC 8446 Section 5.1: Record Layer - No plaintext bytes may cross the ServerHello key-change epoch.
    guard ext.hs_plain.len == 0 else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }

    var sh = tls::ParsedServerHello { .. };
    guard tls::parse_live_server_hello(sh_msg[..], sh) else {
        let alert = classify_sh_failure_alert(sh_msg[..]);
        return pure_fail_with_alert(slot, alert, tls::TlsBackendStatus.HandshakeError);
    }
    if sh.is_hrr {
        return pure_client_handle_hrr(slot, hs, ext, sh_msg[..], sh);
    }

    let hrr_suite_ok = !slot.hrr_sent || validate_hrr_cipher_suite(slot.hrr_cipher, sh.cipher_suite);
    let group_ok = if slot.hrr_sent && slot.hrr_group != 0 {
        sh.selected_group == slot.hrr_group
    } else {
        is_group_offered_in_client_hello(sh.selected_group, slot.offered_group, slot.offered_pq_ch)
    };
    guard validate_live_client_sh(sh, slot.legacy_sid) &&
        hrr_suite_ok &&
        group_ok &&
        verify_ech_server_hello_acceptance(ext.ech_state, sh, sh_msg[..], slot.transcript) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }
    if slot.early_data.state == tls::EarlyDataState.Offered {
        slot.early_data.negotiated_cipher_suite = sh.cipher_suite;
    }
    if sh.psk_resumed {
        guard slot.has_psk_ticket &&
            rfc::tls13_cipher_suite_hash_len(sh.cipher_suite) == slot.psk_hash_len else {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
    }
    slot.psk_resumed = sh.psk_resumed;
    slot.cipher_suite = sh.cipher_suite;
    slot.selected_group = sh.selected_group;

    var ecdhe_secret: u8[..80] = [];
    defer core::secure_zeroize_slice(ecdhe_secret[..]);
    let early_ikm = if slot.psk_resumed { slot.psk_secret[..] } else { "" };
    guard pure_compute_client_ecdhe(slot, ext, sh, ecdhe_secret) &&
        pure_derive_hs_traffic_keys(slot, ecdhe_secret[..], early_ikm) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }
    slot.stage = PureHsStage.ClientWaitEE;
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_ee(
    slot:     PureTlsSlot&,
    hs:       PureTlsHsScratch&,
    ext:      PureTlsHsExt&,
    msg_body: const u8[:],
) -> tls::TlsBackendStatus {
    let active_sni = if ext.ech_state.active && ext.ech_state.fsm.mode != tls::EchHandshakeMode.Accepted {
        ext.ech_state.cfg.public_name[..]
    } else {
        ext.client_cfg.server_name[..]
    };
    let sni_st = if validate_sni_host_bytes(active_sni) {
        tls::SniOfferState.Offered
    } else {
        tls::SniOfferState.Omitted
    };
    let is_ech_bypass = ext.ech_state.active && ext.ech_state.fsm.mode == tls::EchHandshakeMode.Bypassed;
    let allow_ech_retry = is_ech_bypass || slot.ech_grease_sent;
    let ee_alpn_csv = if is_ech_bypass { "" } else { hs.alpn_csv[..] };
    let allow_early = slot.early_data.state == tls::EarlyDataState.Offered;
    let early_pol = if allow_early { EeEarlyDataPolicy.Allow } else { EeEarlyDataPolicy.Reject };
    guard parse_encrypted_extensions_alpn(
        msg_body, slot.selected_alpn, ee_alpn_csv, sni_st, allow_ech_retry, early_pol,
    ) else {
        let alert = classify_ee_failure_alert(msg_body);
        return pure_fail_with_alert(slot, alert, tls::TlsBackendStatus.HandshakeError);
    }
    if slot.require_alpn_match && !allow_ech_retry && slot.selected_alpn.len == 0 {
        return pure_fail_with_alert(
            slot, tls::Alert.NoApplicationProtocol, tls::TlsBackendStatus.HandshakeError,
        );
    }
    var entries: tls::ExtensionEntry[..64] = [];
    guard tls::parse_extensions_block(msg_body, entries) else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    if allow_early {
        let _, ee_has_ed = tls::find_extension(entries, rfc::TLS_EXT_EARLY_DATA);
        guard !(ee_has_ed && !slot.psk_resumed) else {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
        guard early_data_on_encrypted_extensions(slot.early_data, ee_has_ed) else {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
        if slot.early_data.state == tls::EarlyDataState.Rejected {
            core::secure_zeroize_32(slot.early_tx_key);
            core::secure_zeroize_slice(slot.early_tx_iv[..]);
            slot.early_keys_active = false;
        }
    }
    if ext.ech_state.active {
        let ech_ext_data, has_ech_ext = tls::find_extension(entries, rfc::EXT_ENCRYPTED_CLIENT_HELLO);
        guard tls::ech_fsm_on_encrypted_extensions(
            ext.ech_state.fsm, has_ech_ext, ech_ext_data, ext.ech_state.retry_configs,
        ) else {
            return pure_fail_with_alert(slot, tls::Alert.UnsupportedExtension, tls::TlsBackendStatus.HandshakeError);
        }
        slot.ech_accepted = ext.ech_state.fsm.mode == tls::EchHandshakeMode.Accepted;
        if has_ech_ext {
            pure_store_client_ech_retry_configs(slot, ech_ext_data);
        }
    } else if slot.ech_grease_sent {
        let ech_ext_data, has_ech_ext = tls::find_extension(entries, rfc::EXT_ENCRYPTED_CLIENT_HELLO);
        if has_ech_ext {
            pure_store_client_ech_retry_configs(slot, ech_ext_data);
        }
    }
    transcript_update_msg(slot.transcript, rfc::TLS_HS_ENCRYPTED_EXTENSIONS, msg_body);
    slot.stage = if slot.psk_resumed { PureHsStage.ClientWaitFinished } else { PureHsStage.ClientWaitCertCr };
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_cert(
    slot:     PureTlsSlot&,
    ext:      PureTlsHsExt&,
    msg_t:    u8,
    msg_body: const u8[:],
) -> tls::TlsBackendStatus {
    if msg_t == rfc::TLS_HS_COMPRESSED_CERTIFICATE {
        transcript_update_msg(slot.transcript, msg_t, msg_body);
        let offered_comp: u16[3] = [
            rfc::CERT_COMPRESSION_BROTLI,
            rfc::CERT_COMPRESSION_ZSTD,
            rfc::CERT_COMPRESSION_ZLIB,
        ];
        guard decompress_incoming_certificate(
            msg_body, ext.peer_cert_body, offered_comp[..],
        ) else {
            return pure_fail_with_alert(slot, tls::Alert.BadCertificate, tls::TlsBackendStatus.VerifyError);
        }
        slot.stage = PureHsStage.ClientWaitCV;
        return tls::TlsBackendStatus.Ok;
    }
    guard msg_t == rfc::TLS_HS_CERTIFICATE else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    guard ext.peer_cert_body.try_set(msg_body) else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg(slot.transcript, msg_t, msg_body);
    slot.stage = PureHsStage.ClientWaitCV;
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_cert_cr(
    slot:     PureTlsSlot&,
    ext:      PureTlsHsExt&,
    msg_t:    u8,
    msg_body: const u8[:],
) -> tls::TlsBackendStatus {
    if msg_t == rfc::TLS_HS_CERTIFICATE_REQUEST {
        guard tls::parse_certificate_request(msg_body, false, ext.cert_req) else {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        transcript_update_msg(slot.transcript, msg_t, msg_body);
        slot.cert_req_received = true;
        slot.stage = PureHsStage.ClientWaitCert;
        return tls::TlsBackendStatus.Ok;
    }
    return pure_client_step_cert(slot, ext, msg_t, msg_body);
}

fn pure_client_verify_cv(
    slot:     PureTlsSlot&,
    ext:      PureTlsHsExt&,
    msg_body: const u8[:],
) -> tls::TlsBackendStatus {
    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cert);

    var saved_sni: u8[..256] = ext.client_cfg.server_name;
    defer { ext.client_cfg.server_name = saved_sni; };
    if ext.ech_state.active && ext.ech_state.fsm.mode != tls::EchHandshakeMode.Accepted {
        guard ext.client_cfg.server_name.try_set(ext.ech_state.cfg.public_name[..]) else {
            return tls::TlsBackendStatus.Error;
        }
    }

    var cert_ext_offer: u8 = 0;
    if !slot.ech_accepted {
        cert_ext_offer = CERT_EXT_OFFER_OCSP;
        if !ext.ech_state.active && ext.client_cfg.ct_policy != tls::CtPolicy.Disabled {
            cert_ext_offer |= CERT_EXT_OFFER_SCT;
        }
    }
    let ok_v = verify_server_cert_and_signature(
        ext.peer_cert_body[..], msg_body, h_to_cert[..], ext.client_cfg, 0xFFFF, cert_ext_offer,
    );
    let pc_i = if ok_v { alloc_pure_peer_cert_slot_mt(slot) } else { -1 };
    let ok_leaf = ok_v && pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len &&
        extract_peer_cert_chain_der(
            ext.peer_cert_body[..], g_pure_peer_cert_pool[pc_i].der, g_pure_peer_cert_pool[pc_i].extra_ders,
        );
    if !ok_v || !ok_leaf {
        let cert_alert = classify_cert_failure_alert(ext.peer_cert_body[..], cert_ext_offer);
        ext.peer_cert_body.clear();
        release_pure_peer_cert_mt(slot);
        return pure_fail_with_alert(slot, cert_alert, tls::TlsBackendStatus.VerifyError);
    }
    ext.peer_cert_body.clear();
    transcript_update_msg(slot.transcript, rfc::TLS_HS_CERTIFICATE_VERIFY, msg_body);
    slot.stage = PureHsStage.ClientWaitFinished;
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_emit_client_cert_flight(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> bool {
    var cert_payload: u8[..16384] = [];
    guard encode_client_certificate_chain(
        cert_payload,
        ext.cert_req.context[..],
        ext.client_cfg.client_cert_der[..],
        ext.client_cfg.client_chain_der[..],
    ) else { return false; }

    var cert_msg: u8[..16384] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE, cert_payload[..], cert_msg) &&
        pure_seal_hs_to_wire(slot, cert_msg[..]) else {
        return false;
    }
    transcript_update(slot.transcript, cert_msg[..]);

    guard ext.client_cfg.client_cert_der.len > 0 else { return true; }

    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = tls::build_certificate_verify_message(false, h_to_cert[..], cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
    var sig_buf: u8[..512] = [];
    let pref_rsa = select_rsa_pss_scheme_from_list(ext.cert_req.sig_algorithms[..]);
    let sig_scheme, ok_sig = sign_certificate_verify(
        ext.client_cfg.client_cert_der[..], ext.client_cfg.client_priv_seed, cv_input[..cv_len],
        sig_buf, ext.client_cfg.client_rsa_key_slot, ext.client_cfg.client_rsa_key_gen, pref_rsa,
    );
    // RFC 8446 Section 4.4.3: Certificate Verify - Selected scheme must appear in CertificateRequest.signature_algorithms.
    guard ok_sig && ext.cert_req.sig_algorithms.contains(sig_scheme) else { return false; }

    var cv_pay: u8[..516] = [];
    guard tls::encode_client_certificate_verify(cv_pay, sig_scheme, sig_buf[..]) else { return false; }
    var cv_msg: u8[..520] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) &&
        pure_seal_hs_to_wire(slot, cv_msg[..]) else {
        return false;
    }
    transcript_update(slot.transcript, cv_msg[..]);
    return true;
}

fn pure_build_finished_msg(
    slot:           PureTlsSlot&,
    traffic_secret: const u8[48]&,
    hid:            u8,
    out_msg:        u8[64]&,
) -> i64, bool {
    let hlen = slot.ks.hash_len as i64;
    guard hlen >= 0 && hlen <= 48 else { return 0, false; }
    var h_before: u8[..48] = [];
    transcript_current_hash(slot.transcript, hid, h_before);
    var fin_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(fin_vd);
    guard ks_compute_finished_verify_data(
        hid, slot.ks.hash_len, traffic_secret[..hlen], h_before[..], fin_vd[..hlen],
    ) else { return 0, false; }
    out_msg[0] = rfc::TLS_HS_FINISHED;
    out_msg[1] = 0;
    out_msg[2] = 0;
    out_msg[3] = slot.ks.hash_len;
    let total_len = 4 + hlen;
    core::ct_copy_bytes(out_msg[4..total_len], fin_vd[..hlen]);
    return total_len, true;
}

fn pure_emit_finished_msg(
    slot:           PureTlsSlot&,
    traffic_secret: const u8[48]&,
    hid:            u8,
    update_all:     bool,
) -> bool {
    var fin_msg: u8[64] = [0; 64];
    let total_len, ok_b = pure_build_finished_msg(slot, traffic_secret, hid, fin_msg);
    guard ok_b && total_len > 0 && total_len <= 64 else { return false; }
    let msg_slice = fin_msg[..total_len];
    guard pure_seal_hs_to_wire(slot, msg_slice) else { return false; }
    if update_all {
        transcript_update(slot.transcript, msg_slice);
    } else {
        transcript_update_for_hash(slot.transcript, hid, msg_slice);
    }
    return true;
}

fn pure_client_finish_hs(
    slot:     PureTlsSlot&,
    hs:       PureTlsHsScratch&,
    ext:      PureTlsHsExt&,
    fin_body: const u8[:],
    msg_end:  i64,
) -> tls::TlsBackendStatus {
    let hlen = slot.ks.hash_len as i64;
    guard hlen >= 0 && hlen <= 48 && fin_body.len == hlen else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    // RFC 8446 Section 5.1: Record Layer - No handshake bytes may cross the Finished key-change epoch.
    guard msg_end == ext.hs_plain.len else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    var h_to_cv: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cv);
    var exp_srv_fin: u8[48] = [0; 48];
    defer core::secure_zeroize_48(exp_srv_fin);
    guard ks_compute_finished_verify_data(
        slot.ks.hash_id, slot.ks.hash_len, slot.ks.server_hs_traffic[..hlen], h_to_cv[..], exp_srv_fin[..hlen],
    ) && core::ct_eq_bytes(exp_srv_fin[..hlen], fin_body) else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg(slot.transcript, rfc::TLS_HS_FINISHED, fin_body);

    // RFC 9849 Section 6.1.6: Abort with ech_required if ECH was offered and rejected by server.
    if ext.ech_state.active && ext.ech_state.fsm.mode != tls::EchHandshakeMode.Accepted {
        return pure_fail_with_alert(slot, tls::Alert.EchRequired, tls::TlsBackendStatus.HandshakeError);
    }
    if slot.require_alpn_match && slot.selected_alpn.len == 0 {
        return pure_fail_with_alert(
            slot, tls::Alert.NoApplicationProtocol, tls::TlsBackendStatus.HandshakeError,
        );
    }

    var h_through_srv: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_through_srv);
    guard ks_advance_to_master(slot.ks, h_through_srv[..]) else {
        return tls::TlsBackendStatus.HandshakeError;
    }

    if slot.cert_req_received {
        guard pure_client_emit_client_cert_flight(slot, ext) else {
            return pure_fail_with_alert(slot, tls::Alert.HandshakeFailure, tls::TlsBackendStatus.HandshakeError);
        }
    }

    if early_data_can_send_eoed(slot.early_data) {
        guard pure_client_emit_eoed(slot) else {
            return pure_fail_with_alert(slot, tls::Alert.InternalError, tls::TlsBackendStatus.HandshakeError);
        }
    }

    guard pure_emit_finished_msg(slot, slot.ks.client_hs_traffic, slot.ks.hash_id, true) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    var h_through_cli: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_through_cli);
    let _ = ks_advance_to_resumption(slot.ks, h_through_cli[..]);
    guard pure_install_app_keys(slot, hs) else { return tls::TlsBackendStatus.Error; }
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_encrypted(slot: PureTlsSlot&, hs: PureTlsHsScratch&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var msg_t:      u8  = 0;
    var body_start: i64 = 0;
    var body_end:   i64 = 0;
    let st = pure_next_encrypted_hs_msg_span(slot, ext.hs_plain, msg_t, body_start, body_end);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    guard body_start >= 0 && body_start <= body_end && body_end <= ext.hs_plain.len else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }

    if slot.stage == PureHsStage.ClientWaitFinished {
        guard msg_t == rfc::TLS_HS_FINISHED else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        return pure_client_finish_hs(slot, hs, ext, ext.hs_plain[body_start..body_end], body_end);
    }

    var res = tls::TlsBackendStatus.Ok;
    if slot.stage == PureHsStage.ClientWaitEE {
        guard msg_t == rfc::TLS_HS_ENCRYPTED_EXTENSIONS else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        res = pure_client_step_ee(slot, hs, ext, ext.hs_plain[body_start..body_end]);
    } else if slot.stage == PureHsStage.ClientWaitCertCr {
        res = pure_client_step_cert_cr(slot, ext, msg_t, ext.hs_plain[body_start..body_end]);
    } else if slot.stage == PureHsStage.ClientWaitCert {
        res = pure_client_step_cert(slot, ext, msg_t, ext.hs_plain[body_start..body_end]);
    } else {
        guard msg_t == rfc::TLS_HS_CERTIFICATE_VERIFY else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        res = pure_client_verify_cv(slot, ext, ext.hs_plain[body_start..body_end]);
    }
    if res == tls::TlsBackendStatus.Ok {
        pure_commit_hs_plain_msg(ext.hs_plain, slot.hs_plain_pos, body_end);
    }
    return res;
}

// Appends a framed server handshake message into the coalesced TLS 1.3 flight buffer,
// flushing once the record plaintext limit (16 KiB) would be exceeded.
fn pure_flight_push_hs_msg(
    slot:   PureTlsSlot&,
    flight: u8[..16384]&,
    hid:    u8,
    msg:    const u8[:],
) -> bool {
    guard msg.len > 0 else { return false; }
    if flight.len + msg.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN {
        guard flight.try_append(msg) else { return false; }
        transcript_update_for_hash(slot.transcript, hid, msg);
        return true;
    }
    if flight.len > 0 {
        guard pure_seal_hs_to_wire(slot, flight[..]) else { return false; }
        flight.clear();
    }
    if msg.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN {
        guard flight.try_append(msg) else { return false; }
    } else {
        guard pure_seal_hs_to_wire(slot, msg) else { return false; }
    }
    transcript_update_for_hash(slot.transcript, hid, msg);
    return true;
}

inline fn pure_server_emit_cert_req(slot: PureTlsSlot&, flight: u8[..16384]&, hid: u8) -> bool {
    let sig_algs: u16[5] = [
        rfc::SIG_SCHEME_ED25519,
        rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256,
        rfc::SIG_SCHEME_ECDSA_SECP384R1_SHA384,
        rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256,
        rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384,
    ];
    var cr_payload: u8[..128] = [];
    guard tls::encode_certificate_request(cr_payload, "", sig_algs[..]) else { return false; }
    var cr_msg: u8[..140] = [];
    guard cr_msg.try_push(rfc::TLS_HS_CERTIFICATE_REQUEST) else { return false; }
    cr_msg.append_u24_be(cr_payload.len as u32);
    guard cr_msg.try_append(cr_payload[..]) else { return false; }
    return pure_flight_push_hs_msg(slot, flight, hid, cr_msg[..]);
}

fn pure_sign_cached_cv<B>(
    cred:                 const PureParsedServerCred&,
    cv_msg:               const u8[:],
    out_sig:              B&,
    preferred_rsa_scheme: u16 = 0,
) -> u16, bool {
    out_sig.clear();
    if cred.sig_scheme == rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256 {
        let raw_sig = core::ecdsa_p256_sign(cred.priv_seed, cv_msg);
        var der_sig: u8[..72] = [];
        guard core::ecdsa_p256_encode_der_sig(raw_sig, der_sig) && out_sig.try_set(der_sig[..]) else {
            return 0, false;
        }
        return cred.sig_scheme, true;
    }
    if cred.sig_scheme == rfc::SIG_SCHEME_ED25519 {
        let ed_sig = if cred.has_ed25519_pub {
            core::ed25519_sign_with_pub(cred.priv_seed, cred.ed25519_pub, cv_msg)
        } else {
            core::ed25519_sign(cred.priv_seed, cv_msg)
        };
        guard out_sig.try_set(ed_sig[..]) else { return 0, false; }
        return rfc::SIG_SCHEME_ED25519, true;
    }
    return sign_certificate_verify(
        cred.cert_der[..], cred.priv_seed, cv_msg, out_sig,
        cred.rsa_key_slot, cred.rsa_key_gen, preferred_rsa_scheme,
    );
}

fn pure_server_emit_cv_msg(
    slot:       PureTlsSlot&,
    flight:     u8[..16384]&,
    hid:        u8,
    sig_scheme: u16,
    sig:        const u8[:],
) -> bool {
    var cv_pay: u8[..1024] = [];
    guard tls::encode_client_certificate_verify(cv_pay, sig_scheme, sig) else { return false; }
    var cv_msg: u8[..1024] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) else {
        return false;
    }
    return pure_flight_push_hs_msg(slot, flight, hid, cv_msg[..]);
}

fn pure_emit_cached_cert_with_ocsp(
    slot:     PureTlsSlot&,
    cred:     const PureParsedServerCred&,
    ocsp_der: const u8[:],
    out_msg:  u8[..24576]&,
) -> u16, bool {
    var leaf_der:   u8[..8192]      = [];
    var extra_ders: u8[..4096][..3] = [];
    if cred.encoded_cert_msg.len > 4 {
        let _ = extract_peer_cert_chain_der(cred.encoded_cert_msg[4..], leaf_der, extra_ders);
    }
    let eff_leaf = if leaf_der.len > 0 { leaf_der[..] } else { cred.cert_der[..] };
    guard encode_server_cert_with_optional_compression(
        eff_leaf, extra_ders[..], 0, "", 0, out_msg, "", ocsp_der,
    ) else {
        return 0, false;
    }
    return cred.sig_scheme, true;
}

fn pure_push_cached_cert_ocsp(
    slot:     PureTlsSlot&,
    cred:     const PureParsedServerCred&,
    flight:   u8[..16384]&,
    hid:      u8,
    ocsp_der: const u8[:],
) -> bool {
    var cert_ocsp_msg: u8[..24576] = [];
    let _, ok_oc = pure_emit_cached_cert_with_ocsp(slot, cred, ocsp_der, cert_ocsp_msg);
    guard ok_oc else { return false; }
    return pure_flight_push_hs_msg(slot, flight, hid, cert_ocsp_msg[..]);
}

fn pure_emit_cached_server_cert_and_cv(
    slot:     PureTlsSlot&,
    cred:     const PureParsedServerCred&,
    flight:   u8[..16384]&,
    hid:      u8,
    ocsp_der: const u8[:],
) -> bool {
    if ocsp_der.len == 0 {
        guard pure_flight_push_hs_msg(slot, flight, hid, cred.encoded_cert_msg[..]) else {
            return false;
        }
    } else {
        guard pure_push_cached_cert_ocsp(slot, cred, flight, hid, ocsp_der) else { return false; }
    }
    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, hid, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = tls::build_certificate_verify_message(true, h_to_cert[..], cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
    var sig_buf: u8[..512] = [];
    let sig_scheme, ok_sig = pure_sign_cached_cv(cred, cv_input[..cv_len], sig_buf, slot.preferred_rsa_scheme);
    guard ok_sig else { return false; }
    return pure_server_emit_cv_msg(slot, flight, hid, sig_scheme, sig_buf[..]);
}

fn pure_emit_uncached_server_cert_and_cv(
    slot:     PureTlsSlot&,
    ext:      const PureTlsHsExt&,
    flight:   u8[..16384]&,
    hid:      u8,
    ocsp_der: const u8[:],
) -> bool {
    var cert_msg: u8[..24576] = [];
    guard encode_server_cert_with_optional_compression(
        ext.cert_der[..],
        ext.extra_certs_der[..],
        slot.compressed_cert_algo,
        ext.compressed_cert_data[..],
        slot.negotiated_cert_comp_algo,
        cert_msg,
        ext.stapled_sct_list[..],
        ocsp_der,
    ) && pure_flight_push_hs_msg(slot, flight, hid, cert_msg[..]) else {
        return false;
    }

    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, hid, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = tls::build_certificate_verify_message(true, h_to_cert[..], cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
    var sig_buf: u8[..512] = [];
    let sig_scheme, ok_sig = sign_certificate_verify(
        ext.cert_der[..], slot.priv_seed, cv_input[..cv_len],
        sig_buf, slot.rsa_key_slot, slot.rsa_key_gen, slot.preferred_rsa_scheme,
    );
    guard ok_sig else { return false; }
    return pure_server_emit_cv_msg(slot, flight, hid, sig_scheme, sig_buf[..]);
}

fn pure_server_emit_cert_and_cv_with_ocsp(
    slot:   PureTlsSlot&,
    hs:     const PureTlsHsScratch&,
    flight: u8[..16384]&,
    hid:    u8,
) -> bool {
    var ocsp_buf: u8[..4096] = [];
    let _ = tls::tls_ocsp_staple_read_into(slot.stapled_ocsp, ocsp_buf);
    let ext_i = hs.ext_idx as i64;
    let has_sct = ext_i >= 0 &&
        ext_i < g_pure_tls_hs_ext_pool.len &&
        g_pure_tls_hs_ext_pool[ext_i].stapled_sct_list.len > 0;
    let ci = slot.cred_cache_idx as i64;
    if ci >= 0 && ci < g_pure_parsed_creds.len &&
        g_pure_parsed_creds[ci].in_use &&
        slot.compressed_cert_algo == 0 &&
        !has_sct {
        return pure_emit_cached_server_cert_and_cv(
            slot, g_pure_parsed_creds[ci], flight, hid, ocsp_buf[..],
        );
    }
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    return pure_emit_uncached_server_cert_and_cv(
        slot, g_pure_tls_hs_ext_pool[ext_i], flight, hid, ocsp_buf[..],
    );
}

fn pure_server_emit_cert_and_cv(
    slot:   PureTlsSlot&,
    hs:     const PureTlsHsScratch&,
    flight: u8[..16384]&,
) -> bool {
    defer release_pure_server_signing_creds_mt(slot);
    let hid = slot.ks.hash_id;
    if slot.client_requested_status_request && tls::tls_ocsp_staple_len(slot.stapled_ocsp) > 0 {
        return pure_server_emit_cert_and_cv_with_ocsp(slot, hs, flight, hid);
    }
    let ext_i = hs.ext_idx as i64;
    let has_sct = ext_i >= 0 &&
        ext_i < g_pure_tls_hs_ext_pool.len &&
        g_pure_tls_hs_ext_pool[ext_i].stapled_sct_list.len > 0;
    let ci = slot.cred_cache_idx as i64;
    if ci >= 0 && ci < g_pure_parsed_creds.len &&
        g_pure_parsed_creds[ci].in_use &&
        slot.compressed_cert_algo == 0 &&
        !has_sct {
        return pure_emit_cached_server_cert_and_cv(
            slot, g_pure_parsed_creds[ci], flight, hid, "",
        );
    }
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    return pure_emit_uncached_server_cert_and_cv(
        slot, g_pure_tls_hs_ext_pool[ext_i], flight, hid, "",
    );
}

fn pure_server_emit_encrypted_flight(slot: PureTlsSlot&, hs: const PureTlsHsScratch&) -> bool {
    let hid = slot.ks.hash_id;
    var ee_ext: u8[..1024] = [];
    if slot.selected_alpn.len > 0 {
        encode_alpn_extension_from_csv(ee_ext, slot.selected_alpn[..]);
    }
    if slot.early_data.state == tls::EarlyDataState.Accepted {
        ee_ext.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        ee_ext.append_u16_be(0);
    }
    let ext_i = hs.ext_idx as i64;
    if !slot.ech_accepted && slot.ech_send_retry_configs && ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let rc .= g_pure_tls_hs_ext_pool[ext_i].ech_retry_configs;
        if rc.len > 0 {
            guard ee_ext.cap - ee_ext.len >= 4 + rc.len else { return false; }
            ee_ext.append_u16_be(rfc::EXT_ENCRYPTED_CLIENT_HELLO);
            ee_ext.append_u16_be(rc.len as u16);
            guard ee_ext.try_append(rc[..]) else { return false; }
        }
    }
    var flight: u8[..16384] = [];
    var ee_msg: u8[..1040]  = [];
    guard ee_msg.try_push(rfc::TLS_HS_ENCRYPTED_EXTENSIONS) else { return false; }
    ee_msg.append_u24_be(goose_core::add_sat_i64(2, ee_ext.len) as u32);
    ee_msg.append_u16_be(ee_ext.len as u16);
    guard ee_msg.try_append(ee_ext[..]) && pure_flight_push_hs_msg(slot, flight, hid, ee_msg[..]) else {
        return false;
    }

    if !slot.psk_resumed {
        if slot.client_auth_mode != tls::TlsClientAuthMode.None {
            guard pure_server_emit_cert_req(slot, flight, hid) else { return false; }
        }
        guard pure_server_emit_cert_and_cv(slot, hs, flight) else { return false; }
    } else {
        release_pure_server_signing_creds_mt(slot);
    }

    var fin_msg: u8[64] = [0; 64];
    let fin_len, ok_fin = pure_build_finished_msg(slot, slot.ks.server_hs_traffic, hid, fin_msg);
    guard ok_fin && fin_len > 0 && fin_len <= 64 else { return false; }
    guard pure_flight_push_hs_msg(slot, flight, hid, fin_msg[..fin_len]) else {
        return false;
    }
    if flight.len > 0 {
        guard pure_seal_hs_to_wire(slot, flight[..]) else { return false; }
    }
    return true;
}

fn pure_server_emit_hrr(
    slot:      PureTlsSlot&,
    ch_choice: const ServerClientHelloChoice&,
) -> tls::TlsBackendStatus {
    var hrr_pay: u8[..256] = [];
    build_hrr_payload(
        ch_choice.session_id[..], ch_choice.cipher_suite, ch_choice.selected_group, hrr_pay, slot.ech_accepted,
    );
    var hrr_msg: u8[..280] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, hrr_pay[..], hrr_msg) else {
        return tls::TlsBackendStatus.Error;
    }
    var ks_hrr, ok_kshr = ks_init(ch_choice.cipher_suite);
    defer ks_zeroize(ks_hrr);
    guard ok_kshr else { return tls::TlsBackendStatus.HandshakeError; }
    if slot.ech_accepted {
        let hrr_conf, ok_hc = compute_ech_confirm_from_transcript(
            ch_choice.client_random, slot.transcript, hrr_msg[..], true, ks_hrr.hash_id,
        );
        let conf_off, ok_off = find_hrr_ech_confirm_offset(hrr_msg[..]);
        guard ok_hc && ok_off && conf_off >= 0 &&
            conf_off <= hrr_msg.len - rfc::ECH_ACCEPT_CONFIRM_LEN else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        core::ct_copy_bytes(hrr_msg[conf_off..conf_off + rfc::ECH_ACCEPT_CONFIRM_LEN], hrr_conf[..]);
        slot.client_random = ch_choice.client_random;
    }
    let ccs: u8[6] = [rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    guard pure_append_plaintext_hs(io.wire_out, hrr_msg[..], 0x03) &&
        io.wire_out.try_append(ccs[..]) else {
        return tls::TlsBackendStatus.Error;
    }
    guard transcript_replace_with_message_hash(slot.transcript, ks_hrr.hash_id, ks_hrr.hash_len) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    transcript_update(slot.transcript, hrr_msg[..]);
    slot.hrr_sent = true;
    slot.hrr_group = ch_choice.selected_group;
    slot.hrr_cipher = ch_choice.cipher_suite;
    let _ = slot.hrr_sid.try_set(ch_choice.session_id[..]);
    return tls::TlsBackendStatus.WantRead;
}

fn pure_fail_ch_parse(slot: PureTlsSlot&, fail_alert: tls::Alert) -> tls::TlsBackendStatus {
    let alert = if fail_alert != tls::Alert.CloseNotify {
        fail_alert
    } else {
        tls::Alert.IllegalParameter
    };
    return pure_fail_with_alert(slot, alert, tls::TlsBackendStatus.HandshakeError);
}

// Evaluates ClientHello negotiation against server ALPN, PSK, SNI, certificate, and PQ policy.
//
// Example:
//   req_sig = 0, hrr_mode = ServerHrrMode.Allow, psk_policy = ServerPskPolicy.DisableResumption
//   returns: true on valid ClientHello, false with out_choice.failure_alert set on error
fn pure_server_parse_ch(
    slot:       const PureTlsSlot&,
    hs:         const PureTlsHsScratch&,
    req_sig:    u16,
    hrr_mode:   ServerHrrMode,
    psk_policy: ServerPskPolicy,
    out_choice: ServerClientHelloChoice&,
) -> bool {
    let alpn_policy = if !slot.require_alpn_match {
        ServerAlpnPolicy.Optional
    } else if slot.allow_missing_alpn {
        ServerAlpnPolicy.RequireMatchIfOffered
    } else {
        ServerAlpnPolicy.RequireMatch
    };
    let pq_policy = if slot.enable_pq_hybrid ||
        (slot.allowed_groups.len > 0 && slot.allowed_groups[..].contains(rfc::GROUP_X25519_MLKEM768)) {
        ServerPqPolicy.PreferX25519Mlkem768
    } else {
        ServerPqPolicy.Disabled
    };
    let comp_algo = if req_sig != 0 { slot.compressed_cert_algo } else { 0 };
    let opts = ServerChParseOpts {
        server_alpn_csv:     hs.alpn_csv[..],
        required_sig_scheme: req_sig,
        config_comp_algo:    comp_algo,
        hrr_mode:            hrr_mode,
        require_client_cert: slot.require_client_cert,
        psk_policy:          psk_policy,
        alpn_policy:         alpn_policy,
        quic_mode:           tls::QuicExtensionMode.Tcp,
        has_hrr_prefix:      slot.hrr_sent,
        hrr_prefix_tr:       slot.transcript,
        ca_policy_hash:      slot.ca_policy_hash,
        pq_policy:           pq_policy,
        allowed_groups:      slot.allowed_groups,
    };
    return parse_server_client_hello(pure_pending_ch_slice(hs), opts, out_choice);
}

// Zero-alloc ClientHello SNI scanner for deferred credential lookup (RFC 8446 §4.1.2, RFC 6066 §3).
// Rejects malformed framing, duplicate `server_name` extensions, and invalid hostnames.
//
// Example:
//   ch_msg = [0x01, 0x00, ..., 0x00, 0x00, ..., "example.com"]
//   returns: tls::Alert.CloseNotify, true (out_sni = "example.com")
fn extract_ch_sni_fast(ch_msg: const u8[:], out_sni: u8[..255]&) -> tls::Alert, bool {
    out_sni.clear();
    var committed = false;
    defer if !committed { out_sni.clear(); };

    var c = core::cursor_from(ch_msg);
    let hs_type, ok_t = c.read_u8();
    let body, ok_b = c.read_u24_prefixed();
    guard ok_t && hs_type == rfc::TLS_HS_CLIENT_HELLO && ok_b && c.buf.len == 0 else {
        return tls::Alert.DecodeError, false;
    }
    var bc = core::cursor_from(body);
    var dummy_sid: u8[..32] = [];
    let _, ok_leg = decode_ch_legacy_preamble(bc, dummy_sid);
    guard ok_leg else { return tls::Alert.DecodeError, false; }

    var ext_cur, ok_ext = bc.read_u16_sub_cursor();
    guard ok_ext && bc.cursor_len() == 0 else { return tls::Alert.DecodeError, false; }

    var seen_sni = false;
    while ext_cur.cursor_len() > 0 {
        let ext_type, ok_et = ext_cur.read_u16();
        let ext_data, ok_ed = ext_cur.read_u16_sub_cursor();
        guard ok_et && ok_ed else { return tls::Alert.DecodeError, false; }
        if ext_type == rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS {
            // RFC 9001 Section 8.2: reject QUIC transport_parameters (0x0039) on TCP before NeedSniCredentials.
            return tls::Alert.UnsupportedExtension, false;
        }
        if ext_type == rfc::TLS_EXT_SERVER_NAME {
            guard !seen_sni else { return tls::Alert.IllegalParameter, false; }
            seen_sni = true;
            guard tls::parse_sni_extension(ext_data.buf, out_sni) else {
                return tls::Alert.IllegalParameter, false;
            }
        }
    }
    committed = true;
    return tls::Alert.CloseNotify, true;
}

fn pure_server_stash_deferred_sni(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    var sni: u8[..255] = [];
    let fail_alert, ok_sni = extract_ch_sni_fast(pure_pending_ch_slice(hs), sni);
    guard ok_sni else {
        pure_clear_pending_ch(hs);
        return pure_fail_ch_parse(slot, fail_alert);
    }
    guard slot.server_name.try_set(sni[..]) else {
        pure_clear_pending_ch(hs);
        return tls::TlsBackendStatus.Error;
    }
    slot.client_hello_parsed = true;
    slot.stage = PureHsStage.ServerNeedSniCredentials;
    return tls::TlsBackendStatus.NeedSniCredentials;
}

inline fn pure_server_matches_hrr_ch2(
    slot:      const PureTlsSlot&,
    hs:        const PureTlsHsScratch&,
    ch_choice: const ServerClientHelloChoice&,
) -> bool {
    return ch_choice.cipher_suite == slot.hrr_cipher &&
        ch_choice.selected_group == slot.hrr_group &&
        ch_choice.session_id[..] == slot.hrr_sid[..] &&
        (!slot.hrr_sni_recorded || ch_choice.client_sni[..] == hs.hrr_sni[..]);
}

inline fn pure_wipe_early_tx_keys(slot: PureTlsSlot&) {
    core::secure_zeroize_32(slot.early_tx_key);
    core::secure_zeroize_slice(slot.early_tx_iv[..]);
    slot.early_keys_active = false;
}

inline fn pure_wipe_early_rx_keys(slot: PureTlsSlot&) {
    core::secure_zeroize_32(slot.early_rx_key);
    core::secure_zeroize_slice(slot.early_rx_iv[..]);
    slot.early_keys_active = false;
}

fn pure_client_emit_eoed(slot: PureTlsSlot&) -> bool {
    defer pure_wipe_early_tx_keys(slot);
    guard slot.early_keys_active else { return false; }
    let suite = if slot.psk_suite != 0 { slot.psk_suite } else { slot.cipher_suite };
    let klen = rfc::tls13_cipher_suite_key_len(suite) as i64;
    guard klen >= 0 && klen <= 32 else { return false; }
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return false; }
    let io .= g_pure_tls_io_pool[io_i];
    let eoed: u8[4] = [rfc::TLS_HS_END_OF_EARLY_DATA, 0, 0, 0];
    var rec_buf: u8[64] = [0; 64];
    let s_len, _, ok_s = tls::record_seal_into(
        suite, slot.early_tx_key[..klen], slot.early_tx_iv, slot.early_tx_seq,
        rfc::TLS_CONTENT_HANDSHAKE, eoed[..], rec_buf[..],
    );
    guard ok_s && s_len > 0 && s_len <= rec_buf.len && io.wire_out.try_append(rec_buf[..s_len]) else {
        return false;
    }
    let _ = tls::increment_record_seq_num(slot.early_tx_seq);
    transcript_update(slot.transcript, eoed[..]);
    return true;
}

fn pure_check_zero_rtt_replay(ticket_id: const u8[:]) -> bool {
    guard ticket_id.len > 0 else { return false; }
    native_tls_state_lock(TLS_LOCK_TICKET_CACHE);
    defer native_tls_state_unlock(TLS_LOCK_TICKET_CACHE);
    if !g_pure_zero_rtt_strike.keyed {
        g_pure_zero_rtt_strike = strike_register_init();
        guard g_pure_zero_rtt_strike.keyed else { return false; }
    }
    let now_ms = core::unix_milli(core::now());
    return strike_register_check_and_insert(g_pure_zero_rtt_strike, ticket_id, now_ms);
}

fn pure_init_server_early_rx_keys(slot: PureTlsSlot&, ch_hid: u8) -> bool {
    var ks_e, ok_k = ks_init(slot.cipher_suite);
    defer ks_zeroize(ks_e);
    guard ok_k && ks_e.hash_id == ch_hid && ks_init_early_secret(ks_e, slot.psk_secret[..]) else {
        return false;
    }
    var ch_hash: u8[..48] = [];
    transcript_current_hash(slot.transcript, ks_e.hash_id, ch_hash);
    guard ks_derive_early_traffic(ks_e, ch_hash[..]) else { return false; }
    let klen_u16 = rfc::tls13_cipher_suite_key_len(slot.cipher_suite);
    let klen = klen_u16 as i64;
    let hlen = ks_e.hash_len as i64;
    guard klen > 0 && klen <= 32 && hlen > 0 && hlen <= 48 else { return false; }
    guard ks_derive_key_iv(
        ks_e.hash_id, ks_e.client_early_traffic[..hlen], klen_u16, slot.early_rx_key[..klen], slot.early_rx_iv,
    ) else {
        return false;
    }
    slot.key_len = klen_u16;
    slot.early_rx_seq = 0;
    slot.early_keys_active = true;
    return true;
}

fn pure_server_emit_sh_and_flight(
    slot:      PureTlsSlot&,
    hs:        const PureTlsHsScratch&,
    ch_choice: const ServerClientHelloChoice&,
) -> tls::TlsBackendStatus {
    slot.cipher_suite = ch_choice.cipher_suite;
    slot.selected_group = ch_choice.selected_group;
    slot.preferred_rsa_scheme = ch_choice.preferred_rsa_scheme;
    slot.client_random = ch_choice.client_random;
    let _ = slot.server_name.try_set(ch_choice.client_sni[..]);
    slot.client_hello_parsed = true;
    let _ = slot.selected_alpn.try_set(ch_choice.negotiated_alpn[..]);
    slot.psk_resumed = ch_choice.psk_resumed;
    slot.selected_psk_id = ch_choice.selected_psk_id;
    slot.negotiated_cert_comp_algo = ch_choice.cert_comp_algo;
    slot.client_requested_status_request = ch_choice.client_requested_status_request;
    if slot.psk_resumed {
        slot.peer_cert_verified = ch_choice.psk_client_authenticated;
        guard slot.psk_secret.try_set(ch_choice.psk_secret[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
    }

    var srv_rand:  u8[32]     = [0; 32];
    var srv_share: u8[..1280] = [];
    var ecdhe:     u8[..64]   = [];
    defer core::secure_zeroize_slice(ecdhe[..]);
    guard generate_server_handshake_keys_for_group(
        ch_choice.selected_group, ch_choice.client_share[..], srv_rand, srv_share, ecdhe,
    ) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
    }

    var sh_pay: u8[..2048] = [];
    build_server_hello_payload_for_group(
        srv_rand, ch_choice.session_id[..], ch_choice.selected_group, srv_share[..],
        sh_pay, slot.psk_resumed, slot.cipher_suite, slot.selected_psk_id,
    );
    var sh_msg: u8[..2048] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, sh_pay[..], sh_msg) else {
        return tls::TlsBackendStatus.Error;
    }
    let sh_hid = if slot.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        HASH_SHA384
    } else {
        HASH_SHA256
    };
    if slot.ech_accepted {
        guard sh_msg.len >= rfc::ECH_SH_MIN_HEADER_LEN else { return tls::TlsBackendStatus.HandshakeError; }
        core::secure_zeroize_slice(sh_msg[rfc::ECH_SH_CONFIRM_START..rfc::ECH_SH_MIN_HEADER_LEN]);
        let confirm, ok_ec = compute_ech_confirm_from_transcript(
            slot.client_random, slot.transcript, sh_msg[..], false, sh_hid,
        );
        guard ok_ec && sh_msg.len >= rfc::ECH_SH_MIN_HEADER_LEN else { return tls::TlsBackendStatus.HandshakeError; }
        core::ct_copy_bytes(sh_msg[rfc::ECH_SH_CONFIRM_START..rfc::ECH_SH_MIN_HEADER_LEN], confirm[..]);
    }
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    guard pure_append_plaintext_hs(io.wire_out, sh_msg[..], 0x03) else {
        return tls::TlsBackendStatus.Error;
    }
    if !slot.hrr_sent {
        let ccs: u8[6] = [rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
        guard io.wire_out.try_append(ccs[..]) else { return tls::TlsBackendStatus.Error; }
    }
    let accept_early = ch_choice.has_early_data &&
        slot.psk_resumed &&
        !slot.hrr_sent &&
        ch_choice.selected_psk_id == 0 &&
        slot.enable_early_data &&
        slot.max_early_data_size > 0 &&
        ch_choice.psk_max_early > 0 &&
        ch_choice.psk_max_early <= slot.max_early_data_size &&
        ch_choice.psk_alpn_hash == compute_alpn_scope_hash(ch_choice.negotiated_alpn[..]) &&
        validate_server_early_data_cipher(ch_choice.psk_suite, slot.cipher_suite) &&
        pure_check_zero_rtt_replay(ch_choice.matched_ticket[..]);
    if accept_early {
        slot.max_early_data_size = min(slot.max_early_data_size, ch_choice.psk_max_early);
        guard pure_init_server_early_rx_keys(slot, sh_hid) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        slot.early_data.state = tls::EarlyDataState.Accepted;
    } else if ch_choice.has_early_data {
        slot.early_data.state = tls::EarlyDataState.Rejected;
        slot.early_data_skip_budget = MAX_EARLY_DATA_SKIPPED;
    }
    transcript_update_for_hash(slot.transcript, sh_hid, sh_msg[..]);
    let early_ikm = if slot.psk_resumed { slot.psk_secret[..] } else { "" };
    guard pure_derive_hs_traffic_keys(slot, ecdhe[..], early_ikm) &&
        pure_server_emit_encrypted_flight(slot, hs) else {
        return tls::TlsBackendStatus.HandshakeError;
    }

    transcript_current_hash(slot.transcript, slot.ks.hash_id, slot.srv_fin_hash);
    guard ks_advance_to_master(slot.ks, slot.srv_fin_hash[..]) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    slot.stage = if accept_early {
        PureHsStage.ServerWaitEndOfEarlyData
    } else if !slot.psk_resumed && slot.client_auth_mode != tls::TlsClientAuthMode.None {
        PureHsStage.ServerWaitClientCert
    } else {
        PureHsStage.ServerWaitClientFinished
    };
    return tls::TlsBackendStatus.WantRead;
}

inline fn pure_server_resolve_req_sig(slot: const PureTlsSlot&, hs: const PureTlsHsScratch&) -> u16 {
    let ci = slot.cred_cache_idx as i64;
    if ci >= 0 && ci < g_pure_parsed_creds.len && g_pure_parsed_creds[ci].in_use {
        return g_pure_parsed_creds[ci].sig_scheme;
    }
    let ext_i = hs.ext_idx as i64;
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return 0; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    return detect_cert_sig_scheme(ext.cert_der[..]);
}

fn pure_server_handle_ech_ch(
    slot: PureTlsSlot&,
    hs:   PureTlsHsScratch&,
    ext:  PureTlsHsExt&,
) -> tls::TlsBackendStatus {
    var dec_ch: u8[..4096] = [];
    if slot.hrr_sent {
        guard slot.ech_accepted else { return tls::TlsBackendStatus.Ok; }
        guard ext.ech_srv_hpke_active && try_decrypt_ech_ch2_with_ctx(
            pure_pending_ch_slice(hs), ext.ech_srv_hpke_ctx,
            ext.ech_srv_cfg_id, ext.ech_srv_kdf_id, ext.ech_srv_aead_id, dec_ch,
        ) && pure_set_pending_ch_mt(hs, dec_ch[..]) else {
            pure_clear_pending_ch(hs);
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
        return tls::TlsBackendStatus.Ok;
    }
    var offered_ech = false;
    var inner_invalid = false;
    var hpke_ctx = core::HpkeContext { .. };
    var cfg_id:  u8  = 0;
    var kdf_id:  u16 = 0;
    var aead_id: u16 = 0;
    let dec_ok = try_decrypt_ech_ch1_with_ctx(
        pure_pending_ch_slice(hs), ext.ech_server_config_der[..], ext.ech_server_priv_key,
        dec_ch, offered_ech, hpke_ctx, cfg_id, kdf_id, aead_id, inner_invalid,
    );
    if dec_ok {
        guard pure_set_pending_ch_mt(hs, dec_ch[..]) else { return tls::TlsBackendStatus.Error; }
        slot.ech_accepted = true;
        slot.ech_send_retry_configs = false;
        ext.ech_srv_hpke_active = true;
        ext.ech_srv_hpke_ctx = hpke_ctx;
        ext.ech_srv_cfg_id = cfg_id;
        ext.ech_srv_kdf_id = kdf_id;
        ext.ech_srv_aead_id = aead_id;
    } else {
        core::secure_zeroize_32(hpke_ctx.key);
        core::secure_zeroize_slice(hpke_ctx.base_nonce[..]);
        if inner_invalid {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
        if offered_ech && ext.ech_retry_configs.len > 0 {
            slot.ech_send_retry_configs = true;
        }
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_server_step_ch(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    if pure_pending_ch_slice(hs).len == 0 {
        slot.ch_ech_processed = false;
        let st = pure_pop_server_ch_msg(slot, hs);
        guard st == tls::TlsBackendStatus.Ok else { return st; }
    }

    let ext_i = hs.ext_idx as i64;
    if !slot.ch_ech_processed && ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let ext_ech .= g_pure_tls_hs_ext_pool[ext_i];
        if ext_ech.ech_server_config_der.len > 0 || ext_ech.ech_retry_configs.len > 0 || slot.ech_accepted {
            let ech_st = pure_server_handle_ech_ch(slot, hs, ext_ech);
            guard ech_st == tls::TlsBackendStatus.Ok else { return ech_st; }
        }
        slot.ch_ech_processed = true;
    }

    if slot.defer_sni_credentials {
        return pure_server_stash_deferred_sni(slot, hs);
    }
    let hrr_mode = if slot.hrr_sent { ServerHrrMode.Reject } else { ServerHrrMode.Allow };
    let has_ext_cert = ext_i >= 0 &&
        ext_i < g_pure_tls_hs_ext_pool.len &&
        g_pure_tls_hs_ext_pool[ext_i].cert_der.len > 0;
    let has_cred = has_ext_cert ||
        (slot.cred_cache_idx >= 0 && slot.cred_cache_idx < g_pure_parsed_creds.len);
    guard has_cred else {
        pure_clear_pending_ch(hs);
        return tls::TlsBackendStatus.HandshakeError;
    }

    var ch_choice = ServerClientHelloChoice { .. };
    defer zeroize_server_ch_choice(ch_choice);
    let req_sig = pure_server_resolve_req_sig(slot, hs);
    guard req_sig != 0 else {
        pure_clear_pending_ch(hs);
        return pure_fail_with_alert(slot, tls::Alert.InternalError, tls::TlsBackendStatus.HandshakeError);
    }
    guard pure_server_parse_ch(slot, hs, req_sig, hrr_mode, slot.psk_policy, ch_choice) else {
        pure_clear_pending_ch(hs);
        return pure_fail_ch_parse(slot, ch_choice.failure_alert);
    }

    if !slot.hrr_sent && ch_choice.needs_hrr {
        slot.hrr_sni_recorded = true;
        let _ = hs.hrr_sni.try_set(ch_choice.client_sni[..]);
        let _ = slot.server_name.try_set(ch_choice.client_sni[..]);
        slot.client_hello_parsed = true;
        if ch_choice.has_early_data {
            slot.early_data.state = tls::EarlyDataState.Rejected;
            slot.early_data_skip_budget = MAX_EARLY_DATA_SKIPPED;
        }
        transcript_update(slot.transcript, pure_pending_ch_slice(hs));
        pure_clear_pending_ch(hs);
        return pure_server_emit_hrr(slot, ch_choice);
    }
    if slot.hrr_sent {
        guard pure_server_matches_hrr_ch2(slot, hs, ch_choice) else {
            pure_clear_pending_ch(hs);
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
    }

    let ch_hid = if ch_choice.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        HASH_SHA384
    } else {
        HASH_SHA256
    };
    transcript_update_for_hash(slot.transcript, ch_hid, pure_pending_ch_slice(hs));
    pure_clear_pending_ch(hs);
    return pure_server_emit_sh_and_flight(slot, hs, ch_choice);
}

fn pure_server_step_client_cert(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var msg_t:      u8  = 0;
    var body_start: i64 = 0;
    var body_end:   i64 = 0;
    let st = pure_next_encrypted_hs_msg_span(slot, ext.hs_plain, msg_t, body_start, body_end);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    guard body_start >= 0 && body_start <= body_end && body_end <= ext.hs_plain.len else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    let cert_body = ext.hs_plain[body_start..body_end];
    guard msg_t == rfc::TLS_HS_CERTIFICATE && ext.peer_cert_body.try_set(cert_body) else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    var cc = core::cursor_from(cert_body);
    let req_ctx, ok_ctx = cc.read_u8_prefixed();
    let clist, ok_list = cc.read_u24_prefixed();
    guard ok_ctx && req_ctx.len == 0 && ok_list && cc.buf.len == 0 else {
        ext.peer_cert_body.clear();
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    if clist.len == 0 {
        ext.peer_cert_body.clear();
        if slot.client_auth_mode == tls::TlsClientAuthMode.Optional {
            transcript_update_msg(slot.transcript, msg_t, cert_body);
            pure_commit_hs_plain_msg(ext.hs_plain, slot.hs_plain_pos, body_end);
            slot.peer_cert_verified = false;
            slot.stage = PureHsStage.ServerWaitClientFinished;
            return tls::TlsBackendStatus.Ok;
        }
        return pure_fail_with_alert(slot, tls::Alert.CertificateRequired, tls::TlsBackendStatus.VerifyError);
    }
    transcript_update_msg(slot.transcript, msg_t, cert_body);
    pure_commit_hs_plain_msg(ext.hs_plain, slot.hs_plain_pos, body_end);
    slot.stage = PureHsStage.ServerWaitClientCV;
    return tls::TlsBackendStatus.Ok;
}

fn pure_decrypt_eoed_one_record(slot: PureTlsSlot&, ext: PureTlsHsExt&, io: PureTlsIoBufs&) -> tls::TlsBackendStatus {
    guard io.wire_in.len >= 5 else { return tls::TlsBackendStatus.WantRead; }
    let ct, ver, plen_u16, hdr_alert, ok_hdr = tls::parse_record_header(io.wire_in[..5]);
    guard ok_hdr else { return pure_fail_with_alert(slot, hdr_alert, tls::TlsBackendStatus.HandshakeError); }
    let plen = plen_u16 as i64;
    let rec_total = 5 + plen;
    if ct == rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC {
        guard io.wire_in.len >= rec_total else { return tls::TlsBackendStatus.WantRead; }
        guard pure_accept_ccs_record(slot, 0, ver, io.wire_in[5..rec_total]) else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        compact_and_zeroize_wire_in(io, rec_total);
        return tls::TlsBackendStatus.Ok;
    }
    guard plen <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
    }
    guard io.wire_in.len >= rec_total else { return tls::TlsBackendStatus.WantRead; }
    guard ct == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    let klen = slot.key_len as i64;
    guard slot.early_keys_active && klen > 0 && klen <= 32 else {
        return pure_fail_with_alert(slot, tls::Alert.InternalError, tls::TlsBackendStatus.HandshakeError);
    }
    var dummy_aes = core::AesGcmKey { .. };
    var rec_hdr: u8[5] = [0; 5];
    core::ct_copy_bytes(rec_hdr[..], io.wire_in[..5]);
    let dec_len, inner_t, dec_alert, ok_dec = record_decrypt_prepared_inplace(
        slot.cipher_suite, slot.early_rx_key[..klen], dummy_aes,
        slot.early_rx_iv, slot.early_rx_seq, rec_hdr[..], io.wire_in[5..rec_total],
    );
    guard ok_dec else { return pure_fail_with_alert(slot, dec_alert, tls::TlsBackendStatus.HandshakeError); }
    let _ = tls::increment_record_seq_num(slot.early_rx_seq);
    let dec_end = 5 + dec_len;
    if inner_t == rfc::TLS_CONTENT_APPLICATION_DATA {
        let dec_u = dec_len as u64;
        let next_total = goose_core::add_sat_u64(ext.early_rx_total_bytes, dec_u);
        guard dec_len >= 0 && io.wire_in.len >= 5 && dec_len <= io.wire_in.len - 5 &&
            dec_end >= 5 && dec_end <= io.wire_in.len &&
            next_total <= slot.max_early_data_size &&
            ext.early_rx_buf.try_append(io.wire_in[5..dec_end]) else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        ext.early_rx_total_bytes = next_total;
        compact_and_zeroize_wire_in(io, rec_total);
        return tls::TlsBackendStatus.Ok;
    }
    if inner_t == rfc::TLS_CONTENT_HANDSHAKE {
        guard dec_len == 4 && io.wire_in.len >= 9 else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        guard io.wire_in[5] == rfc::TLS_HS_END_OF_EARLY_DATA &&
            io.wire_in[6] == 0 && io.wire_in[7] == 0 && io.wire_in[8] == 0 else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        transcript_update_for_hash(slot.transcript, slot.ks.hash_id, io.wire_in[5..9]);
        compact_and_zeroize_wire_in(io, rec_total);
        pure_wipe_early_rx_keys(slot);
        slot.stage = PureHsStage.ServerWaitClientFinished;
        return tls::TlsBackendStatus.Ok;
    }
    return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
}

fn pure_server_step_eoed(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    let io_i = slot.io_buf_idx as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.WantRead; }
    let io .= g_pure_tls_io_pool[io_i];
    while io.wire_in.len >= 5 && slot.stage == PureHsStage.ServerWaitEndOfEarlyData {
        let st = pure_decrypt_eoed_one_record(slot, ext, io);
        if st != tls::TlsBackendStatus.Ok { return st; }
    }
    return if slot.stage == PureHsStage.ServerWaitClientFinished {
        tls::TlsBackendStatus.Ok
    } else {
        tls::TlsBackendStatus.WantRead
    };
}

fn pure_server_step_client_cv(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var msg_t:      u8  = 0;
    var body_start: i64 = 0;
    var body_end:   i64 = 0;
    let st = pure_next_encrypted_hs_msg_span(slot, ext.hs_plain, msg_t, body_start, body_end, 16384);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    guard body_start >= 0 && body_start <= body_end && body_end <= ext.hs_plain.len else {
        ext.peer_cert_body.clear();
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    guard msg_t == rfc::TLS_HS_CERTIFICATE_VERIFY else {
        ext.peer_cert_body.clear();
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    let cv_body = ext.hs_plain[body_start..body_end];
    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cert);
    let now_unix = core::now().wall_sec;
    let ts_i, has_ts = pki_trust_store_retain_index(ext.client_cfg.trust_store);
    defer if has_ts { pki_trust_store_release(ext.client_cfg.trust_store); };
    let ok_cli = if has_ts && ts_i >= 0 && ts_i < g_tls_trust_stores.len {
        verify_client_cert_and_signature(
            ext.peer_cert_body[..], cv_body, h_to_cert[..],
            g_tls_trust_stores[ts_i].value.store, now_unix,
        )
    } else {
        false
    };
    let pc_i = if ok_cli { alloc_pure_peer_cert_slot_mt(slot) } else { -1 };
    let ok_leaf = ok_cli && pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len &&
        extract_peer_cert_chain_der(
            ext.peer_cert_body[..], g_pure_peer_cert_pool[pc_i].der, g_pure_peer_cert_pool[pc_i].extra_ders,
        );
    ext.peer_cert_body.clear();
    guard ok_cli && ok_leaf else {
        release_pure_peer_cert_mt(slot);
        return pure_fail_with_alert(slot, tls::Alert.BadCertificate, tls::TlsBackendStatus.VerifyError);
    }
    slot.peer_cert_verified = true;
    transcript_update_msg(slot.transcript, msg_t, cv_body);
    pure_commit_hs_plain_msg(ext.hs_plain, slot.hs_plain_pos, body_end);
    slot.stage = PureHsStage.ServerWaitClientFinished;
    return tls::TlsBackendStatus.Ok;
}

fn pure_server_step_fin(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    var msg_t:    u8       = 0;
    var fin_body: u8[..64] = [];
    let ext_i = hs.ext_idx as i64;
    var plain_len: i64 = 0;
    var st = tls::TlsBackendStatus.Ok;
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        st = pure_next_encrypted_hs_msg_buf(slot, ext.hs_plain, msg_t, fin_body, 64);
        plain_len = ext.hs_plain.len;
    } else {
        st = pure_next_encrypted_hs_msg_buf(slot, hs.hs_plain_small, msg_t, fin_body, 64);
        plain_len = hs.hs_plain_small.len;
    }
    guard st == tls::TlsBackendStatus.Ok else { return st; }

    let hlen = slot.ks.hash_len as i64;
    guard msg_t == rfc::TLS_HS_FINISHED else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    // RFC 8446 Section 5.1: Record Layer - No handshake bytes may cross the Finished key-change epoch.
    guard hlen > 0 && hlen <= 48 && fin_body.len == hlen && slot.hs_plain_pos == plain_len else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    var h_before_fin: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_before_fin);
    var exp_fin: u8[48] = [0; 48];
    defer core::secure_zeroize_48(exp_fin);
    guard ks_compute_finished_verify_data(
        slot.ks.hash_id, slot.ks.hash_len, slot.ks.client_hs_traffic[..hlen], h_before_fin[..], exp_fin[..hlen],
    ) && core::ct_eq_bytes(exp_fin[..hlen], fin_body[..]) else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg_for_hash(slot.transcript, slot.ks.hash_id, msg_t, fin_body[..]);
    var h_cli: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_cli);
    let _ = ks_advance_to_resumption(slot.ks, h_cli[..]);
    guard pure_install_app_keys(slot, hs) else { return tls::TlsBackendStatus.Error; }
    return tls::TlsBackendStatus.Ok;
}

inline fn pure_step_handshake_stage(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    if slot.stage == PureHsStage.ServerWaitClientHello {
        return pure_server_step_ch(slot, hs);
    }
    if slot.stage == PureHsStage.ServerNeedSniCredentials {
        return tls::TlsBackendStatus.NeedSniCredentials;
    }
    if slot.stage == PureHsStage.ServerWaitClientFinished {
        return pure_server_step_fin(slot, hs);
    }
    if slot.stage == PureHsStage.Established || slot.stage == PureHsStage.Failed {
        return tls::TlsBackendStatus.Ok;
    }
    let ext_i = hs.ext_idx as i64;
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    return match slot.stage {
        ClientInit => pure_client_step_init(slot, hs, ext),
        ClientWaitServerHello => pure_client_step_sh(slot, hs, ext),
        ClientWaitEE => pure_client_step_encrypted(slot, hs, ext),
        ClientWaitCertCr => pure_client_step_encrypted(slot, hs, ext),
        ClientWaitCert => pure_client_step_encrypted(slot, hs, ext),
        ClientWaitCV => pure_client_step_encrypted(slot, hs, ext),
        ClientWaitFinished => pure_client_step_encrypted(slot, hs, ext),
        ServerWaitEndOfEarlyData => pure_server_step_eoed(slot, ext),
        ServerWaitClientCert => pure_server_step_client_cert(slot, ext),
        ServerWaitClientCV => pure_server_step_client_cv(slot, ext),
        _ => tls::TlsBackendStatus.Ok,
    };
}

inline fn is_pure_hs_wait_status(st: tls::TlsBackendStatus) -> bool {
    return st == tls::TlsBackendStatus.WantRead ||
        st == tls::TlsBackendStatus.WantWrite ||
        st == tls::TlsBackendStatus.NeedSniCredentials;
}

fn pure_step_handshake_loop(slot: PureTlsSlot&) -> tls::TlsBackendStatus {
    if slot.stage == PureHsStage.Established { return tls::TlsBackendStatus.Ok; }
    if slot.stage == PureHsStage.Failed { return tls::TlsBackendStatus.HandshakeError; }
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else { return tls::TlsBackendStatus.HandshakeError; }
    let hs .= g_pure_tls_hs_pool[hs_i].value;
    for _ in 16 {
        let st = pure_step_handshake_stage(slot, hs);
        if st != tls::TlsBackendStatus.Ok {
            if !is_pure_hs_wait_status(st) {
                slot.stage = PureHsStage.Failed;
                wipe_pure_hs_secrets(slot);
                release_pure_hs_scratch_mt(slot);
                release_pure_server_signing_creds_mt(slot);
            }
            return st;
        }
        if slot.stage == PureHsStage.Established { return tls::TlsBackendStatus.Ok; }
    }
    return tls::TlsBackendStatus.WantRead;
}

fn pure_load_server_pem_files_cfg(
    cert_path: const u8[:],
    key_path:  const u8[:],
    out_cfg:   tls::ServerHandshakeConfig&,
) -> bool {
    guard cert_path.len > 0 && key_path.len > 0 else { return false; }
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    defer core::secure_zeroize_slice(cert_pem[..]);
    defer core::secure_zeroize_slice(key_pem[..]);
    guard read_file(cert_path, cert_pem) && read_file(key_path, key_pem) else { return false; }
    return tls::load_server_credentials_pem(cert_pem[..], key_pem[..], out_cfg);
}

fn pure_init_server_key_and_cert(
    slot:    PureTlsSlot&,
    ext:     PureTlsHsExt&,
    cfg:     const tls::TlsBackendConfig&,
    pem_cfg: tls::ServerHandshakeConfig&,
) -> tls::TlsBackendStatus {
    if cfg.cert_der.len > 0 {
        guard ext.cert_der.try_set(cfg.cert_der[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        slot.priv_seed = cfg.priv_seed;
        return tls::TlsBackendStatus.Ok;
    }
    if pem_cfg.cert_der.len > 0 {
        guard ext.cert_der.try_set(pem_cfg.cert_der[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        ext.extra_certs_der = copy(pem_cfg.extra_certs_der);
        slot.priv_seed = pem_cfg.priv_seed;
        slot.key_kind = pem_cfg.key_kind;
        slot.rsa_key_slot = pem_cfg.rsa_key_slot;
        slot.rsa_key_gen = pem_cfg.rsa_key_gen;
        slot.owns_rsa_key_slot = pem_cfg.rsa_key_slot >= 0;
        pem_cfg.rsa_key_slot = -1;
        pem_cfg.rsa_key_gen = 0;
        return tls::TlsBackendStatus.Ok;
    }
    return if cfg.defer_sni_credentials {
        tls::TlsBackendStatus.Ok
    } else {
        tls::TlsBackendStatus.HandshakeError
    };
}

fn pure_init_server_trust_and_ocsp(
    slot:      PureTlsSlot&,
    ext:       PureTlsHsExt&,
    cfg:       const tls::TlsBackendConfig&,
    ca_handle: tls::TrustStoreHandle,
) -> tls::TlsBackendStatus {
    if slot.client_auth_mode != tls::TlsClientAuthMode.None {
        guard tls::trust_store_len(ca_handle) > 0 && tls::trust_store_retain(ca_handle) else {
            return tls::TlsBackendStatus.VerifyError;
        }
        ext.client_cfg_set = true;
        ext.client_cfg.trust_store = ca_handle;
        slot.ca_policy_hash = tls::trust_store_policy_hash(ca_handle);
    } else if tls::trust_store_len(ca_handle) > 0 {
        slot.ca_policy_hash = tls::trust_store_policy_hash(ca_handle);
    }
    if tls::tls_ocsp_staple_is_valid(cfg.stapled_ocsp) {
        guard tls::tls_ocsp_staple_retain(cfg.stapled_ocsp) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        slot.stapled_ocsp = cfg.stapled_ocsp;
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_init_server_credentials(
    slot:      PureTlsSlot&,
    hs:        PureTlsHsScratch&,
    cfg:       const tls::TlsBackendConfig&,
    pem_cfg:   tls::ServerHandshakeConfig&,
    ca_handle: tls::TrustStoreHandle,
) -> tls::TlsBackendStatus {
    let has_ocsp = tls::tls_ocsp_staple_is_valid(cfg.stapled_ocsp);
    let needs_ext = cfg.cert_der.len > 0 ||
        cfg.cert_pem_file.len > 0 ||
        cfg.key_pem_file.len > 0 ||
        slot.client_auth_mode != tls::TlsClientAuthMode.None ||
        cfg.stapled_sct_list.len > 0 ||
        has_ocsp ||
        cfg.ech_server_config_der.len > 0 ||
        cfg.ech_retry_configs.len > 0 ||
        slot.enable_cert_compression ||
        slot.enable_early_data;
    if !needs_ext {
        guard cfg.defer_sni_credentials else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        if tls::trust_store_len(ca_handle) > 0 {
            slot.ca_policy_hash = tls::trust_store_policy_hash(ca_handle);
        }
        return tls::TlsBackendStatus.Ok;
    }
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsBackendStatus.Error; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    let kc_st = pure_init_server_key_and_cert(slot, ext, cfg, pem_cfg);
    guard kc_st == tls::TlsBackendStatus.Ok else { return kc_st; }
    let to_st = pure_init_server_trust_and_ocsp(slot, ext, cfg, ca_handle);
    guard to_st == tls::TlsBackendStatus.Ok else { return to_st; }
    guard ext.stapled_sct_list.try_set(cfg.stapled_sct_list[..]) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    guard ext.ech_server_config_der.try_set(cfg.ech_server_config_der[..]) &&
        ext.ech_retry_configs.try_set(cfg.ech_retry_configs[..]) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    ext.ech_server_priv_key = cfg.ech_server_priv_key;
    return tls::TlsBackendStatus.Ok;
}

fn pure_init_client_credentials(
    hs:        PureTlsHsScratch&,
    cfg:       const tls::TlsBackendConfig&,
    pem_cfg:   tls::ServerHandshakeConfig&,
    ca_handle: tls::TrustStoreHandle,
) -> tls::TlsBackendStatus {
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsBackendStatus.Error; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    ext.client_cfg_set = true;
    ext.client_cfg.insecure_skip_verify = cfg.insecure_skip_verify;
    ext.client_cfg.use_system_roots = cfg.use_system_roots;
    ext.client_cfg.enable_pq_hybrid = cfg.enable_pq_hybrid;
    ext.client_cfg.ech_grease = cfg.ech_grease;
    ext.client_cfg.enable_early_data = cfg.enable_early_data;
    ext.client_cfg.enable_cert_compression = cfg.enable_cert_compression;
    ext.client_cfg.enable_session_tickets = cfg.enable_session_tickets;
    ext.client_cfg.require_ocsp_stapling = cfg.require_ocsp_stapling;
    ext.client_cfg.ct_policy = cfg.ct_policy;
    ext.client_cfg.ct_min_valid_scts = cfg.ct_min_valid_scts;
    ext.client_cfg.ct_require_operator_diversity = cfg.ct_require_operator_diversity;
    ext.client_cfg.ct_use_default_logs = cfg.ct_use_default_logs;
    ext.client_cfg.ct_log_store = cfg.ct_log_store;
    ext.client_cfg.port = cfg.port;
    ext.client_cfg.tenant_hash = cfg.tenant_hash;
    let _ = ext.client_cfg.server_name.try_set(cfg.server_name[..]);
    let _ = ext.client_cfg.alpn.try_set(hs.alpn_csv[..]);
    ext.client_cfg.crl = if tls::crl_retain(cfg.crl) { cfg.crl } else { tls::CrlHandle { .. } };
    let _ = ext.client_cfg.keylog_file.try_set(cfg.keylog_file[..]);
    let _ = ext.client_cfg.ech_config_list.try_set(cfg.ech_config_list[..]);
    if pem_cfg.cert_der.len > 0 {
        guard ext.client_cfg.client_cert_der.try_set(pem_cfg.cert_der[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        ext.client_cfg.client_chain_der = copy(pem_cfg.extra_certs_der);
        ext.client_cfg.client_priv_seed = pem_cfg.priv_seed;
        ext.client_cfg.client_key_kind = pem_cfg.key_kind;
        ext.client_cfg.client_rsa_key_slot = pem_cfg.rsa_key_slot;
        ext.client_cfg.client_rsa_key_gen = pem_cfg.rsa_key_gen;
        ext.owns_client_rsa_key_slot = pem_cfg.rsa_key_slot >= 0;
        pem_cfg.rsa_key_slot = -1;
        pem_cfg.rsa_key_gen = 0;
    } else if cfg.cert_der.len > 0 {
        guard ext.client_cfg.client_cert_der.try_set(cfg.cert_der[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        ext.client_cfg.client_priv_seed = cfg.priv_seed;
        ext.client_cfg.client_key_kind = cfg.key_kind;
    }
    ext.client_cfg.trust_store = if tls::trust_store_retain(ca_handle) {
        ca_handle
    } else {
        tls::TrustStoreHandle { .. }
    };
    return tls::TlsBackendStatus.Ok;
}

fn open_pure_endpoint_locked(
    cfg:       const tls::TlsBackendConfig&,
    is_server: bool,
    pem_cfg:   tls::ServerHandshakeConfig&,
    ca_handle: tls::TrustStoreHandle,
) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx, gen = alloc_pure_tls_slot();
    let idx_i = idx as i64;
    var committed = false;
    defer if !committed && idx_i >= 0 { reset_and_wipe_pure_slot_locked(idx_i); };
    guard idx_i >= 0 && idx_i < g_pure_tls_slots.len else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
    }
    let slot .= g_pure_tls_slots[idx_i].value;
    slot.is_server = is_server;
    slot.defer_sni_credentials = is_server && cfg.defer_sni_credentials;
    slot.enable_pq_hybrid = cfg.enable_pq_hybrid;
    slot.allowed_groups = cfg.allowed_groups;
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    slot.client_auth_mode = eff_auth;
    slot.require_client_cert = eff_auth == tls::TlsClientAuthMode.Required;
    slot.require_alpn_match = cfg.require_alpn_match;
    slot.allow_missing_alpn = cfg.allow_missing_alpn;
    slot.enable_early_data = is_server && cfg.enable_early_data;
    slot.max_early_data_size = if slot.enable_early_data {
        min(cfg.max_early_data_size, 16384)
    } else {
        0
    };
    slot.enable_cert_compression = cfg.enable_cert_compression;
    slot.compressed_cert_algo = if cfg.cert_compression_algo != 0 {
        cfg.cert_compression_algo
    } else if is_server && cfg.enable_cert_compression {
        rfc::CERT_COMPRESSION_BROTLI
    } else {
        0
    };
    slot.psk_policy = if is_server && cfg.enable_session_tickets {
        ServerPskPolicy.AllowStatelessOnly
    } else {
        ServerPskPolicy.DisableResumption
    };
    slot.stage = if is_server { PureHsStage.ServerWaitClientHello } else { PureHsStage.ClientInit };
    let _ = slot.server_name.try_set(cfg.server_name[..]);
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
    }
    let hs .= g_pure_tls_hs_pool[hs_i].value;
    let _ = hs.keylog_file.try_set(cfg.keylog_file[..]);
    decode_alpn_wire_to_csv(cfg.alpn_wire[..], hs.alpn_csv);
    let cred_st = if is_server {
        pure_init_server_credentials(slot, hs, cfg, pem_cfg, ca_handle)
    } else {
        pure_init_client_credentials(hs, cfg, pem_cfg, ca_handle)
    };
    guard cred_st == tls::TlsBackendStatus.Ok else {
        return tls::TlsEndpoint { .. }, cred_st;
    }
    committed = true;
    return tls::TlsEndpoint {
        kind:        cfg.kind,
        active_kind: tls::TlsBackendKind.PureGoose,
        is_server:   is_server,
        established: false,
        closed:      false,
        pure_slot:   idx,
        pure_gen:    gen,
        native_id:   -1,
    }, tls::TlsBackendStatus.Ok;
}

fn open_pure_endpoint(cfg: const tls::TlsBackendConfig&, is_server: bool) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    if cfg.allowed_groups.len > 0 {
        var grp_check: u8[..128] = [];
        guard tls::format_ossl_groups_list(cfg.allowed_groups[..], grp_check) else {
            return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
        }
    }
    let has_pem = cfg.cert_pem_file.len > 0 && cfg.key_pem_file.len > 0;
    let half_pem = (cfg.cert_pem_file.len > 0) != (cfg.key_pem_file.len > 0);
    guard !half_pem else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.HandshakeError;
    }
    if is_server && !cfg.defer_sni_credentials && cfg.cert_der.len == 0 && !has_pem {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.HandshakeError;
    }
    var pem_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(pem_cfg);
    if cfg.cert_der.len == 0 && has_pem {
        guard pure_load_server_pem_files_cfg(cfg.cert_pem_file[..], cfg.key_pem_file[..], pem_cfg) else {
            return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.HandshakeError;
        }
    }
    var ca_handle = cfg.trust_store;
    var owns_ca = false;
    defer if owns_ca { tls::trust_store_release(ca_handle); };
    let eff_auth = tls::effective_client_auth_mode(cfg.client_auth_mode, cfg.require_client_cert);
    let need_ca_file = tls::trust_store_len(ca_handle) == 0 &&
        cfg.ca_file.len > 0 &&
        ((is_server && eff_auth != tls::TlsClientAuthMode.None) || (!is_server && !cfg.insecure_skip_verify));
    if need_ca_file {
        let new_h, ok_alloc = tls::trust_store_alloc();
        guard ok_alloc else { return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.VerifyError; }
        ca_handle = new_h;
        owns_ca = true;
        let _, ok_ca = tls::trust_store_load_pem_file(ca_handle, cfg.ca_file[..]);
        guard ok_ca else { return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.VerifyError; }
    }
    return open_pure_endpoint_locked(cfg, is_server, pem_cfg, ca_handle);
}

fn open_native_endpoint_checked(
    cfg:       const tls::TlsBackendConfig&,
    is_server: bool,
    open_kind: i32,
) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    let clean_sni, is_ip_sni, ok_sni = normalize_native_server_name(cfg.server_name[..]);
    guard ok_sni else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.VerifyError;
    }
    var nid:        i64 = -1;
    var active_i32: i32 = open_kind;
    if cfg.allowed_groups.len > 0 {
        guard open_kind == NATIVE_KIND_OPENSSL else {
            return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Unavailable;
        }
        var ossl_groups: u8[..128] = [];
        guard tls::format_ossl_groups_list(cfg.allowed_groups[..], ossl_groups) else {
            return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
        }
        var grp_open_st = tls::TlsBackendStatus.Ok;
        nid, grp_open_st = open_native_ossl_ep_with_groups(
            cfg, is_server, clean_sni, is_ip_sni, ossl_groups[..],
        );
        guard nid > 0 && grp_open_st == tls::TlsBackendStatus.Ok else {
            return tls::TlsEndpoint { .. }, grp_open_st;
        }
        active_i32 = NATIVE_KIND_OPENSSL;
    } else {
        var st_i32: i32 = 0;
        nid = native_tls_backend_open(
            open_kind,
            if is_server { 1 } else { 0 },
            pack_native_verify_flags(cfg, is_ip_sni),
            min_version_to_native_i32(cfg.min_version),
            clean_sni,
            cfg.alpn_wire[..],
            cfg.ca_file[..],
            cfg.cert_pem_file[..],
            cfg.key_pem_file[..],
            st_i32,
            active_i32,
        );
        guard nid > 0 && st_i32 == 0 else {
            return tls::TlsEndpoint { .. }, native_i32_to_status(st_i32);
        }
        if cfg.keylog_file.len > 0 {
            let _ = native_tls_backend_set_keylog(nid, cfg.keylog_file[..]);
        }
    }
    let active_kind = native_i32_to_kind(active_i32);
    let disallow_st = cfg.kind == tls::TlsBackendKind.Auto || cfg.kind == tls::TlsBackendKind.SystemOnly;
    if disallow_st && active_kind == tls::TlsBackendKind.SystemSecureTransport {
        native_tls_backend_close(nid);
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Unavailable;
    }
    if is_server && tls::tls_ocsp_staple_len(cfg.stapled_ocsp) > 0 {
        var ocsp_buf: u8[..4096] = [];
        guard tls::tls_ocsp_staple_read_into(cfg.stapled_ocsp, ocsp_buf) else {
            native_tls_backend_close(nid);
            return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
        }
        let ocsp_st = native_tls_backend_set_ocsp_response(nid, ocsp_buf[..]);
        guard ocsp_st == 0 else {
            native_tls_backend_close(nid);
            return tls::TlsEndpoint { .. }, native_i32_to_status(ocsp_st);
        }
    }
    return tls::TlsEndpoint {
        kind:        cfg.kind,
        active_kind: active_kind,
        is_server:   is_server,
        established: false,
        closed:      false,
        pure_slot:   -1,
        native_id:   nid,
    }, tls::TlsBackendStatus.Ok;
}

fn open_endpoint_with_role(
    cfg:       const tls::TlsBackendConfig&,
    is_server: bool,
) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    if should_route_to_pure_backend(cfg, is_server) {
        return open_pure_endpoint(cfg, is_server);
    }
    if cfg.kind != tls::TlsBackendKind.Auto && native_backend_rejects_cfg(cfg, is_server) {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Unavailable;
    }
    let open_kind, has_native = resolve_native_open_kind(cfg, is_server);
    if !has_native {
        if cfg.kind == tls::TlsBackendKind.Auto {
            return open_pure_endpoint(cfg, is_server);
        }
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Unavailable;
    }
    let ep, native_st = open_native_endpoint_checked(cfg, is_server, open_kind);
    if cfg.kind == tls::TlsBackendKind.Auto && native_st == tls::TlsBackendStatus.Unavailable {
        return open_pure_endpoint(cfg, is_server);
    }
    return ep, native_st;
}

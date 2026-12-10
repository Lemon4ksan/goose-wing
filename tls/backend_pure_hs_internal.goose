// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal PureGoose sans-IO client and server handshake state machine steps.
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
import .types;
import .x509;
import .pem;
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

fn pure_client_build_initial_ch(
    slot:   PureTlsSlot&,
    hs:     PureTlsHsScratch&,
    ext:    PureTlsHsExt&,
    out_ch: u8[..4096]&,
) -> bool {
    var psk_ticket:  u8[..1536] = [];
    var psk_age_add: u32        = 0;
    var psk_suite:   u16        = 0;
    slot.psk_secret.clear();
    let use_ech = ext.client_cfg.ech_config_list.len > 0;
    slot.port = ext.client_cfg.port;
    slot.tenant_hash = ext.client_cfg.tenant_hash;
    slot.alpn_hash = compute_alpn_scope_hash(hs.alpn_csv[..]);
    slot.policy_hash = compute_client_policy_hash(ext.client_cfg);
    slot.has_psk_ticket = !use_ech &&
        ext.client_cfg.enable_session_tickets &&
        lookup_client_ticket_for_ch(
            ext.client_cfg.server_name[..], psk_ticket, slot.psk_secret, psk_age_add, psk_suite,
            0, slot.port, slot.tenant_hash, slot.alpn_hash, slot.policy_hash,
        );
    slot.psk_hash_len = if slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(psk_suite) == 48 {
        48
    } else {
        32
    };
    let pq_pub_slice = if slot.offered_pq_ch { ext.pq_pub[..] } else { "" };
    if use_ech {
        return build_ech_sealed_client_hello(
            ext.client_cfg, slot.client_random, slot.eph_pub, slot.offered_pq_ch,
            pq_pub_slice, "", "", false, ext.ech_state, out_ch,
        );
    }
    // RFC 9113 Section 9.2.3: Post-Handshake Authentication - Suppress post_handshake_auth when "h2" is offered.
    let offer_pha = ext.client_cfg.client_cert_der.len > 0 && !alpn_csv_contains_proto(hs.alpn_csv[..], "h2");
    let request_sct = ext.client_cfg.ct_policy != tls::CtPolicy.Disabled;
    var ch_payload: u8[..4096] = [];
    build_client_hello_payload(
        slot.client_random, slot.eph_pub, ext.client_cfg.server_name[..], hs.alpn_csv[..], ch_payload,
        psk_ticket[..], psk_age_add, slot.offered_pq_ch, pq_pub_slice,
        "", "", offer_pha, slot.psk_hash_len, "", request_sct,
    );
    guard frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch_payload[..], out_ch) else {
        return false;
    }
    if slot.has_psk_ticket {
        patch_client_hello_psk_binder(out_ch, slot.psk_secret[..], psk_suite);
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
    slot.offered_group = rfc::GROUP_X25519;
    slot.offered_pq_ch = ext.client_cfg.enable_pq_hybrid;

    var ch_msg: u8[..4096] = [];
    guard pure_client_build_initial_ch(slot, hs, ext, ch_msg) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    let io_i = ensure_pure_io_bufs(slot);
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
    if ext.ech_state.active {
        let exp_hrr, ok_hc = compute_ech_confirm_from_transcript(
            ext.ech_state.inner_random, ext.ech_state.inner_tr, hrr_raw_msg, true, ks_hrr.hash_id,
        );
        guard ok_hc && ech_fsm_on_server_hello(
            ext.ech_state.fsm, tls::EchServerHelloType.HelloRetryRequest,
            sh.has_ech_ext, sh.ech_ext_data[..], exp_hrr, ext.ech_state.retry_configs,
        ) else { return false; }
        guard transcript_replace_with_message_hash(ext.ech_state.inner_tr, ks_hrr.hash_id, ks_hrr.hash_len) else {
            return false;
        }
        transcript_update(ext.ech_state.inner_tr, hrr_raw_msg);
        return build_ech_sealed_client_hello(
            ext.client_cfg, slot.client_random, slot.eph_pub, slot.offered_pq_ch,
            pq_pub_slice, sh.hrr_cookie[..], nist_pub, true, ext.ech_state, out_ch2,
        );
    }

    // RFC 9113 Section 9.2.3: Post-Handshake Authentication - Suppress post_handshake_auth when "h2" is offered.
    let offer_pha = ext.client_cfg.client_cert_der.len > 0 && !alpn_csv_contains_proto(hs.alpn_csv[..], "h2");
    let request_sct = ext.client_cfg.ct_policy != tls::CtPolicy.Disabled;
    var ch2_payload: u8[..4096] = [];
    build_client_hello_payload(
        slot.client_random, slot.eph_pub, ext.client_cfg.server_name[..], hs.alpn_csv[..],
        ch2_payload, "", 0, slot.offered_pq_ch, pq_pub_slice,
        "", sh.hrr_cookie[..], offer_pha, 32, nist_pub, request_sct,
    );
    return frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, ch2_payload[..], out_ch2);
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
    if sh.psk_resumed || (sh.has_ech_ext && !ext.ech_state.active) {
        return pure_fail_with_alert(slot, tls::Alert.UnsupportedExtension, tls::TlsBackendStatus.HandshakeError);
    }
    guard validate_live_client_sh(sh, slot.client_random) &&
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
        let init_shares: u16[2] = [rfc::GROUP_X25519_MLKEM768, rfc::GROUP_X25519];
        let grp_start = if ext.client_cfg.enable_pq_hybrid { 0 } else { 1 };
        guard validate_hrr_selected_group(sh.selected_group, all_groups[grp_start..], init_shares[grp_start..]) else {
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
    }

    slot.has_psk_ticket = false;
    core::secure_zeroize_slice(slot.psk_secret[..]);
    slot.psk_secret.clear();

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
    let io_i = ensure_pure_io_bufs(slot);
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
    guard validate_live_client_sh(sh, slot.client_random) &&
        hrr_suite_ok &&
        group_ok &&
        verify_ech_server_hello_acceptance(ext.ech_state, sh, sh_msg[..], slot.transcript) else {
        return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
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

fn pure_client_step_ee(slot: PureTlsSlot&, hs: PureTlsHsScratch&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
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
    let allow_ech_retry = ext.ech_state.active && ext.ech_state.fsm.mode == tls::EchHandshakeMode.Bypassed;
    guard parse_encrypted_extensions_alpn(
        ext.hs_msg_body[..], slot.selected_alpn, hs.alpn_csv[..], sni_st, allow_ech_retry,
    ) else {
        let alert = classify_ee_failure_alert(ext.hs_msg_body[..]);
        return pure_fail_with_alert(slot, alert, tls::TlsBackendStatus.HandshakeError);
    }
    if slot.require_alpn_match && slot.selected_alpn.len == 0 {
        return pure_fail_with_alert(
            slot, tls::Alert.NoApplicationProtocol, tls::TlsBackendStatus.HandshakeError,
        );
    }
    if ext.ech_state.active {
        var entries: tls::ExtensionEntry[..64] = [];
        guard tls::parse_extensions_block(ext.hs_msg_body[..], entries) else {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        let ech_ext_data, has_ech_ext = tls::find_extension(entries, rfc::EXT_ENCRYPTED_CLIENT_HELLO);
        guard tls::ech_fsm_on_encrypted_extensions(
            ext.ech_state.fsm, has_ech_ext, ech_ext_data, ext.ech_state.retry_configs,
        ) else {
            return pure_fail_with_alert(slot, tls::Alert.UnsupportedExtension, tls::TlsBackendStatus.HandshakeError);
        }
    }
    transcript_update_msg(slot.transcript, rfc::TLS_HS_ENCRYPTED_EXTENSIONS, ext.hs_msg_body[..]);
    slot.stage = if slot.psk_resumed { PureHsStage.ClientWaitFinished } else { PureHsStage.ClientWaitCertCr };
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_cert(slot: PureTlsSlot&, ext: PureTlsHsExt&, msg_t: u8) -> tls::TlsBackendStatus {
    if msg_t == rfc::TLS_HS_COMPRESSED_CERTIFICATE {
        transcript_update_msg(slot.transcript, msg_t, ext.hs_msg_body[..]);
        let offered_comp: u16[3] = [
            rfc::CERT_COMPRESSION_BROTLI,
            rfc::CERT_COMPRESSION_ZSTD,
            rfc::CERT_COMPRESSION_ZLIB,
        ];
        guard decompress_incoming_certificate(
            ext.hs_msg_body[..], ext.peer_cert_body, offered_comp[..],
        ) else {
            return pure_fail_with_alert(slot, tls::Alert.BadCertificate, tls::TlsBackendStatus.VerifyError);
        }
        slot.stage = PureHsStage.ClientWaitCV;
        return tls::TlsBackendStatus.Ok;
    }
    guard msg_t == rfc::TLS_HS_CERTIFICATE else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    guard ext.peer_cert_body.try_set(ext.hs_msg_body[..]) else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg(slot.transcript, msg_t, ext.hs_msg_body[..]);
    slot.stage = PureHsStage.ClientWaitCV;
    return tls::TlsBackendStatus.Ok;
}

fn pure_client_step_cert_cr(slot: PureTlsSlot&, ext: PureTlsHsExt&, msg_t: u8) -> tls::TlsBackendStatus {
    if msg_t == rfc::TLS_HS_CERTIFICATE_REQUEST {
        guard tls::parse_certificate_request(ext.hs_msg_body[..], false, ext.cert_req) else {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        transcript_update_msg(slot.transcript, msg_t, ext.hs_msg_body[..]);
        slot.cert_req_received = true;
        slot.stage = PureHsStage.ClientWaitCert;
        return tls::TlsBackendStatus.Ok;
    }
    return pure_client_step_cert(slot, ext, msg_t);
}

fn pure_client_verify_cv(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cert);

    var saved_sni: u8[..256] = ext.client_cfg.server_name;
    defer { ext.client_cfg.server_name = saved_sni; };
    if ext.ech_state.active && ext.ech_state.fsm.mode != tls::EchHandshakeMode.Accepted {
        guard ext.client_cfg.server_name.try_set(ext.ech_state.cfg.public_name[..]) else {
            return tls::TlsBackendStatus.Error;
        }
    }

    let ok_v = verify_server_cert_and_signature(
        ext.peer_cert_body[..], ext.hs_msg_body[..], h_to_cert[..], ext.client_cfg, 0xFFFF,
    );
    let pc_i = if ok_v { alloc_pure_peer_cert_slot(slot) } else { -1 };
    let ok_leaf = ok_v && pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len &&
        extract_leaf_cert_der(ext.peer_cert_body[..], g_pure_peer_cert_pool[pc_i].der);
    if !ok_v || !ok_leaf {
        let cert_alert = classify_cert_failure_alert(ext.peer_cert_body[..]);
        ext.peer_cert_body.clear();
        release_pure_peer_cert(slot);
        return pure_fail_with_alert(slot, cert_alert, tls::TlsBackendStatus.VerifyError);
    }
    ext.peer_cert_body.clear();
    transcript_update_msg(slot.transcript, rfc::TLS_HS_CERTIFICATE_VERIFY, ext.hs_msg_body[..]);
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
    var sig_buf: u8[..128] = [];
    let sig_scheme, ok_sig = sign_certificate_verify(
        ext.client_cfg.client_cert_der[..], ext.client_cfg.client_priv_seed, cv_input[..cv_len], sig_buf,
    );
    // RFC 8446 Section 4.4.3: Certificate Verify - Selected scheme must appear in CertificateRequest.signature_algorithms.
    guard ok_sig && ext.cert_req.sig_algorithms.contains(sig_scheme) else { return false; }

    var cv_pay: u8[..512] = [];
    guard tls::encode_client_certificate_verify(cv_pay, sig_scheme, sig_buf[..]) else { return false; }
    var cv_msg: u8[..512] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) &&
        pure_seal_hs_to_wire(slot, cv_msg[..]) else {
        return false;
    }
    transcript_update(slot.transcript, cv_msg[..]);
    return true;
}

fn pure_emit_finished_msg(
    slot:           PureTlsSlot&,
    traffic_secret: const u8[48]&,
    hid:            u8,
    update_all:     bool,
) -> bool {
    let hlen = slot.ks.hash_len as i64;
    guard hlen >= 0 && hlen <= 48 else { return false; }
    var h_before: u8[..48] = [];
    transcript_current_hash(slot.transcript, hid, h_before);
    var fin_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(fin_vd);
    guard ks_compute_finished_verify_data(
        hid, slot.ks.hash_len, traffic_secret[..hlen], h_before[..], fin_vd[..hlen],
    ) else { return false; }
    var fin_msg: u8[64] = [0; 64];
    fin_msg[0] = rfc::TLS_HS_FINISHED;
    fin_msg[3] = slot.ks.hash_len;
    let total_len = 4 + hlen;
    core::ct_copy_bytes(fin_msg[4..total_len], fin_vd[..hlen]);
    let msg_slice = fin_msg[..total_len];
    guard pure_seal_hs_to_wire(slot, msg_slice) else { return false; }
    if update_all {
        transcript_update(slot.transcript, msg_slice);
    } else {
        transcript_update_for_hash(slot.transcript, hid, msg_slice);
    }
    return true;
}

fn pure_client_finish_hs(slot: PureTlsSlot&, hs: PureTlsHsScratch&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    let hlen = slot.ks.hash_len as i64;
    guard hlen >= 0 && hlen <= 48 && ext.hs_msg_body.len == hlen else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    // RFC 8446 Section 5.1: Record Layer - No handshake bytes may cross the Finished key-change epoch.
    guard slot.hs_plain_pos == ext.hs_plain.len else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    var h_to_cv: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cv);
    var exp_srv_fin: u8[48] = [0; 48];
    defer core::secure_zeroize_48(exp_srv_fin);
    guard ks_compute_finished_verify_data(
        slot.ks.hash_id, slot.ks.hash_len, slot.ks.server_hs_traffic[..hlen], h_to_cv[..], exp_srv_fin[..hlen],
    ) && core::ct_eq_bytes(exp_srv_fin[..hlen], ext.hs_msg_body[..]) else {
        return pure_fail_with_alert(slot, tls::Alert.DecryptError, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg(slot.transcript, rfc::TLS_HS_FINISHED, ext.hs_msg_body[..]);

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
    var msg_t: u8 = 0;
    let st = pure_next_encrypted_hs_msg_buf(slot, ext.hs_plain, msg_t, ext.hs_msg_body);
    guard st == tls::TlsBackendStatus.Ok else { return st; }

    if slot.stage == PureHsStage.ClientWaitEE {
        guard msg_t == rfc::TLS_HS_ENCRYPTED_EXTENSIONS else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        return pure_client_step_ee(slot, hs, ext);
    }
    if slot.stage == PureHsStage.ClientWaitCertCr {
        return pure_client_step_cert_cr(slot, ext, msg_t);
    }
    if slot.stage == PureHsStage.ClientWaitCert {
        return pure_client_step_cert(slot, ext, msg_t);
    }
    if slot.stage == PureHsStage.ClientWaitCV {
        guard msg_t == rfc::TLS_HS_CERTIFICATE_VERIFY else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        return pure_client_verify_cv(slot, ext);
    }
    guard msg_t == rfc::TLS_HS_FINISHED else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    return pure_client_finish_hs(slot, hs, ext);
}

inline fn pure_server_emit_cert_req(slot: PureTlsSlot&) -> bool {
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
    guard cr_msg.try_append(cr_payload[..]) && pure_seal_hs_to_wire(slot, cr_msg[..]) else { return false; }
    transcript_update(slot.transcript, cr_msg[..]);
    return true;
}

fn pure_sign_cached_cv<B>(
    cred:    const PureParsedServerCred&,
    cv_msg:  const u8[:],
    out_sig: B&,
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
        cred.cert_der[..], cred.priv_seed, cv_msg, out_sig, cred.rsa_key_slot, cred.rsa_key_gen,
    );
}

fn pure_server_emit_cv_msg(slot: PureTlsSlot&, hid: u8, sig_scheme: u16, sig: const u8[:]) -> bool {
    var cv_pay: u8[..1024] = [];
    guard tls::encode_client_certificate_verify(cv_pay, sig_scheme, sig) else { return false; }
    var cv_msg: u8[..1024] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) &&
        pure_seal_hs_to_wire(slot, cv_msg[..]) else {
        return false;
    }
    transcript_update_for_hash(slot.transcript, hid, cv_msg[..]);
    return true;
}

fn pure_server_emit_cert_and_cv(slot: PureTlsSlot&, hs: const PureTlsHsScratch&) -> bool {
    defer release_pure_server_signing_creds(slot);
    let hid = slot.ks.hash_id;
    let ext_i = hs.ext_idx as i64;
    var has_sct = false;
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        has_sct = g_pure_tls_hs_ext_pool[ext_i].stapled_sct_list.len > 0;
    }
    let ci = slot.cred_cache_idx as i64;
    if ci >= 0 && ci < g_pure_parsed_creds.len &&
        g_pure_parsed_creds[ci].in_use &&
        slot.compressed_cert_algo == 0 &&
        !has_sct {
        let cred .= g_pure_parsed_creds[ci];
        guard pure_seal_hs_to_wire(slot, cred.encoded_cert_msg[..]) else { return false; }
        transcript_update_for_hash(slot.transcript, hid, cred.encoded_cert_msg[..]);
        var h_to_cert: u8[..48] = [];
        transcript_current_hash(slot.transcript, hid, h_to_cert);
        var cv_input: u8[160] = [0; 160];
        let cv_len, ok_cv = tls::build_certificate_verify_message(true, h_to_cert[..], cv_input[..]);
        guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
        var sig_buf: u8[..512] = [];
        let sig_scheme, ok_sig = pure_sign_cached_cv(cred, cv_input[..cv_len], sig_buf);
        guard ok_sig else { return false; }
        return pure_server_emit_cv_msg(slot, hid, sig_scheme, sig_buf[..]);
    }

    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    var cert_msg: u8[..20480] = [];
    guard encode_server_cert_with_optional_compression(
        ext.cert_der[..],
        ext.extra_certs_der[..],
        slot.compressed_cert_algo,
        ext.compressed_cert_data[..],
        slot.negotiated_cert_comp_algo,
        cert_msg,
        ext.stapled_sct_list[..],
    ) && pure_seal_hs_to_wire(slot, cert_msg[..]) else {
        return false;
    }
    transcript_update_for_hash(slot.transcript, hid, cert_msg[..]);

    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, hid, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = tls::build_certificate_verify_message(true, h_to_cert[..], cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
    var sig_buf: u8[..512] = [];
    let sig_scheme, ok_sig = sign_certificate_verify(
        ext.cert_der[..], slot.priv_seed, cv_input[..cv_len],
        sig_buf, slot.rsa_key_slot, slot.rsa_key_gen,
    );
    guard ok_sig else { return false; }
    return pure_server_emit_cv_msg(slot, hid, sig_scheme, sig_buf[..]);
}

fn pure_server_emit_encrypted_flight(slot: PureTlsSlot&, hs: const PureTlsHsScratch&) -> bool {
    let hid = slot.ks.hash_id;
    var ee_ext: u8[..264] = [];
    if slot.selected_alpn.len > 0 {
        encode_alpn_extension_from_csv(ee_ext, slot.selected_alpn[..]);
    }
    var ee_msg: u8[..280] = [];
    guard ee_msg.try_push(rfc::TLS_HS_ENCRYPTED_EXTENSIONS) else { return false; }
    ee_msg.append_u24_be(core::add_sat_i64(2, ee_ext.len) as u32);
    ee_msg.append_u16_be(ee_ext.len as u16);
    guard ee_msg.try_append(ee_ext[..]) && pure_seal_hs_to_wire(slot, ee_msg[..]) else { return false; }
    transcript_update_for_hash(slot.transcript, hid, ee_msg[..]);

    if !slot.psk_resumed {
        if slot.require_client_cert {
            guard pure_server_emit_cert_req(slot) else { return false; }
        }
        guard pure_server_emit_cert_and_cv(slot, hs) else { return false; }
    } else {
        release_pure_server_signing_creds(slot);
    }

    return pure_emit_finished_msg(slot, slot.ks.server_hs_traffic, hid, false);
}

fn pure_server_emit_hrr(
    slot:      PureTlsSlot&,
    ch_choice: const ServerClientHelloChoice&,
) -> tls::TlsBackendStatus {
    var hrr_pay: u8[..256] = [];
    build_hrr_payload(ch_choice.session_id[..], ch_choice.cipher_suite, ch_choice.selected_group, hrr_pay);
    var hrr_msg: u8[..280] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, hrr_pay[..], hrr_msg) else {
        return tls::TlsBackendStatus.Error;
    }
    let ccs: u8[6] = [rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    guard pure_append_plaintext_hs(io.wire_out, hrr_msg[..], 0x03) &&
        io.wire_out.try_append(ccs[..]) else {
        return tls::TlsBackendStatus.Error;
    }
    var ks_hrr, ok_kshr = ks_init(ch_choice.cipher_suite);
    defer ks_zeroize(ks_hrr);
    guard ok_kshr &&
        transcript_replace_with_message_hash(slot.transcript, ks_hrr.hash_id, ks_hrr.hash_len) else {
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
    let alpn_policy = if slot.require_alpn_match {
        ServerAlpnPolicy.RequireMatch
    } else {
        ServerAlpnPolicy.Optional
    };
    let pq_policy = if slot.enable_pq_hybrid {
        ServerPqPolicy.PreferX25519Mlkem768
    } else {
        ServerPqPolicy.Disabled
    };
    let comp_algo = if req_sig != 0 { slot.compressed_cert_algo } else { 0 };
    return parse_server_client_hello(
        hs.pending_ch_msg[..], hs.alpn_csv[..], req_sig, comp_algo, hrr_mode,
        out_choice, slot.require_client_cert, psk_policy, alpn_policy,
        tls::QuicExtensionMode.Tcp, slot.hrr_sent, slot.transcript, slot.ca_policy_hash, pq_policy,
    );
}

fn pure_server_stash_deferred_sni(
    slot:     PureTlsSlot&,
    hs:       PureTlsHsScratch&,
    hrr_mode: ServerHrrMode,
) -> tls::TlsBackendStatus {
    var pre_ch = ServerClientHelloChoice { .. };
    defer zeroize_server_ch_choice(pre_ch);
    guard pure_server_parse_ch(
        slot, hs, 0, hrr_mode, ServerPskPolicy.DisableResumption, pre_ch,
    ) else {
        hs.pending_ch_msg.clear();
        return pure_fail_ch_parse(slot, pre_ch.failure_alert);
    }
    guard slot.server_name.try_set(pre_ch.client_sni[..]) else {
        hs.pending_ch_msg.clear();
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

fn pure_server_emit_sh_and_flight(
    slot:      PureTlsSlot&,
    hs:        const PureTlsHsScratch&,
    ch_choice: const ServerClientHelloChoice&,
) -> tls::TlsBackendStatus {
    slot.cipher_suite = ch_choice.cipher_suite;
    slot.selected_group = ch_choice.selected_group;
    slot.client_random = ch_choice.client_random;
    let _ = slot.server_name.try_set(ch_choice.client_sni[..]);
    slot.client_hello_parsed = true;
    let _ = slot.selected_alpn.try_set(ch_choice.negotiated_alpn[..]);
    slot.psk_resumed = ch_choice.psk_resumed;
    slot.selected_psk_id = ch_choice.selected_psk_id;
    slot.negotiated_cert_comp_algo = ch_choice.cert_comp_algo;
    if slot.psk_resumed {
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
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    guard pure_append_plaintext_hs(io.wire_out, sh_msg[..], 0x03) else {
        return tls::TlsBackendStatus.Error;
    }
    if !slot.hrr_sent {
        let ccs: u8[6] = [rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
        guard io.wire_out.try_append(ccs[..]) else { return tls::TlsBackendStatus.Error; }
    }
    let sh_hid = if slot.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        HASH_SHA384
    } else {
        HASH_SHA256
    };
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
    slot.stage = if !slot.psk_resumed && slot.require_client_cert {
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

fn pure_server_step_ch(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    if hs.pending_ch_msg.len == 0 {
        let ext_i = hs.ext_idx as i64;
        let st = if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            pure_pop_plaintext_hs_msg_buf(slot, g_pure_tls_hs_ext_pool[ext_i].hs_plain, hs.pending_ch_msg)
        } else {
            pure_pop_plaintext_hs_msg_buf(slot, hs.hs_plain_small, hs.pending_ch_msg)
        };
        guard st == tls::TlsBackendStatus.Ok else { return st; }
        // RFC 8446 Section 5.1: Record Layer - No plaintext bytes may cross the ClientHello key-change epoch.
        let plain_rem = if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            g_pure_tls_hs_ext_pool[ext_i].hs_plain.len
        } else {
            hs.hs_plain_small.len
        };
        guard plain_rem == 0 else { return tls::TlsBackendStatus.HandshakeError; }
    }

    let hrr_mode = if slot.hrr_sent { ServerHrrMode.Reject } else { ServerHrrMode.Allow };
    if slot.defer_sni_credentials {
        return pure_server_stash_deferred_sni(slot, hs, hrr_mode);
    }
    let ext_i = hs.ext_idx as i64;
    let has_ext_cert = ext_i >= 0 &&
        ext_i < g_pure_tls_hs_ext_pool.len &&
        g_pure_tls_hs_ext_pool[ext_i].cert_der.len > 0;
    let has_cred = has_ext_cert ||
        (slot.cred_cache_idx >= 0 && slot.cred_cache_idx < g_pure_parsed_creds.len);
    guard has_cred else {
        hs.pending_ch_msg.clear();
        return tls::TlsBackendStatus.HandshakeError;
    }

    var ch_choice = ServerClientHelloChoice { .. };
    defer zeroize_server_ch_choice(ch_choice);
    let req_sig = pure_server_resolve_req_sig(slot, hs);
    guard req_sig != 0 else {
        hs.pending_ch_msg.clear();
        return pure_fail_with_alert(slot, tls::Alert.InternalError, tls::TlsBackendStatus.HandshakeError);
    }
    guard pure_server_parse_ch(slot, hs, req_sig, hrr_mode, slot.psk_policy, ch_choice) else {
        hs.pending_ch_msg.clear();
        return pure_fail_ch_parse(slot, ch_choice.failure_alert);
    }

    if !slot.hrr_sent && ch_choice.needs_hrr {
        slot.hrr_sni_recorded = true;
        let _ = hs.hrr_sni.try_set(ch_choice.client_sni[..]);
        let _ = slot.server_name.try_set(ch_choice.client_sni[..]);
        slot.client_hello_parsed = true;
        transcript_update(slot.transcript, hs.pending_ch_msg[..]);
        hs.pending_ch_msg.clear();
        return pure_server_emit_hrr(slot, ch_choice);
    }
    if slot.hrr_sent {
        guard pure_server_matches_hrr_ch2(slot, hs, ch_choice) else {
            hs.pending_ch_msg.clear();
            return pure_fail_with_alert(slot, tls::Alert.IllegalParameter, tls::TlsBackendStatus.HandshakeError);
        }
    }

    let ch_hid = if ch_choice.cipher_suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        HASH_SHA384
    } else {
        HASH_SHA256
    };
    transcript_update_for_hash(slot.transcript, ch_hid, hs.pending_ch_msg[..]);
    hs.pending_ch_msg.clear();
    return pure_server_emit_sh_and_flight(slot, hs, ch_choice);
}

fn pure_server_step_client_cert(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var msg_t: u8 = 0;
    let st = pure_next_encrypted_hs_msg_buf(slot, ext.hs_plain, msg_t, ext.hs_msg_body);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    guard msg_t == rfc::TLS_HS_CERTIFICATE && ext.peer_cert_body.try_set(ext.hs_msg_body[..]) else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    transcript_update_msg(slot.transcript, msg_t, ext.hs_msg_body[..]);
    slot.stage = PureHsStage.ServerWaitClientCV;
    return tls::TlsBackendStatus.Ok;
}

fn pure_server_step_client_cv(slot: PureTlsSlot&, ext: PureTlsHsExt&) -> tls::TlsBackendStatus {
    var msg_t: u8 = 0;
    let st = pure_next_encrypted_hs_msg_buf(slot, ext.hs_plain, msg_t, ext.hs_msg_body, 16384);
    guard st == tls::TlsBackendStatus.Ok else { return st; }
    guard msg_t == rfc::TLS_HS_CERTIFICATE_VERIFY else {
        ext.peer_cert_body.clear();
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    var h_to_cert: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, h_to_cert);
    let now_unix = core::now().wall_sec;
    let ok_cli = verify_client_cert_and_signature(
        ext.peer_cert_body[..], ext.hs_msg_body[..], h_to_cert[..], ext.client_cfg.trust_store, now_unix,
    );
    let pc_i = if ok_cli { alloc_pure_peer_cert_slot(slot) } else { -1 };
    let ok_leaf = ok_cli && pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len &&
        extract_leaf_cert_der(ext.peer_cert_body[..], g_pure_peer_cert_pool[pc_i].der);
    ext.peer_cert_body.clear();
    guard ok_cli && ok_leaf else {
        release_pure_peer_cert(slot);
        return pure_fail_with_alert(slot, tls::Alert.BadCertificate, tls::TlsBackendStatus.VerifyError);
    }
    transcript_update_msg(slot.transcript, msg_t, ext.hs_msg_body[..]);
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
    let hs .= g_pure_tls_hs_pool[hs_i];
    for _ in 16 {
        let st = pure_step_handshake_stage(slot, hs);
        if st != tls::TlsBackendStatus.Ok {
            if !is_pure_hs_wait_status(st) {
                slot.stage = PureHsStage.Failed;
                wipe_pure_hs_secrets(slot);
                release_pure_hs_scratch(slot);
                release_pure_server_signing_creds(slot);
            }
            return st;
        }
        if slot.stage == PureHsStage.Established { return tls::TlsBackendStatus.Ok; }
    }
    return tls::TlsBackendStatus.WantRead;
}

fn pure_load_server_pem_files(
    cert_path: const u8[:],
    key_path:  const u8[:],
    slot:      PureTlsSlot&,
    ext:       PureTlsHsExt&,
) -> bool {
    guard cert_path.len > 0 && key_path.len > 0 else { return false; }
    var cert_pem: u8[>..] = [];
    var key_pem:  u8[>..] = [];
    defer core::secure_zeroize_slice(cert_pem[..]);
    defer core::secure_zeroize_slice(key_pem[..]);
    guard read_file(cert_path, cert_pem) && read_file(key_path, key_pem) else { return false; }
    var srv_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(srv_cfg);
    guard tls::load_server_credentials_pem(cert_pem[..], key_pem[..], srv_cfg) else { return false; }
    guard ext.cert_der.try_set(srv_cfg.cert_der[..]) else { return false; }
    ext.extra_certs_der = copy(srv_cfg.extra_certs_der);
    slot.priv_seed = srv_cfg.priv_seed;
    slot.key_kind = srv_cfg.key_kind;
    slot.rsa_key_slot = srv_cfg.rsa_key_slot;
    slot.rsa_key_gen = srv_cfg.rsa_key_gen;
    slot.owns_rsa_key_slot = srv_cfg.rsa_key_slot >= 0;
    srv_cfg.rsa_key_slot = -1;
    srv_cfg.rsa_key_gen = 0;
    return true;
}

fn pure_init_server_credentials(
    slot: PureTlsSlot&, hs: PureTlsHsScratch&,
    cfg:  const tls::TlsBackendConfig&,
) -> tls::TlsBackendStatus {
    let needs_ext = cfg.cert_der.len > 0 ||
        cfg.cert_pem_file.len > 0 ||
        cfg.key_pem_file.len > 0 ||
        slot.require_client_cert ||
        cfg.stapled_sct_list.len > 0;
    if !needs_ext {
        guard cfg.defer_sni_credentials else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        if cfg.trust_store.anchors.len > 0 {
            slot.ca_policy_hash = compute_trust_store_policy_hash(cfg.trust_store);
        }
        return tls::TlsBackendStatus.Ok;
    }
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsBackendStatus.Error; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    if cfg.cert_der.len > 0 {
        guard ext.cert_der.try_set(cfg.cert_der[..]) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
        slot.priv_seed = cfg.priv_seed;
    } else if cfg.cert_pem_file.len > 0 || cfg.key_pem_file.len > 0 {
        guard pure_load_server_pem_files(cfg.cert_pem_file[..], cfg.key_pem_file[..], slot, ext) else {
            return tls::TlsBackendStatus.HandshakeError;
        }
    } else {
        guard cfg.defer_sni_credentials else {
            return tls::TlsBackendStatus.HandshakeError;
        }
    }
    if slot.require_client_cert {
        ext.client_cfg_set = true;
        ext.client_cfg.trust_store = cfg.trust_store;
        if ext.client_cfg.trust_store.anchors.len == 0 && cfg.ca_file.len > 0 {
            let _, ok_ca = tls::load_trust_anchors_pem_file(ext.client_cfg.trust_store, cfg.ca_file[..]);
            guard ok_ca else { return tls::TlsBackendStatus.VerifyError; }
        }
        guard ext.client_cfg.trust_store.anchors.len > 0 else { return tls::TlsBackendStatus.VerifyError; }
        slot.ca_policy_hash = compute_trust_store_policy_hash(ext.client_cfg.trust_store);
    } else if cfg.trust_store.anchors.len > 0 {
        slot.ca_policy_hash = compute_trust_store_policy_hash(cfg.trust_store);
    }
    guard ext.stapled_sct_list.try_set(cfg.stapled_sct_list[..]) else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_init_client_credentials(
    slot: PureTlsSlot&, hs: PureTlsHsScratch&,
    cfg:  const tls::TlsBackendConfig&,
) -> tls::TlsBackendStatus {
    if cfg.cert_pem_file.len > 0 || cfg.key_pem_file.len > 0 {
        return tls::TlsBackendStatus.Unavailable;
    }
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return tls::TlsBackendStatus.Error; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    ext.client_cfg_set = true;
    ext.client_cfg.insecure_skip_verify = cfg.insecure_skip_verify;
    ext.client_cfg.use_system_roots = cfg.use_system_roots;
    ext.client_cfg.enable_pq_hybrid = cfg.enable_pq_hybrid;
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
    let _ = ext.client_cfg.crl_der.try_set(cfg.crl_der[..]);
    let _ = ext.client_cfg.keylog_file.try_set(cfg.keylog_file[..]);
    ext.client_cfg.trust_store = cfg.trust_store;
    let load_ca = !cfg.insecure_skip_verify && ext.client_cfg.trust_store.anchors.len == 0 && cfg.ca_file.len > 0;
    if load_ca {
        let _, ok_ca = tls::load_trust_anchors_pem_file(ext.client_cfg.trust_store, cfg.ca_file[..]);
        guard ok_ca else { return tls::TlsBackendStatus.VerifyError; }
    }
    return tls::TlsBackendStatus.Ok;
}

fn open_pure_endpoint(cfg: const tls::TlsBackendConfig&, is_server: bool) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    let has_pem = cfg.cert_pem_file.len > 0 && cfg.key_pem_file.len > 0;
    let half_pem = (cfg.cert_pem_file.len > 0) != (cfg.key_pem_file.len > 0);
    guard !half_pem else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.HandshakeError;
    }
    if is_server && !cfg.defer_sni_credentials && cfg.cert_der.len == 0 && !has_pem {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.HandshakeError;
    }
    let idx, gen = alloc_pure_tls_slot();
    let idx_i = idx as i64;
    guard idx_i >= 0 && idx_i < g_pure_tls_slots.len else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
    }
    let slot .= g_pure_tls_slots[idx_i];
    slot.is_server = is_server;
    slot.defer_sni_credentials = is_server && cfg.defer_sni_credentials;
    slot.enable_pq_hybrid = cfg.enable_pq_hybrid;
    slot.require_client_cert = cfg.require_client_cert;
    slot.require_alpn_match = cfg.require_alpn_match;
    slot.psk_policy = if is_server && cfg.enable_session_tickets {
        ServerPskPolicy.AllowStatelessOnly
    } else {
        ServerPskPolicy.DisableResumption
    };
    slot.stage = if is_server { PureHsStage.ServerWaitClientHello } else { PureHsStage.ClientInit };
    let _ = slot.server_name.try_set(cfg.server_name[..]);
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else {
        reset_and_wipe_pure_slot(slot);
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Error;
    }
    let hs .= g_pure_tls_hs_pool[hs_i];
    let _ = hs.keylog_file.try_set(cfg.keylog_file[..]);
    decode_alpn_wire_to_csv(cfg.alpn_wire[..], hs.alpn_csv);
    let cred_st = if is_server {
        pure_init_server_credentials(slot, hs, cfg)
    } else {
        pure_init_client_credentials(slot, hs, cfg)
    };
    guard cred_st == tls::TlsBackendStatus.Ok else {
        reset_and_wipe_pure_slot(slot);
        return tls::TlsEndpoint { .. }, cred_st;
    }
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

fn open_native_endpoint_checked(
    cfg:       const tls::TlsBackendConfig&,
    is_server: bool,
    open_kind: i32,
) -> tls::TlsEndpoint, tls::TlsBackendStatus {
    let clean_sni, is_ip_sni, ok_sni = normalize_native_server_name(cfg.server_name[..]);
    guard ok_sni else {
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.VerifyError;
    }
    var st_i32:     i32 = 0;
    var active_i32: i32 = 0;
    let nid = native_tls_backend_open(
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
    let active_kind = native_i32_to_kind(active_i32);
    let disallow_st = cfg.kind == tls::TlsBackendKind.Auto || cfg.kind == tls::TlsBackendKind.SystemOnly;
    if disallow_st && active_kind == tls::TlsBackendKind.SystemSecureTransport {
        native_tls_backend_close(nid);
        return tls::TlsEndpoint { .. }, tls::TlsBackendStatus.Unavailable;
    }
    if cfg.keylog_file.len > 0 {
        let _ = native_tls_backend_set_keylog(nid, cfg.keylog_file[..]);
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

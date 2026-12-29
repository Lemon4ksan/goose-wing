// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal live TLS 1.3 server handshake flight, client auth verification, and key setup.
// ============================================================================
// Internal Server Handshake Helpers (tls/handshake_io_server_internal.goose)
// ----------------------------------------------------------------------------
//   CH bytes -> parse_server_client_hello / try_decrypt_ech_ch1/ch2_with_ctx
//   keygen   -> generate_server_handshake_keys_for_group
//   mTLS/key -> verify_client_cert_and_signature / tls_setup_server_cipher_slot
//
// Usage:
//   let ok = parse_server_client_hello(ch_msg, cfg, choice);
//   zeroize_server_ch_choice(choice);
// ============================================================================
namespace wing_tls_internal;

import std;
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake;
import .handshake_internal;
import .ech_internal;
import .asn1;
import .types;
import .sct;
import .x509;
import .pem;
import .ocsp;
import .crl;
import .ticket;
import .ticket_internal;
import .pq_ntt_internal;
import .pq_mlkem_internal;
import .cert_compression;
import .ech;
import .session_internal;
import .session_codec_internal;
import .session;
import .handshake_io_client_internal;
import .handshake_wire_internal;
import .session_slot_internal;
import .session_wire_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;

// Validates mTLS client Certificate and CertificateVerify against trust anchor store (RFC 8446 §4.4).
fn verify_client_cert_and_signature(
    cert_body:          const u8[:],
    cv_body:            const u8[:],
    transcript_to_cert: const u8[:],
    trust_store:        const tls::TrustAnchorStore&,
    now_unix:           i64,
) -> bool {
    var chain_slices: const u8[:][..8] = [];
    let _, _, ok_chain = parse_certificate_chain_and_ocsp(cert_body, chain_slices);
    guard ok_chain && chain_slices.len > 0 else { return false; }

    var chain_parsed: tls::ParsedCert[..8] = [];
    for cert_der in chain_slices {
        var c_parsed = tls::ParsedCert { .. };
        guard tls::parse_x509_certificate(cert_der, c_parsed) &&
            chain_parsed.try_push(c_parsed) else {
            return false;
        }
    }

    let alert = tls::verify_certificate_chain(
        chain_parsed, chain_slices, trust_store, now_unix, tls::CertValidationRole.Client,
    );
    guard alert == tls::Alert.CloseNotify && chain_parsed.len > 0 && chain_slices.len > 0 else { return false; }

    let leaf_cert .= chain_parsed[0];
    let leaf_der = chain_slices[0];
    // RFC 8446 Section 4.4.2.2: Server Certificate - Signing certificates must include digitalSignature KeyUsage.
    if leaf_cert.has_key_usage && (leaf_cert.key_usage & rfc::KEY_USAGE_DIGITAL_SIGNATURE) == 0 {
        return false;
    }
    var leaf_pub = tls::span_slice(leaf_der, leaf_cert.spki_pubkey);
    if leaf_pub.len >= 2 && leaf_pub[0] == 0 { leaf_pub = leaf_pub[1..]; }

    let sig_scheme, sig_bytes, ok_parse_cv = tls::parse_certificate_verify(cv_body);
    let spki_oid = tls::span_slice(leaf_der, leaf_cert.spki_alg_oid);
    guard ok_parse_cv && tls::verify_signature_scheme_curve_binding(sig_scheme, spki_oid) else {
        return false;
    }

    var cv_msg_buf: u8[160] = [0; 160];
    let cv_len, ok_cv_msg = tls::build_certificate_verify_message(false, transcript_to_cert, cv_msg_buf[..]);
    guard ok_cv_msg && cv_len >= 0 && cv_len <= cv_msg_buf.len else { return false; }
    return verify_cv_sig_with_min_rsa(sig_scheme, sig_bytes, leaf_pub, cv_msg_buf[..cv_len]);
}

// Controls whether `parse_server_client_hello` may request a HelloRetryRequest (RFC 8446 Section 4.1.4)
// when ClientHello carries no supported `key_share` entry.
enum ServerHrrMode {
    // Select a mutually supported group from `supported_groups` and set `needs_hrr = true`.
    Allow,
    // Fail negotiation instead of selecting an HRR group when no offered `key_share` matches.
    Reject,
}

// Controls how `parse_server_client_hello` evaluates a ClientHello `pre_shared_key` extension
// (RFC 8446 Section 4.2.11). Unlike `ServerPskLookupMode`, this also includes a `DisableResumption`
// mode that still enforces extension positioning and syntax without matching tickets.
enum ServerPskPolicy {
    // Look up offered tickets in both the stateful cache and stateless STEK decryption path.
    AllowResumption,
    // Decrypt offered tickets via stateless STEK keys only (skip stateful cache lookup).
    AllowStatelessOnly,
    // Never resume via PSK, but still validate `pre_shared_key` is last and well-formed.
    DisableResumption,
}

struct ServerClientHelloChoice {
    session_id:                      u8[..32]   = [],
    client_random:                   u8[32]     = [0; 32],
    client_sni:                      u8[..255]  = [],
    negotiated_alpn:                 u8[..255]  = [],
    cipher_suite:                    u16        = 0,
    selected_group:                  u16        = 0,
    needs_hrr:                       bool       = false,
    client_share:                    u8[..1280] = [],
    psk_resumed:                     bool       = false,
    psk_client_authenticated:        bool       = false,
    psk_secret:                      u8[..48]   = [],
    psk_suite:                       u16        = 0,
    psk_max_early:                   u32        = 0,
    psk_alpn_hash:                   u64        = 0,
    matched_ticket:                  u8[..1536] = [],
    selected_psk_id:                 u16        = 0,
    has_early_data:                  bool       = false,
    client_requested_status_request: bool       = false,
    cert_comp_algo:                  u16        = 0,
    preferred_rsa_scheme:            u16        = 0,
    has_quic_tp:                     bool       = false,
    quic_tp:                         u8[..2048] = [],
    failure_alert:                   tls::Alert = tls::Alert.CloseNotify,
}

fn zeroize_server_ch_choice(c: ServerClientHelloChoice&) {
    core::secure_zeroize_slice(c.psk_secret[..]);
    core::secure_zeroize_slice(c.matched_ticket[..]);
    core::secure_zeroize_32(c.client_random);
    c = ServerClientHelloChoice { .. };
}

fn eval_ch_quic_and_alpn(
    entries:         const tls::ExtensionEntry[..64]&,
    server_alpn_csv: const u8[:],
    alpn_policy:     ServerAlpnPolicy,
    quic_mode:       tls::QuicExtensionMode,
    out:             ServerClientHelloChoice&,
) -> tls::Alert, bool {
    let alpn_ext, has_alpn = tls::find_extension(entries, rfc::TLS_EXT_ALPN);
    if has_alpn {
        let alpn_alert, ok_alpn = select_server_alpn_with_policy(
            alpn_ext, server_alpn_csv, alpn_policy, out.negotiated_alpn,
        );
        guard ok_alpn else { return alpn_alert, false; }
    } else if (quic_mode == tls::QuicExtensionMode.Quic && server_alpn_csv.len > 0) ||
        alpn_policy == ServerAlpnPolicy.RequireMatch {
        // RFC 9001 Section 8.1 & RFC 7301 Section 3.2: Server rejects ClientHello omitting ALPN when required.
        return tls::Alert.NoApplicationProtocol, false;
    }

    let tp_ext, has_tp = tls::find_extension(entries, rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
    if quic_mode == tls::QuicExtensionMode.Tcp {
        // RFC 9001 Section 8.2: QUIC Transport Parameters Extension - Reject 0x0039 on non-QUIC transports.
        guard !has_tp else { return tls::Alert.UnsupportedExtension, false; }
        return tls::Alert.CloseNotify, true;
    }
    // RFC 9001 Section 8.2: QUIC Transport Parameters Extension - ClientHello MUST carry 0x0039.
    guard has_tp else { return tls::Alert.MissingExtension, false; }
    // RFC 9001 Section 8.4: Prohibit TLS Middlebox Compatibility Mode - Reject non-empty legacy_session_id.
    guard out.session_id.len == 0 else { return tls::Alert.IllegalParameter, false; }
    guard out.quic_tp.try_set(tp_ext) else { return tls::Alert.DecodeError, false; }
    out.has_quic_tp = true;
    return tls::Alert.CloseNotify, true;
}

// Validates RFC 8446 Section 4.2.11 pre_shared_key positioning, psk_key_exchange_modes, and OfferedPsks syntax.
fn validate_ch_psk_syntax_and_position(
    entries: const tls::ExtensionEntry[..64]&,
    psk_ext: const u8[:],
) -> bool {
    guard entries.len > 0 && entries[entries.len - 1].ext_type == rfc::TLS_EXT_PRE_SHARED_KEY else {
        return false;
    }
    let modes_ext, has_modes = tls::find_extension(entries, rfc::TLS_EXT_PSK_KEY_EXCHANGE_MODES);
    guard has_modes else { return false; }
    var mc = core::cursor_from(modes_ext);
    let modes, ok_m = mc.read_u8_prefixed();
    guard ok_m && mc.buf.len == 0 && modes.len >= 1 else { return false; }
    for m in modes {
        guard m == 0 || m == 1 else { return false; }
    }
    let ids_bytes, binders_bytes, ok_lists = parse_psk_extension_lists(psk_ext);
    guard ok_lists else { return false; }
    var ic = core::cursor_from(ids_bytes);
    var bc = core::cursor_from(binders_bytes);
    while ic.buf.len > 0 && bc.buf.len > 0 {
        let _, _, _, ok_entry = read_psk_identity_and_binder(ic, bc);
        guard ok_entry else { return false; }
    }
    return ic.buf.len == 0 && bc.buf.len == 0;
}

fn eval_ch_psk_policy(
    entries:             const tls::ExtensionEntry[..64]&,
    payload:             const u8[:],
    sel_cs:              u16,
    psk_policy:          ServerPskPolicy,
    require_client_cert: bool,
    ca_policy_hash:      u64,
    has_hrr_prefix:      bool,
    hrr_prefix_tr:       const tls::Transcript&,
    out:                 ServerClientHelloChoice&,
) -> bool {
    let psk_ext, has_psk = tls::find_extension(entries, rfc::TLS_EXT_PRE_SHARED_KEY);
    guard has_psk else { return true; }
    if psk_policy == ServerPskPolicy.DisableResumption {
        return validate_ch_psk_syntax_and_position(entries, psk_ext);
    }
    let lmode = if psk_policy == ServerPskPolicy.AllowStatelessOnly {
        ServerPskLookupMode.StatelessOnly
    } else {
        ServerPskLookupMode.StatefulAndStateless
    };
    let eval_ctx = ServerPskEvalCtx {
        ch_msg:              payload,
        selected_cs:         sel_cs,
        require_client_cert: require_client_cert,
        client_sni:          out.client_sni[..],
        has_hrr_prefix:      has_hrr_prefix,
        hrr_prefix_tr:       hrr_prefix_tr,
        ca_policy_hash:      ca_policy_hash,
        lookup_mode:         lmode,
    };
    var psk_meta = ServerPskMatchMeta { .. };
    let psk_matched, psk_ok = eval_client_hello_psk_entry(
        entries, psk_ext, eval_ctx, out.psk_secret, out.selected_psk_id, psk_meta,
    );
    guard psk_ok else { return false; }
    out.psk_resumed = psk_matched;
    if psk_matched {
        out.psk_suite = psk_meta.cipher_suite;
        out.psk_max_early = psk_meta.max_early_data;
        out.psk_alpn_hash = psk_meta.alpn_hash;
        out.psk_client_authenticated = psk_meta.client_authenticated;
        let _ = out.matched_ticket.try_set(psk_meta.ticket_id[..]);
    }
    return true;
}

// RFC 6066 Section 8: Certificate Status Request - Validates ClientHello status_request extension.
// Returns `(requested_ocsp, syntax_ok)`. Unknown status_type values are ignored (`false, true`).
//
// Example:
//   ext_data = [0x01, 0x00, 0x00, 0x00, 0x00] (status_type=ocsp, empty responder_id_list & request_extensions)
//   returns: requested_ocsp = true, syntax_ok = true
fn parse_ch_status_request_ext(ext_data: const u8[:]) -> bool, bool {
    guard ext_data.len >= 1 else { return false, false; }
    let status_type = ext_data[0];
    if status_type != rfc::CERT_STATUS_TYPE_OCSP {
        return false, true;
    }
    var c = core::cursor_from(ext_data[1..]);
    let resp_ids, ok_rids = c.read_u16_prefixed();
    guard ok_rids else { return false, false; }
    var rc = core::cursor_from(resp_ids);
    while rc.cursor_len() > 0 {
        let rid, ok_rid = rc.read_u16_prefixed();
        guard ok_rid && rid.len > 0 else { return false, false; }
    }
    let _, ok_exts = c.read_u16_prefixed();
    guard ok_exts && c.cursor_len() == 0 else { return false, false; }
    return true, true;
}

inline fn eval_ch_early_data_and_status_req(
    entries:    const tls::ExtensionEntry[..64]&,
    out:        ServerClientHelloChoice&,
    fail_alert: tls::Alert&,
) -> bool {
    let ed_ext, has_ed = tls::find_extension(entries, rfc::TLS_EXT_EARLY_DATA);
    if has_ed {
        guard ed_ext.len == 0 else { return false; }
        out.has_early_data = true;
    }
    let sr_ext, has_sr = tls::find_extension(entries, rfc::TLS_EXT_STATUS_REQUEST);
    if has_sr {
        let req_ocsp, ok_sr = parse_ch_status_request_ext(sr_ext);
        guard ok_sr else {
            fail_alert = tls::Alert.DecodeError;
            return false;
        }
        out.client_requested_status_request = req_ocsp;
    }
    return true;
}

struct ServerChParseOpts {
    server_alpn_csv:     const u8[:]            = "",
    required_sig_scheme: u16                    = 0,
    config_comp_algo:    u16                    = 0,
    hrr_mode:            ServerHrrMode          = ServerHrrMode.Reject,
    require_client_cert: bool                   = false,
    psk_policy:          ServerPskPolicy        = ServerPskPolicy.AllowResumption,
    alpn_policy:         ServerAlpnPolicy       = ServerAlpnPolicy.Optional,
    quic_mode:           tls::QuicExtensionMode = tls::QuicExtensionMode.Tcp,
    has_hrr_prefix:      bool                   = false,
    hrr_prefix_tr:       tls::Transcript        = tls::Transcript { .. },
    ca_policy_hash:      u64                    = 0,
    pq_policy:           ServerPqPolicy         = ServerPqPolicy.Disabled,
    allowed_groups:      u16[..8]               = [],
}

// Parses a TLS 1.3 ClientHello for server negotiation supporting X25519, secp256r1, and HRR
// (RFC 8446 Section 4.1.2 & RFC 8446 Section 4.1.4).
//
// Example:
//   payload = [0x01, 0x00, 0x00, 0x46, 0x03, 0x03, ...0x13, 0x01...]
//   returns: true, out.cipher_suite = 0x1301
fn parse_server_client_hello(
    payload: const u8[:],
    opts:    const ServerChParseOpts&,
    out:     ServerClientHelloChoice&,
) -> bool {
    zeroize_server_ch_choice(out);
    var committed = false;
    var fail_alert = tls::Alert.CloseNotify;
    defer if !committed {
        zeroize_server_ch_choice(out);
        out.failure_alert = fail_alert;
    };

    var entries: tls::ExtensionEntry[..64] = [];
    let cs_bytes, ok_env = decode_ch_server_envelope(payload, out.session_id, entries);
    guard ok_env else { return false; }

    // RFC 8446 Section 4.2.1: Supported Versions - Check supported_versions before cipher suites
    // so TLS 1.2-only peers receive `protocol_version` (70) instead of `illegal_parameter` (47).
    let allow_hrr = opts.hrr_mode == ServerHrrMode.Allow;
    var mand_alert = tls::Alert.CloseNotify;
    let sig_ext, ok_mand = extract_ch_mandatory_exts_alert(
        entries, allow_hrr, out.selected_group, out.needs_hrr, out.client_share, mand_alert,
        opts.pq_policy, opts.allowed_groups[..],
    );
    guard ok_mand else {
        fail_alert = mand_alert;
        return false;
    }
    let sel_cs, ok_sel = select_server_preferred_cipher_suite(cs_bytes);
    guard ok_sel else {
        fail_alert = tls::Alert.HandshakeFailure;
        return false;
    }

    let sni_ext, has_sni = tls::find_extension(entries, rfc::TLS_EXT_SERVER_NAME);
    if has_sni {
        guard tls::parse_sni_extension(sni_ext, out.client_sni) else { return false; }
    }
    let qa_alert, ok_qa = eval_ch_quic_and_alpn(
        entries, opts.server_alpn_csv, opts.alpn_policy, opts.quic_mode, out,
    );
    guard ok_qa else {
        fail_alert = qa_alert;
        return false;
    }
    guard eval_ch_psk_policy(
        entries, payload, sel_cs, opts.psk_policy, opts.require_client_cert,
        opts.ca_policy_hash, opts.has_hrr_prefix, opts.hrr_prefix_tr, out,
    ) else {
        fail_alert = tls::Alert.IllegalParameter;
        return false;
    }
    if !out.psk_resumed && opts.required_sig_scheme != 0 {
        guard validate_ch_sig_algorithms(sig_ext, opts.required_sig_scheme) else {
            fail_alert = tls::Alert.HandshakeFailure;
            return false;
        }
        if opts.required_sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 {
            out.preferred_rsa_scheme = select_rsa_pss_scheme_from_ext(sig_ext);
        }
    }
    out.cert_comp_algo = select_server_cert_comp_algo_from_entries(entries, opts.config_comp_algo);
    guard eval_ch_early_data_and_status_req(entries, out, fail_alert) else { return false; }
    let _ = extract_ch_client_random(payload, out.client_random);
    out.cipher_suite = sel_cs;
    committed = true;
    return true;
}

// Parses a TLS 1.3 ClientHello message for server-side negotiation (RFC 8446 Section 4.1.2).
// Narrower than `parse_server_client_hello`: rejects HRR and non-X25519 key shares. Supports
// SHA-256 and SHA-384 PSKs (unlike `parse_client_hello_for_server_sni` / `_for_server`).
//
// Example:
//   payload = [0x01, 0x00, 0x00, 0x46, 0x03, 0x03, ...0x13, 0x01...]
//   returns: true, out_cipher_suite = 0x1301
fn parse_client_hello_for_server_full<A>(
    payload:             const u8[:],
    server_alpn_csv:     const u8[:],
    required_sig_scheme: u16,
    out_session_id:      u8[..32]&,
    out_client_pub:      u8[32]&,
    out_alpn:            A&,
    out_sni:             u8[..255]&,
    out_cipher_suite:    u16&,
    out_psk_resumed:     bool&,
    out_psk_secret:      u8[..48]&,
    out_selected_psk_id: u16&,
    require_client_cert: bool = false,
) -> bool {
    var committed = false;
    defer if !committed {
        out_session_id.clear();
        core::secure_zeroize_32(out_client_pub);
        out_alpn.clear();
        out_sni.clear();
        out_cipher_suite = 0;
        out_psk_resumed = false;
        core::secure_zeroize_slice(out_psk_secret[..]);
        out_psk_secret.clear();
        out_selected_psk_id = 0;
    };

    var ch = ServerClientHelloChoice { .. };
    defer zeroize_server_ch_choice(ch);
    let opts = ServerChParseOpts {
        server_alpn_csv:     server_alpn_csv,
        required_sig_scheme: required_sig_scheme,
        require_client_cert: require_client_cert,
        ..
    };
    guard parse_server_client_hello(payload, opts, ch) else { return false; }
    guard !ch.needs_hrr && ch.selected_group == rfc::GROUP_X25519 && ch.client_share.len == 32 else {
        return false;
    }
    guard out_session_id.try_set(ch.session_id[..]) &&
        out_alpn.try_set(ch.negotiated_alpn[..]) &&
        out_sni.try_set(ch.client_sni[..]) &&
        out_psk_secret.try_set(ch.psk_secret[..]) else {
        return false;
    }
    core::ct_copy_bytes(out_client_pub[..], ch.client_share[..]);
    out_cipher_suite = ch.cipher_suite;
    out_psk_resumed = ch.psk_resumed;
    out_selected_psk_id = ch.selected_psk_id;
    committed = true;
    return true;
}

fn tls_setup_server_cipher_slot(
    slot_idx:     u16,
    cipher_suite: u16,
    key_len_u16:  u16,
    ks:           const tls_internal::KeySchedule&,
    s_ap_key:     const u8[:],
    s_ap_iv:      const u8[12]&,
    c_ap_key:     const u8[:],
    c_ap_iv:      const u8[12]&,
) {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = slot_idx as i64;
    guard idx >= 0 && idx < tls::g_tls_cipher_slots.len else { return; }
    let ns .= tls::g_tls_cipher_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let slot .= ns.value;
    tls_populate_cipher_slot_keys(slot, true, cipher_suite, key_len_u16, ks, s_ap_key, s_ap_iv, c_ap_key, c_ap_iv);
}

// Narrower wrapper over `parse_client_hello_for_server_full` that also extracts SNI.
// Unlike `parse_server_client_hello`, it rejects HRR and non-X25519 key shares, and restricts
// resumed PSKs to SHA-256 (32-byte secret). Call `parse_client_hello_for_server_full` for SHA-384
// suites or `parse_server_client_hello` for P-256/P-384/PQ/HRR negotiation.
//
// Example:
//   payload = [0x01, 0x00, 0x00, 0x46, 0x03, 0x03, 0x00, 0x13, 0x01]
//   returns: true, out_session_id = [], out_client_pub = [32 bytes], out_sni = "api.example.com"
fn parse_client_hello_for_server_sni(
    payload:         const u8[:],
    server_alpn_csv: const u8[:],
    out_session_id:  u8[..32]&,
    out_client_pub:  u8[32]&,
    out_alpn:        u8[..32]&,
    out_sni:         u8[..255]&,
    out_psk_resumed: bool&,
    out_psk_secret:  u8[32]&,
) -> bool {
    core::secure_zeroize_32(out_psk_secret);
    var full_psk: u8[..48] = [];
    defer core::secure_zeroize_slice(full_psk[..]);
    var sel_cs: u16 = 0;
    var sel_id: u16 = 0;
    guard parse_client_hello_for_server_full(
        payload, server_alpn_csv, 0, out_session_id, out_client_pub,
        out_alpn, out_sni, sel_cs, out_psk_resumed, full_psk, sel_id,
    ) else { return false; }
    if out_psk_resumed {
        guard full_psk.len == 32 && rfc::tls13_cipher_suite_hash_len(sel_cs) == 32 else {
            out_session_id.clear();
            core::secure_zeroize_32(out_client_pub);
            out_alpn.clear();
            out_sni.clear();
            out_psk_resumed = false;
            core::secure_zeroize_32(out_psk_secret);
            return false;
        }
        core::ct_copy_bytes(out_psk_secret[..], full_psk[..]);
    }
    return true;
}

// Parses ClientHello payload for server handshake, extracting session ID, client X25519 key share, ALPN, and PSK.
//
// Example:
//   payload = [0x01, 0x00, 0x00, 0x46, 0x03, 0x03, 0x00, 0x13, 0x01]
//   returns: true, out_session_id = [], out_client_pub = [32 bytes]
fn parse_client_hello_for_server(
    payload:         const u8[:],
    server_alpn_csv: const u8[:],
    out_session_id:  u8[..32]&,
    out_client_pub:  u8[32]&,
    out_alpn:        u8[..32]&,
    out_psk_resumed: bool&,
    out_psk_secret:  u8[32]&,
) -> bool {
    var unused_sni: u8[..255] = [];
    return parse_client_hello_for_server_sni(
        payload, server_alpn_csv, out_session_id, out_client_pub,
        out_alpn, unused_sni, out_psk_resumed, out_psk_secret,
    );
}

fn derive_server_p256_ecdhe(
    client_share:     const u8[:],
    out_server_share: u8[..1280]&,
    out_ecdhe_secret: u8[..64]&,
) -> bool {
    var server_priv: u8[32] = [0; 32];
    defer core::secure_zeroize_32(server_priv);
    var scalar_ok = false;
    for _ in 16 {
        guard random_bytes_32_checked(server_priv) else { return false; }
        if is_valid_p256_scalar(server_priv[..]) {
            scalar_ok = true;
            break;
        }
    }
    guard scalar_ok else { return false; }
    let srv_pub = core::ecdsa_p256_public_key(server_priv);
    guard srv_pub[0] == 0x04 else { return false; }
    var ecdhe, ok_ss = core::p256_ecdh_shared_secret(server_priv, client_share);
    defer core::secure_zeroize_32(ecdhe);
    guard ok_ss && out_server_share.try_set(srv_pub[..]) && out_ecdhe_secret.try_set(ecdhe[..]) else {
        return false;
    }
    return true;
}

fn derive_server_p384_ecdhe(
    client_share:     const u8[:],
    out_server_share: u8[..1280]&,
    out_ecdhe_secret: u8[..64]&,
) -> bool {
    var server_priv: u8[48] = [0; 48];
    defer core::secure_zeroize_48(server_priv);
    var r1: u8[32] = [0; 32];
    var r2: u8[32] = [0; 32];
    defer core::secure_zeroize_32(r1);
    defer core::secure_zeroize_32(r2);
    var srv_pub: u8[97] = [0; 97];
    var key_ok = false;
    for _ in 16 {
        guard random_bytes_32_checked(r1) && random_bytes_32_checked(r2) else { return false; }
        core::ct_copy_bytes(server_priv[0..32], r1[..]);
        core::ct_copy_bytes(server_priv[32..48], r2[0..16]);
        let p_pub, ok_p = core::p384_ecdh_public_key(server_priv);
        if ok_p && p_pub[0] == 0x04 {
            srv_pub = p_pub;
            key_ok = true;
            break;
        }
    }
    guard key_ok else { return false; }
    var ecdhe, ok_ss = core::p384_ecdh_shared_secret(server_priv, client_share);
    defer core::secure_zeroize_48(ecdhe);
    guard ok_ss && out_server_share.try_set(srv_pub[..]) && out_ecdhe_secret.try_set(ecdhe[..]) else {
        return false;
    }
    return true;
}

// Encapsulates ML-KEM-768 and derives 64B X25519MLKEM768 shared secret (PQ || Classical).
fn derive_server_x25519_mlkem768(
    client_share:     const u8[:],
    out_server_share: u8[..1280]&,
    out_ecdhe_secret: u8[..64]&,
) -> bool {
    defer core::secure_scrub_stack();
    guard client_share.len == rfc::HYBRID_CLIENT_SHARE_LEN else { return false; }

    let client_ek_slice = client_share[..rfc::MLKEM768_PUBLIC_LEN];
    guard verify_ek768_poly_modulus(client_ek_slice) else { return false; }

    var client_ek: u8[1184] = [0; 1184];
    core::ct_copy_bytes(client_ek[..], client_ek_slice);
    var m_rand: u8[32] = [0; 32];
    defer core::secure_zeroize_32(m_rand);
    guard random_bytes_32_checked(m_rand) else { return false; }

    var kem_ct, pq_ss, ok_enc = mlkem768_encapsulate(client_ek, m_rand);
    defer core::secure_zeroize_32(pq_ss);
    guard ok_enc else { return false; }

    var x_priv: u8[32] = [0; 32];
    defer core::secure_zeroize_32(x_priv);
    guard random_bytes_32_checked(x_priv) else { return false; }

    var cli_x_pub: u8[32] = [0; 32];
    core::ct_copy_bytes(cli_x_pub[..], client_share[rfc::MLKEM768_PUBLIC_LEN..]);
    let srv_x_pub = core::x25519_base_scalarmult(x_priv);
    var x_ss, ok_x = core::x25519_shared_secret(x_priv, cli_x_pub);
    defer core::secure_zeroize_32(x_ss);
    guard ok_x else { return false; }

    var combined: u8[64] = [0; 64];
    defer core::secure_zeroize_64(combined);
    guard derive_x25519_mlkem768_shared_secret_checked(x_ss[..], pq_ss[..], combined[..]) else {
        return false;
    }

    out_server_share.clear();
    guard out_server_share.try_append(kem_ct[..]) &&
        out_server_share.try_append(srv_x_pub[..]) &&
        out_ecdhe_secret.try_set(combined[..]) else {
        out_server_share.clear();
        core::secure_zeroize_slice(out_ecdhe_secret[..]);
        out_ecdhe_secret.clear();
        return false;
    }
    return true;
}

// Generates ephemeral server randomness, keypair, and ECDHE/PQ secret for negotiated group.
// Fails closed and wipes secret material if CSPRNG or key exchange fails.
fn generate_server_handshake_keys_for_group(
    selected_group:   u16,
    client_share:     const u8[:],
    out_random:       u8[32]&,
    out_server_share: u8[..1280]&,
    out_ecdhe_secret: u8[..64]&,
) -> bool {
    var committed = false;
    defer if !committed {
        core::secure_zeroize_32(out_random);
        out_server_share.clear();
        core::secure_zeroize_slice(out_ecdhe_secret[..]);
        out_ecdhe_secret.clear();
    };
    out_server_share.clear();
    core::secure_zeroize_slice(out_ecdhe_secret[..]);
    out_ecdhe_secret.clear();

    if selected_group == rfc::GROUP_X25519 {
        guard client_share.len == 32 else { return false; }
        var server_priv: u8[32] = [0; 32];
        defer core::secure_zeroize_32(server_priv);
        guard random_bytes_64_checked(out_random, server_priv) else { return false; }
        var cli_pub: u8[32] = [0; 32];
        core::ct_copy_bytes(cli_pub[..], client_share);
        let srv_pub = core::x25519_base_scalarmult(server_priv);
        var ecdhe, ok_ecdhe = core::x25519_shared_secret(server_priv, cli_pub);
        defer core::secure_zeroize_32(ecdhe);
        guard ok_ecdhe && out_server_share.try_set(srv_pub[..]) && out_ecdhe_secret.try_set(ecdhe[..]) else {
            return false;
        }
        committed = true;
        return true;
    }

    guard random_bytes_32_checked(out_random) else { return false; }

    if selected_group == rfc::GROUP_SECP256R1 {
        guard derive_server_p256_ecdhe(client_share, out_server_share, out_ecdhe_secret) else {
            return false;
        }
        committed = true;
        return true;
    }

    if selected_group == rfc::GROUP_SECP384R1 {
        guard derive_server_p384_ecdhe(client_share, out_server_share, out_ecdhe_secret) else {
            return false;
        }
        committed = true;
        return true;
    }

    if selected_group == rfc::GROUP_X25519_MLKEM768 {
        guard derive_server_x25519_mlkem768(client_share, out_server_share, out_ecdhe_secret) else {
            return false;
        }
        committed = true;
        return true;
    }

    return false;
}

inline fn append_raw_tls_extension<B>(out: B&, ext_type: u16, ext_data: const u8[:]) -> bool {
    guard ext_data.len <= 65535 && out.cap - out.len >= 4 + ext_data.len else { return false; }
    out.append_u16_be(ext_type);
    out.append_u16_be(ext_data.len as u16);
    return out.try_append(ext_data);
}

fn find_outer_extension_with_idx(
    outer_entries: const tls::ExtensionEntry[..64]&,
    ext_type:      u16,
) -> const u8[:], i64, bool {
    for &entry, i in outer_entries {
        if entry.ext_type == ext_type {
            return entry.data, i, true;
        }
    }
    return "", -1, false;
}

inline fn ech_inner_supported_versions_is_tls13(data: const u8[:]) -> bool {
    var vc = core::cursor_from(data);
    let vlist, ok_vl = vc.read_u8_prefixed();
    guard ok_vl && vc.buf.len == 0 && vlist.len >= 2 && (vlist.len & 1) == 0 else { return false; }
    var has_13 = false;
    var vcur = core::cursor_from(vlist);
    while vcur.buf.len > 0 {
        let ver, ok_v = vcur.read_u16();
        guard ok_v && ver >= rfc::TLS_VERSION_1_3 else { return false; }
        if ver == rfc::TLS_VERSION_1_3 { has_13 = true; }
    }
    return has_13;
}

inline fn expand_ech_outer_ext_list<B>(
    edata:         const u8[:],
    outer_entries: const tls::ExtensionEntry[..64]&,
    out_exts:      B&,
    seen_tls13:    bool&,
) -> bool {
    var lc = core::cursor_from(edata);
    let types_raw, ok_tr = lc.read_u8_prefixed();
    guard ok_tr && lc.buf.len == 0 && types_raw.len >= 2 && (types_raw.len & 1) == 0 else { return false; }
    var last_outer_idx: i64 = -1;
    var tc = core::cursor_from(types_raw);
    while tc.buf.len >= 2 {
        let ot, _ = tc.read_u16();
        guard ot != rfc::EXT_ENCRYPTED_CLIENT_HELLO && ot != rfc::TLS_EXT_ECH_OUTER_EXTENSIONS else {
            return false;
        }
        let odata, oidx, found = find_outer_extension_with_idx(outer_entries, ot);
        guard found && oidx > last_outer_idx else { return false; }
        last_outer_idx = oidx;
        if ot == rfc::TLS_EXT_SUPPORTED_VERSIONS {
            guard !seen_tls13 && ech_inner_supported_versions_is_tls13(odata) else { return false; }
            seen_tls13 = true;
        }
        guard append_raw_tls_extension(out_exts, ot, odata) else { return false; }
    }
    return true;
}

// Expands RFC 9849 §5.1 `ech_outer_extensions` references inside `inner_exts` using `outer_entries`.
// Enforces at most one `ech_outer_extensions`, strictly increasing outer extension order,
// presence of `encrypted_client_hello` (type == 0x01 inner), and TLS 1.3-only `supported_versions`.
//
// Example:
//   inner_exts = [0xFD, 0x00, ...0x000A], outer_entries contains 0x000A
//   returns: out_exts with 0x000A spliced inline, ok = true
fn expand_ech_inner_extensions<B>(
    inner_exts:    const u8[:],
    outer_entries: const tls::ExtensionEntry[..64]&,
    out_exts:      B&,
) -> bool {
    out_exts.clear();
    var seen_outer_ext = false;
    var seen_ech_inner = false;
    var seen_tls13_ver = false;
    var ec = core::cursor_from(inner_exts);
    while ec.buf.len > 0 {
        let et, ok_t = ec.read_u16();
        let edata, ok_d = ec.read_u16_prefixed();
        guard ok_t && ok_d else { return false; }
        if et == rfc::TLS_EXT_ECH_OUTER_EXTENSIONS {
            guard !seen_outer_ext else { return false; }
            seen_outer_ext = true;
            guard expand_ech_outer_ext_list(edata, outer_entries, out_exts, seen_tls13_ver) else {
                return false;
            }
            continue;
        }
        if et == rfc::EXT_ENCRYPTED_CLIENT_HELLO {
            guard !seen_ech_inner && edata.len == 1 && edata[0] == rfc::ECH_CLIENT_INNER else { return false; }
            seen_ech_inner = true;
        } else if et == rfc::TLS_EXT_SUPPORTED_VERSIONS {
            guard !seen_tls13_ver && ech_inner_supported_versions_is_tls13(edata) else { return false; }
            seen_tls13_ver = true;
        }
        guard append_raw_tls_extension(out_exts, et, edata) else { return false; }
    }
    return seen_ech_inner && seen_tls13_ver;
}

// Reconstructs a full TLS 1.3 ClientHelloInner message from decrypted `EncodedClientHelloInner` bytes.
//
// Example:
//   inner_padded = [0x03, 0x03, ...32B inner_rand..., 0x00, ...0x00 padding...]
//   returns: out_inner_ch = [0x01, len24, reconstructed body], ok = true
fn reconstruct_ch_inner_from_padded(
    inner_padded:  const u8[:],
    outer_sid:     const u8[:],
    outer_entries: const tls::ExtensionEntry[..64]&,
    out_inner_ch:  u8[..4096]&,
) -> bool {
    var ic = core::cursor_from(inner_padded);
    let ver, ok_v = ic.read_u16();
    let rand_s, ok_r = ic.read_bytes(32);
    let sid_s, ok_sid = ic.read_u8_prefixed();
    let cs_s, ok_cs = ic.read_u16_prefixed();
    let cm_s, ok_cm = ic.read_u8_prefixed();
    let exts_s, ok_ex = ic.read_u16_prefixed();
    guard ok_v && ver == rfc::TLS_LEGACY_VERSION_1_2 && ok_r && ok_sid && sid_s.len == 0 else { return false; }
    guard ok_cs && ok_cm && ok_ex else { return false; }
    for b in ic.buf {
        guard b == 0 else { return false; }
    }
    var exp_exts: u8[..4096] = [];
    guard expand_ech_inner_extensions(exts_s, outer_entries, exp_exts) else { return false; }
    var body: u8[..4096] = [];
    body.append_u16_be(ver);
    guard body.try_append(rand_s) && outer_sid.len <= 32 else { return false; }
    guard body.try_push(outer_sid.len as u8) && body.try_append(outer_sid) else { return false; }
    body.append_u16_be(cs_s.len as u16);
    guard body.try_append(cs_s) && body.try_push(cm_s.len as u8) && body.try_append(cm_s) else { return false; }
    body.append_u16_be(exp_exts.len as u16);
    guard body.try_append(exp_exts[..]) else { return false; }
    return frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, body[..], out_inner_ch);
}

inline fn ech_srv_cfg_allows_cipher(srv_cfg: const tls::EchConfig&, kdf_id: u16, aead_id: u16) -> bool {
    for &cs in srv_cfg.cipher_suites {
        if cs.kdf_id == kdf_id && cs.aead_id == aead_id && is_supported_ech_cipher(cs) {
            return true;
        }
    }
    return false;
}

// Zeroes the ECH outer ciphertext slice in `outer_aad` and decrypts via `hpke_ctx`.
fn open_ech_inner_with_ctx(
    outer_ch_msg:  const u8[:],
    outer_sid:     const u8[:],
    outer_entries: const tls::ExtensionEntry[..64]&,
    payload:       const u8[:],
    hpke_ctx:      core::HpkeContext&,
    out_inner_ch:  u8[..4096]&,
) -> bool {
    var outer_aad: u8[..4096] = [];
    guard outer_ch_msg.len > 4 && outer_aad.try_set(outer_ch_msg[4..]) else { return false; }
    let pay_off, ok_off = find_ch_outer_ech_payload_offset(outer_aad[..], payload.len);
    guard ok_off && pay_off >= 0 && pay_off <= outer_aad.len &&
        payload.len <= outer_aad.len - pay_off else {
        return false;
    }
    let pay_end = pay_off + payload.len;
    guard pay_end >= pay_off && pay_end <= outer_aad.len else { return false; }
    core::secure_zeroize_slice(outer_aad[pay_off..pay_end]);

    var inner_padded: u8[..4096] = [];
    defer core::secure_zeroize_slice(inner_padded[..]);
    guard core::hpke_open(hpke_ctx, outer_aad[..], payload, inner_padded) else { return false; }
    return reconstruct_ch_inner_from_padded(inner_padded[..], outer_sid, outer_entries, out_inner_ch);
}

// Attempts server-side RFC 9849 HPKE decryption of ClientHelloOuter1 and outputs the live HPKE
// context and selected suite/config metadata so CH2 after HRR can reuse the same HPKE sequence.
//
// Example:
//   outer_ch_msg = [0x01, ...ECH outer extension...], ech_srv_cfg_der, ech_srv_sk
//   returns: decrypted = true, out_offered_ech = true, out_inner_ch and out_hpke_ctx populated
fn try_decrypt_ech_ch1_with_ctx(
    outer_ch_msg:      const u8[:],
    ech_srv_cfg_der:   const u8[:],
    ech_srv_sk:        const u8[32]&,
    out_inner_ch:      u8[..4096]&,
    out_offered_ech:   bool&,
    out_hpke_ctx:      core::HpkeContext&,
    out_cfg_id:        u8&,
    out_kdf_id:        u16&,
    out_aead_id:       u16&,
    out_inner_invalid: bool&,
) -> bool {
    out_inner_ch.clear();
    out_offered_ech = false;
    out_inner_invalid = false;
    var outer_sid:     u8[..32]                  = [];
    var outer_entries: tls::ExtensionEntry[..64] = [];
    let _, ok_pre = decode_ch_server_preamble(outer_ch_msg, outer_sid, outer_entries);
    guard ok_pre else { return false; }
    let ech_ext, has_ech = tls::find_extension(outer_entries, rfc::EXT_ENCRYPTED_CLIENT_HELLO);
    guard has_ech && ech_ext.len > 0 else { return false; }
    if ech_ext[0] == rfc::ECH_CLIENT_INNER {
        out_offered_ech = true;
        out_inner_invalid = true;
        return false;
    }
    guard ech_ext[0] == rfc::ECH_CLIENT_OUTER else { return false; }
    out_offered_ech = true;
    guard ech_srv_cfg_der.len > 0 else { return false; }

    var srv_cfg = tls::EchConfig { .. };
    guard tls::parse_ech_config(ech_srv_cfg_der, srv_cfg) &&
        srv_cfg.version == rfc::ECH_VERSION_RFC9849 &&
        srv_cfg.kem_id == rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256 else {
        return false;
    }
    var ec = core::cursor_from(ech_ext);
    let _, _ = ec.read_u8();
    let kdf_id, ok_k = ec.read_u16();
    let aead_id, ok_a = ec.read_u16();
    let cfg_id, ok_c = ec.read_u8();
    let enc_bytes, ok_e = ec.read_u16_prefixed();
    let payload, ok_p = ec.read_u16_prefixed();
    guard ok_k && ok_a && ok_c && ok_e && ok_p && ec.buf.len == 0 else { return false; }
    guard cfg_id == srv_cfg.config_id && enc_bytes.len == 32 && payload.len >= 16 else { return false; }
    guard ech_srv_cfg_allows_cipher(srv_cfg, kdf_id, aead_id) else { return false; }

    var enc32: u8[32] = [0; 32];
    core::ct_copy_bytes(enc32[..], enc_bytes);
    var info: u8[..2064] = [];
    info.append("tls ech");
    info.push(0x00);
    guard info.try_append(srv_cfg.raw_bytes[..]) else { return false; }

    guard core::hpke_setup_base_r(
        enc32, ech_srv_sk, info[..], rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256, kdf_id, aead_id, out_hpke_ctx,
    ) else { return false; }
    guard open_ech_inner_with_ctx(
        outer_ch_msg, outer_sid[..], outer_entries, payload, out_hpke_ctx, out_inner_ch,
    ) else {
        out_inner_invalid = true;
        return false;
    }
    out_cfg_id = cfg_id;
    out_kdf_id = kdf_id;
    out_aead_id = aead_id;
    return true;
}

// Attempts server-side RFC 9849 §7.1 HPKE decryption of ClientHelloOuter2 after HRR using
// the established CH1 HPKE context (`enc` MUST be empty and cipher/config_id MUST match CH1).
//
// Example:
//   outer_ch2_msg = [0x01, ...ECH outer ext with empty enc...], hpke_ctx from CH1
//   returns: decrypted = true, out_inner_ch populated
fn try_decrypt_ech_ch2_with_ctx(
    outer_ch_msg:    const u8[:],
    hpke_ctx:        core::HpkeContext&,
    expected_cfg_id: u8,
    expected_kdf_id: u16,
    expected_aead:   u16,
    out_inner_ch:    u8[..4096]&,
) -> bool {
    out_inner_ch.clear();
    var outer_sid:     u8[..32]                  = [];
    var outer_entries: tls::ExtensionEntry[..64] = [];
    let _, ok_pre = decode_ch_server_preamble(outer_ch_msg, outer_sid, outer_entries);
    guard ok_pre else { return false; }
    let ech_ext, has_ech = tls::find_extension(outer_entries, rfc::EXT_ENCRYPTED_CLIENT_HELLO);
    guard has_ech && ech_ext.len > 0 && ech_ext[0] == rfc::ECH_CLIENT_OUTER else { return false; }

    var ec = core::cursor_from(ech_ext);
    let _, _ = ec.read_u8();
    let kdf_id, ok_k = ec.read_u16();
    let aead_id, ok_a = ec.read_u16();
    let cfg_id, ok_c = ec.read_u8();
    let enc_bytes, ok_e = ec.read_u16_prefixed();
    let payload, ok_p = ec.read_u16_prefixed();
    guard ok_k && ok_a && ok_c && ok_e && ok_p && ec.buf.len == 0 else { return false; }
    guard cfg_id == expected_cfg_id &&
        kdf_id == expected_kdf_id &&
        aead_id == expected_aead &&
        enc_bytes.len == 0 &&
        payload.len >= 16 else {
        return false;
    }
    return open_ech_inner_with_ctx(
        outer_ch_msg, outer_sid[..], outer_entries, payload, hpke_ctx, out_inner_ch,
    );
}

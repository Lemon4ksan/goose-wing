// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9001 TLS 1.3-over-QUIC CRYPTO handshake engine with 0x0039 and pre-handshake SNI.
// ============================================================================
// TLS 1.3 over QUIC CRYPTO (tls/quic_handshake.goose, RFC 9001)
// ----------------------------------------------------------------------------
//   client/server slots -> lookup_live_cli/srv_slot_idx / zeroize_*_slot
//   CRYPTO frames       -> 0x0039 transport params and pre-handshake SNI
//   secrets queue       -> enqueue_quic_secret_pair (Initial/HS/1-RTT)
//
// Usage:
//   let idx, ok = lookup_live_srv_slot_idx(slot_id, gen);
//   if !ok { quic_srv_fail(slot, alert); }
// ============================================================================
namespace wing_tls;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import crypto.bignum.ed25519;
import core;
import rfc;
import .internal;
import .asn1;
import .record;
import .key_schedule;
import .handshake;
import .handshake_internal;
import .handshake_wire_internal;
import .x509;
import .ocsp;
import .crl;
import .pem;
import .pki_sig_internal;
import .pki_x509_ext_internal;
import .pq_mlkem_internal;
import .cert_compression;
import .ticket;
import .ticket_internal;
import .session_internal;
import .session_codec_internal;
import .session_wire_internal;
import .handshake_io_client_internal;
import .handshake_io_server_internal;
import .backend_pure_internal;
import .backend_pure_hs_internal;
import .types;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

const QUIC_TLS_MAX_TP_LEN:     i64 = 2048;
const QUIC_TLS_MAX_HS_MSG_LEN: i64 = 24576;
const MAX_QUIC_TLS_SRV_SLOTS:  i64 = 16384;
const MAX_QUIC_TLS_CLI_SLOTS:  i64 = 16384;

const QUIC_ED25519_SPKI_PREFIX: const u8[12] = [
    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00,
];

// Internal stage of a QUIC TLS 1.3 server handshake slot (`QuicTlsServerSlot`).
// `WaitClientHello1`, `WaitSniCredentials`, and `WaitClientHello2` operate on `Initial` CRYPTO;
// `WaitClientCert`, `WaitClientCertVerify`, and `WaitClientFinished` operate on `Handshake` CRYPTO.
enum QuicSrvStage {
    // Initial state awaiting ClientHello1 on `QuicTlsLevel.Initial`.
    WaitClientHello1,
    // ClientHello1 SNI parsed with `defer_sni = true`; waiting for caller to supply credentials.
    WaitSniCredentials,
    // HelloRetryRequest was emitted on `Initial`; awaiting ClientHello2 on `QuicTlsLevel.Initial`.
    WaitClientHello2,
    // Server requested RawPublicKey client auth and awaits client Certificate on `Handshake`.
    WaitClientCert,
    // Server received client RPK Certificate and awaits client CertificateVerify on `Handshake`.
    WaitClientCertVerify,
    // Server awaits client Finished on `Handshake`.
    WaitClientFinished,
    // Handshake completed; 1-RTT secrets queued for caller installation.
    Established,
    // Terminal error state; `last_alert` holds the failure alert and secrets were wiped.
    Failed,
}

// Internal stage of a QUIC TLS 1.3 client handshake slot (`QuicTlsClientSlot`).
// `WaitServerHello` consumes `Initial` CRYPTO; `WaitEE`, `WaitCert`, `WaitCV`, and
// `WaitServerFinished` consume `Handshake` CRYPTO; `Established` accepts post-HS tickets on `Application`.
enum QuicCliStage {
    // Slot allocated; `quic_tls_client_start` has not emitted ClientHello yet.
    Init,
    // ClientHello (or ClientHello2 after HRR) emitted; awaiting ServerHello/HRR on `Initial`.
    WaitServerHello,
    // ServerHello processed; awaiting EncryptedExtensions on `Handshake`.
    WaitEE,
    // EncryptedExtensions processed (full handshake); awaiting Certificate on `Handshake`.
    WaitCert,
    // Certificate processed; awaiting CertificateVerify on `Handshake`.
    WaitCV,
    // Awaiting server Finished on `Handshake` (entered directly after EE in PSK mode).
    WaitServerFinished,
    // Handshake completed; post-handshake NewSessionTicket messages allowed on `Application`.
    Established,
    // Terminal error state; `last_alert` holds the failure alert and secrets were wiped.
    Failed,
}

struct QuicTlsServerSlot {
    defer_sni:                       bool                      = false,
    has_creds:                       bool                      = false,
    enable_pq_hybrid:                bool                      = true,
    enable_session_tickets:          bool                      = false,
    enable_early_data:               bool                      = false,
    early_data_accepted:             bool                      = false,
    psk_resumed:                     bool                      = false,
    client_requested_status_request: bool                      = false,
    stapled_ocsp:                    OcspStapleHandle          = OcspStapleHandle { .. },
    hrr_cipher:                      u16                       = 0,
    hrr_group:                       u16                       = 0,
    selected_group:                  u16                       = 0,
    cipher_suite:                    u16                       = 0,
    selected_psk_id:                 u16                       = 0,
    preferred_rsa_scheme:            u16                       = 0,
    max_early_data_size:             u32                       = 0,
    stage:                           QuicSrvStage              = QuicSrvStage.WaitClientHello1,
    last_alert:                      Alert                     = Alert.CloseNotify,
    alpn_csv:                        u8[..255]                 = [],
    negotiated_alpn:                 u8[..255]                 = [],
    client_sni:                      u8[..255]                 = [],
    hrr_sni:                         u8[..255]                 = [],
    hrr_alpn:                        u8[..255]                 = [],
    local_tp:                        u8[..2048]                = [],
    peer_tp:                         u8[..2048]                = [],
    cert_der:                        u8[..4096]                = [],
    extra_certs_der:                 u8[..4096][..3]           = [],
    priv_seed:                       u8[32]                    = [0; 32],
    psk_secret:                      u8[..48]                  = [],
    key_kind:                        PrivateKeyKind            = PrivateKeyKind.Unknown,
    cert_type:                       CertificateType           = CertificateType.X509,
    client_auth:                     QuicClientAuthMode        = QuicClientAuthMode.None,
    neg_srv_ct:                      CertificateType           = CertificateType.X509,
    neg_cli_ct:                      CertificateType           = CertificateType.X509,
    cli_off_srv_ct:                  bool                      = false,
    cli_off_cli_ct:                  bool                      = false,
    rsa_key_slot:                    i32                       = -1,
    rsa_key_gen:                     u32                       = 0,
    pending_ch_msg:                  u8[..8192]                = [],
    rx_initial_buf:                  u8[..8192]                = [],
    tx_initial_buf:                  u8[..4096]                = [],
    rx_hs_buf:                       u8[..16384]               = [],
    tx_hs_buf:                       u8[..24576]               = [],
    tx_app_buf:                      u8[..4096]                = [],
    peer_spki:                       u8[..512]                 = [],
    cert_req_ctx:                    u8[..255]                 = [],
    peer_cert_body:                  u8[..16384]               = [],
    ts:                              Transcript                = Transcript { .. },
    ks:                              tls_internal::KeySchedule = tls_internal::KeySchedule { .. },
    sec_queue:                       QuicTlsSecrets[..4]       = [],
    native_handle:                   i64                       = 0,
    active_backend:                  TlsBackendKind            = TlsBackendKind.PureGoose,
}

struct QuicTlsClientSlot {
    hrr_received:        bool                      = false,
    pq_active:           bool                      = false,
    has_psk_ticket:      bool                      = false,
    psk_resumed:         bool                      = false,
    early_data_offered:  bool                      = false,
    early_data_accepted: bool                      = false,
    preferred_group:     u16                       = rfc::GROUP_X25519,
    active_group:        u16                       = 0,
    hrr_cipher:          u16                       = 0,
    hrr_group:           u16                       = 0,
    psk_suite:           u16                       = 0,
    psk_hash_len:        u8                        = 32,
    psk_age_add:         u32                       = 0,
    psk_max_early:       u32                       = 0,
    alpn_hash:           u64                       = 0,
    policy_hash:         u64                       = 0,
    key_share_mode:      QuicClientKeyShareMode    = QuicClientKeyShareMode.SendInitialShare,
    stage:               QuicCliStage              = QuicCliStage.Init,
    last_alert:          Alert                     = Alert.CloseNotify,
    nst_count:           u8                        = 0,
    alpn_csv:            u8[..255]                 = [],
    negotiated_alpn:     u8[..255]                 = [],
    local_tp:            u8[..2048]                = [],
    peer_tp:             u8[..2048]                = [],
    client_random:       u8[32]                    = [0; 32],
    eph_priv:            u8[32]                    = [0; 32],
    p384_priv:           u8[48]                    = [0; 48],
    pq_priv:             u8[2400]                  = [0; 2400],
    pq_pub:              u8[1184]                  = [0; 1184],
    eph_pub:             u8[..1280]                = [],
    psk_ticket:          u8[..1536]                = [],
    psk_secret:          u8[..48]                  = [],
    ts_to_cert:          u8[..48]                  = [],
    peer_cert_body:      u8[..24576]               = [],
    peer_spki:           u8[..512]                 = [],
    cert_req_ctx:        u8[..255]                 = [],
    cert_req_algs:       u16[..64]                 = [],
    got_cert_req:        bool                      = false,
    owns_rsa_key_slot:   bool                      = false,
    negotiated_cli_rpk:  bool                      = false,
    rx_initial_buf:      u8[..4096]                = [],
    tx_initial_buf:      u8[..4096]                = [],
    rx_hs_buf:           u8[..24576]               = [],
    tx_hs_buf:           u8[..16384]               = [],
    rx_app_buf:          u8[..8192]                = [],
    client_cfg:          ClientHandshakeConfig     = ClientHandshakeConfig { .. },
    ts:                  Transcript                = Transcript { .. },
    ks:                  tls_internal::KeySchedule = tls_internal::KeySchedule { .. },
    sec_queue:           QuicTlsSecrets[..4]       = [],
    native_handle:       i64                       = 0,
    active_backend:      TlsBackendKind            = TlsBackendKind.PureGoose,
}

var g_quic_tls_srv_slots:    core::NestSlot<QuicTlsServerSlot>[>..] = [];
var g_quic_tls_srv_slots_fs: core::NestFreeState                    = core::NestFreeState { .. };
var g_quic_tls_cli_slots:    core::NestSlot<QuicTlsClientSlot>[>..] = [];
var g_quic_tls_cli_slots_fs: core::NestFreeState                    = core::NestFreeState { .. };

fn release_quic_srv_signing_creds(slot: QuicTlsServerSlot&) {
    if slot.rsa_key_slot >= 0 {
        release_rsa_key_slot(slot.rsa_key_slot, slot.rsa_key_gen);
        slot.rsa_key_slot = -1;
        slot.rsa_key_gen = 0;
    }
    core::secure_zeroize_32(slot.priv_seed);
}

fn zeroize_quic_secrets_queue(queue: QuicTlsSecrets[..4]&) {
    queue.resize(queue.cap, QuicTlsSecrets { .. });
    for i in queue.len {
        core::secure_zeroize_48(queue[i].read_secret);
        core::secure_zeroize_48(queue[i].write_secret);
        queue[i] = QuicTlsSecrets { .. };
    }
    queue.clear();
}

fn zeroize_srv_slot(slot: QuicTlsServerSlot&) {
    if slot.native_handle > 0 {
        tls_internal::native_quic_tls_close(slot.native_handle);
        slot.native_handle = 0;
    }
    release_quic_srv_signing_creds(slot);
    tls_ocsp_staple_release(slot.stapled_ocsp);
    core::secure_zeroize_slice(slot.psk_secret[..]);
    core::secure_zeroize_slice(slot.pending_ch_msg[..]);
    core::secure_zeroize_slice(slot.rx_initial_buf[..]);
    core::secure_zeroize_slice(slot.rx_hs_buf[..]);
    core::secure_zeroize_slice(slot.tx_app_buf[..]);
    core::secure_zeroize_slice(slot.peer_cert_body[..]);
    tls_internal::ks_zeroize(slot.ks);
    zeroize_quic_secrets_queue(slot.sec_queue);
    slot = QuicTlsServerSlot { .. };
}

fn zeroize_cli_slot(slot: QuicTlsClientSlot&) {
    if slot.native_handle > 0 {
        tls_internal::native_quic_tls_close(slot.native_handle);
        slot.native_handle = 0;
    }
    core::secure_zeroize_32(slot.client_random);
    core::secure_zeroize_32(slot.eph_priv);
    core::secure_zeroize_48(slot.p384_priv);
    core::secure_zeroize_slice(slot.pq_priv[..]);
    core::secure_zeroize_slice(slot.eph_pub[..]);
    core::secure_zeroize_slice(slot.psk_secret[..]);
    core::secure_zeroize_slice(slot.client_cfg.client_priv_seed[..]);
    trust_store_release(slot.client_cfg.trust_store);
    slot.client_cfg.trust_store = TrustStoreHandle { .. };
    crl_release(slot.client_cfg.crl);
    slot.client_cfg.crl = CrlHandle { .. };
    if slot.owns_rsa_key_slot && slot.client_cfg.client_rsa_key_slot >= 0 {
        release_rsa_key_slot(slot.client_cfg.client_rsa_key_slot, slot.client_cfg.client_rsa_key_gen);
    }
    slot.owns_rsa_key_slot = false;
    core::secure_zeroize_slice(slot.rx_initial_buf[..]);
    core::secure_zeroize_slice(slot.rx_hs_buf[..]);
    core::secure_zeroize_slice(slot.rx_app_buf[..]);
    core::secure_zeroize_slice(slot.peer_cert_body[..]);
    tls_internal::ks_zeroize(slot.ks);
    zeroize_quic_secrets_queue(slot.sec_queue);
    slot = QuicTlsClientSlot { .. };
}

fn lookup_live_srv_slot_idx(srv: const QuicTlsServer&) -> i64 {
    return core::nest_lookup(
        g_quic_tls_srv_slots[..],
        core::NestHandle { slot_idx: srv.slot_idx, generation: srv.generation },
    );
}

fn lookup_live_cli_slot_idx(cli: const QuicTlsClient&) -> i64 {
    return core::nest_lookup(
        g_quic_tls_cli_slots[..],
        core::NestHandle { slot_idx: cli.slot_idx, generation: cli.generation },
    );
}

fn quic_srv_fail(slot: QuicTlsServerSlot&, alert: Alert) -> QuicTlsStatus {
    slot.stage = QuicSrvStage.Failed;
    slot.last_alert = alert;
    release_quic_srv_signing_creds(slot);
    slot.has_creds = false;
    core::secure_zeroize_slice(slot.psk_secret[..]);
    core::secure_zeroize_slice(slot.pending_ch_msg[..]);
    core::secure_zeroize_slice(slot.rx_initial_buf[..]);
    core::secure_zeroize_slice(slot.rx_hs_buf[..]);
    slot.psk_secret.clear();
    slot.pending_ch_msg.clear();
    slot.rx_initial_buf.clear();
    slot.rx_hs_buf.clear();
    slot.tx_initial_buf.clear();
    slot.tx_hs_buf.clear();
    tls_internal::ks_zeroize(slot.ks);
    zeroize_quic_secrets_queue(slot.sec_queue);
    return QuicTlsStatus.AlertError;
}

fn quic_cli_fail(slot: QuicTlsClientSlot&, alert: Alert) -> QuicTlsStatus {
    slot.stage = QuicCliStage.Failed;
    slot.last_alert = alert;
    core::secure_zeroize_32(slot.client_random);
    core::secure_zeroize_32(slot.eph_priv);
    core::secure_zeroize_48(slot.p384_priv);
    core::secure_zeroize_slice(slot.pq_priv[..]);
    core::secure_zeroize_slice(slot.eph_pub[..]);
    core::secure_zeroize_slice(slot.psk_secret[..]);
    core::secure_zeroize_slice(slot.client_cfg.client_priv_seed[..]);
    core::secure_zeroize_slice(slot.peer_cert_body[..]);
    core::secure_zeroize_slice(slot.rx_initial_buf[..]);
    core::secure_zeroize_slice(slot.rx_hs_buf[..]);
    core::secure_zeroize_slice(slot.rx_app_buf[..]);
    slot.eph_pub.clear();
    slot.psk_secret.clear();
    slot.peer_cert_body.clear();
    slot.rx_initial_buf.clear();
    slot.rx_hs_buf.clear();
    slot.rx_app_buf.clear();
    slot.tx_initial_buf.clear();
    slot.tx_hs_buf.clear();
    tls_internal::ks_zeroize(slot.ks);
    zeroize_quic_secrets_queue(slot.sec_queue);
    return QuicTlsStatus.AlertError;
}

fn apply_srv_slot_creds_locked(slot: QuicTlsServerSlot&, cfg: ServerHandshakeConfig&) -> bool {
    guard slot.cert_der.try_set(cfg.cert_der[..]) else { return false; }

    release_quic_srv_signing_creds(slot);
    slot.extra_certs_der = copy(cfg.extra_certs_der);
    slot.priv_seed = cfg.priv_seed;
    slot.key_kind = cfg.key_kind;
    slot.rsa_key_slot = cfg.rsa_key_slot;
    slot.rsa_key_gen = cfg.rsa_key_gen;
    slot.has_creds = true;
    cfg.rsa_key_slot = -1;
    cfg.rsa_key_gen = 0;
    return true;
}

fn enqueue_quic_secret_pair(
    queue:        QuicTlsSecrets[..4]&,
    level:        QuicTlsLevel,
    cipher_suite: u16,
    hash_len:     u8,
    read_sec:     const u8[:],
    write_sec:    const u8[:],
) -> bool {
    var entry = QuicTlsSecrets {
        level:        level,
        cipher_suite: cipher_suite,
        hash_len:     hash_len,
        ..
    };
    let hlen = hash_len as i64;
    guard hlen <= 48 else { return false; }
    if read_sec.len > 0 {
        guard read_sec.len >= hlen else { return false; }
        core::ct_copy_bytes(entry.read_secret[..hlen], read_sec[..hlen]);
        entry.has_read = true;
    }
    if write_sec.len > 0 {
        guard write_sec.len >= hlen else { return false; }
        core::ct_copy_bytes(entry.write_secret[..hlen], write_sec[..hlen]);
        entry.has_write = true;
    }
    return queue.try_push(entry);
}

fn pop_quic_secret(queue: QuicTlsSecrets[..4]&, out_sec: QuicTlsSecrets&) -> bool {
    guard queue.len > 0 else { return false; }
    out_sec = queue[0];
    core::secure_zeroize_48(queue[0].read_secret);
    core::secure_zeroize_48(queue[0].write_secret);
    let rem = queue.len - 1;
    for i in 0..rem {
        queue[i] = queue[i + 1];
    }
    core::secure_zeroize_48(queue[rem].read_secret);
    core::secure_zeroize_48(queue[rem].write_secret);
    queue[rem] = QuicTlsSecrets { .. };
    queue.resize(rem);
    return true;
}

fn queue_srv_app_read_secret(slot: QuicTlsServerSlot&, c_ap: const u8[:]) -> bool {
    let hlen = slot.ks.hash_len as i64;
    guard hlen > 0 && hlen <= 48 else { return false; }
    for &sec in slot.sec_queue {
        if sec.level == QuicTlsLevel.Application && sec.has_write && !sec.has_read {
            guard hlen >= 0 && hlen <= 48 && c_ap.len >= hlen else { return false; }
            core::ct_copy_bytes(sec.read_secret[..hlen], c_ap[..hlen]);
            sec.has_read = true;
            return true;
        }
    }
    return enqueue_quic_secret_pair(
        slot.sec_queue,
        QuicTlsLevel.Application,
        slot.ks.cipher_suite,
        slot.ks.hash_len,
        c_ap,
        "",
    );
}

fn emit_srv_hrr_initial(
    slot:   QuicTlsServerSlot&,
    ch_msg: const u8[:],
    choice: const tls_internal::ServerClientHelloChoice&,
) -> QuicTlsStatus {
    var ks, ok_ks = tls_internal::ks_init(choice.cipher_suite);
    guard ok_ks else { return quic_srv_fail(slot, Alert.HandshakeFailure); }
    slot.ks = ks;
    slot.cipher_suite = choice.cipher_suite;
    slot.hrr_cipher = choice.cipher_suite;
    slot.hrr_group = choice.selected_group;
    guard slot.hrr_sni.try_set(choice.client_sni[..]) &&
        slot.hrr_alpn.try_set(choice.negotiated_alpn[..]) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    slot.ts = Transcript { .. };
    tls_internal::transcript_update(slot.ts, ch_msg);
    guard tls_internal::transcript_replace_with_message_hash(
        slot.ts, slot.ks.hash_id, slot.ks.hash_len,
    ) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }

    var hrr_pay: u8[..256] = [];
    tls_internal::build_hrr_payload(
        choice.session_id[..], choice.cipher_suite, choice.selected_group, hrr_pay,
    );
    var hrr_msg: u8[..300] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, hrr_pay[..], hrr_msg) &&
        slot.tx_initial_buf.try_append(hrr_msg[..]) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    tls_internal::transcript_update(slot.ts, hrr_msg[..]);
    slot.stage = QuicSrvStage.WaitClientHello2;
    return QuicTlsStatus.Ok;
}

// Parses a DER SubjectPublicKeyInfo (RFC 7250 Raw Public Key) supporting Ed25519, ECDSA P-256/P-384, and RSA.
//
// Example:
//   spki_der = QUIC_ED25519_SPKI_PREFIX || ed25519_pubkey
//   returns: out_scheme = 0x0807, out_pub = 32B key, true
fn parse_rpk_spki(spki_der: const u8[:], out_scheme: u16&, out_pub: u8[..512]&) -> bool {
    out_scheme = 0;
    out_pub.clear();
    guard spki_der.len > 0 && spki_der.len <= 512 else { return false; }
    var root = core::cursor_from(spki_der);
    var spki = core::cursor_from(spki_der[..0]);
    guard get_asn1_element(root, rfc::ASN1_TAG_SEQUENCE, spki) && root.cursor_len() == 0 else { return false; }
    let spki_end = spki_der.len;
    var spki_alg = core::cursor_from(spki_der[..0]);
    guard get_asn1_element(spki, rfc::ASN1_TAG_SEQUENCE, spki_alg) else { return false; }
    let spki_alg_end = goose_core::sub_sat_i64(spki_end, spki.cursor_len());
    var spki_oid = core::cursor_from(spki_der[..0]);
    guard get_asn1_element(spki_alg, rfc::ASN1_TAG_OID, spki_oid) && spki_oid.buf.len > 0 else { return false; }
    var alg_span = Span16 { .. };
    guard tls_internal::validate_x509_spki_alg_params(spki_oid.buf, spki_alg, spki_alg_end, alg_span) else {
        return false;
    }
    var spki_pk = core::cursor_from(spki_der[..0]);
    guard get_asn1_element(spki, rfc::ASN1_TAG_BIT_STRING, spki_pk) && spki.cursor_len() == 0 else { return false; }
    guard validate_asn1_bit_string(spki_pk.buf) && spki_pk.buf.len >= 2 && spki_pk.buf[0] == 0 else {
        return false;
    }
    let pk_bytes = spki_pk.buf[1..];
    let oid = span_slice(spki_der, alg_span);
    if oid == rfc::OID_ED25519[..] {
        guard pk_bytes.len == 32 else { return false; }
        let _, ok_vk = bignum::ed25519_verifying_key(pk_bytes);
        guard ok_vk && out_pub.try_set(pk_bytes) else { return false; }
        out_scheme = rfc::SIG_SCHEME_ED25519;
        return true;
    }
    if oid == rfc::OID_SECP256R1[..] {
        let _, ok_p = core::decode_p256_public_key(pk_bytes);
        guard ok_p && out_pub.try_set(pk_bytes) else { return false; }
        out_scheme = rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256;
        return true;
    }
    if oid == rfc::OID_SECP384R1[..] {
        let _, ok_p = core::decode_p384_public_key(pk_bytes);
        guard ok_p && out_pub.try_set(pk_bytes) else { return false; }
        out_scheme = rfc::SIG_SCHEME_ECDSA_SECP384R1_SHA384;
        return true;
    }
    if oid == rfc::OID_RSA_ENCRYPTION[..] {
        guard tls_internal::is_valid_rsa_pubkey_min_bits(pk_bytes) && out_pub.try_set(pk_bytes) else {
            return false;
        }
        out_scheme = rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256;
        return true;
    }
    return false;
}

// Parses a SubjectPublicKeyInfo DER into an RPK signature scheme (`0` if unsupported).
//
// Example:
//   spki_der = [0x30, 0x2A, ...] (Ed25519 SPKI)
//   returns: SIG_SCHEME_ED25519 (0x0807)
inline fn parse_rpk_spki_scheme(spki_der: const u8[:]) -> u16 {
    var scheme: u16       = 0;
    var pk:     u8[..512] = [];
    guard parse_rpk_spki(spki_der, scheme, pk) else { return 0; }
    return scheme;
}

// Parses RFC 7250 CertificateType list `<1..255>` extension body.
//
// Example:
//   ext_data = [0x01, 0x02]
//   returns: has_rpk = true, has_x509 = false, ok = true
fn parse_cert_type_list_ext(ext_data: const u8[:], has_rpk: bool&, has_x509: bool&) -> bool {
    has_rpk = false;
    has_x509 = false;
    guard ext_data.len >= 2 else { return false; }
    let list_len = ext_data[0] as i64;
    guard list_len >= 1 && 1 + list_len == ext_data.len else {
        return false;
    }
    for i in list_len {
        let ct = ext_data[1 + i];
        if ct == rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY { has_rpk = true; }
        if ct == rfc::TLS_CERT_TYPE_X509 { has_x509 = true; }
    }
    return true;
}

fn emit_srv_ee_optional_exts(slot: const QuicTlsServerSlot&, ee_ext: u8[..2320]&) -> bool {
    if slot.negotiated_alpn.len > 0 {
        tls_internal::encode_alpn_extension_from_csv(ee_ext, slot.negotiated_alpn[..]);
    }
    if slot.cli_off_srv_ct {
        let srv_ct = if slot.neg_srv_ct == CertificateType.RawPublicKey {
            rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY
        } else {
            rfc::TLS_CERT_TYPE_X509
        };
        ee_ext.append_u16_be(rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE);
        ee_ext.append_u16_be(1);
        guard ee_ext.try_push(srv_ct) else { return false; }
    }
    if slot.client_auth == QuicClientAuthMode.RequireRawPublicKey && slot.cli_off_cli_ct {
        ee_ext.append_u16_be(rfc::TLS_EXT_CLIENT_CERTIFICATE_TYPE);
        ee_ext.append_u16_be(1);
        guard ee_ext.try_push(rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY) else { return false; }
    }
    if slot.early_data_accepted {
        ee_ext.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        ee_ext.append_u16_be(0);
    }
    return true;
}

fn emit_srv_ee_message(slot: QuicTlsServerSlot&) -> bool {
    var ee_ext: u8[..2320] = [];
    guard emit_srv_ee_optional_exts(slot, ee_ext) else { return false; }
    // RFC 9001 Section 8.2: QUIC Transport Parameters Extension - EncryptedExtensions MUST carry 0x0039.
    guard tls_internal::encode_quic_tp_extension(ee_ext, slot.local_tp[..]) else { return false; }

    var ee_pay: u8[..2330] = [];
    let hdr: u8[2] = [((ee_ext.len >> 8) & 0xFF) as u8, (ee_ext.len & 0xFF) as u8];
    guard ee_pay.try_append(hdr[..]) && ee_pay.try_append(ee_ext[..]) else { return false; }

    var ee_msg: u8[..2340] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_ENCRYPTED_EXTENSIONS, ee_pay[..], ee_msg) &&
        slot.tx_hs_buf.try_append(ee_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, ee_msg[..]);
    return true;
}

// Parses an RFC 8446 §4.4.2 + RFC 7250 1-entry RawPublicKey Certificate payload into SPKI bytes.
//
// Example:
//   body = [0x00, 0x00, 0x00, 0x31, 0x00, 0x00, 0x2C, <44B Ed25519 SPKI>, 0x00, 0x00], expected_ctx = ""
//   returns: Alert.CloseNotify, true, out_spki = 44B SPKI
fn parse_rpk_cert_message(
    body:         const u8[:],
    expected_ctx: const u8[:],
    out_spki:     u8[..512]&,
) -> Alert, bool {
    out_spki.clear();
    var c = core::cursor_from(body);
    let ctx, ok_ctx = c.read_u8_prefixed();
    let list_bytes, ok_list = c.read_u24_prefixed();
    guard ok_ctx && ok_list && c.buf.len == 0 else { return Alert.DecodeError, false; }
    guard ctx.len == expected_ctx.len && core::ct_eq_bytes(ctx, expected_ctx) else {
        return Alert.IllegalParameter, false;
    }
    guard list_bytes.len > 0 else { return Alert.CertificateRequired, false; }

    var lc = core::cursor_from(list_bytes);
    let spki_bytes, ok_spki = lc.read_u24_prefixed();
    let exts_bytes, ok_exts = lc.read_u16_prefixed();
    guard ok_spki && ok_exts && lc.buf.len == 0 else { return Alert.DecodeError, false; }
    guard exts_bytes.len == 0 else { return Alert.UnsupportedExtension, false; }
    var scheme: u16       = 0;
    var pk:     u8[..512] = [];
    guard parse_rpk_spki(spki_bytes, scheme, pk) else {
        return Alert.UnsupportedCertificate, false;
    }
    guard out_spki.try_set(spki_bytes) else { return Alert.DecodeError, false; }
    return Alert.CloseNotify, true;
}

// Verifies an RFC 8446 §4.4.3 RawPublicKey CertificateVerify message over transcript `ts_hash`.
//
// Example:
//   body = [0x08, 0x07, 0x00, 0x40, <64B Ed25519 sig>], is_server = true
//   returns: Alert.CloseNotify, true
fn verify_rpk_cert_verify_msg(
    body:          const u8[:],
    is_server_sig: bool,
    spki_der:      const u8[:],
    ts_hash:       const u8[:],
) -> Alert, bool {
    var expected_scheme: u16       = 0;
    var pk_bytes:        u8[..512] = [];
    guard parse_rpk_spki(spki_der, expected_scheme, pk_bytes) else {
        return Alert.InternalError, false;
    }
    let sig_scheme, sig, ok_p = parse_certificate_verify(body);
    guard ok_p else { return Alert.DecodeError, false; }
    let rsa_match = expected_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 &&
        (sig_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384 ||
            sig_scheme == tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512);
    guard sig_scheme == expected_scheme || rsa_match else { return Alert.IllegalParameter, false; }

    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = build_certificate_verify_message(is_server_sig, ts_hash, cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return Alert.InternalError, false; }
    guard tls_internal::verify_cv_sig_with_min_rsa(sig_scheme, sig, pk_bytes[..], cv_input[..cv_len]) else {
        return Alert.DecryptError, false;
    }
    return Alert.CloseNotify, true;
}

fn sign_rpk_key_cv(
    spki_der:             const u8[:],
    key_kind:             PrivateKeyKind,
    priv_seed:            const u8[32]&,
    rsa_key_slot:         i32,
    rsa_key_gen:          u32,
    cv_msg:               const u8[:],
    out_sig:              u8[..512]&,
    preferred_rsa_scheme: u16 = 0,
) -> u16, bool {
    out_sig.clear();
    if key_kind == PrivateKeyKind.Ed25519 {
        let raw_sig = core::ed25519_sign(priv_seed, cv_msg);
        guard out_sig.try_set(raw_sig[..]) else { return 0, false; }
        return rfc::SIG_SCHEME_ED25519, true;
    }
    if key_kind == PrivateKeyKind.EcdsaP256 {
        let raw_sig = core::ecdsa_p256_sign(priv_seed, cv_msg);
        var der_sig: u8[..72] = [];
        guard core::ecdsa_p256_encode_der_sig(raw_sig, der_sig) && out_sig.try_set(der_sig[..]) else {
            return 0, false;
        }
        return rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256, true;
    }
    if key_kind == PrivateKeyKind.Rsa {
        let scheme = if preferred_rsa_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384 ||
            preferred_rsa_scheme == tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512 {
            preferred_rsa_scheme
        } else {
            rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256
        };
        let _ = spki_der;
        return tls_internal::sign_rsa_pss_with_slot(scheme, rsa_key_slot, rsa_key_gen, cv_msg, out_sig);
    }
    return 0, false;
}

fn sign_srv_slot_cv(slot: const QuicTlsServerSlot&, cv_msg: const u8[:], out_sig: u8[..512]&) -> u16, bool {
    if slot.cert_type == CertificateType.RawPublicKey {
        return sign_rpk_key_cv(
            slot.cert_der[..], slot.key_kind, slot.priv_seed,
            slot.rsa_key_slot, slot.rsa_key_gen, cv_msg, out_sig, slot.preferred_rsa_scheme,
        );
    }
    return tls_internal::sign_certificate_verify(
        slot.cert_der[..], slot.priv_seed, cv_msg, out_sig,
        slot.rsa_key_slot, slot.rsa_key_gen, slot.preferred_rsa_scheme,
    );
}

fn emit_srv_cert_request_msg(slot: QuicTlsServerSlot&) -> bool {
    guard slot.client_auth == QuicClientAuthMode.RequireRawPublicKey else { return true; }
    slot.cert_req_ctx.clear();
    let sig_algs: u16[6] = [
        rfc::SIG_SCHEME_ED25519,
        rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256,
        rfc::SIG_SCHEME_ECDSA_SECP384R1_SHA384,
        rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256,
        rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384,
        tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512,
    ];
    var cr_pay: u8[..128] = [];
    guard encode_certificate_request(cr_pay, "", sig_algs[..]) else { return false; }
    var cr_msg: u8[..160] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_REQUEST, cr_pay[..], cr_msg) &&
        slot.tx_hs_buf.try_append(cr_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, cr_msg[..]);
    return true;
}

fn emit_srv_cert_and_cv_messages(slot: QuicTlsServerSlot&) -> bool {
    defer core::secure_scrub_stack();
    defer release_quic_srv_signing_creds(slot);
    var ocsp_buf: u8[..4096] = [];
    if slot.client_requested_status_request && tls_ocsp_staple_len(slot.stapled_ocsp) > 0 {
        let _ = tls_ocsp_staple_read_into(slot.stapled_ocsp, ocsp_buf);
    }
    var cert_msg: u8[..24576] = [];
    guard tls_internal::encode_server_cert_chain_msg(
        slot.cert_der[..], slot.extra_certs_der[..], cert_msg, "", ocsp_buf[..],
    ) && slot.tx_hs_buf.try_append(cert_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, cert_msg[..]);

    var h_to_cert: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    let cv_len, ok_cv = build_certificate_verify_message(true, h_to_cert[..], cv_input[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len else { return false; }
    var sig_buf: u8[..512] = [];
    defer core::secure_zeroize_slice(sig_buf[..]);
    let sig_scheme, ok_sig = sign_srv_slot_cv(slot, cv_input[..cv_len], sig_buf);
    var cv_pay: u8[..1024] = [];
    var cv_msg: u8[..1024] = [];
    guard ok_sig &&
        encode_client_certificate_verify(cv_pay, sig_scheme, sig_buf[..]) &&
        tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) &&
        slot.tx_hs_buf.try_append(cv_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, cv_msg[..]);
    return true;
}

fn emit_srv_finished_and_app_write(slot: QuicTlsServerSlot&) -> bool {
    var h_to_cv: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cv);
    var fin_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(fin_vd);
    let hlen = slot.ks.hash_len as i64;
    guard hlen > 0 && hlen <= 48 else { return false; }
    guard tls_internal::ks_compute_finished_verify_data(
        slot.ks.hash_id,
        slot.ks.hash_len,
        slot.ks.server_hs_traffic[..hlen],
        h_to_cv[..],
        fin_vd[..hlen],
    ) else {
        return false;
    }

    var fin_msg: u8[..64] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_FINISHED, fin_vd[..hlen], fin_msg) &&
        slot.tx_hs_buf.try_append(fin_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, fin_msg[..]);

    var h_to_srv_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_srv_fin);
    guard tls_internal::ks_advance_to_master(slot.ks, h_to_srv_fin[..]) else { return false; }

    // RFC 9001 Section 4.1.5: TLS Interface Summary - Export 1-RTT write secret after server Finished.
    return enqueue_quic_secret_pair(
        slot.sec_queue,
        QuicTlsLevel.Application,
        slot.ks.cipher_suite,
        slot.ks.hash_len,
        "",
        slot.ks.server_ap_traffic[..],
    );
}

fn emit_srv_full_flight(
    slot:   QuicTlsServerSlot&,
    ch_msg: const u8[:],
    choice: const tls_internal::ServerClientHelloChoice&,
) -> QuicTlsStatus {
    guard slot.negotiated_alpn.try_set(choice.negotiated_alpn[..]) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    slot.selected_group = choice.selected_group;
    slot.preferred_rsa_scheme = choice.preferred_rsa_scheme;
    slot.psk_resumed = choice.psk_resumed;
    slot.selected_psk_id = choice.selected_psk_id;
    if slot.psk_resumed {
        guard slot.psk_secret.try_set(choice.psk_secret[..]) else {
            return quic_srv_fail(slot, Alert.InternalError);
        }
    }
    if slot.stage == QuicSrvStage.WaitClientHello1 {
        var ks, ok_ks = tls_internal::ks_init(choice.cipher_suite);
        guard ok_ks else { return quic_srv_fail(slot, Alert.HandshakeFailure); }
        slot.ks = ks;
        slot.cipher_suite = choice.cipher_suite;
        slot.ts = Transcript { .. };
    }
    tls_internal::transcript_update(slot.ts, ch_msg);

    let early_ikm = if slot.psk_resumed { slot.psk_secret[..] } else { "" };
    guard tls_internal::ks_init_early_secret(slot.ks, early_ikm) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    slot.early_data_accepted = slot.stage != QuicSrvStage.WaitClientHello2 &&
        choice.selected_psk_id == 0 &&
        choice.has_early_data &&
        slot.psk_resumed &&
        slot.enable_early_data &&
        slot.max_early_data_size > 0 &&
        choice.psk_max_early > 0 &&
        choice.psk_alpn_hash == tls_internal::compute_alpn_scope_hash(choice.negotiated_alpn[..]) &&
        tls_internal::validate_server_early_data_cipher(choice.psk_suite, choice.cipher_suite) &&
        tls_internal::pure_check_zero_rtt_replay(choice.matched_ticket[..]);
    if slot.early_data_accepted {
        var ch_only_h: u8[..48] = [];
        tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, ch_only_h);
        guard tls_internal::ks_derive_early_traffic(slot.ks, ch_only_h[..]) &&
            enqueue_quic_secret_pair(
                slot.sec_queue,
                QuicTlsLevel.EarlyData,
                slot.ks.cipher_suite,
                slot.ks.hash_len,
                slot.ks.client_early_traffic[..],
                "",
            ) else {
                return quic_srv_fail(slot, Alert.InternalError);
            }
    }

    var srv_rand:  u8[32]     = [0; 32];
    var srv_share: u8[..1280] = [];
    var ecdhe:     u8[..64]   = [];
    defer core::secure_scrub_stack();
    defer core::secure_zeroize_slice(ecdhe[..]);
    guard tls_internal::generate_server_handshake_keys_for_group(
        choice.selected_group, choice.client_share[..], srv_rand, srv_share, ecdhe,
    ) else {
        return quic_srv_fail(slot, Alert.IllegalParameter);
    }

    var sh_pay: u8[..2048] = [];
    tls_internal::build_server_hello_payload_for_group(
        srv_rand,
        choice.session_id[..],
        choice.selected_group,
        srv_share[..],
        sh_pay,
        slot.psk_resumed,
        choice.cipher_suite,
        slot.selected_psk_id,
    );
    var sh_msg: u8[..2048] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_SERVER_HELLO, sh_pay[..], sh_msg) &&
        slot.tx_initial_buf.try_append(sh_msg[..]) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    tls_internal::transcript_update(slot.ts, sh_msg[..]);

    var h_to_sh: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_sh);
    guard tls_internal::ks_advance_to_handshake(slot.ks, ecdhe[..]) &&
        tls_internal::ks_derive_handshake_traffic(slot.ks, h_to_sh[..]) &&
        enqueue_quic_secret_pair(
            slot.sec_queue,
            QuicTlsLevel.Handshake,
            slot.ks.cipher_suite,
            slot.ks.hash_len,
            slot.ks.client_hs_traffic[..],
            slot.ks.server_hs_traffic[..],
        ) else {
            return quic_srv_fail(slot, Alert.InternalError);
        }

    fn emit_srv_hs_messages(slot: QuicTlsServerSlot&) -> bool {
        if slot.psk_resumed {
            return emit_srv_ee_message(slot) && emit_srv_finished_and_app_write(slot);
        }
        return emit_srv_ee_message(slot) &&
            emit_srv_cert_request_msg(slot) &&
            emit_srv_cert_and_cv_messages(slot) &&
            emit_srv_finished_and_app_write(slot);
    }

    fn next_srv_stage_after_flight(slot: const QuicTlsServerSlot&) -> QuicSrvStage {
        if !slot.psk_resumed && slot.client_auth == QuicClientAuthMode.RequireRawPublicKey {
            return QuicSrvStage.WaitClientCert;
        }
        return QuicSrvStage.WaitClientFinished;
    }

    // RFC 9001 Section 4.1.4: Encryption Level Changes - EncryptedExtensions..Finished go on Handshake level.
    guard emit_srv_hs_messages(slot) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    slot.stage = next_srv_stage_after_flight(slot);
    return QuicTlsStatus.Ok;
}

fn srv_matches_hrr_ch2(
    slot:   const QuicTlsServerSlot&,
    choice: const tls_internal::ServerClientHelloChoice&,
) -> bool {
    return choice.cipher_suite == slot.hrr_cipher &&
        choice.selected_group == slot.hrr_group &&
        choice.has_quic_tp &&
        choice.client_sni[..] == slot.hrr_sni[..] &&
        choice.negotiated_alpn[..] == slot.hrr_alpn[..];
}

fn negotiate_srv_rpk_cert_types(
    slot:    QuicTlsServerSlot&,
    entries: const ExtensionEntry[..64]&,
) -> Alert, bool {
    let srv_ext, has_srv_ext = find_extension(entries, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE);
    var srv_has_rpk = false;
    var srv_has_x509 = false;
    if has_srv_ext {
        guard parse_cert_type_list_ext(srv_ext, srv_has_rpk, srv_has_x509) else {
            return Alert.DecodeError, false;
        }
    }
    if slot.cert_type == CertificateType.RawPublicKey {
        guard has_srv_ext && srv_has_rpk else { return Alert.UnsupportedCertificate, false; }
        slot.neg_srv_ct = CertificateType.RawPublicKey;
        slot.cli_off_srv_ct = true;
    } else {
        guard !has_srv_ext || srv_has_x509 else { return Alert.UnsupportedCertificate, false; }
        slot.neg_srv_ct = CertificateType.X509;
        slot.cli_off_srv_ct = has_srv_ext;
    }

    let cli_ext, has_cli_ext = find_extension(entries, rfc::TLS_EXT_CLIENT_CERTIFICATE_TYPE);
    var cli_has_rpk = false;
    var cli_has_x509 = false;
    if has_cli_ext {
        guard parse_cert_type_list_ext(cli_ext, cli_has_rpk, cli_has_x509) else {
            return Alert.DecodeError, false;
        }
    }
    if slot.client_auth == QuicClientAuthMode.RequireRawPublicKey {
        guard has_cli_ext && cli_has_rpk else { return Alert.UnsupportedCertificate, false; }
        slot.neg_cli_ct = CertificateType.RawPublicKey;
        slot.cli_off_cli_ct = true;
    }
    return Alert.CloseNotify, true;
}

// Decodes raw ClientHello framing and extension table without filtering cipher suites.
//
// Example:
//   ch_msg = [0x01, 0x00, ...], out_entries = []
//   returns: true
fn parse_srv_ch_extensions_raw(ch_msg: const u8[:], out_entries: ExtensionEntry[..64]&) -> bool {
    var dummy_sid: u8[..32] = [];
    var c = core::cursor_from(ch_msg);
    let hs_type, ok_t = c.read_u8();
    let body, ok_b = c.read_u24_prefixed();
    guard ok_t && hs_type == rfc::TLS_HS_CLIENT_HELLO && ok_b && c.buf.len == 0 else {
        return false;
    }
    var bc = core::cursor_from(body);
    let cs_bytes, ok_leg = tls_internal::decode_ch_legacy_preamble(bc, dummy_sid);
    return ok_leg && cs_bytes.len >= 2 && (cs_bytes.len & 1) == 0
        && parse_extensions_block(bc.buf, out_entries)
        && !tls_internal::has_forbidden_extension(out_entries);
}

fn resolve_srv_req_sig_scheme(slot: const QuicTlsServerSlot&) -> u16 {
    if slot.cert_type == CertificateType.RawPublicKey {
        return parse_rpk_spki_scheme(slot.cert_der[..]);
    }
    return tls_internal::detect_cert_sig_scheme(slot.cert_der[..]);
}

fn eval_srv_ch_choice(
    slot:       const QuicTlsServerSlot&,
    ch_msg:     const u8[:],
    out_choice: tls_internal::ServerClientHelloChoice&,
) -> Alert, bool {
    var req_sig: u16 = 0;
    if slot.has_creds {
        req_sig = resolve_srv_req_sig_scheme(slot);
        guard req_sig != 0 else {
            return Alert.InternalError, false;
        }
    }
    let hrr_mode = if slot.stage == QuicSrvStage.WaitClientHello2 {
        tls_internal::ServerHrrMode.Reject
    } else {
        tls_internal::ServerHrrMode.Allow
    };
    let alpn_policy = if slot.alpn_csv.len > 0 {
        tls_internal::ServerAlpnPolicy.RequireMatch
    } else {
        tls_internal::ServerAlpnPolicy.Optional
    };
    let pq_policy = if slot.enable_pq_hybrid {
        tls_internal::ServerPqPolicy.PreferX25519Mlkem768
    } else {
        tls_internal::ServerPqPolicy.Disabled
    };
    let rpk_auth = slot.client_auth == QuicClientAuthMode.RequireRawPublicKey;
    let psk_pol = if slot.enable_session_tickets && !rpk_auth {
        tls_internal::ServerPskPolicy.AllowStatelessOnly
    } else {
        tls_internal::ServerPskPolicy.DisableResumption
    };
    let ch_opts = tls_internal::ServerChParseOpts {
        server_alpn_csv:     slot.alpn_csv[..],
        required_sig_scheme: req_sig,
        config_comp_algo:    0,
        hrr_mode:            hrr_mode,
        require_client_cert: rpk_auth,
        psk_policy:          psk_pol,
        alpn_policy:         alpn_policy,
        quic_mode:           QuicExtensionMode.Quic,
        has_hrr_prefix:      slot.stage == QuicSrvStage.WaitClientHello2,
        hrr_prefix_tr:       slot.ts,
        ca_policy_hash:      0,
        pq_policy:           pq_policy,
    };
    let ok_ch = tls_internal::parse_server_client_hello(ch_msg, ch_opts, out_choice);
    guard ok_ch else {
        let fail_a = if out_choice.failure_alert != Alert.CloseNotify {
            out_choice.failure_alert
        } else {
            Alert.HandshakeFailure
        };
        return fail_a, false;
    }
    return Alert.CloseNotify, true;
}

fn eval_srv_ch_full(
    slot:       QuicTlsServerSlot&,
    ch_msg:     const u8[:],
    out_choice: tls_internal::ServerClientHelloChoice&,
) -> Alert, bool {
    var entries: ExtensionEntry[..64] = [];
    guard parse_srv_ch_extensions_raw(ch_msg, entries) else { return Alert.DecodeError, false; }
    let fail_a, ok_ch = eval_srv_ch_choice(slot, ch_msg, out_choice);
    guard ok_ch else { return fail_a, false; }
    guard slot.has_creds || !slot.defer_sni else { return Alert.CloseNotify, true; }
    return negotiate_srv_rpk_cert_types(slot, entries);
}

fn process_srv_ch_msg(slot: QuicTlsServerSlot&, ch_msg: const u8[:]) -> QuicTlsStatus {
    var choice = tls_internal::ServerClientHelloChoice { .. };
    defer tls_internal::zeroize_server_ch_choice(choice);

    let fail_a, ok_ch = eval_srv_ch_full(slot, ch_msg, choice);
    guard ok_ch else { return quic_srv_fail(slot, fail_a); }

    if slot.stage == QuicSrvStage.WaitClientHello2 {
        // RFC 9001 Section 4.7: HelloRetryRequest - CH2 MUST match CH1 cipher suite, group, SNI, ALPN.
        guard srv_matches_hrr_ch2(slot, choice) else {
            return quic_srv_fail(slot, Alert.IllegalParameter);
        }
    }
    guard slot.client_sni.try_set(choice.client_sni[..]) &&
        slot.peer_tp.try_set(choice.quic_tp[..]) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    slot.client_requested_status_request = choice.client_requested_status_request;

    if slot.stage == QuicSrvStage.WaitClientHello1 && slot.defer_sni && !slot.has_creds {
        guard slot.pending_ch_msg.try_set(ch_msg) else {
            return quic_srv_fail(slot, Alert.DecodeError);
        }
        slot.stage = QuicSrvStage.WaitSniCredentials;
        return QuicTlsStatus.NeedSniCredentials;
    }
    if choice.needs_hrr {
        return emit_srv_hrr_initial(slot, ch_msg, choice);
    }
    return emit_srv_full_flight(slot, ch_msg, choice);
}

fn process_srv_initial_crypto(slot: QuicTlsServerSlot&, data: const u8[:]) -> QuicTlsStatus {
    guard slot.rx_initial_buf.try_append(data) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    let msg_type, total_len, read_st = tls_internal::pure_peek_hs_msg_frame(
        slot.rx_initial_buf[..], 8192, 8192,
    );
    if read_st == tls_internal::PureHsMsgRead.NeedMore {
        return QuicTlsStatus.WantMore;
    }
    guard read_st == tls_internal::PureHsMsgRead.Ready else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    guard msg_type == rfc::TLS_HS_CLIENT_HELLO && total_len >= 4 && total_len == slot.rx_initial_buf.len else {
        return quic_srv_fail(slot, Alert.UnexpectedMessage);
    }
    var ch_msg: u8[..8192] = [];
    guard ch_msg.try_set(slot.rx_initial_buf[..]) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    slot.rx_initial_buf.clear();
    return process_srv_ch_msg(slot, ch_msg[..]);
}

fn verify_srv_client_finished(slot: QuicTlsServerSlot&, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_srv_fail(slot, Alert.DecodeError); }
    let hlen = slot.ks.hash_len as i64;
    let body = msg_slice[4..];
    guard hlen > 0 && hlen <= 48 && body.len == hlen else { return quic_srv_fail(slot, Alert.DecodeError); }

    var h_to_srv_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_srv_fin);
    var expected_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(expected_vd);
    guard tls_internal::ks_compute_finished_verify_data(
        slot.ks.hash_id,
        slot.ks.hash_len,
        slot.ks.client_hs_traffic[..hlen],
        h_to_srv_fin[..],
        expected_vd[..hlen],
    ) && core::ct_eq_bytes(expected_vd[..hlen], body) else {
        return quic_srv_fail(slot, Alert.DecryptError);
    }

    tls_internal::transcript_update(slot.ts, msg_slice);
    var h_to_cli_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cli_fin);

    // RFC 9001 Section 4.1.1: Handshake Complete - Expose Application read secret only after Finished verifies.
    guard tls_internal::ks_advance_to_resumption(slot.ks, h_to_cli_fin[..]) &&
        queue_srv_app_read_secret(slot, slot.ks.client_ap_traffic[..]) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    if slot.enable_session_tickets {
        emit_srv_nst_message(slot);
    }
    slot.stage = QuicSrvStage.Established;
    return QuicTlsStatus.Established;
}

fn emit_srv_nst_message(slot: QuicTlsServerSlot&) {
    guard slot.client_auth != QuicClientAuthMode.RequireRawPublicKey else { return; }
    let hlen = slot.ks.hash_len as i64;
    guard (hlen == 32 || hlen == 48) && hlen >= 0 && hlen <= 48 else { return; }
    var nonce:     u8[8] = [0; 8];
    var age_bytes: u8[4] = [0; 4];
    guard core::csprng_fill(nonce[..]) && core::csprng_fill(age_bytes[..]) else { return; }
    let age_add = goose_core::read_be_u32(age_bytes[..], 0);
    var psk: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk);
    guard tls_internal::ks_derive_resumption_psk(slot.ks, nonce[..], psk[..hlen]) else { return; }

    var ticket:   u8[..128] = [];
    var lifetime: u32       = 0;
    let max_ed: u32 = if slot.enable_early_data { slot.max_early_data_size } else { 0 };
    let alpn_hash = tls_internal::compute_alpn_scope_hash(slot.negotiated_alpn[..]);
    guard tls_internal::seal_pure_server_stateless_ticket(
        psk[..hlen], slot.cipher_suite, slot.client_sni[..], false, 0, age_add, ticket, lifetime, max_ed,
        alpn_hash,
    ) else { return; }

    var nst_body: u8[..180] = [];
    nst_body.append_u32_be(lifetime);
    nst_body.append_u32_be(age_add);
    guard nst_body.try_push(8) && nst_body.try_append(nonce[..]) else { return; }
    nst_body.append_u16_be(ticket.len as u16);
    guard nst_body.try_append(ticket[..]) else { return; }
    if max_ed > 0 {
        // RFC 9001 Section 4.6.1: 0-RTT - NewSessionTicket early_data extension MUST be 0xffffffff.
        nst_body.append_u16_be(8);
        nst_body.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        nst_body.append_u16_be(4);
        nst_body.append_u32_be(0xFFFFFFFF);
    } else {
        nst_body.append_u16_be(0);
    }
    var nst_msg: u8[..200] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_NEW_SESSION_TICKET, nst_body[..], nst_msg) else { return; }
    let _ = slot.tx_app_buf.try_append(nst_msg[..]);
}

fn step_srv_client_hs_msg(slot: QuicTlsServerSlot&, msg_type: u8, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_srv_fail(slot, Alert.DecodeError); }
    let body = msg_slice[4..];
    if slot.stage == QuicSrvStage.WaitClientCert {
        guard msg_type == rfc::TLS_HS_CERTIFICATE else { return quic_srv_fail(slot, Alert.UnexpectedMessage); }
        let a, ok_c = parse_rpk_cert_message(body, slot.cert_req_ctx[..], slot.peer_spki);
        guard ok_c else { return quic_srv_fail(slot, a); }
        tls_internal::transcript_update(slot.ts, msg_slice);
        slot.stage = QuicSrvStage.WaitClientCertVerify;
        return QuicTlsStatus.Ok;
    }
    if slot.stage == QuicSrvStage.WaitClientCertVerify {
        guard msg_type == rfc::TLS_HS_CERTIFICATE_VERIFY else {
            return quic_srv_fail(slot, Alert.UnexpectedMessage);
        }
        var h_to_cert: u8[..48] = [];
        tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cert);
        let va, ok_v = verify_rpk_cert_verify_msg(body, false, slot.peer_spki[..], h_to_cert[..]);
        guard ok_v else { return quic_srv_fail(slot, va); }
        tls_internal::transcript_update(slot.ts, msg_slice);
        slot.stage = QuicSrvStage.WaitClientFinished;
        return QuicTlsStatus.Ok;
    }
    // RFC 9001 Section 8.3: Removing the EndOfEarlyData Message - Reject non-Finished on final stage.
    guard msg_type == rfc::TLS_HS_FINISHED else { return quic_srv_fail(slot, Alert.UnexpectedMessage); }
    return verify_srv_client_finished(slot, msg_slice);
}

fn process_srv_hs_crypto(slot: QuicTlsServerSlot&, data: const u8[:]) -> QuicTlsStatus {
    guard slot.rx_hs_buf.try_append(data) else {
        return quic_srv_fail(slot, Alert.DecodeError);
    }
    while slot.rx_hs_buf.len > 0 {
        let msg_type, total_len, read_st = tls_internal::pure_peek_hs_msg_frame(
            slot.rx_hs_buf[..], 16384, 16384,
        );
        if read_st == tls_internal::PureHsMsgRead.NeedMore { return QuicTlsStatus.WantMore; }
        guard read_st == tls_internal::PureHsMsgRead.Ready &&
            total_len >= 4 &&
            total_len <= slot.rx_hs_buf.len else {
            return quic_srv_fail(slot, Alert.DecodeError);
        }
        guard slot.stage != QuicSrvStage.Established else {
            return quic_srv_fail(slot, Alert.UnexpectedMessage);
        }
        let st = step_srv_client_hs_msg(slot, msg_type, slot.rx_hs_buf[..total_len]);
        guard st != QuicTlsStatus.AlertError else { return QuicTlsStatus.AlertError; }
        goose_core::compact_wire_buffer(slot.rx_hs_buf, total_len);
        if st == QuicTlsStatus.Established {
            guard slot.rx_hs_buf.len == 0 else { return quic_srv_fail(slot, Alert.UnexpectedMessage); }
            return QuicTlsStatus.Established;
        }
    }
    return QuicTlsStatus.WantMore;
}

abortfree inline fn quic_level_to_native_i32(level: QuicTlsLevel) -> i32 {
    return match level {
        Initial => 0,
        EarlyData => 1,
        Handshake => 2,
        Application => 3,
    };
}

abortfree inline fn native_i32_to_quic_level(lvl: i32) -> QuicTlsLevel, bool {
    if lvl == 0 { return QuicTlsLevel.Initial, true; }
    if lvl == 1 { return QuicTlsLevel.EarlyData, true; }
    if lvl == 2 { return QuicTlsLevel.Handshake, true; }
    if lvl == 3 { return QuicTlsLevel.Application, true; }
    return QuicTlsLevel.Initial, false;
}

abortfree inline fn native_quic_st_to_status(st: i32) -> QuicTlsStatus {
    if st == tls_internal::QUIC_TLS_ST_NEED_SNI { return QuicTlsStatus.NeedSniCredentials; }
    if st == tls_internal::QUIC_TLS_ST_ESTABLISHED { return QuicTlsStatus.Established; }
    if st == tls_internal::QUIC_TLS_ST_WANT_MORE { return QuicTlsStatus.WantMore; }
    return QuicTlsStatus.AlertError;
}

fn resolve_quic_tls_backend(req: TlsBackendKind, is_rpk: bool) -> TlsBackendKind, bool {
    if req == TlsBackendKind.PureGoose {
        return TlsBackendKind.PureGoose, true;
    }
    if req == TlsBackendKind.SystemSchannel || req == TlsBackendKind.SystemSecureTransport {
        return TlsBackendKind.PureGoose, false;
    }
    let avail = tls_internal::native_quic_tls_available() != 0;
    if req == TlsBackendKind.SystemOnly || req == TlsBackendKind.SystemOpenSsl {
        guard avail && !is_rpk else { return TlsBackendKind.PureGoose, false; }
        return TlsBackendKind.SystemOpenSsl, true;
    }
    if avail && !is_rpk {
        return TlsBackendKind.SystemOpenSsl, true;
    }
    return TlsBackendKind.PureGoose, true;
}

fn native_quic_drain_into(handle: i64, level: QuicTlsLevel, out: u8[>..]&) -> i64 {
    var chunk: u8[4096] = [0; 4096];
    let nl = quic_level_to_native_i32(level);
    var total: i64 = 0;
    loop {
        let n = tls_internal::native_quic_tls_drain_crypto(handle, nl, chunk[..]);
        guard n > 0 && n <= chunk.len else { break; }
        out.append(chunk[..n]);
        total += n;
        if n < chunk.len { break; }
    }
    return total;
}

fn native_quic_take_secret(handle: i64, out_sec: QuicTlsSecrets&) -> bool {
    var lvl_i32: i32    = 0;
    var is_wr:   i32    = 0;
    var cs:      u16    = 0;
    var sec_buf: u8[48] = [0; 48];
    defer core::secure_zeroize_48(sec_buf);
    let slen = tls_internal::native_quic_tls_take_secret(handle, lvl_i32, is_wr, cs, sec_buf[..]);
    guard slen == 32 || slen == 48 else { return false; }
    let lvl, ok_l = native_i32_to_quic_level(lvl_i32);
    guard ok_l else { return false; }
    out_sec = QuicTlsSecrets {
        level:        lvl,
        cipher_suite: cs,
        hash_len:     slen as u8,
        read_secret:  if is_wr == 0 { sec_buf } else { [0; 48] },
        write_secret: if is_wr != 0 { sec_buf } else { [0; 48] },
        has_read:     is_wr == 0,
        has_write:    is_wr != 0,
    };
    return true;
}

fn native_quic_alert(handle: i64) -> Alert {
    let code = tls_internal::native_quic_tls_last_alert(handle);
    if code <= 0 || code > 255 { return Alert.CloseNotify; }
    let a, ok = u8_to_alert(code as u8);
    return if ok { a } else { Alert.CloseNotify };
}

// Opens an RFC 9001 QUIC TLS 1.3 server context storing opaque `local_tp` (extension 0x0039).
fn quic_tls_server_open(
    alpn_wire: const u8[:],
    local_tp:  const u8[:],
    defer_sni: bool,
    cert_pem:  const u8[:]      = "",
    key_pem:   const u8[:]      = "",
    pq_mode:   QuicServerPqMode = QuicServerPqMode.PreferX25519Mlkem768,
    backend:   TlsBackendKind   = TlsBackendKind.PureGoose,
) -> QuicTlsServer {
    guard alpn_wire.len <= 255 && local_tp.len <= QUIC_TLS_MAX_TP_LEN else {
        return QuicTlsServer { .. };
    }
    guard defer_sni || (cert_pem.len > 0 && key_pem.len > 0) else { return QuicTlsServer { .. }; }
    let resolved_backend, ok_b = resolve_quic_tls_backend(backend, false);
    guard ok_b else { return QuicTlsServer { .. }; }

    var nh: i64 = 0;
    if resolved_backend == TlsBackendKind.SystemOpenSsl {
        let defer_i32: i32 = if defer_sni { 1 } else { 0 };
        let pq_i32:    i32 = if pq_mode == QuicServerPqMode.PreferX25519Mlkem768 { 1 } else { 0 };
        nh = tls_internal::native_quic_tls_open_server(
            alpn_wire, local_tp, defer_i32, cert_pem, key_pem, pq_i32,
        );
        guard nh > 0 else { return QuicTlsServer { .. }; }
    }
    var srv_cfg = ServerHandshakeConfig { .. };
    defer release_server_credentials(srv_cfg);
    if nh == 0 && (cert_pem.len > 0 || key_pem.len > 0) {
        guard cert_pem.len > 0 && key_pem.len > 0 &&
            load_server_credentials_pem(cert_pem, key_pem, srv_cfg) else {
            return QuicTlsServer { .. };
        }
    }

    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);

    let h, ok = core::nest_arena_acquire(
        g_quic_tls_srv_slots,
        g_quic_tls_srv_slots_fs,
        MAX_QUIC_TLS_SRV_SLOTS as! i32,
        QuicTlsServerSlot {
            defer_sni:        defer_sni,
            enable_pq_hybrid: pq_mode == QuicServerPqMode.PreferX25519Mlkem768,
            native_handle:    nh,
            active_backend:   resolved_backend,
            ..
        },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_quic_tls_srv_slots.len else {
        if nh > 0 { tls_internal::native_quic_tls_close(nh); }
        return QuicTlsServer { .. };
    }
    var committed = false;
    defer if !committed {
        let _ = core::nest_release_with(g_quic_tls_srv_slots[..], g_quic_tls_srv_slots_fs, h) { s =>
            zeroize_srv_slot(s);
        };
        if g_quic_tls_srv_slots_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_quic_tls_srv_slots, g_quic_tls_srv_slots_fs);
        }
    };
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return QuicTlsServer { .. }; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    tls_internal::decode_alpn_wire_to_csv(alpn_wire, slot.alpn_csv);
    guard slot.local_tp.try_set(local_tp) else { return QuicTlsServer { .. }; }
    if nh > 0 {
        slot.has_creds = cert_pem.len > 0 && key_pem.len > 0;
    } else if srv_cfg.cert_der.len > 0 {
        guard apply_srv_slot_creds_locked(slot, srv_cfg) else { return QuicTlsServer { .. }; }
    }
    committed = true;
    return QuicTlsServer { slot_idx: idx as i32, generation: h.generation };
}

// Closes a `QuicTlsServer`, releasing RSA key slots and wiping all key material.
fn quic_tls_server_close(srv: QuicTlsServer&) {
    var old_rsa_slot: i32 = -1;
    var old_rsa_gen:  u32 = 0;
    defer if old_rsa_slot >= 0 { release_rsa_key_slot(old_rsa_slot, old_rsa_gen); };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let h = core::NestHandle { slot_idx: srv.slot_idx, generation: srv.generation };
    let idx = lookup_live_srv_slot_idx(srv);
    srv = QuicTlsServer { .. };
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    old_rsa_slot = slot.rsa_key_slot;
    old_rsa_gen = slot.rsa_key_gen;
    slot.rsa_key_slot = -1;
    slot.rsa_key_gen = 0;
    let released = core::nest_release_with(g_quic_tls_srv_slots[..], g_quic_tls_srv_slots_fs, h) { s =>
        zeroize_srv_slot(s);
    };
    if released && g_quic_tls_srv_slots_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_quic_tls_srv_slots, g_quic_tls_srv_slots_fs);
    }
}

fn is_srv_hs_stage(stage: QuicSrvStage) -> bool {
    return stage == QuicSrvStage.WaitClientCert ||
        stage == QuicSrvStage.WaitClientCertVerify ||
        stage == QuicSrvStage.WaitClientFinished;
}

fn dispatch_srv_crypto_stage(
    slot:  QuicTlsServerSlot&,
    level: QuicTlsLevel,
    data:  const u8[:],
) -> QuicTlsStatus {
    if is_srv_hs_stage(slot.stage) {
        if level != QuicTlsLevel.Handshake {
            if data.len == 0 { return QuicTlsStatus.WantMore; }
            return quic_srv_fail(slot, Alert.UnexpectedMessage);
        }
        return process_srv_hs_crypto(slot, data);
    }
    if level != QuicTlsLevel.Initial {
        if data.len == 0 { return QuicTlsStatus.WantMore; }
        return quic_srv_fail(slot, Alert.UnexpectedMessage);
    }
    return process_srv_initial_crypto(slot, data);
}

// Feeds inbound QUIC CRYPTO frame bytes at `level` into the server handshake engine.
fn quic_tls_server_provide_crypto(
    srv:   QuicTlsServer&,
    level: QuicTlsLevel,
    data:  const u8[:],
) -> QuicTlsStatus {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return QuicTlsStatus.AlertError; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        let st = tls_internal::native_quic_tls_provide_crypto(
            slot.native_handle, quic_level_to_native_i32(level), data,
        );
        return native_quic_st_to_status(st);
    }

    if slot.stage == QuicSrvStage.Failed { return QuicTlsStatus.AlertError; }
    if slot.stage == QuicSrvStage.Established {
        if data.len == 0 { return QuicTlsStatus.Established; }
        return quic_srv_fail(slot, Alert.UnexpectedMessage);
    }
    if slot.stage == QuicSrvStage.WaitSniCredentials {
        if data.len == 0 { return QuicTlsStatus.NeedSniCredentials; }
        return quic_srv_fail(slot, Alert.UnexpectedMessage);
    }
    return dispatch_srv_crypto_stage(slot, level, data);
}

// Returns the active TLS backend serving `srv`.
fn quic_tls_server_active_backend(srv: const QuicTlsServer&) -> TlsBackendKind {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return TlsBackendKind.PureGoose; }
    return g_quic_tls_srv_slots[idx].value.active_backend;
}

// Returns the SNI hostname extracted from ClientHello1 when paused or active.
fn quic_tls_server_client_sni(srv: const QuicTlsServer&) -> u8[..255] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return []; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        var raw: u8[255] = [0; 255];
        let n = tls_internal::native_quic_tls_client_sni(slot.native_handle, raw[..]);
        var out: u8[..255] = [];
        if n > 0 && n <= 255 { let _ = out.try_set(raw[..n]); }
        return out;
    }
    return slot.client_sni;
}

// Returns the verified peer Raw Public Key SubjectPublicKeyInfo (DER) captured on client auth.
fn quic_tls_server_peer_spki(srv: const QuicTlsServer&) -> u8[..512] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return []; }
    return g_quic_tls_srv_slots[idx].value.peer_spki;
}

// Returns the client-advertised peer QUIC transport parameter bytes (`0x0039`).
fn quic_tls_server_peer_tp(srv: const QuicTlsServer&) -> u8[..2048] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return []; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        var raw: u8[2048] = [0; 2048];
        let n = tls_internal::native_quic_tls_peer_tp(slot.native_handle, raw[..]);
        var out: u8[..2048] = [];
        if n > 0 && n <= 2048 { let _ = out.try_set(raw[..n]); }
        return out;
    }
    return slot.peer_tp;
}

// Returns the server-selected ALPN protocol name, if negotiated.
fn quic_tls_server_negotiated_alpn(srv: const QuicTlsServer&) -> u8[..255] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return []; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        var raw: u8[255] = [0; 255];
        let n = tls_internal::native_quic_tls_negotiated_alpn(slot.native_handle, raw[..]);
        var out: u8[..255] = [];
        if n > 0 && n <= 255 { let _ = out.try_set(raw[..n]); }
        return out;
    }
    return slot.negotiated_alpn;
}

// Returns the key exchange group negotiated by the QUIC TLS 1.3 server, or 0 if unset.
fn quic_tls_server_selected_group(srv: const QuicTlsServer&) -> u16 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return 0; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        let g = tls_internal::native_quic_tls_selected_group(slot.native_handle);
        return if g > 0 && g <= 0xFFFF { g as u16 } else { 0 };
    }
    return slot.selected_group;
}

fn resume_srv_pending_ch(slot: QuicTlsServerSlot&) -> QuicTlsStatus {
    var pending: u8[..8192] = [];
    defer {
        core::secure_zeroize_slice(pending[..]);
        core::secure_zeroize_slice(slot.pending_ch_msg[..]);
        slot.pending_ch_msg.clear();
    };
    guard pending.try_set(slot.pending_ch_msg[..]) else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    slot.stage = QuicSrvStage.WaitClientHello1;
    return process_srv_ch_msg(slot, pending[..]);
}

// Loads fullchain certificate and private key PEM for a server paused in `NeedSniCredentials` and resumes CH1.
fn quic_tls_server_set_credentials_pem(
    srv:      QuicTlsServer&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> QuicTlsStatus {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let init_idx = lookup_live_srv_slot_idx(srv);
    if init_idx < 0 || init_idx >= g_quic_tls_srv_slots.len {
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        return QuicTlsStatus.AlertError;
    }
    let init_slot .= g_quic_tls_srv_slots[init_idx].value;
    if init_slot.native_handle > 0 {
        let st = tls_internal::native_quic_tls_set_credentials_pem(init_slot.native_handle, cert_pem, key_pem);
        if st != tls_internal::QUIC_TLS_ST_ERROR { init_slot.has_creds = true; }
        tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
        return native_quic_st_to_status(st);
    }
    tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);

    var srv_cfg = ServerHandshakeConfig { .. };
    defer release_server_credentials(srv_cfg);
    var old_rsa_slot: i32 = -1;
    var old_rsa_gen:  u32 = 0;
    defer if old_rsa_slot >= 0 { release_rsa_key_slot(old_rsa_slot, old_rsa_gen); };
    let ok_pem = cert_pem.len > 0 && key_pem.len > 0 &&
        load_server_credentials_pem(cert_pem, key_pem, srv_cfg);

    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);

    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return QuicTlsStatus.AlertError; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    guard slot.native_handle == 0 else {
        let st = tls_internal::native_quic_tls_set_credentials_pem(slot.native_handle, cert_pem, key_pem);
        if st != tls_internal::QUIC_TLS_ST_ERROR { slot.has_creds = true; }
        return native_quic_st_to_status(st);
    }
    guard slot.stage == QuicSrvStage.WaitSniCredentials && slot.pending_ch_msg.len >= 4 else {
        return quic_srv_fail(slot, Alert.InternalError);
    }
    if ok_pem {
        old_rsa_slot = slot.rsa_key_slot;
        old_rsa_gen = slot.rsa_key_gen;
        slot.rsa_key_slot = -1;
        slot.rsa_key_gen = 0;
    }
    guard ok_pem && apply_srv_slot_creds_locked(slot, srv_cfg) else {
        core::secure_zeroize_slice(slot.pending_ch_msg[..]);
        slot.pending_ch_msg.clear();
        return quic_srv_fail(slot, Alert.HandshakeFailure);
    }
    return resume_srv_pending_ch(slot);
}

// Configures Ed25519 or ECDSA P-256 RFC 7250 Raw Public Key credentials on `srv`.
fn quic_tls_server_set_credentials_rpk(
    srv:         QuicTlsServer&,
    spki_der:    const u8[:],
    priv_seed:   const u8[32]&,
    client_auth: QuicClientAuthMode = QuicClientAuthMode.None,
) -> bool {
    var old_rsa_slot: i32 = -1;
    var old_rsa_gen:  u32 = 0;
    defer if old_rsa_slot >= 0 { release_rsa_key_slot(old_rsa_slot, old_rsa_gen); };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return false; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    guard slot.native_handle == 0 else { return false; }
    guard slot.stage == QuicSrvStage.WaitClientHello1 || slot.stage == QuicSrvStage.WaitSniCredentials else {
        return false;
    }
    var spki_scheme: u16       = 0;
    var spki_pk:     u8[..512] = [];
    guard parse_rpk_spki(spki_der, spki_scheme, spki_pk) else { return false; }
    var kind = PrivateKeyKind.Unknown;
    if spki_scheme == rfc::SIG_SCHEME_ED25519 {
        let derived_pk = core::ed25519_public_key(priv_seed);
        guard core::ct_eq_bytes(spki_pk[..], derived_pk[..]) else { return false; }
        kind = PrivateKeyKind.Ed25519;
    } else if spki_scheme == rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256 {
        let derived_p256 = core::ecdsa_p256_public_key(priv_seed);
        guard core::ct_eq_bytes(spki_pk[..], derived_p256[..]) else { return false; }
        kind = PrivateKeyKind.EcdsaP256;
    } else {
        return false;
    }

    old_rsa_slot = slot.rsa_key_slot;
    old_rsa_gen = slot.rsa_key_gen;
    slot.rsa_key_slot = -1;
    slot.rsa_key_gen = 0;
    release_quic_srv_signing_creds(slot);
    guard slot.cert_der.try_set(spki_der) else { return false; }
    slot.priv_seed = priv_seed;
    slot.key_kind = kind;
    slot.cert_type = CertificateType.RawPublicKey;
    slot.client_auth = client_auth;
    slot.has_creds = true;
    if slot.stage == QuicSrvStage.WaitSniCredentials && slot.pending_ch_msg.len >= 4 {
        return resume_srv_pending_ch(slot) != QuicTlsStatus.AlertError;
    }
    return true;
}

// Configures Ed25519, ECDSA P-256, or RSA RFC 7250 Raw Public Key credentials on `srv` from a private key PEM.
fn quic_tls_server_set_credentials_rpk_pem(
    srv:         QuicTlsServer&,
    spki_der:    const u8[:],
    key_pem:     const u8[:],
    client_auth: QuicClientAuthMode = QuicClientAuthMode.None,
) -> bool {
    var spki_scheme: u16       = 0;
    var spki_pk:     u8[..512] = [];
    guard spki_der.len > 0 && key_pem.len > 0 && parse_rpk_spki(spki_der, spki_scheme, spki_pk) else {
        return false;
    }
    var spki_oid: u8[..16] = [];
    let ok_oid = if spki_scheme == rfc::SIG_SCHEME_ED25519 {
        spki_oid.try_set(rfc::OID_ED25519[..])
    } else if spki_scheme == rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256 {
        spki_oid.try_set(rfc::OID_SECP256R1[..])
    } else if spki_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 {
        spki_oid.try_set(rfc::OID_RSA_ENCRYPTION[..])
    } else {
        false
    };
    guard ok_oid else { return false; }
    var tmp_cfg = ServerHandshakeConfig { .. };
    defer release_server_credentials(tmp_cfg);
    var key_label: u8[..64]   = [];
    var key_der:   u8[..4096] = [];
    var pem_cur = key_pem;
    var pem_idx: i64 = 0;
    guard pem_next_block(pem_cur, pem_idx, key_label, key_der) &&
        bind_server_pem_key(key_label[..], key_der[..], spki_oid[..], spki_pk[..], tmp_cfg) else {
        core::secure_zeroize_slice(key_der[..]);
        return false;
    }
    core::secure_zeroize_slice(key_der[..]);

    var old_rsa_slot: i32 = -1;
    var old_rsa_gen:  u32 = 0;
    defer if old_rsa_slot >= 0 { release_rsa_key_slot(old_rsa_slot, old_rsa_gen); };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return false; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    guard slot.native_handle == 0 else { return false; }
    guard slot.stage == QuicSrvStage.WaitClientHello1 || slot.stage == QuicSrvStage.WaitSniCredentials else {
        return false;
    }
    old_rsa_slot = slot.rsa_key_slot;
    old_rsa_gen = slot.rsa_key_gen;
    slot.rsa_key_slot = -1;
    slot.rsa_key_gen = 0;
    release_quic_srv_signing_creds(slot);
    guard slot.cert_der.try_set(spki_der) else { return false; }
    slot.priv_seed = tmp_cfg.priv_seed;
    slot.key_kind = tmp_cfg.key_kind;
    slot.rsa_key_slot = tmp_cfg.rsa_key_slot;
    slot.rsa_key_gen = tmp_cfg.rsa_key_gen;
    tmp_cfg.rsa_key_slot = -1;
    tmp_cfg.rsa_key_gen = 0;
    slot.cert_type = CertificateType.RawPublicKey;
    slot.client_auth = client_auth;
    slot.has_creds = true;
    if slot.stage == QuicSrvStage.WaitSniCredentials && slot.pending_ch_msg.len >= 4 {
        return resume_srv_pending_ch(slot) != QuicTlsStatus.AlertError;
    }
    return true;
}

// Enables stateless TLS 1.3 session tickets and optional 0-RTT early data on a QUIC server.
fn quic_tls_server_set_session_ticket_config(
    srv:                 QuicTlsServer&,
    enable_tickets:      bool,
    max_early_data_size: u32 = 0,
) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return false; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 { return !(enable_tickets || max_early_data_size > 0); }
    slot.enable_session_tickets = enable_tickets;
    slot.enable_early_data = enable_tickets && max_early_data_size > 0;
    slot.max_early_data_size = if slot.enable_early_data { max_early_data_size } else { 0 };
    return true;
}

fn drain_quic_tx_buf<B>(buf: B&, out: u8[>..]&) -> i64 {
    let n = buf.len;
    guard n > 0 else { return 0; }
    out.append(buf[..]);
    buf.clear();
    return n;
}

// Drains outbound server CRYPTO stream bytes at `level` into `out`, returning bytes appended.
// Serves `Initial`, `Handshake`, and `Application` (returns 0 for `EarlyData` or invalid handle).
fn quic_tls_server_drain_crypto(
    srv:   QuicTlsServer&,
    level: QuicTlsLevel,
    out:   u8[>..]&,
) -> i64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return 0; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_drain_into(slot.native_handle, level, out); }
    if level == QuicTlsLevel.Initial { return drain_quic_tx_buf(slot.tx_initial_buf, out); }
    if level == QuicTlsLevel.Handshake { return drain_quic_tx_buf(slot.tx_hs_buf, out); }
    if level == QuicTlsLevel.Application { return drain_quic_tx_buf(slot.tx_app_buf, out); }
    return 0;
}

// Pops the next derived encryption-level traffic secrets from the server queue.
fn quic_tls_server_take_secrets(srv: QuicTlsServer&, out_sec: QuicTlsSecrets&) -> bool {
    out_sec = QuicTlsSecrets { .. };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return false; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_take_secret(slot.native_handle, out_sec); }
    return pop_quic_secret(slot.sec_queue, out_sec);
}

// Returns the fatal TLS alert code mapped by RFC 9001 Section 4.8 for CRYPTO failures.
fn quic_tls_server_last_alert(srv: const QuicTlsServer&) -> Alert {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else { return Alert.CloseNotify; }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_alert(slot.native_handle); }
    return slot.last_alert;
}

// Attaches or clears a live `OcspStapleHandle` on `srv` (stapled when client requests status_request).
fn quic_tls_server_set_ocsp_response(srv: QuicTlsServer&, ocsp_handle: OcspStapleHandle) -> bool {
    if ocsp_handle.slot_idx >= 0 {
        guard tls_ocsp_staple_retain(ocsp_handle) else { return false; }
    }
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_srv_slot_idx(srv);
    guard idx >= 0 && idx < g_quic_tls_srv_slots.len else {
        if ocsp_handle.slot_idx >= 0 { tls_ocsp_staple_release(ocsp_handle); }
        return false;
    }
    let slot .= g_quic_tls_srv_slots[idx].value;
    if slot.native_handle > 0 {
        if ocsp_handle.slot_idx >= 0 {
            tls_ocsp_staple_release(ocsp_handle);
            return false;
        }
        return true;
    }
    tls_ocsp_staple_release(slot.stapled_ocsp);
    slot.stapled_ocsp = if ocsp_handle.slot_idx >= 0 { ocsp_handle } else { OcspStapleHandle { .. } };
    return true;
}

fn generate_cli_pq_keypair(slot: QuicTlsClientSlot&) -> bool {
    guard tls_internal::random_bytes_32_checked(slot.eph_priv) else { return false; }
    let x_pub32 = core::x25519_base_scalarmult(slot.eph_priv);
    var d_seed: u8[32] = [0; 32];
    var z_seed: u8[32] = [0; 32];
    defer core::secure_zeroize_32(d_seed);
    defer core::secure_zeroize_32(z_seed);
    guard tls_internal::random_bytes_32_checked(d_seed) &&
        tls_internal::random_bytes_32_checked(z_seed) else {
        return false;
    }
    let pk, sk, ok_ml = tls_internal::mlkem768_keygen_checked(d_seed, z_seed);
    guard ok_ml else { return false; }
    slot.pq_pub = pk;
    slot.pq_priv = sk;
    guard slot.eph_pub.try_append(slot.pq_pub[..]) && slot.eph_pub.try_append(x_pub32[..]) else {
        return false;
    }
    slot.active_group = rfc::GROUP_X25519_MLKEM768;
    slot.pq_active = true;
    return true;
}

fn generate_cli_p384_keypair(slot: QuicTlsClientSlot&) -> bool {
    var r1: u8[32] = [0; 32];
    var r2: u8[32] = [0; 32];
    defer core::secure_zeroize_32(r1);
    defer core::secure_zeroize_32(r2);
    for _ in 16 {
        guard tls_internal::random_bytes_32_checked(r1) &&
            tls_internal::random_bytes_32_checked(r2) else {
            return false;
        }
        core::ct_copy_bytes(slot.p384_priv[0..32], r1[..]);
        core::ct_copy_bytes(slot.p384_priv[32..48], r2[0..16]);
        let pub97, ok_p = core::p384_ecdh_public_key(slot.p384_priv);
        if ok_p && pub97[0] == 0x04 {
            guard slot.eph_pub.try_set(pub97[..]) else { return false; }
            slot.active_group = rfc::GROUP_SECP384R1;
            return true;
        }
    }
    return false;
}

fn generate_cli_keypair(slot: QuicTlsClientSlot&, group: u16) -> bool {
    slot.eph_pub.clear();
    if group == rfc::GROUP_X25519_MLKEM768 {
        return generate_cli_pq_keypair(slot);
    }
    if group == rfc::GROUP_X25519 {
        guard tls_internal::random_bytes_32_checked(slot.eph_priv) else { return false; }
        let pub32 = core::x25519_base_scalarmult(slot.eph_priv);
        guard slot.eph_pub.try_set(pub32[..]) else { return false; }
        slot.active_group = rfc::GROUP_X25519;
        return true;
    }
    if group == rfc::GROUP_SECP384R1 {
        return generate_cli_p384_keypair(slot);
    }
    guard group == rfc::GROUP_SECP256R1 else { return false; }
    for _ in 16 {
        guard tls_internal::random_bytes_32_checked(slot.eph_priv) else { return false; }
        let pub65 = core::ecdsa_p256_public_key(slot.eph_priv);
        if pub65[0] == 0x04 {
            guard slot.eph_pub.try_set(pub65[..]) else { return false; }
            slot.active_group = rfc::GROUP_SECP256R1;
            return true;
        }
    }
    return false;
}

// Encodes RFC 9001 ClientHello extensions including key_share, SNI, ALPN, and 0x0039 transport params.
//
// Example:
//   server_name = "h3.example.test", alpn_csv = "h3", local_tp = [0x01, 0x01, 0x00]
//   returns: true, ext = [0x00, 0x2B, ...]
fn encode_quic_ch_rpk_extensions(slot: const QuicTlsClientSlot&, ext: u8[..3500]&) -> bool {
    if slot.client_cfg.client_cert_type == CertificateType.RawPublicKey {
        let cli_rpk: u8[6] = [0x00, 0x13, 0x00, 0x02, 0x01, rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY];
        guard ext.try_append(cli_rpk[..]) else { return false; }
    }
    if slot.client_cfg.server_cert_type == CertificateType.RawPublicKey {
        let srv_rpk: u8[6] = [0x00, 0x14, 0x00, 0x02, 0x01, rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY];
        guard ext.try_append(srv_rpk[..]) else { return false; }
    }
    return true;
}

fn validate_ee_rpk_cert_types(
    entries:     const ExtensionEntry[..64]&,
    cert_offer:  QuicCertTypeOffer,
    out_cli_rpk: bool&,
) -> Alert, bool {
    out_cli_rpk = false;
    if cert_offer.offered_srv_rpk {
        let srv_ct, has_srv_ct = find_extension(entries, rfc::TLS_EXT_SERVER_CERTIFICATE_TYPE);
        guard has_srv_ct && srv_ct.len == 1 && srv_ct[0] == rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY else {
            return Alert.UnsupportedCertificate, false;
        }
    }
    let cli_ct, has_cli_ct = find_extension(entries, rfc::TLS_EXT_CLIENT_CERTIFICATE_TYPE);
    if has_cli_ct {
        guard cert_offer.offered_cli_rpk &&
            cli_ct.len == 1 &&
            cli_ct[0] == rfc::TLS_CERT_TYPE_RAW_PUBLIC_KEY else {
            return Alert.UnsupportedCertificate, false;
        }
        out_cli_rpk = true;
    }
    return Alert.CloseNotify, true;
}

fn encode_quic_ch_trailing_exts(slot: const QuicTlsClientSlot&, cookie: const u8[:], ext: u8[..3500]&) -> bool {
    let sni = slot.client_cfg.server_name[..];
    if slot.client_cfg.sni_mode == TlsSniMode.SendIfValid && tls_internal::validate_sni_host_bytes(sni) {
        ext.append_u16_be(rfc::TLS_EXT_SERVER_NAME);
        let list_len = goose_core::add_sat_i64(sni.len, 3) as u16;
        ext.append_u16_be(goose_core::add_sat_u64(list_len, 2) as u16);
        ext.append_u16_be(list_len);
        guard ext.try_push(0) else { return false; }
        ext.append_u16_be(sni.len as u16);
        guard ext.try_append(sni) else { return false; }
    }
    guard encode_quic_ch_rpk_extensions(slot, ext) else { return false; }
    if slot.alpn_csv.len > 0 {
        tls_internal::encode_alpn_extension_from_csv(ext, slot.alpn_csv[..]);
    }
    if cookie.len > 0 {
        guard tls_internal::serialize_cookie_extension(ext, cookie) else { return false; }
    }
    guard tls_internal::encode_quic_tp_extension(ext, slot.local_tp[..]) else { return false; }
    // RFC 6066 Section 8: Certificate Status Request - Solicit stapled OCSP responses (status_type = ocsp (1)).
    let sr_ext: u8[9] = [
        0x00, 0x05, 0x00, 0x05, rfc::CERT_STATUS_TYPE_OCSP, 0x00, 0x00, 0x00, 0x00,
    ];
    guard ext.try_append(sr_ext[..]) else { return false; }
    if slot.early_data_offered {
        ext.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        ext.append_u16_be(0);
    }
    return true;
}

fn encode_quic_ch_extensions(
    slot:   const QuicTlsClientSlot&,
    cookie: const u8[:],
    ext:    u8[..3500]&,
) -> bool {
    let sv: u8[7] = [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04];
    guard ext.try_append(sv[..]) else { return false; }

    if slot.preferred_group == rfc::GROUP_X25519_MLKEM768 || slot.pq_active {
        let g4: u16[4] = [
            rfc::GROUP_X25519_MLKEM768,
            rfc::GROUP_X25519,
            rfc::GROUP_SECP256R1,
            rfc::GROUP_SECP384R1,
        ];
        tls_internal::encode_supported_groups_extension(ext, g4[..]);
    } else if slot.preferred_group == rfc::GROUP_SECP384R1 {
        let g3: u16[3] = [rfc::GROUP_SECP384R1, rfc::GROUP_X25519, rfc::GROUP_SECP256R1];
        tls_internal::encode_supported_groups_extension(ext, g3[..]);
    } else if slot.preferred_group == rfc::GROUP_SECP256R1 {
        let g3: u16[3] = [rfc::GROUP_SECP256R1, rfc::GROUP_X25519, rfc::GROUP_SECP384R1];
        tls_internal::encode_supported_groups_extension(ext, g3[..]);
    } else {
        let g3: u16[3] = [rfc::GROUP_X25519, rfc::GROUP_SECP256R1, rfc::GROUP_SECP384R1];
        tls_internal::encode_supported_groups_extension(ext, g3[..]);
    }

    ext.append_u16_be(rfc::TLS_EXT_SIGNATURE_ALGORITHMS);
    ext.append_u16_be(14);
    ext.append_u16_be(12);
    ext.append_u16_be(rfc::SIG_SCHEME_ED25519);
    ext.append_u16_be(rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256);
    ext.append_u16_be(rfc::SIG_SCHEME_ECDSA_SECP384R1_SHA384);
    ext.append_u16_be(rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256);
    ext.append_u16_be(rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA384);
    ext.append_u16_be(tls_internal::SIG_SCHEME_RSA_PSS_RSAE_SHA512);

    if slot.client_cfg.enable_cert_compression {
        let algos: u16[3] = [
            rfc::CERT_COMPRESSION_BROTLI,
            rfc::CERT_COMPRESSION_ZSTD,
            rfc::CERT_COMPRESSION_ZLIB,
        ];
        tls_internal::encode_compress_certificate_extension(ext, algos[..]);
    }

    if slot.eph_pub.len > 0 {
        var shares: u8[..1280] = [];
        shares.append_u16_be(slot.active_group);
        shares.append_u16_be(slot.eph_pub.len as u16);
        guard shares.try_append(slot.eph_pub[..]) else { return false; }
        tls_internal::encode_key_share_client_extension(ext, shares[..]);
    } else {
        let empty_ks: u8[6] = [0x00, 0x33, 0x00, 0x02, 0x00, 0x00];
        guard ext.try_append(empty_ks[..]) else { return false; }
    }

    guard encode_quic_ch_trailing_exts(slot, cookie, ext) else { return false; }
    if slot.has_psk_ticket {
        tls_internal::encode_psk_client_extensions(ext, slot.psk_ticket[..], slot.psk_age_add, slot.psk_hash_len);
    } else if slot.client_cfg.enable_session_tickets {
        let psk_modes: u8[6] = [0x00, 0x2D, 0x00, 0x02, 0x01, 0x01];
        guard ext.try_append(psk_modes[..]) else { return false; }
    }
    return true;
}

// Builds an RFC 9001 QUIC ClientHello handshake message with 0-byte legacy_session_id and extension 0x0039.
//
// Example:
//   server_name = "h3.example.test", alpn_csv = "h3", local_tp = [0x01, 0x01, 0x00]
//   returns: true, out_msg = [0x01, ...]
fn build_quic_client_hello_msg(
    slot:           const QuicTlsClientSlot&,
    cookie:         const u8[:],
    out_msg:        u8[..4096]&,
    has_hrr_prefix: bool = false,
) -> bool {
    out_msg.clear();
    var pay: u8[..3900] = [];
    pay.append_u16_be(rfc::TLS_LEGACY_VERSION_1_2);
    guard pay.try_append(slot.client_random[..]) && pay.try_push(0) else { return false; }

    pay.append_u16_be(6);
    pay.append_u16_be(rfc::TLS_CIPHER_AES_128_GCM_SHA256);
    pay.append_u16_be(rfc::TLS_CIPHER_AES_256_GCM_SHA384);
    pay.append_u16_be(rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256);
    guard pay.try_push(1) && pay.try_push(0) else { return false; }

    var ext: u8[..3500] = [];
    guard encode_quic_ch_extensions(slot, cookie, ext) else { return false; }
    pay.append_u16_be(ext.len as u16);
    guard pay.try_append(ext[..]) else { return false; }
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CLIENT_HELLO, pay[..], out_msg) else {
        return false;
    }
    if slot.has_psk_ticket {
        tls_internal::patch_client_hello_psk_binder(
            out_msg, slot.psk_secret[..], slot.psk_suite, has_hrr_prefix, slot.ts,
        );
    }
    return true;
}

// Decodes EncryptedExtensions entries and validates solicited + RFC 7250 cert types.
//
// Example:
//   ee_body = [0x00, 0x07, ...], cert_offer = QuicCertTypeOffer { .. }
//   returns: Alert.CloseNotify, true
fn decode_ee_solicited_and_rpk(
    ee_body:          const u8[:],
    offered_alpn_csv: const u8[:],
    sni_state:        SniOfferState,
    cert_offer:       QuicCertTypeOffer,
    entries:          ExtensionEntry[..64]&,
    out_cli_rpk:      bool&,
    allow_early_data: bool = false,
) -> Alert, bool {
    out_cli_rpk = false;
    guard parse_extensions_block(ee_body, entries) else { return Alert.DecodeError, false; }
    guard tls_internal::validate_ee_solicited_extensions(
        entries, offered_alpn_csv, sni_state, false, QuicExtensionMode.Quic, cert_offer, allow_early_data,
    ) else {
        return Alert.UnsupportedExtension, false;
    }
    return validate_ee_rpk_cert_types(entries, cert_offer, out_cli_rpk);
}

// Parses and validates QUIC EncryptedExtensions, extracting 0x0039 peer transport parameters and ALPN.
//
// Example:
//   ee_body = [0x00, 0x07, 0x00, 0x39, 0x00, 0x03, 0x01, 0x01, 0x00], offered_alpn = ""
//   returns: out_tp = [0x01, 0x01, 0x00], Alert.CloseNotify, ok = true
fn parse_quic_encrypted_extensions(
    ee_body:          const u8[:],
    offered_alpn_csv: const u8[:],
    sni_state:        SniOfferState,
    cert_offer:       QuicCertTypeOffer,
    out_alpn:         u8[..255]&,
    out_tp:           u8[..2048]&,
    out_cli_rpk:      bool&,
    allow_early_data: bool = false,
) -> Alert, bool {
    out_alpn.clear();
    out_tp.clear();
    out_cli_rpk = false;
    var committed = false;
    defer if !committed {
        out_alpn.clear();
        out_tp.clear();
        out_cli_rpk = false;
    };

    var entries: ExtensionEntry[..64] = [];
    let ee_alert, ok_ee = decode_ee_solicited_and_rpk(
        ee_body, offered_alpn_csv, sni_state, cert_offer, entries, out_cli_rpk, allow_early_data,
    );
    guard ok_ee else { return ee_alert, false; }

    let tp_data, has_tp = find_extension(entries, rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
    // RFC 9001 Section 8.2: QUIC Transport Parameters Extension - EncryptedExtensions MUST carry 0x0039.
    guard has_tp else { return Alert.MissingExtension, false; }
    guard out_tp.try_set(tp_data) else { return Alert.DecodeError, false; }

    let alpn_data, has_alpn = find_extension(entries, rfc::TLS_EXT_ALPN);
    if !has_alpn {
        // RFC 9001 Section 8.1: Protocol Negotiation - Require ALPN match when client offered protocols.
        guard offered_alpn_csv.len == 0 else { return Alert.NoApplicationProtocol, false; }
        committed = true;
        return Alert.CloseNotify, true;
    }
    var ac = core::cursor_from(alpn_data);
    let list_bytes, ok_l = ac.read_u16_prefixed();
    guard ok_l && ac.buf.len == 0 && list_bytes.len >= 2 else { return Alert.DecodeError, false; }
    var lc = core::cursor_from(list_bytes);
    let proto, ok_p = lc.read_u8_prefixed();
    guard ok_p && lc.buf.len == 0 && proto.len >= 1 && proto.len <= 255 else {
        return Alert.DecodeError, false;
    }
    guard tls_internal::alpn_csv_contains_proto(offered_alpn_csv, proto) && out_alpn.try_set(proto) else {
        return Alert.NoApplicationProtocol, false;
    }
    committed = true;
    return Alert.CloseNotify, true;
}

fn process_cli_hrr(
    slot:   QuicTlsClientSlot&,
    sh_msg: const u8[:],
    sh:     const ParsedServerHello&,
) -> QuicTlsStatus {
    guard !slot.hrr_received else { return quic_cli_fail(slot, Alert.UnexpectedMessage); }
    let allow_pq = slot.preferred_group == rfc::GROUP_X25519_MLKEM768 || slot.pq_active;
    if sh.selected_group == 0 {
        guard sh.hrr_cookie.len > 0 else {
            return quic_cli_fail(slot, Alert.IllegalParameter);
        }
    } else {
        let grp_ok = sh.selected_group == rfc::GROUP_X25519 ||
            sh.selected_group == rfc::GROUP_SECP256R1 ||
            sh.selected_group == rfc::GROUP_SECP384R1 ||
            (allow_pq && sh.selected_group == rfc::GROUP_X25519_MLKEM768);
        guard grp_ok && sh.selected_group != slot.active_group else {
            return quic_cli_fail(slot, Alert.IllegalParameter);
        }
    }
    var ks, ok_ks = tls_internal::ks_init(sh.cipher_suite);
    guard ok_ks else { return quic_cli_fail(slot, Alert.IllegalParameter); }
    slot.hrr_received = true;
    slot.hrr_cipher = sh.cipher_suite;
    slot.hrr_group = if sh.selected_group != 0 { sh.selected_group } else { slot.active_group };
    slot.early_data_offered = false;
    if slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(sh.cipher_suite) != slot.psk_hash_len {
        slot.has_psk_ticket = false;
        core::secure_zeroize_slice(slot.psk_secret[..]);
        slot.psk_secret.clear();
        slot.psk_ticket.clear();
    }

    guard tls_internal::transcript_replace_with_message_hash(slot.ts, ks.hash_id, ks.hash_len) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }
    tls_internal::transcript_update(slot.ts, sh_msg);
    if sh.selected_group != 0 {
        guard generate_cli_keypair(slot, sh.selected_group) else {
            return quic_cli_fail(slot, Alert.InternalError);
        }
    }
    var ch2_msg: u8[..4096] = [];
    guard build_quic_client_hello_msg(slot, sh.hrr_cookie[..], ch2_msg, true) &&
        slot.tx_initial_buf.try_append(ch2_msg[..]) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }
    tls_internal::transcript_update(slot.ts, ch2_msg[..]);
    return QuicTlsStatus.Ok;
}

fn compute_cli_pq_ecdhe(
    slot:       QuicTlsClientSlot&,
    srv_share:  const u8[:],
    out_secret: u8[..80]&,
) -> bool {
    var srv_raw: u8[..2048] = [];
    srv_raw.append_u16_be(rfc::GROUP_X25519_MLKEM768);
    srv_raw.append_u16_be(srv_share.len as u16);
    guard srv_raw.try_append(srv_share) else { return false; }
    var srv_pq = tls_internal::PostQuantumServerShare { .. };
    guard tls_internal::parse_hybrid_server_key_share(srv_pq, srv_raw[..]) else { return false; }
    var x_ss, ok_x = core::x25519_shared_secret(slot.eph_priv, srv_pq.x25519_public);
    defer core::secure_zeroize_32(x_ss);
    var pq_ss: u8[32] = [0; 32];
    defer core::secure_zeroize_32(pq_ss);
    guard ok_x && tls_internal::mlkem768_decapsulate(srv_pq.mlkem768_ciphertext[..], slot.pq_priv[..], pq_ss[..]) else {
        return false;
    }
    var combined: u8[64] = [0; 64];
    defer core::secure_zeroize_64(combined);
    guard tls_internal::derive_x25519_mlkem768_shared_secret_checked(x_ss[..], pq_ss[..], combined[..]) else {
        return false;
    }
    return out_secret.try_set(combined[..]);
}

fn compute_cli_ecdhe(
    slot:       QuicTlsClientSlot&,
    sh:         const ParsedServerHello&,
    out_secret: u8[..80]&,
) -> bool {
    out_secret.clear();
    guard sh.selected_group == slot.active_group else { return false; }
    defer core::secure_scrub_stack();
    defer core::secure_zeroize_32(slot.eph_priv);
    defer core::secure_zeroize_48(slot.p384_priv);
    defer core::secure_zeroize_slice(slot.pq_priv[..]);
    if sh.selected_group == rfc::GROUP_X25519_MLKEM768 {
        return compute_cli_pq_ecdhe(slot, sh.server_share[..], out_secret);
    }
    if sh.selected_group == rfc::GROUP_X25519 {
        guard sh.server_share.len == 32 else { return false; }
        var peer32: u8[32] = [0; 32];
        core::ct_copy_bytes(peer32[..], sh.server_share[..32]);
        var ss, ok = core::x25519_shared_secret(slot.eph_priv, peer32);
        defer core::secure_zeroize_32(ss);
        guard ok else { return false; }
        return out_secret.try_set(ss[..]);
    }
    if sh.selected_group == rfc::GROUP_SECP384R1 {
        guard sh.server_share.len == 97 else { return false; }
        var ss384, ok384 = core::p384_ecdh_shared_secret(slot.p384_priv, sh.server_share[..]);
        defer core::secure_zeroize_48(ss384);
        guard ok384 else { return false; }
        return out_secret.try_set(ss384[..]);
    }
    guard sh.server_share.len == 65 else { return false; }
    var ss, ok = core::p256_ecdh_shared_secret(slot.eph_priv, sh.server_share[..]);
    defer core::secure_zeroize_32(ss);
    guard ok else { return false; }
    return out_secret.try_set(ss[..]);
}

fn install_cli_handshake_secrets(
    slot:   QuicTlsClientSlot&,
    sh_msg: const u8[:],
    sh:     const ParsedServerHello&,
) -> QuicTlsStatus {
    if slot.hrr_received {
        guard sh.cipher_suite == slot.hrr_cipher && sh.selected_group == slot.hrr_group else {
            return quic_cli_fail(slot, Alert.IllegalParameter);
        }
    }
    if sh.psk_resumed {
        guard slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(sh.cipher_suite) == slot.psk_hash_len else {
            return quic_cli_fail(slot, Alert.IllegalParameter);
        }
        slot.psk_resumed = true;
    }
    var ks, ok_ks = tls_internal::ks_init(sh.cipher_suite);
    var ecdhe: u8[..80] = [];
    defer core::secure_zeroize_slice(ecdhe[..]);
    guard ok_ks && compute_cli_ecdhe(slot, sh, ecdhe) else {
        return quic_cli_fail(slot, Alert.IllegalParameter);
    }
    slot.ks = ks;
    tls_internal::transcript_update(slot.ts, sh_msg);
    var h_to_sh: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_sh);
    let early_ikm = if slot.psk_resumed { slot.psk_secret[..] } else { "" };
    guard tls_internal::ks_init_early_secret(slot.ks, early_ikm) &&
        tls_internal::ks_advance_to_handshake(slot.ks, ecdhe[..]) &&
        tls_internal::ks_derive_handshake_traffic(slot.ks, h_to_sh[..]) &&
        enqueue_quic_secret_pair(
            slot.sec_queue,
            QuicTlsLevel.Handshake,
            slot.ks.cipher_suite,
            slot.ks.hash_len,
            slot.ks.server_hs_traffic[..],
            slot.ks.client_hs_traffic[..],
        ) else {
            return quic_cli_fail(slot, Alert.InternalError);
        }
    slot.stage = QuicCliStage.WaitEE;
    return QuicTlsStatus.Ok;
}

fn process_cli_initial(slot: QuicTlsClientSlot&, data: const u8[:]) -> QuicTlsStatus {
    guard slot.rx_initial_buf.try_append(data) else {
        return quic_cli_fail(slot, Alert.DecodeError);
    }
    let msg_type, total_len, read_st = tls_internal::pure_peek_hs_msg_frame(
        slot.rx_initial_buf[..], 4096, 4096,
    );
    if read_st == tls_internal::PureHsMsgRead.NeedMore { return QuicTlsStatus.WantMore; }
    guard read_st == tls_internal::PureHsMsgRead.Ready else {
        return quic_cli_fail(slot, Alert.DecodeError);
    }
    guard msg_type == rfc::TLS_HS_SERVER_HELLO && total_len >= 4 && total_len == slot.rx_initial_buf.len else {
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    var sh_msg: u8[..4096] = [];
    guard sh_msg.try_set(slot.rx_initial_buf[..total_len]) else {
        return quic_cli_fail(slot, Alert.DecodeError);
    }
    slot.rx_initial_buf.clear();

    var sh = ParsedServerHello { .. };
    guard parse_live_server_hello(sh_msg[..], sh) && tls_internal::validate_quic_client_sh(sh) else {
        let a = tls_internal::classify_sh_failure_alert(sh_msg[..]);
        return quic_cli_fail(slot, a);
    }
    if sh.is_hrr {
        return process_cli_hrr(slot, sh_msg[..], sh);
    }
    return install_cli_handshake_secrets(slot, sh_msg[..], sh);
}

// Parses EncryptedExtensions into `slot.negotiated_alpn` and `slot.peer_tp` using slot policy.
//
// Example:
//   body = ee_payload, slot = QuicTlsClientSlot { .. }
//   returns: Alert.CloseNotify, true
fn parse_cli_ee_for_slot(slot: QuicTlsClientSlot&, body: const u8[:]) -> Alert, bool {
    let sni_state = if slot.client_cfg.sni_mode == TlsSniMode.SendIfValid &&
        tls_internal::validate_sni_host_bytes(slot.client_cfg.server_name[..]) {
        SniOfferState.Offered
    } else {
        SniOfferState.Omitted
    };
    let cert_offer = QuicCertTypeOffer {
        offered_srv_rpk: slot.client_cfg.server_cert_type == CertificateType.RawPublicKey,
        offered_cli_rpk: slot.client_cfg.client_cert_type == CertificateType.RawPublicKey,
    };
    let ee_alert, ok_ee = parse_quic_encrypted_extensions(
        body, slot.alpn_csv[..], sni_state, cert_offer, slot.negotiated_alpn,
        slot.peer_tp, slot.negotiated_cli_rpk, slot.early_data_offered,
    );
    guard ok_ee else { return ee_alert, false; }
    if slot.early_data_offered {
        var entries: ExtensionEntry[..64] = [];
        guard parse_extensions_block(body, entries) else { return Alert.DecodeError, false; }
        let _, has_ed = find_extension(entries, rfc::TLS_EXT_EARLY_DATA);
        if has_ed {
            guard !slot.hrr_received && slot.psk_resumed && slot.psk_suite == slot.ks.cipher_suite else {
                return Alert.IllegalParameter, false;
            }
        }
        slot.early_data_accepted = has_ed;
    }
    return Alert.CloseNotify, true;
}

fn handle_cli_cert_request(slot: QuicTlsClientSlot&, body: const u8[:], msg_slice: const u8[:]) -> QuicTlsStatus {
    guard !slot.got_cert_req else { return quic_cli_fail(slot, Alert.UnexpectedMessage); }
    var parsed_cr = CertificateRequestMsg { .. };
    guard parse_certificate_request(body, false, parsed_cr) else {
        return quic_cli_fail(slot, Alert.DecodeError);
    }
    guard slot.cert_req_ctx.try_set(parsed_cr.context[..]) else {
        return quic_cli_fail(slot, Alert.DecodeError);
    }
    slot.cert_req_algs.clear();
    for alg in parsed_cr.sig_algorithms {
        guard slot.cert_req_algs.try_push(alg) else {
            return quic_cli_fail(slot, Alert.DecodeError);
        }
    }
    if slot.client_cfg.client_cert_type == CertificateType.RawPublicKey {
        guard slot.negotiated_cli_rpk else {
            return quic_cli_fail(slot, Alert.UnsupportedCertificate);
        }
        let my_scheme = parse_rpk_spki_scheme(slot.client_cfg.client_cert_der[..]);
        let rsa_ok = my_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 &&
            tls_internal::select_rsa_pss_scheme_from_list(parsed_cr.sig_algorithms[..]) != 0;
        guard my_scheme != 0 && (parsed_cr.sig_algorithms.contains(my_scheme) || rsa_ok) else {
            return quic_cli_fail(slot, Alert.HandshakeFailure);
        }
    }
    tls_internal::transcript_update(slot.ts, msg_slice);
    slot.got_cert_req = true;
    return QuicTlsStatus.Ok;
}

fn handle_cli_rpk_cert_msg(slot: QuicTlsClientSlot&, body: const u8[:], msg_slice: const u8[:]) -> QuicTlsStatus {
    let a, ok_rpk = parse_rpk_cert_message(body, "", slot.peer_spki);
    guard ok_rpk else {
        let ret_a = if a == Alert.CertificateRequired { Alert.DecodeError } else { a };
        return quic_cli_fail(slot, ret_a);
    }
    if slot.client_cfg.verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyMatch {
        guard slot.peer_spki.len > 0 &&
            slot.peer_spki.len == slot.client_cfg.expected_peer_spki.len &&
            core::ct_eq_bytes(slot.peer_spki[..], slot.client_cfg.expected_peer_spki[..]) else {
            return quic_cli_fail(slot, Alert.BadCertificate);
        }
    } else if slot.client_cfg.verify_mode != QuicClientVerifyMode.VerifyRawPublicKeyAny &&
        slot.client_cfg.verify_mode != QuicClientVerifyMode.InsecureSkipVerify {
        return quic_cli_fail(slot, Alert.BadCertificate);
    }
    tls_internal::transcript_update(slot.ts, msg_slice);
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, slot.ts_to_cert);
    slot.stage = QuicCliStage.WaitCV;
    return QuicTlsStatus.Ok;
}

fn handle_cli_wait_cert(slot: QuicTlsClientSlot&, msg_type: u8, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_cli_fail(slot, Alert.DecodeError); }
    let body = msg_slice[4..];
    if msg_type == rfc::TLS_HS_CERTIFICATE_REQUEST {
        return handle_cli_cert_request(slot, body, msg_slice);
    }
    if slot.client_cfg.server_cert_type == CertificateType.RawPublicKey {
        guard msg_type == rfc::TLS_HS_CERTIFICATE else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        return handle_cli_rpk_cert_msg(slot, body, msg_slice);
    }
    if msg_type == rfc::TLS_HS_COMPRESSED_CERTIFICATE {
        // RFC 8879 Section 4: Receiving a CompressedCertificate Message - Reject unsolicited compressed cert.
        guard slot.client_cfg.enable_cert_compression else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        let offered_comp: u16[3] = [
            rfc::CERT_COMPRESSION_BROTLI,
            rfc::CERT_COMPRESSION_ZSTD,
            rfc::CERT_COMPRESSION_ZLIB,
        ];
        guard tls_internal::decompress_incoming_certificate(body, slot.peer_cert_body, offered_comp[..]) else {
            return quic_cli_fail(slot, Alert.BadCertificate);
        }
        tls_internal::transcript_update(slot.ts, msg_slice);
        tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, slot.ts_to_cert);
        slot.stage = QuicCliStage.WaitCV;
        return QuicTlsStatus.Ok;
    }
    guard msg_type == rfc::TLS_HS_CERTIFICATE && slot.peer_cert_body.try_set(body) else {
        let a = if msg_type != rfc::TLS_HS_CERTIFICATE {
            Alert.UnexpectedMessage
        } else {
            Alert.DecodeError
        };
        return quic_cli_fail(slot, a);
    }
    tls_internal::transcript_update(slot.ts, msg_slice);
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, slot.ts_to_cert);
    slot.stage = QuicCliStage.WaitCV;
    return QuicTlsStatus.Ok;
}

fn step_cli_ee_or_cert(slot: QuicTlsClientSlot&, msg_type: u8, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_cli_fail(slot, Alert.DecodeError); }
    let body = msg_slice[4..];
    if slot.stage == QuicCliStage.WaitEE {
        guard msg_type == rfc::TLS_HS_ENCRYPTED_EXTENSIONS else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        let ee_alert, ok_ee = parse_cli_ee_for_slot(slot, body);
        guard ok_ee else { return quic_cli_fail(slot, ee_alert); }
        tls_internal::transcript_update(slot.ts, msg_slice);
        slot.stage = if slot.psk_resumed { QuicCliStage.WaitServerFinished } else { QuicCliStage.WaitCert };
        return QuicTlsStatus.Ok;
    }
    return handle_cli_wait_cert(slot, msg_type, msg_slice);
}

fn handle_cli_wait_cv(slot: QuicTlsClientSlot&, msg_type: u8, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_cli_fail(slot, Alert.DecodeError); }
    let body = msg_slice[4..];
    guard msg_type == rfc::TLS_HS_CERTIFICATE_VERIFY else {
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    if slot.client_cfg.server_cert_type == CertificateType.RawPublicKey {
        let va, ok_v = verify_rpk_cert_verify_msg(body, true, slot.peer_spki[..], slot.ts_to_cert[..]);
        guard ok_v else { return quic_cli_fail(slot, va); }
        tls_internal::transcript_update(slot.ts, msg_slice);
        slot.stage = QuicCliStage.WaitServerFinished;
        return QuicTlsStatus.Ok;
    }
    let ok_v = tls_internal::verify_server_cert_and_signature(
        slot.peer_cert_body[..], body, slot.ts_to_cert[..], slot.client_cfg, 0xFFFF,
        tls_internal::CERT_EXT_OFFER_OCSP,
    );
    if !ok_v {
        let ca = tls_internal::classify_cert_failure_alert(
            slot.peer_cert_body[..], tls_internal::CERT_EXT_OFFER_OCSP,
        );
        return quic_cli_fail(slot, ca);
    }
    core::secure_zeroize_slice(slot.peer_cert_body[..]);
    slot.peer_cert_body.clear();
    tls_internal::transcript_update(slot.ts, msg_slice);
    slot.stage = QuicCliStage.WaitServerFinished;
    return QuicTlsStatus.Ok;
}

// RFC 8446 Section 4.4.3: Certificate Verify - signs the handshake transcript and appends CertificateVerify.
fn emit_cli_cert_verify(slot: QuicTlsClientSlot&) -> bool {
    var h_to_cert: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cert);
    var cv_input: u8[160] = [0; 160];
    defer core::secure_zeroize_slice(cv_input[..]);
    let cv_len, ok_cv = build_certificate_verify_message(false, h_to_cert[..], cv_input[..]);
    let spki_scheme = parse_rpk_spki_scheme(slot.client_cfg.client_cert_der[..]);
    guard ok_cv && cv_len >= 0 && cv_len <= cv_input.len && spki_scheme != 0 else { return false; }

    let key_kind = if slot.client_cfg.client_key_kind != PrivateKeyKind.Unknown {
        slot.client_cfg.client_key_kind
    } else if spki_scheme == rfc::SIG_SCHEME_ECDSA_SECP256R1_SHA256 {
        PrivateKeyKind.EcdsaP256
    } else if spki_scheme == rfc::SIG_SCHEME_RSA_PSS_RSAE_SHA256 {
        PrivateKeyKind.Rsa
    } else {
        PrivateKeyKind.Ed25519
    };
    let pref_rsa = tls_internal::select_rsa_pss_scheme_from_list(slot.cert_req_algs[..]);
    var sig_buf: u8[..512] = [];
    defer core::secure_zeroize_slice(sig_buf[..]);
    let sig_scheme, ok_sig = sign_rpk_key_cv(
        slot.client_cfg.client_cert_der[..], key_kind, slot.client_cfg.client_priv_seed,
        slot.client_cfg.client_rsa_key_slot, slot.client_cfg.client_rsa_key_gen,
        cv_input[..cv_len], sig_buf, pref_rsa,
    );
    var cv_pay: u8[..600] = [];
    var cv_msg: u8[..640] = [];
    guard ok_sig &&
        encode_client_certificate_verify(cv_pay, sig_scheme, sig_buf[..]) &&
        tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE_VERIFY, cv_pay[..], cv_msg) &&
        slot.tx_hs_buf.try_append(cv_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, cv_msg[..]);
    return true;
}

fn emit_cli_cert_and_cv_if_requested(slot: QuicTlsClientSlot&) -> bool {
    guard slot.got_cert_req else { return true; }
    defer core::secure_zeroize_32(slot.client_cfg.client_priv_seed);
    var cert_pay:    u8[..4096]      = [];
    var dummy_chain: u8[..4096][..1] = [];
    let send_rpk = slot.negotiated_cli_rpk &&
        slot.client_cfg.client_cert_type == CertificateType.RawPublicKey &&
        slot.client_cfg.client_cert_der.len > 0;
    // RFC 8446 Section 4.4.2.4: Send an empty Certificate message (no CertificateVerify)
    // when no matching client certificate is configured for a server CertificateRequest.
    let cert_der = if send_rpk { slot.client_cfg.client_cert_der[..] } else { "" };
    guard tls_internal::encode_client_certificate_chain(
        cert_pay, slot.cert_req_ctx[..], cert_der, dummy_chain[..],
    ) else {
        return false;
    }
    var cert_msg: u8[..4096] = [];
    guard tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_CERTIFICATE, cert_pay[..], cert_msg) &&
        slot.tx_hs_buf.try_append(cert_msg[..]) else {
        return false;
    }
    tls_internal::transcript_update(slot.ts, cert_msg[..]);
    if !send_rpk { return true; }
    return emit_cli_cert_verify(slot);
}

fn step_cli_cv_or_fin(slot: QuicTlsClientSlot&, msg_type: u8, msg_slice: const u8[:]) -> QuicTlsStatus {
    guard msg_slice.len >= 4 else { return quic_cli_fail(slot, Alert.DecodeError); }
    let body = msg_slice[4..];
    if slot.stage == QuicCliStage.WaitCV {
        return handle_cli_wait_cv(slot, msg_type, msg_slice);
    }

    guard msg_type == rfc::TLS_HS_FINISHED else {
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    let hlen = slot.ks.hash_len as i64;
    guard hlen > 0 && hlen <= 48 && body.len == hlen else { return quic_cli_fail(slot, Alert.DecodeError); }

    var h_to_cv: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cv);
    var expected_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(expected_vd);
    guard tls_internal::ks_compute_finished_verify_data(
        slot.ks.hash_id, slot.ks.hash_len, slot.ks.server_hs_traffic[..hlen], h_to_cv[..], expected_vd[..hlen],
    ) && core::ct_eq_bytes(expected_vd[..hlen], body) else {
        return quic_cli_fail(slot, Alert.DecryptError);
    }
    tls_internal::transcript_update(slot.ts, msg_slice);

    var h_to_srv_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_srv_fin);
    guard tls_internal::ks_advance_to_master(slot.ks, h_to_srv_fin[..]) &&
        emit_cli_cert_and_cv_if_requested(slot) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }

    var h_before_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_before_fin);
    var cli_vd: u8[48] = [0; 48];
    defer core::secure_zeroize_48(cli_vd);
    var fin_msg: u8[..64] = [];
    guard tls_internal::ks_compute_finished_verify_data(
        slot.ks.hash_id, slot.ks.hash_len, slot.ks.client_hs_traffic[..hlen], h_before_fin[..], cli_vd[..hlen],
    ) &&
        tls_internal::frame_handshake_msg_4k(rfc::TLS_HS_FINISHED, cli_vd[..hlen], fin_msg) &&
        slot.tx_hs_buf.try_append(fin_msg[..]) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }

    tls_internal::transcript_update(slot.ts, fin_msg[..]);
    var h_to_cli_fin: u8[..48] = [];
    tls_internal::transcript_current_hash(slot.ts, slot.ks.hash_id, h_to_cli_fin);
    guard tls_internal::ks_advance_to_resumption(slot.ks, h_to_cli_fin[..]) &&
        enqueue_quic_secret_pair(
            slot.sec_queue,
            QuicTlsLevel.Application,
            slot.ks.cipher_suite,
            slot.ks.hash_len,
            slot.ks.server_ap_traffic[..],
            slot.ks.client_ap_traffic[..],
        ) else {
            return quic_cli_fail(slot, Alert.InternalError);
        }
    slot.stage = QuicCliStage.Established;
    return QuicTlsStatus.Established;
}

fn process_cli_hs_crypto(slot: QuicTlsClientSlot&, data: const u8[:]) -> QuicTlsStatus {
    guard slot.rx_hs_buf.try_append(data) else { return quic_cli_fail(slot, Alert.DecodeError); }
    while slot.rx_hs_buf.len > 0 {
        let msg_type, total_len, read_st = tls_internal::pure_peek_hs_msg_frame(
            slot.rx_hs_buf[..], QUIC_TLS_MAX_HS_MSG_LEN, QUIC_TLS_MAX_HS_MSG_LEN,
        );
        if read_st == tls_internal::PureHsMsgRead.NeedMore { return QuicTlsStatus.WantMore; }
        guard read_st == tls_internal::PureHsMsgRead.Ready &&
            total_len >= 4 &&
            total_len <= slot.rx_hs_buf.len else {
            return quic_cli_fail(slot, Alert.DecodeError);
        }
        guard slot.stage != QuicCliStage.Established else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        let st = if slot.stage == QuicCliStage.WaitEE || slot.stage == QuicCliStage.WaitCert {
            step_cli_ee_or_cert(slot, msg_type, slot.rx_hs_buf[..total_len])
        } else {
            step_cli_cv_or_fin(slot, msg_type, slot.rx_hs_buf[..total_len])
        };
        guard st != QuicTlsStatus.AlertError else { return QuicTlsStatus.AlertError; }
        goose_core::compact_wire_buffer(slot.rx_hs_buf, total_len);
        if st == QuicTlsStatus.Established {
            guard slot.rx_hs_buf.len == 0 else {
                return quic_cli_fail(slot, Alert.UnexpectedMessage);
            }
            return QuicTlsStatus.Established;
        }
    }
    return QuicTlsStatus.WantMore;
}

fn is_valid_cli_cert_verify_mode(cfg: const ClientHandshakeConfig&) -> bool {
    if cfg.server_cert_type == CertificateType.RawPublicKey {
        if cfg.verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyMatch {
            return parse_rpk_spki_scheme(cfg.expected_peer_spki[..]) != 0;
        }
        return cfg.verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyAny ||
            cfg.verify_mode == QuicClientVerifyMode.InsecureSkipVerify;
    }
    return cfg.verify_mode != QuicClientVerifyMode.VerifyRawPublicKeyMatch &&
        cfg.verify_mode != QuicClientVerifyMode.VerifyRawPublicKeyAny;
}

inline fn is_supported_quic_group(group: u16) -> bool {
    return group == rfc::GROUP_X25519 ||
        group == rfc::GROUP_SECP256R1 ||
        group == rfc::GROUP_SECP384R1 ||
        group == rfc::GROUP_X25519_MLKEM768;
}

fn is_valid_quic_cli_open_params(
    cfg:             const ClientHandshakeConfig&,
    alpn_wire:       const u8[:],
    local_tp:        const u8[:],
    preferred_group: u16,
) -> bool {
    guard cfg.server_name.len <= 256 && alpn_wire.len <= 255 && local_tp.len <= QUIC_TLS_MAX_TP_LEN else {
        return false;
    }
    guard is_supported_quic_group(preferred_group) else {
        return false;
    }
    return is_valid_cli_cert_verify_mode(cfg);
}

// Opens an RFC 9001 QUIC TLS 1.3 client context from an existing `ClientHandshakeConfig`.
// Unlike `quic_tls_client_open`, validates `verify_mode` against `server_cert_type` (rejecting RPK
// verify modes with X.509 or missing/invalid `expected_peer_spki` for `VerifyRawPublicKeyMatch`)
// and preserves `cfg.use_system_roots` and client credential fields.
fn quic_tls_client_open_with_config(
    cfg:             const ClientHandshakeConfig&,
    alpn_wire:       const u8[:],
    local_tp:        const u8[:],
    preferred_group: u16                    = rfc::GROUP_X25519,
    key_share_mode:  QuicClientKeyShareMode = QuicClientKeyShareMode.SendInitialShare,
    backend:         TlsBackendKind         = TlsBackendKind.PureGoose,
) -> QuicTlsClient {
    guard is_valid_quic_cli_open_params(cfg, alpn_wire, local_tp, preferred_group) else {
        return QuicTlsClient { .. };
    }
    let is_rpk = cfg.server_cert_type == CertificateType.RawPublicKey ||
        cfg.client_cert_type == CertificateType.RawPublicKey ||
        cfg.verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyMatch ||
        cfg.verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyAny;
    let needs_pure = is_rpk ||
        cfg.trust_store.slot_idx >= 0 ||
        cfg.crl.slot_idx >= 0 ||
        cfg.require_ocsp_stapling ||
        cfg.ct_policy != CtPolicy.Disabled ||
        cfg.client_cert_der.len > 0 ||
        cfg.client_rsa_key_slot >= 0 ||
        cfg.ech_config_list.len > 0 ||
        cfg.ech_grease ||
        cfg.enable_early_data ||
        cfg.enable_cert_compression ||
        cfg.keylog_file.len > 0 ||
        cfg.virtual_clock_sec > 0 ||
        cfg.expired_leaf_grace_sec > 0 ||
        cfg.expected_peer_spki.len > 0 ||
        cfg.sni_mode == TlsSniMode.Omit ||
        key_share_mode == QuicClientKeyShareMode.OmitInitialShareForHrr;
    let resolved_backend, ok_b = resolve_quic_tls_backend(backend, needs_pure);
    guard ok_b else { return QuicTlsClient { .. }; }

    let skip_verify = cfg.verify_mode == QuicClientVerifyMode.InsecureSkipVerify || cfg.insecure_skip_verify;
    var nh: i64 = 0;
    if resolved_backend == TlsBackendKind.SystemOpenSsl {
        let skip_i32: i32 = if skip_verify { 1 } else { 0 };
        guard skip_i32 != 0 || (cfg.server_name.len > 0 && cfg.server_name.len < 256) else {
            return QuicTlsClient { .. };
        }
        let sys_i32: i32 = if cfg.use_system_roots { 1 } else { 0 };
        nh = tls_internal::native_quic_tls_open_client(
            cfg.server_name[..], alpn_wire, local_tp, "", sys_i32, skip_i32, preferred_group,
        );
        guard nh > 0 else { return QuicTlsClient { .. }; }
    }

    let retained_ts = if trust_store_retain(cfg.trust_store) {
        cfg.trust_store
    } else {
        TrustStoreHandle { .. }
    };
    let retained_crl = if crl_retain(cfg.crl) { cfg.crl } else { CrlHandle { .. } };
    var owns_handles = true;
    defer if owns_handles {
        trust_store_release(retained_ts);
        crl_release(retained_crl);
    };

    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let h, ok = core::nest_arena_acquire(
        g_quic_tls_cli_slots,
        g_quic_tls_cli_slots_fs,
        MAX_QUIC_TLS_CLI_SLOTS as! i32,
        QuicTlsClientSlot {
            preferred_group: preferred_group,
            key_share_mode:  key_share_mode,
            native_handle:   nh,
            active_backend:  resolved_backend,
            ..
        },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_quic_tls_cli_slots.len else {
        if nh > 0 { tls_internal::native_quic_tls_close(nh); }
        return QuicTlsClient { .. };
    }
    var committed = false;
    defer if !committed {
        let _ = core::nest_release_with(g_quic_tls_cli_slots[..], g_quic_tls_cli_slots_fs, h) { s =>
            zeroize_cli_slot(s);
        };
        if g_quic_tls_cli_slots_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_quic_tls_cli_slots, g_quic_tls_cli_slots_fs);
        }
    };
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return QuicTlsClient { .. }; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    slot.client_cfg = cfg;
    slot.client_cfg.trust_store = retained_ts;
    slot.client_cfg.crl = retained_crl;
    owns_handles = false;
    slot.client_cfg.client_rsa_key_slot = -1;
    slot.client_cfg.client_rsa_key_gen = 0;
    slot.owns_rsa_key_slot = false;
    slot.client_cfg.insecure_skip_verify = skip_verify;
    tls_internal::decode_alpn_wire_to_csv(alpn_wire, slot.alpn_csv);

    if cfg.client_rsa_key_slot >= 0 {
        let cloned_slot, cloned_gen = clone_rsa_key_slot(cfg.client_rsa_key_slot, cfg.client_rsa_key_gen);
        guard cloned_slot >= 0 else { return QuicTlsClient { .. }; }
        slot.client_cfg.client_rsa_key_slot = cloned_slot;
        slot.client_cfg.client_rsa_key_gen = cloned_gen;
        slot.owns_rsa_key_slot = true;
    }

    guard slot.client_cfg.alpn.try_set(slot.alpn_csv[..]) && slot.local_tp.try_set(local_tp) else {
        return QuicTlsClient { .. };
    }
    slot.alpn_hash = tls_internal::compute_alpn_scope_hash(slot.alpn_csv[..]);
    slot.policy_hash = tls_internal::compute_client_policy_hash(slot.client_cfg);
    committed = true;
    return QuicTlsClient { slot_idx: idx as i32, generation: h.generation };
}

fn open_simple_native_client(
    server_name:     const u8[:],
    alpn_wire:       const u8[:],
    local_tp:        const u8[:],
    trust_pem:       const u8[:],
    preferred_group: u16,
    verify_mode:     QuicClientVerifyMode,
) -> i64 {
    let skip_i32: i32 = if verify_mode == QuicClientVerifyMode.InsecureSkipVerify { 1 } else { 0 };
    guard skip_i32 != 0 || (server_name.len > 0 && server_name.len < 256) else { return 0; }
    let sys_i32: i32 = if trust_pem.len == 0 { 1 } else { 0 };
    return tls_internal::native_quic_tls_open_client(
        server_name, alpn_wire, local_tp, trust_pem, sys_i32, skip_i32, preferred_group,
    );
}

// Opens an RFC 9001 QUIC TLS 1.3 client context with SNI, ALPN, `0x0039` parameters, and trust PEM.
// Sets `use_system_roots = (trust_pem.len == 0)` and leaves `server_cert_type` at `X509`.
// Unlike `quic_tls_client_open_with_config`, does not reject RPK `verify_mode` values at open time;
// use `quic_tls_client_open_with_config` for RPK, custom trust stores, CRLs, or client certs.
fn quic_tls_client_open(
    server_name:     const u8[:],
    alpn_wire:       const u8[:],
    local_tp:        const u8[:],
    trust_pem:       const u8[:]            = "",
    preferred_group: u16                    = rfc::GROUP_X25519,
    key_share_mode:  QuicClientKeyShareMode = QuicClientKeyShareMode.SendInitialShare,
    verify_mode:     QuicClientVerifyMode   = QuicClientVerifyMode.VerifyTrustAndSan,
    backend:         TlsBackendKind         = TlsBackendKind.PureGoose,
) -> QuicTlsClient {
    guard server_name.len <= 256 && alpn_wire.len <= 255 && local_tp.len <= QUIC_TLS_MAX_TP_LEN else {
        return QuicTlsClient { .. };
    }
    guard is_supported_quic_group(preferred_group) else {
        return QuicTlsClient { .. };
    }
    let is_rpk = verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyMatch ||
        verify_mode == QuicClientVerifyMode.VerifyRawPublicKeyAny;
    let needs_pure = is_rpk || key_share_mode == QuicClientKeyShareMode.OmitInitialShareForHrr;
    let resolved_backend, ok_b = resolve_quic_tls_backend(backend, needs_pure);
    guard ok_b else { return QuicTlsClient { .. }; }

    var nh: i64 = 0;
    if resolved_backend == TlsBackendKind.SystemOpenSsl {
        nh = open_simple_native_client(
            server_name, alpn_wire, local_tp, trust_pem, preferred_group, verify_mode,
        );
        guard nh > 0 else { return QuicTlsClient { .. }; }
    }

    var pre_trust = TrustStoreHandle { .. };
    var owns_trust = false;
    defer if owns_trust { trust_store_release(pre_trust); };
    if nh == 0 && trust_pem.len > 0 {
        let th, ok_alloc = trust_store_alloc();
        guard ok_alloc else { return QuicTlsClient { .. }; }
        pre_trust = th;
        owns_trust = true;
        let _, ok_t = trust_store_add_pem(pre_trust, trust_pem);
        guard ok_t else { return QuicTlsClient { .. }; }
    }

    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let h, ok = core::nest_arena_acquire(
        g_quic_tls_cli_slots,
        g_quic_tls_cli_slots_fs,
        MAX_QUIC_TLS_CLI_SLOTS as! i32,
        QuicTlsClientSlot {
            preferred_group: preferred_group,
            key_share_mode:  key_share_mode,
            native_handle:   nh,
            active_backend:  resolved_backend,
            ..
        },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_quic_tls_cli_slots.len else {
        if nh > 0 { tls_internal::native_quic_tls_close(nh); }
        return QuicTlsClient { .. };
    }
    var committed = false;
    defer if !committed {
        let _ = core::nest_release_with(g_quic_tls_cli_slots[..], g_quic_tls_cli_slots_fs, h) { s =>
            zeroize_cli_slot(s);
        };
        if g_quic_tls_cli_slots_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_quic_tls_cli_slots, g_quic_tls_cli_slots_fs);
        }
    };
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return QuicTlsClient { .. }; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    slot.client_cfg.use_system_roots = trust_pem.len == 0;
    slot.client_cfg.verify_mode = verify_mode;
    slot.client_cfg.insecure_skip_verify = verify_mode == QuicClientVerifyMode.InsecureSkipVerify;
    tls_internal::decode_alpn_wire_to_csv(alpn_wire, slot.alpn_csv);

    guard slot.client_cfg.server_name.try_set(server_name) &&
        slot.client_cfg.alpn.try_set(slot.alpn_csv[..]) &&
        slot.local_tp.try_set(local_tp) else {
        return QuicTlsClient { .. };
    }
    if owns_trust {
        slot.client_cfg.trust_store = pre_trust;
        owns_trust = false;
    }
    slot.alpn_hash = tls_internal::compute_alpn_scope_hash(slot.alpn_csv[..]);
    slot.policy_hash = tls_internal::compute_client_policy_hash(slot.client_cfg);
    committed = true;
    return QuicTlsClient { slot_idx: idx as i32, generation: h.generation };
}

// Closes a `QuicTlsClient` handle and wipes all ephemeral, traffic, and transcript secrets.
fn quic_tls_client_close(cli: QuicTlsClient&) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let h = core::NestHandle { slot_idx: cli.slot_idx, generation: cli.generation };
    let idx = lookup_live_cli_slot_idx(cli);
    cli = QuicTlsClient { .. };
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return; }
    let released = core::nest_release_with(g_quic_tls_cli_slots[..], g_quic_tls_cli_slots_fs, h) { s =>
        zeroize_cli_slot(s);
    };
    if released && g_quic_tls_cli_slots_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_quic_tls_cli_slots, g_quic_tls_cli_slots_fs);
    }
}

// Emits the initial QUIC ClientHello on `QuicTlsLevel.Initial`.
fn quic_tls_client_start(cli: QuicTlsClient&) -> QuicTlsStatus {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return QuicTlsStatus.AlertError; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 {
        let st = tls_internal::native_quic_tls_start(slot.native_handle);
        if st == tls_internal::QUIC_TLS_ST_ERROR { return QuicTlsStatus.AlertError; }
        return QuicTlsStatus.Ok;
    }
    guard slot.stage == QuicCliStage.Init else { return quic_cli_fail(slot, Alert.UnexpectedMessage); }

    guard tls_internal::random_bytes_32_checked(slot.client_random) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }
    if slot.key_share_mode == QuicClientKeyShareMode.SendInitialShare {
        guard generate_cli_keypair(slot, slot.preferred_group) else {
            return quic_cli_fail(slot, Alert.InternalError);
        }
    }
    if slot.client_cfg.enable_session_tickets && slot.client_cfg.server_name.len > 0 {
        slot.has_psk_ticket = tls_internal::lookup_client_ticket_for_ch_with_early(
            slot.client_cfg.server_name[..], slot.psk_ticket, slot.psk_secret,
            slot.psk_age_add, slot.psk_suite, slot.psk_max_early,
            0, slot.client_cfg.port, slot.client_cfg.tenant_hash, slot.alpn_hash, slot.policy_hash,
        );
        slot.psk_hash_len = if slot.has_psk_ticket && rfc::tls13_cipher_suite_hash_len(slot.psk_suite) == 48 {
            48
        } else {
            32
        };
        slot.early_data_offered = slot.has_psk_ticket &&
            slot.client_cfg.enable_early_data &&
            slot.psk_max_early > 0;
    }
    var ch1: u8[..4096] = [];
    guard build_quic_client_hello_msg(slot, "", ch1) &&
        slot.tx_initial_buf.try_append(ch1[..]) else {
        return quic_cli_fail(slot, Alert.InternalError);
    }
    slot.ts = Transcript { .. };
    tls_internal::transcript_update(slot.ts, ch1[..]);
    if slot.early_data_offered {
        var ks_e, ok_k = tls_internal::ks_init(slot.psk_suite);
        defer tls_internal::ks_zeroize(ks_e);
        var ch1_h: u8[..48] = [];
        tls_internal::transcript_current_hash(slot.ts, ks_e.hash_id, ch1_h);
        guard ok_k &&
            tls_internal::ks_init_early_secret(ks_e, slot.psk_secret[..]) &&
            tls_internal::ks_derive_early_traffic(ks_e, ch1_h[..]) &&
            enqueue_quic_secret_pair(
                slot.sec_queue, QuicTlsLevel.EarlyData, ks_e.cipher_suite, ks_e.hash_len,
                "", ks_e.client_early_traffic[..],
            ) else {
                return quic_cli_fail(slot, Alert.InternalError);
            }
    }
    slot.stage = QuicCliStage.WaitServerHello;
    return QuicTlsStatus.Ok;
}

// Validates a single NewSessionTicket extension per RFC 8446 Section 4.2 and RFC 9001 Section 4.6.1.
inline fn validate_quic_nst_extension(etype: u16, edata: const u8[:], lifetime: u32) -> bool {
    guard !rfc::is_forbidden_nst_extension(etype) else { return false; }
    if etype == rfc::TLS_EXT_EARLY_DATA {
        // RFC 9001 Section 4.6.1: early_data requires max_early_data_size == 0xFFFFFFFF and lifetime > 0.
        return edata.len == 4 && goose_core::read_be_u32(edata, 0) == 0xFFFFFFFF && lifetime > 0;
    }
    if etype == rfc::TLS_EXT_TLS_FLAGS {
        var ed_c = core::cursor_from(edata);
        return tls_internal::validate_ticket_tls_flags(ed_c) == Alert.CloseNotify;
    }
    return true;
}

fn validate_quic_post_hs_nst(body: const u8[:]) -> bool {
    var c = core::cursor_from(body);
    var lifetime: u32 = 0;
    var age_add:  u32 = 0;
    // RFC 8446 Section 4.6.1: New Session Ticket Message - Bound lifetime <= 604800s and check extensions.
    guard c.get_u32(lifetime) && c.get_u32(age_add) && lifetime <= 604800 else { return false; }
    let nonce, ok_n = c.read_u8_prefixed();
    let ticket, ok_t = c.read_u16_prefixed();
    var ext_c, ok_e = c.read_u16_sub_cursor();
    guard ok_n && ok_t && ok_e && ticket.len >= 1 && c.buf.len == 0 else { return false; }
    var seen: u16[..16] = [];
    while ext_c.buf.len > 0 {
        let etype, ok_et = ext_c.read_u16();
        let edata, ok_ed = ext_c.read_u16_prefixed();
        guard ok_et && ok_ed else { return false; }
        guard !seen.contains(etype) && seen.try_push(etype) else { return false; }
        guard validate_quic_nst_extension(etype, edata, lifetime) else { return false; }
    }
    return true;
}

fn quic_store_client_nst_ticket(slot: QuicTlsClientSlot&, total_len: i64) {
    guard slot.client_cfg.enable_session_tickets && slot.client_cfg.server_name.len > 0 else { return; }
    let rx_app = slot.rx_app_buf[..];
    guard total_len >= 4 && total_len <= rx_app.len else { return; }
    var nst = NewSessionTicketMsg { .. };
    guard parse_new_session_ticket(rx_app[4..total_len], nst) else { return; }
    let hlen = slot.ks.hash_len as i64;
    guard (hlen == 32 || hlen == 48) && hlen >= 0 && hlen <= 48 else { return; }
    var psk: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk);
    guard tls_internal::ks_derive_resumption_psk(slot.ks, nst.ticket_nonce[..], psk[..hlen]) else { return; }
    store_session_ticket(
        slot.client_cfg.server_name[..], nst.ticket[..], psk[..hlen],
        nst.ticket_age_add, nst.ticket_lifetime, slot.ks.cipher_suite, 0,
        slot.client_cfg.port, slot.client_cfg.tenant_hash,
        slot.alpn_hash, slot.policy_hash, nst.max_early_data_size,
    );
}

fn process_cli_established_app_crypto(
    slot:  QuicTlsClientSlot&,
    level: QuicTlsLevel,
    data:  const u8[:],
) -> QuicTlsStatus {
    if data.len == 0 { return QuicTlsStatus.Established; }
    // RFC 9001 Section 4.5: Session Resumption - Post-handshake CRYPTO arrives only at Application level.
    guard level == QuicTlsLevel.Application else {
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    guard slot.rx_app_buf.try_append(data) else {
        return quic_cli_fail(slot, Alert.RecordOverflow);
    }
    while slot.rx_app_buf.len > 0 {
        let msg_type, total_len, read_st = tls_internal::pure_peek_hs_msg_frame(
            slot.rx_app_buf[..], 8192, 8192,
        );
        if read_st == tls_internal::PureHsMsgRead.NeedMore {
            return QuicTlsStatus.Established;
        }
        guard read_st == tls_internal::PureHsMsgRead.Ready &&
            total_len >= 4 &&
            total_len <= slot.rx_app_buf.len else {
            return quic_cli_fail(slot, Alert.DecodeError);
        }
        // RFC 9001 Section 6: Key Update - Reject KeyUpdate and non-ticket messages in CRYPTO frames.
        guard msg_type == rfc::TLS_HS_NEW_SESSION_TICKET else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        guard slot.nst_count < 16 else {
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        guard validate_quic_post_hs_nst(slot.rx_app_buf[4..total_len]) else {
            return quic_cli_fail(slot, Alert.DecodeError);
        }
        quic_store_client_nst_ticket(slot, total_len);
        slot.nst_count += 1;
        goose_core::compact_wire_buffer(slot.rx_app_buf, total_len);
    }
    return QuicTlsStatus.Established;
}

// Feeds inbound QUIC CRYPTO frame bytes at `level` into the client handshake engine.
fn quic_tls_client_provide_crypto(
    cli:   QuicTlsClient&,
    level: QuicTlsLevel,
    data:  const u8[:],
) -> QuicTlsStatus {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return QuicTlsStatus.AlertError; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 {
        let st = tls_internal::native_quic_tls_provide_crypto(
            slot.native_handle, quic_level_to_native_i32(level), data,
        );
        return native_quic_st_to_status(st);
    }

    if slot.stage == QuicCliStage.Failed { return QuicTlsStatus.AlertError; }
    if slot.stage == QuicCliStage.Established {
        return process_cli_established_app_crypto(slot, level, data);
    }
    if slot.stage == QuicCliStage.Init {
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    if slot.stage == QuicCliStage.WaitServerHello {
        if level != QuicTlsLevel.Initial {
            if data.len == 0 { return QuicTlsStatus.WantMore; }
            return quic_cli_fail(slot, Alert.UnexpectedMessage);
        }
        return process_cli_initial(slot, data);
    }
    if level != QuicTlsLevel.Handshake {
        if data.len == 0 { return QuicTlsStatus.WantMore; }
        return quic_cli_fail(slot, Alert.UnexpectedMessage);
    }
    return process_cli_hs_crypto(slot, data);
}

// Drains outbound client CRYPTO stream bytes at `level` into `out`, returning bytes appended.
// Unlike `quic_tls_server_drain_crypto`, only serves `Initial` and `Handshake` (returns 0 for
// `Application`, `EarlyData`, or an invalid handle).
fn quic_tls_client_drain_crypto(
    cli:   QuicTlsClient&,
    level: QuicTlsLevel,
    out:   u8[>..]&,
) -> i64 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return 0; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_drain_into(slot.native_handle, level, out); }
    if level == QuicTlsLevel.Initial { return drain_quic_tx_buf(slot.tx_initial_buf, out); }
    if level == QuicTlsLevel.Handshake { return drain_quic_tx_buf(slot.tx_hs_buf, out); }
    return 0;
}

// Pops the next derived encryption-level traffic secrets from the client queue.
fn quic_tls_client_take_secrets(cli: QuicTlsClient&, out_sec: QuicTlsSecrets&) -> bool {
    out_sec = QuicTlsSecrets { .. };
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return false; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_take_secret(slot.native_handle, out_sec); }
    return pop_quic_secret(slot.sec_queue, out_sec);
}

// Returns the active TLS backend serving `cli`.
fn quic_tls_client_active_backend(cli: const QuicTlsClient&) -> TlsBackendKind {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return TlsBackendKind.PureGoose; }
    return g_quic_tls_cli_slots[idx].value.active_backend;
}

// Returns the verified server Raw Public Key SubjectPublicKeyInfo (DER) captured on RPK handshake.
fn quic_tls_client_peer_spki(cli: const QuicTlsClient&) -> u8[..512] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return []; }
    return g_quic_tls_cli_slots[idx].value.peer_spki;
}

// Returns the server-advertised peer QUIC transport parameters (`0x0039`).
fn quic_tls_client_peer_tp(cli: const QuicTlsClient&) -> u8[..2048] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return []; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 {
        var raw: u8[2048] = [0; 2048];
        let n = tls_internal::native_quic_tls_peer_tp(slot.native_handle, raw[..]);
        var out: u8[..2048] = [];
        if n > 0 && n <= 2048 { let _ = out.try_set(raw[..n]); }
        return out;
    }
    return slot.peer_tp;
}

// Returns the server-negotiated ALPN protocol string from EncryptedExtensions.
fn quic_tls_client_negotiated_alpn(cli: const QuicTlsClient&) -> u8[..255] {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return []; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 {
        var raw: u8[255] = [0; 255];
        let n = tls_internal::native_quic_tls_negotiated_alpn(slot.native_handle, raw[..]);
        var out: u8[..255] = [];
        if n > 0 && n <= 255 { let _ = out.try_set(raw[..n]); }
        return out;
    }
    return slot.negotiated_alpn;
}

// Returns the fatal TLS alert code recorded on client handshake failure.
fn quic_tls_client_last_alert(cli: const QuicTlsClient&) -> Alert {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return Alert.CloseNotify; }
    let slot .= g_quic_tls_cli_slots[idx].value;
    if slot.native_handle > 0 { return native_quic_alert(slot.native_handle); }
    return slot.last_alert;
}

// Reports whether the QUIC client resumed a session via TLS 1.3 PSK.
fn quic_tls_client_session_reused(cli: const QuicTlsClient&) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return false; }
    return g_quic_tls_cli_slots[idx].value.psk_resumed;
}

// Reports whether 0-RTT early data was accepted by the QUIC server.
fn quic_tls_client_early_data_accepted(cli: const QuicTlsClient&) -> bool {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_ENDPOINT_SLOTS);
    let idx = lookup_live_cli_slot_idx(cli);
    guard idx >= 0 && idx < g_quic_tls_cli_slots.len else { return false; }
    return g_quic_tls_cli_slots[idx].value.early_data_accepted;
}

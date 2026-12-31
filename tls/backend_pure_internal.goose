// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal PureGoose sans-IO TLS 1.3 endpoint slot storage, record framing, and key setup.
// ============================================================================
// PureGoose Endpoint Slots and I/O (tls/backend_pure_internal.goose)
// ----------------------------------------------------------------------------
//   PureTlsSlot arena -> alloc_pure_tls_slot / reset_and_wipe_pure_slot_locked
//   wire_in/wire_out  -> pure_endpoint_feed_wire / drain_wire / read / write
//   key setup         -> pure_derive_hs_traffic_keys / pure_install_app_keys
//
// Usage:
//   let n, st = pure_endpoint_feed_wire(ep, ciphertext);
//   let m, out_st = pure_endpoint_drain_wire(ep, dst[..]);
// ============================================================================
namespace wing_tls_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import .internal;
import .record;
import .record_internal;
import .key_schedule;
import .handshake_internal;
import .handshake_wire_internal;
import .handshake;
import .ech;
import .ech_internal;
import .types;
import .x509;
import .ocsp;
import .crl;
import .pem;
import .ticket;
import .pq_ntt_internal;
import .pq_mlkem_internal;
import .session_internal;
import .session_slot_internal;
import .session_codec_internal;
import .session_wire_internal;
import .session;
import .handshake_io_client_internal;
import .handshake_io_server_internal;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

const MAX_PURE_TLS_SLOTS:      i64 = 16384;
const MAX_PURE_PARSED_CREDS:   i64 = 64;
const PURE_MAX_CLIENT_HELLO_B: i64 = 16384;

// Internal state machine stage for the live PureGoose sans-IO TLS 1.3 handshake engine
// (`PureTlsSlot`). Distinct from `wing_tls::HsState`, which models the abstract RFC 8446
// transition validator in `tls/handshake.goose`.
enum PureHsStage {
    // Client slot created; ClientHello has not been emitted yet.
    ClientInit,
    // Client sent ClientHello (or ClientHello2 after HRR) and awaits ServerHello/HRR.
    ClientWaitServerHello,
    // Client processed ServerHello and awaits EncryptedExtensions.
    ClientWaitEE,
    // Client processed EncryptedExtensions and awaits CertificateRequest or Certificate
    // (or CompressedCertificate). Resumed PSK handshakes transition directly to
    // `ClientWaitFinished`; this stage rejects `Finished`.
    ClientWaitCertCr,
    // Client processed CertificateRequest and awaits server Certificate (or CompressedCertificate).
    ClientWaitCert,
    // Client processed server Certificate and awaits CertificateVerify.
    ClientWaitCV,
    // Client awaits server Finished.
    ClientWaitFinished,
    // Server slot created (or sent HRR) and awaits ClientHello.
    ServerWaitClientHello,
    // Server parsed ClientHello1 SNI and paused for caller credentials (`NeedSniCredentials`).
    ServerNeedSniCredentials,
    // Server accepted 0-RTT early data and awaits EndOfEarlyData.
    ServerWaitEndOfEarlyData,
    // Server requested mTLS and awaits client Certificate.
    ServerWaitClientCert,
    // Server received a non-empty client Certificate and awaits client CertificateVerify.
    ServerWaitClientCV,
    // Server awaits client Finished.
    ServerWaitClientFinished,
    // Handshake completed; 1-RTT application traffic keys are active.
    Established,
    // Terminal error state; handshake failed. Not every transition wipes cipher keys
    // (for example, `mark_pure_slot_fatal` and credential-install failures only latch `Failed`).
    Failed,
}

// Cached parsed server PEM credentials + pre-encoded TLS 1.3 Certificate message so SNI handshakes
// avoid Base64/ASN.1/X.509 re-parsing and 76 KiB ServerHandshakeConfig stack zeroing per connection.
struct PureParsedServerCred {
    in_use:           bool                = false,
    pin_count:        i32                 = 0,
    cert_hash1:       u64                 = 0,
    cert_hash2:       u64                 = 0,
    cert_len:         i64                 = 0,
    key_hash1:        u64                 = 0,
    key_hash2:        u64                 = 0,
    key_len:          i64                 = 0,
    sig_scheme:       u16                 = 0,
    key_kind:         tls::PrivateKeyKind = tls::PrivateKeyKind.Unknown,
    priv_seed:        u8[32]              = [0; 32],
    ed25519_pub:      u8[32]              = [0; 32],
    has_ed25519_pub:  bool                = false,
    rsa_key_slot:     i32                 = -1,
    rsa_key_gen:      u32                 = 0,
    cert_der:         u8[..4096]          = [],
    encoded_cert_msg: u8[..16384]         = [],
}

// Lightweight handshake-only scratch pooled separately from `PureTlsSlot` (~9 KiB) so high-concurrency
// HTTPS servers (`hs-c256`) never allocate 300+ KiB per concurrent handshake.
struct PureTlsHsScratch {
    ext_idx:           i32        = -1,
    pending_ch_in_ext: bool       = false,
    hrr_sni:           u8[..255]  = [],
    alpn_csv:          u8[..255]  = [],
    keylog_file:       u8[..256]  = [],
    pending_ch_msg:    u8[..4096] = [],
    hs_plain_small:    u8[..4096] = [],
}

// Lazy extended handshake state (~240 KiB) allocated only for clients, mTLS servers, >4 KiB CH, or non-cached certs.
struct PureTlsHsExt {
    in_use:                   bool                       = false,
    client_cfg_set:           bool                       = false,
    owns_client_rsa_key_slot: bool                       = false,
    client_cfg:               tls::ClientHandshakeConfig = tls::ClientHandshakeConfig { .. },
    ech_state:                EchClientState             = EchClientState { .. },
    cert_der:                 u8[..4096]                 = [],
    extra_certs_der:          u8[..4096][..3]            = [],
    compressed_cert_data:     u8[..4096]                 = [],
    stapled_sct_list:         u8[..1024]                 = [],
    cert_req:                 tls::CertificateRequestMsg = tls::CertificateRequestMsg { .. },
    psk_ticket:               u8[..1536]                 = [],
    early_rx_buf:             u8[..16384]                = [],
    early_rx_total_bytes:     u64                        = 0,
    ech_server_config_der:    u8[..2048]                 = [],
    ech_server_priv_key:      u8[32]                     = [0; 32],
    ech_retry_configs:        u8[..512]                  = [],
    ech_srv_hpke_active:      bool                       = false,
    ech_srv_cfg_id:           u8                         = 0,
    ech_srv_kdf_id:           u16                        = 0,
    ech_srv_aead_id:          u16                        = 0,
    ech_srv_hpke_ctx:         core::HpkeContext          = core::HpkeContext { .. },
    pq_priv:                  u8[2400]                   = [0; 2400],
    pq_pub:                   u8[1184]                   = [0; 1184],
    peer_cert_body:           u8[..65536]                = [],
    hs_plain:                 u8[..65536]                = [],
}

// Lazy per-connection I/O wire buffers released back to an O(1) intrusive freelist once idle.
struct PureTlsIoBufs {
    in_use:    bool        = false,
    next_free: i32         = -1,
    wire_in:   u8[..32768] = [],
    wire_out:  u8[..32768] = [],
}

// Lazy storage for verified peer certificates and client ECH retry configs (never allocated on non-mTLS servers).
struct PurePeerCertSlot {
    in_use:                bool            = false,
    der:                   u8[..8192]      = [],
    extra_ders:            u8[..4096][..3] = [],
    ech_retry_configs_raw: u8[..2048]      = [],
}

struct PureTlsSlot {
    in_step:                         bool                     = false,
    hs_scratch_idx:                  i32                      = -1,
    io_buf_idx:                      i32                      = -1,
    peer_cert_idx:                   i32                      = -1,
    cred_cache_idx:                  i32                      = -1,
    is_server:                       bool                     = false,
    defer_sni_credentials:           bool                     = false,
    client_hello_parsed:             bool                     = false,
    require_client_cert:             bool                     = false,
    client_auth_mode:                tls::TlsClientAuthMode   = tls::TlsClientAuthMode.None,
    peer_cert_verified:              bool                     = false,
    client_requested_status_request: bool                     = false,
    stapled_ocsp:                    tls::OcspStapleHandle    = tls::OcspStapleHandle { .. },
    require_alpn_match:              bool                     = false,
    allow_missing_alpn:              bool                     = false,
    owns_rsa_key_slot:               bool                     = false,
    has_psk_ticket:                  bool                     = false,
    psk_resumed:                     bool                     = false,
    hrr_sent:                        bool                     = false,
    hrr_sni_recorded:                bool                     = false,
    offered_pq_ch:                   bool                     = false,
    enable_pq_hybrid:                bool                     = false,
    allowed_groups:                  u16[..8]                 = [],
    cert_req_received:               bool                     = false,
    hs_keys_active:                  bool                     = false,
    peer_closed:                     bool                     = false,
    psk_hash_len:                    u8                       = 32,
    offered_group:                   u16                      = rfc::GROUP_X25519,
    hrr_group:                       u16                      = 0,
    selected_group:                  u16                      = 0,
    hrr_cipher:                      u16                      = 0,
    selected_psk_id:                 u16                      = 0,
    psk_suite:                       u16                      = 0,
    psk_age_add:                     u32                      = 0,
    psk_max_early:                   u32                      = 0,
    max_early_data_size:             u32                      = 0,
    preferred_rsa_scheme:            u16                      = 0,
    compressed_cert_algo:            u16                      = 0,
    negotiated_cert_comp_algo:       u16                      = 0,
    enable_cert_compression:         bool                     = false,
    enable_early_data:               bool                     = false,
    pha_offered:                     bool                     = false,
    ech_accepted:                    bool                     = false,
    ech_grease_sent:                 bool                     = false,
    ech_send_retry_configs:          bool                     = false,
    ch_ech_processed:                bool                     = false,
    early_keys_active:               bool                     = false,
    last_alert:                      tls::Alert               = tls::Alert.CloseNotify,
    legacy_sid:                      u8[32]                   = [0; 32],
    hrr_sid:                         u8[..32]                 = [],
    early_data:                      tls::EarlyDataController = tls::EarlyDataController { .. },
    early_data_skip_budget:          i64                      = 0,
    early_tx_key:                    u8[32]                   = [0; 32],
    early_tx_iv:                     u8[12]                   = [0; 12],
    early_rx_key:                    u8[32]                   = [0; 32],
    early_rx_iv:                     u8[12]                   = [0; 12],
    early_tx_seq:                    u64                      = 0,
    early_rx_seq:                    u64                      = 0,
    stage:                           PureHsStage              = PureHsStage.ClientInit,
    psk_policy:                      ServerPskPolicy          = ServerPskPolicy.DisableResumption,
    cipher_slot:                     u16                      = 0xFFFF,
    cipher_suite:                    u16                      = rfc::TLS_CIPHER_AES_128_GCM_SHA256,
    key_len:                         u16                      = 16,
    port:                            u16                      = 0,
    tenant_hash:                     u64                      = 0,
    alpn_hash:                       u64                      = 0,
    policy_hash:                     u64                      = 0,
    ca_policy_hash:                  u64                      = 0,
    server_name:                     u8[..256]                = [],
    selected_alpn:                   u8[..255]                = [],
    key_kind:                        tls::PrivateKeyKind      = tls::PrivateKeyKind.Unknown,
    rsa_key_slot:                    i32                      = -1,
    rsa_key_gen:                     u32                      = 0,
    priv_seed:                       u8[32]                   = [0; 32],
    client_random:                   u8[32]                   = [0; 32],
    eph_priv:                        u8[32]                   = [0; 32],
    eph_pub:                         u8[32]                   = [0; 32],
    p384_priv:                       u8[48]                   = [0; 48],
    psk_secret:                      u8[..48]                 = [],
    hs_tx_key:                       u8[32]                   = [0; 32],
    hs_tx_iv:                        u8[12]                   = [0; 12],
    hs_rx_key:                       u8[32]                   = [0; 32],
    hs_rx_iv:                        u8[12]                   = [0; 12],
    hs_tx_seq:                       u64                      = 0,
    hs_rx_seq:                       u64                      = 0,
    ccs_seen:                        u32                      = 0,
    transcript:                      tls::Transcript          = tls::Transcript { .. },
    ks:                              KeySchedule              = KeySchedule { .. },
    srv_fin_hash:                    u8[..48]                 = [],
    hs_plain_pos:                    i64                      = 0,
    wire_in_pos:                     i64                      = 0,
    wire_out_pos:                    i64                      = 0,
    app_in_start:                    i64                      = 0,
    app_in_end:                      i64                      = 0,
}

var g_pure_tls_slots:    core::NestSlot<PureTlsSlot>[>..] = [];
var g_pure_tls_slots_fs: core::NestFreeState              = core::NestFreeState { .. };

var g_pure_tls_hs_pool:    core::NestSlot<PureTlsHsScratch>[>..] = [];
var g_pure_tls_hs_pool_fs: core::NestFreeState                   = core::NestFreeState { .. };

// Sidecars kept outside NestArena:
// - `g_pure_tls_hs_ext_pool` (~305 KiB) and `g_pure_peer_cert_pool` (~20 KiB) avoid large
//   `slot.value = init_val` overwrites on `nest_arena_acquire` reuse.
// - `g_pure_tls_io_pool` (64 KiB) is released and reacquired across idle Established turns.
// - `g_pure_parsed_creds` is a 64-entry clock-evicting cache with `pin_count` refcounting.
var g_pure_tls_hs_ext_pool: PureTlsHsExt[>..] = [];

var g_pure_tls_io_pool:      PureTlsIoBufs[>..] = [];
var g_pure_tls_io_free_head: i32                = -1;

var g_pure_peer_cert_pool: PurePeerCertSlot[>..] = [];

var g_pure_parsed_creds: PureParsedServerCred[>..] = [];

var g_pure_zero_rtt_strike: ZeroRttStrikeRegister = ZeroRttStrikeRegister { .. };

var g_pure_parsed_cred_cursor: i64 = 0;

inline fn is_live_pure_slot(ns: const core::NestSlot<PureTlsSlot>&, gen: u32) -> bool {
    return ns.molt.phase == core::MoltPhase.Live && ns.molt.generation == gen && gen != 0;
}

inline fn is_open_pure_slot(ns: const core::NestSlot<PureTlsSlot>&, gen: u32) -> bool {
    return is_live_pure_slot(ns, gen) && (!ns.value.peer_closed || ns.value.stage == PureHsStage.Failed);
}

// Two independent hashes identify a cached PEM credential without retaining its bytes.
fn pem_cache_hash_pair(data: const u8[:]) -> u64, u64 {
    return core::wyhash64(data, 0), core::wyhash64(data, 0x9e3779b97f4a7c15);
}

fn find_cached_pure_cred(
    ch1:      u64,
    ch2:      u64,
    cert_len: i64,
    kh1:      u64,
    kh2:      u64,
    key_len:  i64,
) -> i32 {
    for &c, i in g_pure_parsed_creds {
        if c.in_use &&
            c.cert_len == cert_len &&
            c.key_len == key_len &&
            c.cert_hash1 == ch1 &&
            c.cert_hash2 == ch2 &&
            c.key_hash1 == kh1 &&
            c.key_hash2 == kh2 {
            return i as i32;
        }
    }
    return -1;
}

// Attaches uncached server credentials (RSA keys or cache-saturation fallback) directly to `slot`.
fn install_pure_server_cred_unpinned_ext(
    slot:     PureTlsSlot&,
    srv_cfg:  tls::ServerHandshakeConfig&,
    owns_rsa: bool,
) -> bool {
    let hs_i = slot.hs_scratch_idx as i64;
    guard hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len else { return false; }
    let ext_i = ensure_pure_hs_ext(g_pure_tls_hs_pool[hs_i].value);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    guard ext.cert_der.try_set(srv_cfg.cert_der[..]) else { return false; }
    release_pure_server_signing_creds(slot);
    ext.extra_certs_der = copy(srv_cfg.extra_certs_der);
    slot.priv_seed = srv_cfg.priv_seed;
    slot.key_kind = srv_cfg.key_kind;
    slot.rsa_key_slot = srv_cfg.rsa_key_slot;
    slot.rsa_key_gen = srv_cfg.rsa_key_gen;
    slot.owns_rsa_key_slot = owns_rsa;
    slot.cred_cache_idx = -1;
    srv_cfg.rsa_key_slot = -1;
    srv_cfg.rsa_key_gen = 0;
    return true;
}

// Allocates a fresh cached credential entry or recycles an unpinned (`pin_count <= 0`) slot.
fn select_pure_cred_evict_slot() -> i64 {
    if g_pure_parsed_creds.len < MAX_PURE_PARSED_CREDS {
        let idx = g_pure_parsed_creds.len;
        g_pure_parsed_creds.push(PureParsedServerCred { .. });
        return idx;
    }
    let n = g_pure_parsed_creds.len;
    guard n > 0 else { return -1; }
    for step in n {
        let idx = (g_pure_parsed_cred_cursor + step) % n;
        let c .= g_pure_parsed_creds[idx];
        if !c.in_use || c.pin_count <= 0 {
            g_pure_parsed_cred_cursor = (idx + 1) % n;
            core::secure_zeroize_32(c.priv_seed);
            c.in_use = false;
            c.pin_count = 0;
            return idx;
        }
    }
    return -1;
}

fn pin_cached_pure_cred_locked(slot: PureTlsSlot&, hit: i32) {
    let hit_i = hit as i64;
    let prev_ci = slot.cred_cache_idx as i64;
    if prev_ci != hit_i {
        release_pure_server_signing_creds(slot);
        guard hit_i >= 0 && hit_i < g_pure_parsed_creds.len else { return; }
        g_pure_parsed_creds[hit_i].pin_count += 1;
        slot.cred_cache_idx = hit;
    }
}

fn pure_install_parsed_cred_locked(
    slot:       PureTlsSlot&,
    srv_cfg:    tls::ServerHandshakeConfig&,
    enc_cert:   const u8[:],
    sig_scheme: u16,
    ed_pub:     const u8[32]&,
    has_ed_pub: bool,
    ch1:        u64,
    ch2:        u64,
    cert_len:   i64,
    kh1:        u64,
    kh2:        u64,
    key_len:    i64,
) -> bool {
    if srv_cfg.rsa_key_slot >= 0 {
        return install_pure_server_cred_unpinned_ext(slot, srv_cfg, true);
    }
    let dst_idx = select_pure_cred_evict_slot();
    if dst_idx < 0 || dst_idx >= g_pure_parsed_creds.len {
        return install_pure_server_cred_unpinned_ext(slot, srv_cfg, false);
    }
    let entry .= g_pure_parsed_creds[dst_idx];
    guard entry.cert_der.try_set(srv_cfg.cert_der[..]) &&
        entry.encoded_cert_msg.try_set(enc_cert) else {
        return false;
    }
    release_pure_server_signing_creds(slot);
    entry.in_use = true;
    entry.pin_count = 1;
    entry.cert_hash1 = ch1;
    entry.cert_hash2 = ch2;
    entry.cert_len = cert_len;
    entry.key_hash1 = kh1;
    entry.key_hash2 = kh2;
    entry.key_len = key_len;
    entry.sig_scheme = sig_scheme;
    entry.key_kind = srv_cfg.key_kind;
    entry.priv_seed = srv_cfg.priv_seed;
    entry.ed25519_pub = ed_pub;
    entry.has_ed25519_pub = has_ed_pub;
    entry.rsa_key_slot = -1;
    entry.rsa_key_gen = 0;
    slot.cred_cache_idx = dst_idx as i32;
    return true;
}

fn reset_pure_hs_ext_light(ext: PureTlsHsExt&) {
    zeroize_ech_client_state(ext.ech_state);
    core::secure_zeroize_slice(ext.pq_priv[..]);
    core::secure_zeroize_slice(ext.pq_pub[..]);
    if ext.client_cfg_set {
        core::secure_zeroize_32(ext.client_cfg.client_priv_seed);
        if ext.client_cfg.ech_config_list.len > 0 {
            core::secure_zeroize_slice(ext.client_cfg.ech_config_list[..]);
        }
        ext.client_cfg.server_name.clear();
        ext.client_cfg.alpn.clear();
        tls::trust_store_release(ext.client_cfg.trust_store);
        ext.client_cfg.trust_store = tls::TrustStoreHandle { .. };
        ext.client_cfg.client_cert_der.clear();
        ext.client_cfg.client_chain_der.clear();
        ext.client_cfg.ech_config_list.clear();
        tls::crl_release(ext.client_cfg.crl);
        ext.client_cfg.crl = tls::CrlHandle { .. };
        ext.client_cfg.ct_log_store.logs.clear();
        ext.client_cfg.keylog_file.clear();
        ext.client_cfg.insecure_skip_verify = false;
        ext.client_cfg.use_system_roots = true;
        ext.client_cfg.enable_pq_hybrid = false;
        ext.client_cfg.ech_grease = false;
        ext.client_cfg.enable_early_data = false;
        ext.client_cfg.enable_cert_compression = false;
        ext.client_cfg.enable_session_tickets = true;
        ext.client_cfg.require_ocsp_stapling = false;
        ext.client_cfg.ct_policy = tls::CtPolicy.Disabled;
        core::secure_zeroize_32(ext.client_cfg.client_priv_seed);
        if ext.owns_client_rsa_key_slot && ext.client_cfg.client_rsa_key_slot >= 0 {
            tls::release_rsa_key_slot(ext.client_cfg.client_rsa_key_slot, ext.client_cfg.client_rsa_key_gen);
        }
        ext.client_cfg.client_rsa_key_slot = -1;
        ext.client_cfg.client_rsa_key_gen = 0;
        ext.owns_client_rsa_key_slot = false;
        ext.client_cfg.client_key_kind = tls::PrivateKeyKind.Unknown;
        ext.client_cfg_set = false;
    }
    ext.psk_ticket.clear();
    if ext.early_rx_buf.len > 0 {
        core::secure_zeroize_slice(ext.early_rx_buf[..]);
        ext.early_rx_buf.clear();
    }
    ext.early_rx_total_bytes = 0;
    ext.ech_server_config_der.clear();
    core::secure_zeroize_32(ext.ech_server_priv_key);
    ext.ech_retry_configs.clear();
    ext.ech_srv_hpke_active = false;
    ext.ech_srv_cfg_id = 0;
    ext.ech_srv_kdf_id = 0;
    ext.ech_srv_aead_id = 0;
    core::secure_zeroize_32(ext.ech_srv_hpke_ctx.key);
    core::secure_zeroize_slice(ext.ech_srv_hpke_ctx.base_nonce[..]);
    core::secure_zeroize_32(ext.ech_srv_hpke_ctx.exporter_secret);
    ext.ech_srv_hpke_ctx.seq = 0;
    ext.cert_der.clear();
    ext.extra_certs_der.clear();
    ext.compressed_cert_data.clear();
    ext.stapled_sct_list.clear();
    ext.cert_req.context.clear();
    ext.cert_req.has_signature_algorithms = false;
    ext.cert_req.sig_algorithms.clear();
    if ext.hs_plain.len > 0 {
        core::secure_zeroize_slice(ext.hs_plain[..]);
        ext.hs_plain.clear();
    }
    if ext.peer_cert_body.len > 0 {
        ext.peer_cert_body.clear();
    }
}

fn ensure_pure_hs_ext(hs: PureTlsHsScratch&) -> i64 {
    if hs.ext_idx >= 0 && hs.ext_idx < g_pure_tls_hs_ext_pool.len {
        return hs.ext_idx;
    }
    for &ext, i in g_pure_tls_hs_ext_pool {
        if !ext.in_use {
            zeroize_ech_client_state(ext.ech_state);
            ext.in_use = true;
            hs.ext_idx = i as i32;
            return i;
        }
    }
    guard g_pure_tls_hs_ext_pool.len < MAX_PURE_TLS_SLOTS else { return -1; }
    let idx = g_pure_tls_hs_ext_pool.len;
    g_pure_tls_hs_ext_pool.push(PureTlsHsExt { in_use: true, .. });
    hs.ext_idx = idx as i32;
    return idx;
}

fn ensure_pure_hs_ext_mt(hs: PureTlsHsScratch&) -> i64 {
    if hs.ext_idx >= 0 && hs.ext_idx < g_pure_tls_hs_ext_pool.len {
        return hs.ext_idx;
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    return ensure_pure_hs_ext(hs);
}

fn pure_pending_ch_slice(hs: const PureTlsHsScratch&) -> const u8[:] {
    if hs.pending_ch_in_ext {
        let ext_i = hs.ext_idx as i64;
        guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return ""; }
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        return ext.peer_cert_body[..];
    }
    return hs.pending_ch_msg[..];
}

inline fn pure_clear_pending_ch(hs: PureTlsHsScratch&) {
    hs.pending_ch_msg.clear();
    if hs.pending_ch_in_ext {
        let ext_i = hs.ext_idx as i64;
        if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            g_pure_tls_hs_ext_pool[ext_i].peer_cert_body.clear();
        }
        hs.pending_ch_in_ext = false;
    }
}

fn pure_set_pending_ch_locked(hs: PureTlsHsScratch&, ch_msg: const u8[:]) -> bool {
    guard ch_msg.len <= PURE_MAX_CLIENT_HELLO_B else { return false; }
    if ch_msg.len <= hs.pending_ch_msg.cap {
        pure_clear_pending_ch(hs);
        return hs.pending_ch_msg.try_set(ch_msg);
    }
    let ext_i = ensure_pure_hs_ext(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    hs.pending_ch_msg.clear();
    guard g_pure_tls_hs_ext_pool[ext_i].peer_cert_body.try_set(ch_msg) else { return false; }
    hs.pending_ch_in_ext = true;
    return true;
}

fn pure_set_pending_ch_mt(hs: PureTlsHsScratch&, ch_msg: const u8[:]) -> bool {
    guard ch_msg.len <= PURE_MAX_CLIENT_HELLO_B else { return false; }
    if ch_msg.len <= hs.pending_ch_msg.cap {
        pure_clear_pending_ch(hs);
        return hs.pending_ch_msg.try_set(ch_msg);
    }
    let ext_i = ensure_pure_hs_ext_mt(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return false; }
    hs.pending_ch_msg.clear();
    guard g_pure_tls_hs_ext_pool[ext_i].peer_cert_body.try_set(ch_msg) else { return false; }
    hs.pending_ch_in_ext = true;
    return true;
}

fn reset_pure_hs_scratch_light(hs: PureTlsHsScratch&) {
    let ext_i = hs.ext_idx as i64;
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        reset_pure_hs_ext_light(ext);
        ext.in_use = false;
    }
    hs.ext_idx = -1;
    hs.pending_ch_in_ext = false;
    hs.hrr_sni.clear();
    hs.alpn_csv.clear();
    hs.keylog_file.clear();
    hs.pending_ch_msg.clear();
    if hs.hs_plain_small.len > 0 {
        core::secure_zeroize_slice(hs.hs_plain_small[..]);
        hs.hs_plain_small.clear();
    }
}

fn reset_pure_io_cursors(slot: PureTlsSlot&, io_idx: i32) {
    slot.io_buf_idx = io_idx;
    slot.wire_in_pos = 0;
    slot.wire_out_pos = 0;
    slot.app_in_start = 0;
    slot.app_in_end = 0;
}

fn ensure_pure_io_bufs(slot: PureTlsSlot&) -> i64 {
    if slot.io_buf_idx >= 0 && slot.io_buf_idx < g_pure_tls_io_pool.len {
        return slot.io_buf_idx;
    }
    let free_i = g_pure_tls_io_free_head as i64;
    if free_i >= 0 && free_i < g_pure_tls_io_pool.len {
        let io .= g_pure_tls_io_pool[free_i];
        g_pure_tls_io_free_head = io.next_free;
        io.next_free = -1;
        io.in_use = true;
        io.wire_in.clear();
        io.wire_out.clear();
        reset_pure_io_cursors(slot, free_i as i32);
        return free_i;
    }
    guard g_pure_tls_io_pool.len < MAX_PURE_TLS_SLOTS else { return -1; }
    let idx = g_pure_tls_io_pool.len;
    g_pure_tls_io_pool.push(PureTlsIoBufs { in_use: true, next_free: -1, .. });
    reset_pure_io_cursors(slot, idx as i32);
    return idx;
}

inline fn zeroize_and_clear_wire_in(io: PureTlsIoBufs&) {
    core::secure_zeroize_slice(io.wire_in[..]);
    io.wire_in.clear();
}

inline fn compact_and_zeroize_wire_in(io: PureTlsIoBufs&, consumed: i64) {
    let old_len = io.wire_in.len;
    io.wire_in.compact_wire_buffer(consumed);
    let new_len = io.wire_in.len;
    if new_len < old_len {
        io.wire_in.resize(old_len, 0);
        core::secure_zeroize_slice(io.wire_in[new_len..old_len]);
        io.wire_in.resize(new_len);
    }
}

inline fn zeroize_wire_in_full(io: PureTlsIoBufs&) {
    io.wire_in.resize(io.wire_in.cap, 0);
    core::secure_zeroize_slice(io.wire_in[..]);
    io.wire_in.clear();
}

fn release_pure_io_bufs(slot: PureTlsSlot&) {
    let idx = slot.io_buf_idx as i64;
    if idx >= 0 && idx < g_pure_tls_io_pool.len {
        let io .= g_pure_tls_io_pool[idx];
        zeroize_wire_in_full(io);
        io.wire_out.clear();
        if io.in_use {
            io.in_use = false;
            io.next_free = g_pure_tls_io_free_head;
            g_pure_tls_io_free_head = idx as i32;
        }
    }
    reset_pure_io_cursors(slot, -1);
}

fn maybe_release_pure_io_bufs(slot: PureTlsSlot&) {
    let io_i = slot.io_buf_idx as i64;
    guard slot.stage == PureHsStage.Established &&
        io_i >= 0 &&
        io_i < g_pure_tls_io_pool.len &&
        slot.app_in_start >= slot.app_in_end else {
        return;
    }
    let io .= g_pure_tls_io_pool[io_i];
    guard io.wire_in.len == 0 && io.wire_out.len == 0 else { return; }
    if io.in_use {
        io.in_use = false;
        io.next_free = g_pure_tls_io_free_head;
        g_pure_tls_io_free_head = io_i as i32;
    }
    reset_pure_io_cursors(slot, -1);
}

fn alloc_pure_peer_cert_slot(slot: PureTlsSlot&) -> i64 {
    if slot.peer_cert_idx >= 0 && slot.peer_cert_idx < g_pure_peer_cert_pool.len {
        return slot.peer_cert_idx;
    }
    for &pc, i in g_pure_peer_cert_pool {
        if !pc.in_use {
            pc.in_use = true;
            pc.der.clear();
            pc.extra_ders.clear();
            pc.ech_retry_configs_raw.clear();
            slot.peer_cert_idx = i as i32;
            return i;
        }
    }
    guard g_pure_peer_cert_pool.len < MAX_PURE_TLS_SLOTS else { return -1; }
    let idx = g_pure_peer_cert_pool.len;
    g_pure_peer_cert_pool.push(PurePeerCertSlot { in_use: true, .. });
    slot.peer_cert_idx = idx as i32;
    return idx;
}

fn release_pure_peer_cert(slot: PureTlsSlot&) {
    let idx = slot.peer_cert_idx as i64;
    if idx >= 0 && idx < g_pure_peer_cert_pool.len {
        let pc .= g_pure_peer_cert_pool[idx];
        pc.der.clear();
        pc.extra_ders.clear();
        pc.ech_retry_configs_raw.clear();
        pc.in_use = false;
    }
    slot.peer_cert_idx = -1;
}

fn pure_store_client_ech_retry_configs(slot: PureTlsSlot&, data: const u8[:]) {
    guard data.len > 0 else { return; }
    let pc_i = alloc_pure_peer_cert_slot_mt(slot);
    guard pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len else { return; }
    let _ = g_pure_peer_cert_pool[pc_i].ech_retry_configs_raw.try_set(data);
}

fn alloc_pure_hs_scratch() -> i32 {
    let h, ok = core::nest_arena_acquire_with(
        g_pure_tls_hs_pool,
        g_pure_tls_hs_pool_fs,
        MAX_PURE_TLS_SLOTS as! i32,
    ) { hs =>
        reset_pure_hs_scratch_light(hs);
    };
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_pure_tls_hs_pool.len else { return -1; }
    return h.slot_idx as! i32;
}

fn release_pure_hs_scratch_by_idx(idx: i64) {
    guard idx >= 0 && idx < g_pure_tls_hs_pool.len else { return; }
    let ns .= g_pure_tls_hs_pool[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let _ = core::nest_release_with(g_pure_tls_hs_pool[..], g_pure_tls_hs_pool_fs, h) { hs =>
        reset_pure_hs_scratch_light(hs);
    };
}

fn release_pure_hs_scratch(slot: PureTlsSlot&) {
    release_pure_hs_scratch_by_idx(slot.hs_scratch_idx);
    slot.hs_scratch_idx = -1;
}

fn wipe_pure_hs_secrets(slot: PureTlsSlot&) {
    core::secure_zeroize_32(slot.eph_priv);
    core::secure_zeroize_32(slot.eph_pub);
    core::secure_zeroize_48(slot.p384_priv);
    core::secure_zeroize_slice(slot.psk_secret[..]);
    slot.psk_secret.clear();
    core::secure_zeroize_32(slot.hs_tx_key);
    core::secure_zeroize_32(slot.hs_rx_key);
    core::secure_zeroize_slice(slot.hs_tx_iv[..]);
    core::secure_zeroize_slice(slot.hs_rx_iv[..]);
    core::secure_zeroize_32(slot.early_tx_key);
    core::secure_zeroize_32(slot.early_rx_key);
    core::secure_zeroize_slice(slot.early_tx_iv[..]);
    core::secure_zeroize_slice(slot.early_rx_iv[..]);
    slot.early_tx_seq = 0;
    slot.early_rx_seq = 0;
    slot.early_keys_active = false;
    ks_zeroize(slot.ks);
    core::secure_zeroize_slice(slot.srv_fin_hash[..]);
    slot.srv_fin_hash.clear();
    let hs_i = slot.hs_scratch_idx as i64;
    if hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len {
        let ext_i = g_pure_tls_hs_pool[hs_i].value.ext_idx as i64;
        if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            let ext .= g_pure_tls_hs_ext_pool[ext_i];
            core::secure_zeroize_slice(ext.pq_priv[..]);
            core::secure_zeroize_slice(ext.pq_pub[..]);
            zeroize_ech_client_state(ext.ech_state);
        }
    }
    slot.hs_keys_active = false;
}

fn release_pure_server_signing_creds(slot: PureTlsSlot&) {
    let ci = slot.cred_cache_idx as i64;
    if ci >= 0 && ci < g_pure_parsed_creds.len && g_pure_parsed_creds[ci].pin_count > 0 {
        g_pure_parsed_creds[ci].pin_count -= 1;
    }
    slot.cred_cache_idx = -1;
    if slot.owns_rsa_key_slot && slot.rsa_key_slot >= 0 {
        tls::release_rsa_key_slot(slot.rsa_key_slot, slot.rsa_key_gen);
        slot.rsa_key_slot = -1;
        slot.rsa_key_gen = 0;
        slot.owns_rsa_key_slot = false;
    }
    core::secure_zeroize_32(slot.priv_seed);
}

// Thread-safe pool helpers for `pure_step_handshake_loop` running without `TLS_LOCK_ENDPOINT_SLOTS`.
fn ensure_pure_io_bufs_mt(slot: PureTlsSlot&) -> i64 {
    if slot.io_buf_idx >= 0 && slot.io_buf_idx < g_pure_tls_io_pool.len {
        return slot.io_buf_idx;
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    return ensure_pure_io_bufs(slot);
}

fn maybe_release_pure_io_bufs_mt(slot: PureTlsSlot&) {
    let io_i = slot.io_buf_idx as i64;
    guard slot.stage == PureHsStage.Established &&
        io_i >= 0 &&
        io_i < g_pure_tls_io_pool.len &&
        slot.app_in_start >= slot.app_in_end else {
        return;
    }
    let io .= g_pure_tls_io_pool[io_i];
    guard io.wire_in.len == 0 && io.wire_out.len == 0 else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    maybe_release_pure_io_bufs(slot);
}

fn alloc_pure_peer_cert_slot_mt(slot: PureTlsSlot&) -> i64 {
    if slot.peer_cert_idx >= 0 && slot.peer_cert_idx < g_pure_peer_cert_pool.len {
        return slot.peer_cert_idx;
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    return alloc_pure_peer_cert_slot(slot);
}

fn release_pure_peer_cert_mt(slot: PureTlsSlot&) {
    guard slot.peer_cert_idx >= 0 else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    release_pure_peer_cert(slot);
}

fn release_pure_hs_scratch_mt(slot: PureTlsSlot&) {
    guard slot.hs_scratch_idx >= 0 else { return; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    release_pure_hs_scratch(slot);
}

fn release_pure_server_signing_creds_mt(slot: PureTlsSlot&) {
    if slot.cred_cache_idx < 0 && !(slot.owns_rsa_key_slot && slot.rsa_key_slot >= 0) {
        core::secure_zeroize_32(slot.priv_seed);
        return;
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    release_pure_server_signing_creds(slot);
}

fn trim_pure_tls_pools_locked() {
    guard g_pure_tls_slots_fs.live_count == 0 else { return; }
    let _ = core::nest_arena_trim(g_pure_tls_slots, g_pure_tls_slots_fs);
    if g_pure_tls_hs_pool_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_pure_tls_hs_pool, g_pure_tls_hs_pool_fs);
    }
}

fn wipe_pure_slot_payload_locked(slot: PureTlsSlot&) {
    if slot.cipher_slot != 0xFFFF {
        tls::free_cipher_slot(slot.cipher_slot);
    }
    release_pure_server_signing_creds(slot);
    wipe_pure_hs_secrets(slot);
    release_pure_hs_scratch(slot);
    release_pure_io_bufs(slot);
    release_pure_peer_cert(slot);
    tls::tls_ocsp_staple_release(slot.stapled_ocsp);
    slot = PureTlsSlot { .. };
}

fn reset_and_wipe_pure_slot_locked(idx: i64) {
    guard idx >= 0 && idx < g_pure_tls_slots.len else { return; }
    let ns .= g_pure_tls_slots[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let ok = core::nest_release_with(g_pure_tls_slots[..], g_pure_tls_slots_fs, h) { slot =>
        wipe_pure_slot_payload_locked(slot);
    };
    if ok {
        trim_pure_tls_pools_locked();
    }
}

fn reset_and_wipe_pure_slot(idx: i64) {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    reset_and_wipe_pure_slot_locked(idx);
}

fn alloc_pure_tls_slot() -> i32, u32 {
    guard g_pure_tls_slots_fs.live_count < (MAX_PURE_TLS_SLOTS as! i32) else { return -1, 0; }
    let hs_idx = alloc_pure_hs_scratch();
    guard hs_idx >= 0 else { return -1, 0; }
    if g_pure_tls_slots_fs.next_gen == 0 || g_pure_tls_slots_fs.next_gen >= 0xFFFFFFFF {
        g_pure_tls_slots_fs.next_gen = 1;
    }
    let h, ok = core::nest_arena_acquire_with(
        g_pure_tls_slots,
        g_pure_tls_slots_fs,
        MAX_PURE_TLS_SLOTS as! i32,
    ) { slot =>
        slot.hs_scratch_idx = hs_idx;
    };
    guard ok && h.slot_idx >= 0 && h.slot_idx < g_pure_tls_slots.len else {
        release_pure_hs_scratch_by_idx(hs_idx);
        return -1, 0;
    }
    return h.slot_idx as! i32, h.generation as! u32;
}

// Decodes RFC 7301 length-prefixed ALPN wire bytes into comma-separated protocol names.
// Falls back to copying raw ASCII CSV if the input is not length-prefixed wire format.
//
// Example:
//   alpn_wire = [0x02, 'h', '2', 0x08, 'h', 't', 't', 'p', '/', '1', '.', '1']
//   out_csv = "h2,http/1.1"
fn decode_alpn_wire_to_csv(alpn_wire: const u8[:], out_csv: u8[..255]&) {
    out_csv.clear();
    guard alpn_wire.len > 0 else { return; }
    var c = core::cursor_from(alpn_wire);
    var parsed: u8[..255] = [];
    var ok_wire = true;
    while c.buf.len > 0 {
        let proto, ok = c.read_u8_prefixed();
        if !ok || proto.len == 0 {
            ok_wire = false;
            break;
        }
        if parsed.len > 0 && !parsed.try_push(',') {
            ok_wire = false;
            break;
        }
        if !parsed.try_append(proto) {
            ok_wire = false;
            break;
        }
    }
    if ok_wire && parsed.len > 0 {
        let _ = out_csv.try_set(parsed[..]);
        return;
    }
    let take = min(alpn_wire.len, out_csv.cap);
    let _ = out_csv.try_set(alpn_wire[..take]);
}

fn pure_append_plaintext_hs(
    out:              u8[..32768]&,
    hs_msg:           const u8[:],
    legacy_ver_minor: u8 = 0x03,
) -> bool {
    guard hs_msg.len > 0 && hs_msg.len <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else { return false; }
    let saved = out.len;
    var committed = false;
    defer if !committed { out.resize(saved); };
    guard out.try_push(rfc::TLS_CONTENT_HANDSHAKE) &&
        out.try_push(0x03) &&
        out.try_push(legacy_ver_minor) else {
        return false;
    }
    let len_u16 = hs_msg.len as u16;
    guard out.try_push(((len_u16 >> 8) & 0xFF) as u8) &&
        out.try_push((len_u16 & 0xFF) as u8) &&
        out.try_append(hs_msg) else {
        return false;
    }
    committed = true;
    return true;
}

fn pure_seal_hs_to_wire(slot: PureTlsSlot&, hs_msg: const u8[:]) -> bool {
    let klen = slot.key_len as i64;
    guard hs_msg.len > 0 && klen >= 0 && klen <= 32 else { return false; }
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return false; }
    let io .= g_pure_tls_io_pool[io_i];
    if slot.wire_out_pos > 0 {
        io.wire_out.compact_wire_buffer(slot.wire_out_pos);
        slot.wire_out_pos = 0;
    }
    let n = hs_msg.len;
    var off: i64 = 0;
    while off >= 0 && off < n {
        let msg_tail = hs_msg[off..];
        let chunk_len = min(rfc::TLS_MAX_RECORD_PLAINTEXT_LEN, msg_tail.len);
        guard chunk_len > 0 && chunk_len <= msg_tail.len else { return false; }
        let needed = chunk_len + 22;
        let start = io.wire_out.len;
        guard needed <= io.wire_out.cap - start else { return false; }
        let cap_end = start + needed;
        io.wire_out.resize(cap_end, 0);
        guard start >= 0 && start <= cap_end && cap_end <= io.wire_out.len else { return false; }
        let out_slice = io.wire_out[start..];
        guard needed <= out_slice.len else { return false; }
        let s_len, _, ok_s = tls::record_seal_into(
            slot.cipher_suite,
            slot.hs_tx_key[..klen],
            slot.hs_tx_iv,
            slot.hs_tx_seq,
            rfc::TLS_CONTENT_HANDSHAKE,
            msg_tail[..chunk_len],
            out_slice[..needed],
        );
        guard ok_s && s_len > 0 && s_len <= needed else {
            io.wire_out.resize(start);
            return false;
        }
        io.wire_out.resize(start + s_len);
        guard tls::increment_record_seq_num(slot.hs_tx_seq) else { return false; }
        off += chunk_len;
    }
    return true;
}

// Validates a single RFC 8446 Section 5 middlebox-compatibility ChangeCipherSpec record.
fn pure_accept_ccs_record(
    slot:         PureTlsSlot&,
    hs_plain_len: i64,
    ver:          u16,
    body:         const u8[:],
) -> bool {
    guard (!slot.is_server || slot.client_hello_parsed) &&
        slot.ccs_seen < 1 &&
        hs_plain_len == 0 &&
        ver == rfc::TLS_LEGACY_VERSION_1_2 &&
        tls::validate_change_cipher_spec_record(body) == tls::Alert.CloseNotify else {
        return false;
    }
    slot.ccs_seen = goose_core::add_sat_u32(slot.ccs_seen, 1);
    return true;
}

fn pure_queue_fatal_alert_with_io(slot: PureTlsSlot&, io_i: i64, alert: tls::Alert) {
    guard alert != tls::Alert.CloseNotify && slot.stage != PureHsStage.Failed else { return; }
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return; }
    let io .= g_pure_tls_io_pool[io_i];
    let alert_u8 = tls::alert_to_u8(alert);
    if slot.hs_keys_active {
        let alert_data: u8[2] = [2, alert_u8];
        var rec_buf: u8[64] = [0; 64];
        let klen = slot.key_len as i64;
        guard klen >= 0 && klen <= 32 else { return; }
        let s_len, _, ok = tls::record_seal_into(
            slot.cipher_suite,
            slot.hs_tx_key[..klen],
            slot.hs_tx_iv,
            slot.hs_tx_seq,
            rfc::TLS_CONTENT_ALERT,
            alert_data[..],
            rec_buf[..],
        );
        if ok && s_len > 0 && s_len <= rec_buf.len && io.wire_out.try_append(rec_buf[..s_len]) {
            let _ = tls::increment_record_seq_num(slot.hs_tx_seq);
        }
        return;
    }
    if slot.stage != PureHsStage.ClientInit {
        let rec: u8[7] = [rfc::TLS_CONTENT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x02, alert_u8];
        let _ = io.wire_out.try_append(rec[..]);
    }
}

fn pure_queue_fatal_alert(slot: PureTlsSlot&, alert: tls::Alert) {
    guard alert != tls::Alert.CloseNotify && slot.stage != PureHsStage.Failed else { return; }
    pure_queue_fatal_alert_with_io(slot, ensure_pure_io_bufs(slot), alert);
}

fn pure_fail_peer_alert(slot: PureTlsSlot&, alert: tls::Alert) -> tls::TlsBackendStatus {
    if alert != tls::Alert.CloseNotify {
        slot.last_alert = alert;
    }
    slot.stage = PureHsStage.Failed;
    wipe_pure_hs_secrets(slot);
    release_pure_hs_scratch_mt(slot);
    release_pure_server_signing_creds_mt(slot);
    return tls::TlsBackendStatus.HandshakeError;
}

fn pure_fail_with_alert(
    slot:   PureTlsSlot&,
    alert:  tls::Alert,
    status: tls::TlsBackendStatus,
) -> tls::TlsBackendStatus {
    if alert != tls::Alert.CloseNotify {
        slot.last_alert = alert;
    }
    pure_queue_fatal_alert_with_io(slot, ensure_pure_io_bufs_mt(slot), alert);
    slot.stage = PureHsStage.Failed;
    wipe_pure_hs_secrets(slot);
    release_pure_hs_scratch_mt(slot);
    release_pure_server_signing_creds_mt(slot);
    return status;
}

fn pure_detach_cipher_slot(ep: tls::TlsEndpoint&) -> u16 {
    guard !ep.closed && ep.active_kind == tls::TlsBackendKind.PureGoose else { return 0xFFFF; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 &&
        idx < g_pure_tls_slots.len &&
        is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0xFFFF;
    }
    let cs = g_pure_tls_slots[idx].value.cipher_slot;
    g_pure_tls_slots[idx].value.cipher_slot = 0xFFFF;
    return cs;
}

// Copies unconsumed trailing inbound wire bytes from `ep.wire_in` into `out_dst` and clears `wire_in`.
fn pure_take_wire_in_leftover(ep: tls::TlsEndpoint&, out_dst: u8[:]) -> i64, bool {
    guard !ep.closed && ep.active_kind == tls::TlsBackendKind.PureGoose else { return 0, false; }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 &&
        idx < g_pure_tls_slots.len &&
        is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0, false;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard !slot.in_step else { return 0, false; }
    let io_i = slot.io_buf_idx as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, true; }
    let io .= g_pure_tls_io_pool[io_i];
    let pos = slot.wire_in_pos;
    guard pos >= 0 && pos <= io.wire_in.len else { return 0, false; }
    let rem_len = io.wire_in.len - pos;
    guard rem_len > 0 else { return 0, true; }
    guard rem_len <= out_dst.len else { return 0, false; }
    core::copy_bytes_fast(out_dst, 0, io.wire_in[pos..io.wire_in.len]);
    zeroize_and_clear_wire_in(io);
    slot.wire_in_pos = 0;
    maybe_release_pure_io_bufs(slot);
    return rem_len, true;
}

// Result of peeking a 4-byte TLS handshake header in `pure_peek_hs_msg_frame`.
// Shared by the PureGoose record engine and the QUIC-TLS CRYPTO stream parser.
enum PureHsMsgRead {
    // Complete handshake message (`4 + mlen` bytes) is buffered and within size limits.
    Ready,
    // Fewer than 4 header bytes or fewer than `4 + mlen` bytes are buffered; wait for more input.
    NeedMore,
    // Declared message length exceeds `max_body_cap`, `MAX_HANDSHAKE_MSG_LEN`, or `hs_plain_cap`.
    Oversized,
}

fn pure_peek_hs_msg_frame(
    slice:        const u8[:],
    max_body_cap: i64,
    hs_plain_cap: i64,
) -> u8, i64, PureHsMsgRead {
    guard slice.len >= 4 else { return 0, 0, PureHsMsgRead.NeedMore; }
    let mt = slice[0];
    let mlen = goose_core::read_be_u24(slice, 1) as i64;
    let total = 4 + mlen;
    guard mlen <= max_body_cap &&
        mlen <= rfc::MAX_HANDSHAKE_MSG_LEN &&
        total <= hs_plain_cap else {
        return 0, 0, PureHsMsgRead.Oversized;
    }
    guard slice.len >= total else { return 0, 0, PureHsMsgRead.NeedMore; }
    return mt, total, PureHsMsgRead.Ready;
}

fn pure_pop_plaintext_hs_msg_buf<P, O>(
    slot:     PureTlsSlot&,
    hs_plain: P&,
    out_msg:  O&,
) -> tls::TlsBackendStatus {
    out_msg.clear();
    let max_body = goose_core::sub_sat_i64(out_msg.cap, 4);
    loop {
        let _, total, read_st = pure_peek_hs_msg_frame(hs_plain[..], max_body, hs_plain.cap);
        let bad_synth = hs_plain.len >= 4 && hs_plain[0] == rfc::TLS_HS_MESSAGE_HASH;
        if read_st == PureHsMsgRead.Oversized || bad_synth {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        if read_st == PureHsMsgRead.Ready {
            guard total >= 0 && total <= hs_plain.len && out_msg.try_set(hs_plain[..total]) else {
                return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
            }
            hs_plain.compact_wire_buffer(total);
            return tls::TlsBackendStatus.Ok;
        }
        let io_i = slot.io_buf_idx as i64;
        guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.WantRead; }
        let io .= g_pure_tls_io_pool[io_i];
        guard io.wire_in.len >= 5 else { return tls::TlsBackendStatus.WantRead; }
        let ct, ver, plen_u16, hdr_alert, ok_hdr = tls::parse_record_header(io.wire_in[..5]);
        guard ok_hdr else { return pure_fail_with_alert(slot, hdr_alert, tls::TlsBackendStatus.HandshakeError); }
        let plen = plen_u16 as i64;
        let rec_total = 5 + plen;
        guard plen <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
            return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
        }
        guard io.wire_in.len >= rec_total else { return tls::TlsBackendStatus.WantRead; }
        let body = io.wire_in[5..rec_total];
        if ct == rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC {
            guard pure_accept_ccs_record(slot, hs_plain.len, ver, body) else {
                return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
            }
            compact_and_zeroize_wire_in(io, rec_total);
            continue;
        }
        if ct == rfc::TLS_CONTENT_ALERT {
            let alert_level, alert_code, _, ok_a = tls::parse_alert_message(body);
            io.wire_in.compact_wire_buffer(rec_total);
            if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled {
                continue;
            }
            let fail_code = if ok_a { alert_code } else { tls::Alert.DecodeError };
            return pure_fail_peer_alert(slot, fail_code);
        }
        if ct == rfc::TLS_CONTENT_APPLICATION_DATA &&
            slot.is_server &&
            slot.hrr_sent &&
            hs_plain.len == 0 &&
            slot.early_data_skip_budget > 0 &&
            plen <= slot.early_data_skip_budget {
            slot.early_data_skip_budget -= plen;
            compact_and_zeroize_wire_in(io, rec_total);
            continue;
        }
        guard ct == rfc::TLS_CONTENT_HANDSHAKE else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        guard hs_plain.try_append(body) else {
            return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
        }
        compact_and_zeroize_wire_in(io, rec_total);
    }
    return tls::TlsBackendStatus.WantRead;
}

// Extracts one complete handshake message from `hs_plain[hs_plain_pos..]` into `out_body`.
// Rejects headers larger than `min(out_body.cap, max_body_len)` or `hs_plain.cap` immediately.
//
// Example:
//   hs_plain = [0x08, 0x00, 0x00, 0x02, 0x00, 0x00], hs_plain_pos = 0
//   returns: PureHsMsgRead.Ready, out_type = 8, out_body = [0x00, 0x00], hs_plain_pos = 0
fn pure_try_consume_hs_plain_msg<P, B>(
    hs_plain:     P&,
    hs_plain_pos: i64&,
    out_type:     u8&,
    out_body:     B&,
    max_body_len: i64 = 65536,
) -> PureHsMsgRead {
    let pos = hs_plain_pos;
    guard pos >= 0 && pos <= hs_plain.len else { return PureHsMsgRead.Oversized; }
    let slice = hs_plain[pos..];
    let cap_limit = min(out_body.cap, max_body_len);
    let mt, total, read_st = pure_peek_hs_msg_frame(slice, cap_limit, hs_plain.cap);
    guard read_st == PureHsMsgRead.Ready else { return read_st; }
    guard total >= 4 && total <= slice.len && out_body.try_set(slice[4..total]) else { return PureHsMsgRead.Oversized; }
    out_type = mt;
    hs_plain_pos += total;
    if hs_plain_pos >= hs_plain.len {
        hs_plain.clear();
        hs_plain_pos = 0;
    }
    return PureHsMsgRead.Ready;
}

// Defense(reassembly-overhead): Checks decrypted dec_len against hs_plain capacity after AEAD
// open; checking pre-decrypt ciphertext length rejects valid near-cap multi-record flights (RFC
// 8446 Section 5.1).
fn pure_decrypt_one_hs_record_buf<P>(slot: PureTlsSlot&, hs_plain: P&) -> tls::TlsBackendStatus {
    let io_i = slot.io_buf_idx as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.WantRead; }
    let io .= g_pure_tls_io_pool[io_i];
    guard io.wire_in.len >= 5 else { return tls::TlsBackendStatus.WantRead; }
    let ct, ver, plen_u16, hdr_alert, ok_hdr = tls::parse_record_header(io.wire_in[..5]);
    guard ok_hdr else { return pure_fail_with_alert(slot, hdr_alert, tls::TlsBackendStatus.HandshakeError); }
    let plen = plen_u16 as i64;
    let rec_total = 5 + plen;
    guard plen <= rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN else {
        return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
    }
    guard io.wire_in.len >= rec_total else { return tls::TlsBackendStatus.WantRead; }

    if ct == rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC {
        let ccs_ok = slot.ccs_seen < 1 &&
            slot.hs_plain_pos == hs_plain.len &&
            ver == rfc::TLS_LEGACY_VERSION_1_2 &&
            tls::validate_change_cipher_spec_record(io.wire_in[5..rec_total]) == tls::Alert.CloseNotify;
        guard ccs_ok else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        slot.ccs_seen = goose_core::add_sat_u32(slot.ccs_seen, 1);
        compact_and_zeroize_wire_in(io, rec_total);
        return tls::TlsBackendStatus.Ok;
    }
    guard ct == rfc::TLS_CONTENT_APPLICATION_DATA else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }

    if slot.hs_plain_pos > 0 {
        hs_plain.compact_wire_buffer(slot.hs_plain_pos);
        slot.hs_plain_pos = 0;
    }
    guard io.wire_in.len >= 5 && rec_total >= 5 && rec_total <= io.wire_in.len else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
    }
    var dummy_aes = core::AesGcmKey { .. };
    var rec_hdr: u8[5] = [0; 5];
    core::ct_copy_bytes(rec_hdr[..], io.wire_in[..5]);
    let klen = slot.key_len as i64;
    guard klen >= 0 && klen <= 32 else {
        return pure_fail_with_alert(slot, tls::Alert.InternalError, tls::TlsBackendStatus.HandshakeError);
    }
    let dec_len, inner_t, dec_alert, ok_dec = record_decrypt_prepared_inplace(
        slot.cipher_suite,
        slot.hs_rx_key[..klen],
        dummy_aes,
        slot.hs_rx_iv,
        slot.hs_rx_seq,
        rec_hdr[..],
        io.wire_in[5..rec_total],
    );
    if !ok_dec {
        if slot.is_server && slot.early_data_skip_budget > 0 && plen <= slot.early_data_skip_budget {
            slot.early_data_skip_budget -= plen;
            io.wire_in.compact_wire_buffer(rec_total);
            return tls::TlsBackendStatus.Ok;
        }
        return pure_fail_with_alert(slot, dec_alert, tls::TlsBackendStatus.HandshakeError);
    }
    if inner_t == rfc::TLS_CONTENT_ALERT {
        let _ = tls::increment_record_seq_num(slot.hs_rx_seq);
        let dec_end_a = 5 + dec_len;
        guard dec_len > 0 && io.wire_in.len >= 5 && dec_len <= io.wire_in.len - 5 &&
            dec_end_a >= 5 && dec_end_a <= io.wire_in.len else {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        let alert_level, alert_code, _, ok_a = tls::parse_alert_message(io.wire_in[5..dec_end_a]);
        io.wire_in.compact_wire_buffer(rec_total);
        if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled {
            return tls::TlsBackendStatus.Ok;
        }
        let fail_code = if ok_a { alert_code } else { tls::Alert.DecodeError };
        return pure_fail_peer_alert(slot, fail_code);
    }
    guard inner_t == rfc::TLS_CONTENT_HANDSHAKE && dec_len > 0 && dec_len <= io.wire_in.len - 5 else {
        return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
    }
    if slot.is_server && slot.early_data_skip_budget > 0 {
        slot.early_data_skip_budget = 0;
    }
    let _ = tls::increment_record_seq_num(slot.hs_rx_seq);
    let dec_end = 5 + dec_len;
    guard hs_plain.try_append(io.wire_in[5..dec_end]) else {
        return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
    }
    compact_and_zeroize_wire_in(io, rec_total);
    return tls::TlsBackendStatus.Ok;
}

fn pure_promote_hs_plain_to_ext_mt(hs: PureTlsHsScratch&) -> i64 {
    let ext_i = ensure_pure_hs_ext_mt(hs);
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return -1; }
    if hs.hs_plain_small.len > 0 {
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        guard ext.hs_plain.try_append(hs.hs_plain_small[..]) else { return -1; }
        core::secure_zeroize_slice(hs.hs_plain_small[..]);
        hs.hs_plain_small.clear();
    }
    return ext_i;
}

fn pure_append_server_ch_record_body(
    slot: PureTlsSlot&,
    hs:   PureTlsHsScratch&,
    body: const u8[:],
) -> tls::TlsBackendStatus {
    var ext_i = hs.ext_idx as i64;
    if ext_i < 0 && goose_core::add_sat_i64(hs.hs_plain_small.len, body.len) > hs.hs_plain_small.cap {
        ext_i = pure_promote_hs_plain_to_ext_mt(hs);
        guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else {
            return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
        }
    }
    let ok_app = if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        g_pure_tls_hs_ext_pool[ext_i].hs_plain.try_append(body)
    } else {
        hs.hs_plain_small.try_append(body)
    };
    guard ok_app else {
        return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_try_finish_server_ch_from_plain(
    slot: PureTlsSlot&,
    hs:   PureTlsHsScratch&,
) -> tls::TlsBackendStatus, bool {
    let ext_i = hs.ext_idx as i64;
    let max_body = goose_core::sub_sat_i64(PURE_MAX_CLIENT_HELLO_B, 4);
    var total:     i64           = 0;
    var read_st:   PureHsMsgRead = PureHsMsgRead.NeedMore;
    var bad_synth: bool          = false;
    var cur_len:   i64           = 0;
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        let s = ext.hs_plain[..];
        cur_len = s.len;
        let _, t, rst = pure_peek_hs_msg_frame(s, max_body, PURE_MAX_CLIENT_HELLO_B);
        total = t;
        read_st = rst;
        bad_synth = s.len >= 4 && s[0] == rfc::TLS_HS_MESSAGE_HASH;
    } else {
        let s = hs.hs_plain_small[..];
        cur_len = s.len;
        let _, t, rst = pure_peek_hs_msg_frame(s, max_body, PURE_MAX_CLIENT_HELLO_B);
        total = t;
        read_st = rst;
        bad_synth = s.len >= 4 && s[0] == rfc::TLS_HS_MESSAGE_HASH;
    }
    if read_st == PureHsMsgRead.Oversized || bad_synth {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError), true;
    }
    if read_st == PureHsMsgRead.NeedMore {
        return tls::TlsBackendStatus.Ok, false;
    }
    // RFC 8446 Section 5.1: Record Layer - No plaintext bytes may cross the ClientHello key-change epoch.
    guard total >= 4 && total == cur_len else {
        return tls::TlsBackendStatus.HandshakeError, true;
    }
    var ok_set = false;
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        let ext .= g_pure_tls_hs_ext_pool[ext_i];
        guard total <= ext.hs_plain.len else { return tls::TlsBackendStatus.HandshakeError, true; }
        ok_set = pure_set_pending_ch_mt(hs, ext.hs_plain[..total]);
    } else {
        guard total <= hs.hs_plain_small.len else { return tls::TlsBackendStatus.HandshakeError, true; }
        ok_set = pure_set_pending_ch_mt(hs, hs.hs_plain_small[..total]);
    }
    guard ok_set else {
        return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError), true;
    }
    if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
        g_pure_tls_hs_ext_pool[ext_i].hs_plain.clear();
    } else {
        hs.hs_plain_small.clear();
    }
    return tls::TlsBackendStatus.Ok, true;
}

// Reassembles a server ClientHello up to 16 KiB, spilling >4 KiB messages lazily into `PureTlsHsExt`.
fn pure_pop_server_ch_msg(slot: PureTlsSlot&, hs: PureTlsHsScratch&) -> tls::TlsBackendStatus {
    pure_clear_pending_ch(hs);
    loop {
        let done_st, finished = pure_try_finish_server_ch_from_plain(slot, hs);
        if finished { return done_st; }
        let io_i = slot.io_buf_idx as i64;
        guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.WantRead; }
        let io .= g_pure_tls_io_pool[io_i];
        guard io.wire_in.len >= 5 else { return tls::TlsBackendStatus.WantRead; }
        let ct, ver, plen_u16, hdr_alert, ok_hdr = tls::parse_record_header(io.wire_in[..5]);
        guard ok_hdr else { return pure_fail_with_alert(slot, hdr_alert, tls::TlsBackendStatus.HandshakeError); }
        let plen = plen_u16 as i64;
        let rec_total = 5 + plen;
        guard plen <= rfc::TLS_MAX_RECORD_PLAINTEXT_LEN else {
            return pure_fail_with_alert(slot, tls::Alert.RecordOverflow, tls::TlsBackendStatus.HandshakeError);
        }
        guard io.wire_in.len >= rec_total else { return tls::TlsBackendStatus.WantRead; }
        let body = io.wire_in[5..rec_total];
        let ext_i = hs.ext_idx as i64;
        let plain_len = if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            g_pure_tls_hs_ext_pool[ext_i].hs_plain.len
        } else {
            hs.hs_plain_small.len
        };
        if ct == rfc::TLS_CONTENT_CHANGE_CIPHER_SPEC {
            guard pure_accept_ccs_record(slot, plain_len, ver, body) else {
                return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
            }
            compact_and_zeroize_wire_in(io, rec_total);
            continue;
        }
        if ct == rfc::TLS_CONTENT_ALERT {
            let alert_level, alert_code, _, ok_a = tls::parse_alert_message(body);
            io.wire_in.compact_wire_buffer(rec_total);
            if ok_a && alert_level == 1 && alert_code == tls::Alert.UserCanceled { continue; }
            return pure_fail_peer_alert(slot, if ok_a { alert_code } else { tls::Alert.DecodeError });
        }
        if ct == rfc::TLS_CONTENT_APPLICATION_DATA && slot.hrr_sent && plain_len == 0 &&
            slot.early_data_skip_budget > 0 && plen <= slot.early_data_skip_budget {
            slot.early_data_skip_budget -= plen;
            compact_and_zeroize_wire_in(io, rec_total);
            continue;
        }
        guard ct == rfc::TLS_CONTENT_HANDSHAKE else {
            return pure_fail_with_alert(slot, tls::Alert.UnexpectedMessage, tls::TlsBackendStatus.HandshakeError);
        }
        let app_st = pure_append_server_ch_record_body(slot, hs, body);
        guard app_st == tls::TlsBackendStatus.Ok else { return app_st; }
        compact_and_zeroize_wire_in(io, rec_total);
    }
    return tls::TlsBackendStatus.WantRead;
}

fn pure_next_encrypted_hs_msg_span<P>(
    slot:           PureTlsSlot&,
    hs_plain:       P&,
    out_type:       u8&,
    out_body_start: i64&,
    out_body_end:   i64&,
    max_body_len:   i64 = 65536,
) -> tls::TlsBackendStatus {
    loop {
        let pos = slot.hs_plain_pos;
        guard pos >= 0 && pos <= hs_plain.len else {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        let slice = hs_plain[pos..];
        let mt, total, read_st = pure_peek_hs_msg_frame(slice, max_body_len, hs_plain.cap);
        if read_st == PureHsMsgRead.Ready {
            guard total >= 4 && total <= slice.len else {
                return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
            }
            out_type = mt;
            out_body_start = pos + 4;
            out_body_end = pos + total;
            return tls::TlsBackendStatus.Ok;
        }
        if read_st == PureHsMsgRead.Oversized {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        let st = pure_decrypt_one_hs_record_buf(slot, hs_plain);
        guard st == tls::TlsBackendStatus.Ok else { return st; }
    }
    return tls::TlsBackendStatus.WantRead;
}

inline fn pure_commit_hs_plain_msg<P>(hs_plain: P&, hs_plain_pos: i64&, msg_end: i64) {
    hs_plain_pos = msg_end;
    if hs_plain_pos >= hs_plain.len {
        hs_plain.clear();
        hs_plain_pos = 0;
    }
}

fn pure_next_encrypted_hs_msg_buf<P, B>(
    slot:         PureTlsSlot&,
    hs_plain:     P&,
    out_type:     u8&,
    out_body:     B&,
    max_body_len: i64 = 65536,
) -> tls::TlsBackendStatus {
    loop {
        let read_st = pure_try_consume_hs_plain_msg(
            hs_plain, slot.hs_plain_pos, out_type, out_body, max_body_len,
        );
        if read_st == PureHsMsgRead.Ready { return tls::TlsBackendStatus.Ok; }
        if read_st == PureHsMsgRead.Oversized {
            return pure_fail_with_alert(slot, tls::Alert.DecodeError, tls::TlsBackendStatus.HandshakeError);
        }
        let st = pure_decrypt_one_hs_record_buf(slot, hs_plain);
        guard st == tls::TlsBackendStatus.Ok else { return st; }
    }
    return tls::TlsBackendStatus.WantRead;
}

fn pure_derive_hs_traffic_keys(
    slot:         PureTlsSlot&,
    ecdhe_secret: const u8[:],
    early_ikm:    const u8[:] = "",
) -> bool {
    var committed = false;
    defer if !committed { ks_zeroize(slot.ks); };
    ks_zeroize(slot.ks);
    let suite = slot.cipher_suite;
    if suite == rfc::TLS_CIPHER_AES_128_GCM_SHA256 || suite == rfc::TLS_CIPHER_CHACHA20_POLY1305_SHA256 {
        slot.ks.cipher_suite = suite;
        slot.ks.hash_id = HASH_SHA256;
        slot.ks.hash_len = rfc::tls13_cipher_suite_hash_len(suite);
    } else if suite == rfc::TLS_CIPHER_AES_256_GCM_SHA384 {
        slot.ks.cipher_suite = suite;
        slot.ks.hash_id = HASH_SHA384;
        slot.ks.hash_len = rfc::tls13_cipher_suite_hash_len(suite);
    } else {
        return false;
    }
    guard ks_init_early_secret(slot.ks, early_ikm) &&
        ks_advance_to_handshake(slot.ks, ecdhe_secret) else {
        return false;
    }
    var ch_sh_hash: u8[..48] = [];
    transcript_current_hash(slot.transcript, slot.ks.hash_id, ch_sh_hash);
    guard ks_derive_handshake_traffic(slot.ks, ch_sh_hash[..]) else {
        return false;
    }
    let klen_u16 = rfc::tls13_cipher_suite_key_len(suite);
    let klen = klen_u16 as i64;
    let hlen = slot.ks.hash_len as i64;
    guard klen >= 0 && klen <= 32 && hlen >= 0 && hlen <= 48 else { return false; }
    let tx_sec = if slot.is_server { slot.ks.server_hs_traffic[..hlen] } else { slot.ks.client_hs_traffic[..hlen] };
    let rx_sec = if slot.is_server { slot.ks.client_hs_traffic[..hlen] } else { slot.ks.server_hs_traffic[..hlen] };
    let ok_tx = ks_derive_key_iv(slot.ks.hash_id, tx_sec, klen_u16, slot.hs_tx_key[..klen], slot.hs_tx_iv);
    let ok_rx = ks_derive_key_iv(slot.ks.hash_id, rx_sec, klen_u16, slot.hs_rx_key[..klen], slot.hs_rx_iv);
    guard ok_tx && ok_rx else {
        return false;
    }
    slot.key_len = klen_u16;
    slot.hs_tx_seq = 0;
    slot.hs_rx_seq = 0;
    slot.hs_keys_active = true;
    let hs_i = slot.hs_scratch_idx as i64;
    if hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len {
        let hs .= g_pure_tls_hs_pool[hs_i].value;
        if hs.keylog_file.len > 0 {
            emit_tls13_hs_keylog(hs.keylog_file[..], slot.client_random, slot.ks);
        }
    }
    committed = true;
    return true;
}

fn pure_copy_early_rx_to_aux_locked(cs: tls::CipherSlot&, hs: const PureTlsHsScratch&) {
    let ext_i = hs.ext_idx as i64;
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    guard ext.early_rx_buf.len > 0 else { return; }
    let aux_i = ensure_cipher_slot_aux_locked(cs);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return; }
    let _ = g_tls_cipher_aux_pool[aux_i].rx_plain_buf.try_set(ext.early_rx_buf[..]);
}

fn pure_transfer_client_pha_to_aux_locked(
    cs:   tls::CipherSlot&,
    slot: const PureTlsSlot&,
    hs:   const PureTlsHsScratch&,
) {
    guard slot.pha_offered else { return; }
    let ext_i = hs.ext_idx as i64;
    guard ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len else { return; }
    let ext .= g_pure_tls_hs_ext_pool[ext_i];
    let aux_i = ensure_cipher_slot_aux_locked(cs);
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    aux.pha_offered = true;
    aux.pha_transcript = slot.transcript;
    let _ = aux.pha_cert_der.try_set(ext.client_cfg.client_cert_der[..]);
    aux.pha_chain_der = copy(ext.client_cfg.client_chain_der);
    aux.pha_priv_seed = ext.client_cfg.client_priv_seed;
    aux.pha_key_kind = ext.client_cfg.client_key_kind;
    aux.pha_rsa_key_slot = ext.client_cfg.client_rsa_key_slot;
    aux.pha_rsa_key_gen = ext.client_cfg.client_rsa_key_gen;
    aux.owns_pha_rsa_key_slot = ext.owns_client_rsa_key_slot;
    ext.owns_client_rsa_key_slot = false;
    ext.client_cfg.client_rsa_key_slot = -1;
    ext.client_cfg.client_rsa_key_gen = 0;
}

fn set_pure_server_slot_meta_locked(slot: const PureTlsSlot&, hs: const PureTlsHsScratch&, c_slot_i: i64) {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard c_slot_i >= 0 && c_slot_i < tls::g_tls_cipher_slots.len else { return; }
    let cns .= tls::g_tls_cipher_slots[c_slot_i];
    guard cns.molt.phase == core::MoltPhase.Live else { return; }
    let cs .= cns.value;
    let _ = cs.server_name.try_set(slot.server_name[..]);
    let _ = cs.negotiated_alpn.try_set(slot.selected_alpn[..]);
    cs.resumed = slot.psk_resumed;
    cs.client_authenticated = slot.peer_cert_verified;
    cs.ca_policy_hash = slot.ca_policy_hash;
    pure_copy_early_rx_to_aux_locked(cs, hs);
}

fn set_pure_client_slot_meta_locked(
    hs:       const PureTlsHsScratch&,
    slot:     const PureTlsSlot&,
    c_slot_i: i64,
) {
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard c_slot_i >= 0 && c_slot_i < tls::g_tls_cipher_slots.len else { return; }
    let cns .= tls::g_tls_cipher_slots[c_slot_i];
    guard cns.molt.phase == core::MoltPhase.Live else { return; }
    let cs .= cns.value;
    let ext_i = hs.ext_idx as i64;
    cs.enable_session_tickets = ext_i >= 0 &&
        ext_i < g_pure_tls_hs_ext_pool.len &&
        g_pure_tls_hs_ext_pool[ext_i].client_cfg.enable_session_tickets;
    cs.port = slot.port;
    cs.tenant_hash = slot.tenant_hash;
    cs.alpn_hash = slot.alpn_hash;
    cs.policy_hash = slot.policy_hash;
    pure_transfer_client_pha_to_aux_locked(cs, slot, hs);
}

fn pure_install_app_keys(slot: PureTlsSlot&, hs: const PureTlsHsScratch&) -> bool {
    let pre_alloc = slot.cipher_slot != 0xFFFF;
    let cs_idx = if pre_alloc { slot.cipher_slot } else { tls::alloc_cipher_slot() };
    guard cs_idx != 0xFFFF else { return false; }
    let klen_u16 = slot.key_len;
    let klen = klen_u16 as i64;
    let hlen = slot.ks.hash_len as i64;
    guard klen >= 0 && klen <= 32 && hlen >= 0 && hlen <= 48 else {
        if !pre_alloc { tls::free_cipher_slot(cs_idx); }
        return false;
    }
    var c_ap_key: u8[32] = [0; 32];
    var s_ap_key: u8[32] = [0; 32];
    defer core::secure_zeroize_32(c_ap_key);
    defer core::secure_zeroize_32(s_ap_key);
    var c_ap_iv: u8[12] = [0; 12];
    var s_ap_iv: u8[12] = [0; 12];
    let ok_c = ks_derive_key_iv(
        slot.ks.hash_id, slot.ks.client_ap_traffic[..hlen], klen_u16, c_ap_key[..klen], c_ap_iv,
    );
    let ok_s = ks_derive_key_iv(
        slot.ks.hash_id, slot.ks.server_ap_traffic[..hlen], klen_u16, s_ap_key[..klen], s_ap_iv,
    );
    guard ok_c && ok_s else {
        if !pre_alloc { tls::free_cipher_slot(cs_idx); }
        return false;
    }
    if hs.keylog_file.len > 0 {
        emit_tls13_app_keylog(hs.keylog_file[..], slot.client_random, slot.ks);
    }
    let c_slot_i = cs_idx as i64;
    if slot.is_server {
        tls_setup_server_cipher_slot(
            cs_idx, slot.cipher_suite, klen_u16, slot.ks,
            s_ap_key[..klen], s_ap_iv, c_ap_key[..klen], c_ap_iv,
        );
        set_pure_server_slot_meta_locked(slot, hs, c_slot_i);
    } else {
        tls_setup_client_cipher_slot(
            cs_idx, slot.cipher_suite, klen_u16, slot.ks,
            c_ap_key[..klen], c_ap_iv, s_ap_key[..klen], s_ap_iv,
            slot.server_name[..], slot.selected_alpn[..], slot.psk_resumed,
        );
        set_pure_client_slot_meta_locked(hs, slot, c_slot_i);
    }
    slot.cipher_slot = cs_idx;
    if slot.is_server {
        pure_server_emit_nst_if_enabled(slot);
    } else {
        let pc_i = slot.peer_cert_idx as i64;
        if pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len {
            let pc .= g_pure_peer_cert_pool[pc_i];
            if pc.der.len > 0 {
                let _ = tls::populate_slot_san_hosts_from_der(cs_idx, pc.der[..]);
            }
        }
    }
    wipe_pure_hs_secrets(slot);
    release_pure_hs_scratch_mt(slot);
    slot.stage = PureHsStage.Established;
    maybe_release_pure_io_bufs_mt(slot);
    return true;
}

fn seal_pure_server_nst_into_wire_locked(slot: PureTlsSlot&, nst_msg: const u8[:]) {
    // Defense(lock-order): ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT -> CIPHER.
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return; }
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let cs_i = slot.cipher_slot as i64;
    guard cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len else { return; }
    let cns .= tls::g_tls_cipher_slots[cs_i];
    let cs .= cns.value;
    guard cns.molt.phase == core::MoltPhase.Live &&
        !tls::aead_exceeds_hard_limit(cs.cipher_suite, cs.tx_seq) else { return; }
    let io .= g_pure_tls_io_pool[io_i];
    let rec_len = nst_msg.len + 22;
    let start = io.wire_out.len;
    guard rec_len <= io.wire_out.cap - start else { return; }
    let cap_end = start + rec_len;
    io.wire_out.resize(cap_end, 0);
    let klen = cs.key_len as i64;
    guard klen >= 0 && klen <= 32 && start >= 0 && cap_end <= io.wire_out.len else {
        io.wire_out.resize(start);
        return;
    }
    let sealed_len, _, ok_s = record_seal_prepared_into(
        cs.cipher_suite, cs.tx_key[..klen], cs.tx_aes_key, cs.tx_iv, cs.tx_seq,
        rfc::TLS_CONTENT_HANDSHAKE, nst_msg, io.wire_out[start..cap_end],
    );
    guard ok_s && sealed_len > 0 && sealed_len <= rec_len else {
        io.wire_out.resize(start);
        return;
    }
    io.wire_out.resize(start + sealed_len);
    let _ = tls::increment_record_seq_num(cs.tx_seq);
}

// Emits an RFC 8446 Section 4.6.1 stateless NewSessionTicket post-handshake message for server resumption.
fn pure_server_emit_nst_if_enabled(slot: PureTlsSlot&) {
    guard slot.is_server &&
        slot.psk_policy != ServerPskPolicy.DisableResumption &&
        slot.cipher_slot != 0xFFFF else {
        return;
    }
    let hlen = slot.ks.hash_len as i64;
    guard hlen >= 0 && hlen <= 48 && (hlen == 32 || hlen == 48) else { return; }
    var rnd12: u8[12] = [0; 12];
    guard core::csprng_fill(rnd12[..]) else { return; }
    let nonce = rnd12[..8];
    let age_add = goose_core::read_be_u32(rnd12[..], 8);

    var psk: u8[48] = [0; 48];
    defer core::secure_zeroize_48(psk);
    guard ks_derive_resumption_psk(slot.ks, nonce[..], psk[..hlen]) else { return; }

    var ticket:   u8[..128] = [];
    var lifetime: u32       = 0;
    let alpn_hash = compute_alpn_scope_hash(slot.selected_alpn[..]);
    guard seal_pure_server_stateless_ticket(
        psk[..hlen], slot.cipher_suite, slot.server_name[..],
        slot.peer_cert_verified, slot.ca_policy_hash, age_add, ticket, lifetime, slot.max_early_data_size,
        alpn_hash,
    ) else { return; }

    var nst_body: u8[..168] = [];
    nst_body.append_u32_be(lifetime);
    nst_body.append_u32_be(age_add);
    nst_body.push(8);
    guard nst_body.try_append(nonce[..]) else { return; }
    nst_body.append_u16_be(ticket.len as u16);
    guard nst_body.try_append(ticket[..]) else { return; }
    if slot.max_early_data_size > 0 {
        nst_body.append_u16_be(8);
        nst_body.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        nst_body.append_u16_be(4);
        nst_body.append_u32_be(slot.max_early_data_size);
    } else {
        nst_body.append_u16_be(0);
    }

    var nst_msg: u8[..180] = [];
    guard frame_handshake_msg_4k(rfc::TLS_HS_NEW_SESSION_TICKET, nst_body[..], nst_msg) else { return; }
    seal_pure_server_nst_into_wire_locked(slot, nst_msg[..]);
}

// ---- Delegated PureGoose endpoint helpers for `tls/backend.goose` ---------

fn pure_endpoint_feed_wire(ep: tls::TlsEndpoint&, ciphertext: const u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_open_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard !slot.in_step else { return 0, tls::TlsBackendStatus.WantWrite; }
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    if slot.app_in_start >= slot.app_in_end && slot.wire_in_pos > 0 {
        if slot.wire_in_pos >= io.wire_in.len {
            zeroize_and_clear_wire_in(io);
            slot.wire_in_pos = 0;
        } else if goose_core::sub_sat_i64(io.wire_in.cap, io.wire_in.len) < ciphertext.len {
            compact_and_zeroize_wire_in(io, slot.wire_in_pos);
            slot.wire_in_pos = 0;
        }
    }
    let avail = goose_core::sub_sat_i64(io.wire_in.cap, io.wire_in.len);
    guard avail > 0 else { return 0, tls::TlsBackendStatus.WantWrite; }
    let take = min(ciphertext.len, avail);
    guard io.wire_in.try_append(ciphertext[..take]) else { return 0, tls::TlsBackendStatus.Error; }
    return take, tls::TlsBackendStatus.Ok;
}

fn pure_endpoint_drain_wire(ep: tls::TlsEndpoint&, dst: u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard !slot.in_step else { return 0, tls::TlsBackendStatus.WantRead; }
    let io_i = slot.io_buf_idx as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, tls::TlsBackendStatus.Ok; }
    let io .= g_pure_tls_io_pool[io_i];
    let pos = slot.wire_out_pos;
    guard pos >= 0 && pos < io.wire_out.len else { return 0, tls::TlsBackendStatus.Ok; }
    let tail = io.wire_out[pos..];
    let take = min(tail.len, dst.len);
    guard take >= 0 && take <= tail.len && take <= dst.len else { return 0, tls::TlsBackendStatus.Ok; }
    core::ct_copy_bytes(dst[..take], tail[..take]);
    slot.wire_out_pos = pos + take;
    if slot.wire_out_pos >= io.wire_out.len {
        io.wire_out.clear();
        slot.wire_out_pos = 0;
        maybe_release_pure_io_bufs(slot);
    }
    return take, tls::TlsBackendStatus.Ok;
}

fn pure_endpoint_write_app(ep: tls::TlsEndpoint&, plaintext: const u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.stage == PureHsStage.Established && !slot.peer_closed else {
        let st = if slot.stage == PureHsStage.Failed {
            tls::TlsBackendStatus.Error
        } else {
            tls::TlsBackendStatus.Closed
        };
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, st;
    }
    guard !slot.in_step else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.WantWrite;
    }
    let io_i = ensure_pure_io_bufs(slot);
    let cs_i = slot.cipher_slot as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len && cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.Error;
    }
    slot.in_step = true;
    native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    defer {
        native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
        if idx >= 0 && idx < g_pure_tls_slots.len {
            g_pure_tls_slots[idx].value.in_step = false;
        }
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    };
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    if slot.wire_out_pos > 0 && slot.wire_out_pos >= io.wire_out.len {
        io.wire_out.clear();
        slot.wire_out_pos = 0;
    } else if slot.wire_out_pos > 0 && goose_core::sub_sat_i64(io.wire_out.cap, io.wire_out.len) < 16406 {
        io.wire_out.compact_wire_buffer(slot.wire_out_pos);
        slot.wire_out_pos = 0;
    }
    let avail = goose_core::sub_sat_i64(io.wire_out.cap, io.wire_out.len);
    // Defense(pure-tls-scaling): Seal app-data outside global TLS_LOCK_* once `in_step` pins this slot.
    guard cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len else { return 0, tls::TlsBackendStatus.Error; }
    let cns .= tls::g_tls_cipher_slots[cs_i];
    let need_ku = cns.molt.phase == core::MoltPhase.Live &&
        slot_needs_sans_io_key_update(cns.value);
    let ku_reserve: i64 = if need_ku { 27 } else { 0 };
    let overhead = 22 + ku_reserve;
    guard avail > overhead else { return 0, tls::TlsBackendStatus.WantWrite; }
    let max_plain = min(avail - overhead, rfc::TLS_MAX_RECORD_PLAINTEXT_LEN);
    let take = min(plaintext.len, max_plain);
    guard take >= 0 && take <= plaintext.len else { return 0, tls::TlsBackendStatus.Error; }
    guard tls::cipher_slot_seal_app_data_locked(slot.cipher_slot, plaintext[..take], io.wire_out) else {
        return 0, tls::TlsBackendStatus.Error;
    }
    return take, tls::TlsBackendStatus.Ok;
}

fn compact_pure_wire_out(slot: PureTlsSlot&, io: PureTlsIoBufs&) {
    if slot.wire_out_pos > 0 && slot.wire_out_pos >= io.wire_out.len {
        io.wire_out.clear();
        slot.wire_out_pos = 0;
    } else if slot.wire_out_pos > 0 {
        io.wire_out.compact_wire_buffer(slot.wire_out_pos);
        slot.wire_out_pos = 0;
    }
}

fn pure_flush_pha_out_records_into(io: PureTlsIoBufs&, slot: PureTlsSlot&, cs: tls::CipherSlot&) -> bool {
    let aux_i = cs.aux_idx as i64;
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return true; }
    let aux .= g_tls_cipher_aux_pool[aux_i];
    guard aux.pha_out_records.len > 0 else { return true; }
    compact_pure_wire_out(slot, io);
    guard io.wire_out.try_append(aux.pha_out_records[..]) else {
        return false;
    }
    core::secure_zeroize_slice(aux.pha_out_records[..]);
    aux.pha_out_records.clear();
    return true;
}

fn pure_flush_pending_control_out(slot: PureTlsSlot&, cs: tls::CipherSlot&) -> tls::TlsBackendStatus {
    let aux_i = cs.aux_idx as i64;
    let has_pha = aux_i >= 0 &&
        aux_i < g_tls_cipher_aux_pool.len &&
        g_tls_cipher_aux_pool[aux_i].pha_out_records.len > 0;
    let need_ku = slot_needs_sans_io_key_update(cs);
    guard has_pha || need_ku else { return tls::TlsBackendStatus.Ok; }
    // Defense(lock-order): ensure IO buffer before acquiring CIPHER_SLOTS so lock order stays ENDPOINT -> CIPHER.
    let io_i = ensure_pure_io_bufs_mt(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let io .= g_pure_tls_io_pool[io_i];
    compact_pure_wire_out(slot, io);
    if has_pha && !pure_flush_pha_out_records_into(io, slot, cs) {
        return tls::TlsBackendStatus.WantWrite;
    }
    if slot_needs_sans_io_key_update(cs) {
        guard goose_core::sub_sat_i64(io.wire_out.cap, io.wire_out.len) >= 27 else {
            return tls::TlsBackendStatus.WantWrite;
        }
        var ku_buf: u8[64] = [0; 64];
        guard seal_sans_io_key_update_if_needed(cs, ku_buf[..], io.wire_out) else {
            return tls::TlsBackendStatus.Error;
        }
    }
    return tls::TlsBackendStatus.Ok;
}

// Defense(tls-app-fatal-alert): Sets slot.last_alert and seals an RFC 8446 Section 6.2 encrypted
// fatal alert onto io.wire_out before latching fatal closure so peers receive the exact alert code.
fn pure_seal_app_fatal_alert(
    cs:    tls::CipherSlot&,
    slot:  PureTlsSlot&,
    io:    PureTlsIoBufs&,
    alert: tls::Alert,
) {
    if alert != tls::Alert.CloseNotify {
        slot.last_alert = alert;
    }
    let can_seal = alert != tls::Alert.CloseNotify &&
        !cs.fatal_closed &&
        !tls::aead_exceeds_hard_limit(cs.cipher_suite, cs.tx_seq);
    if can_seal {
        native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
        defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
        compact_pure_wire_out(slot, io);
        let klen = cs.key_len as i64;
        if klen >= 0 && klen <= 32 {
            let alert_data: u8[2] = [2, tls::alert_to_u8(alert)];
            var rec_buf: u8[64] = [0; 64];
            let s_len, _, ok_s = record_seal_prepared_into(
                cs.cipher_suite, cs.tx_key[..klen], cs.tx_aes_key, cs.tx_iv, cs.tx_seq,
                rfc::TLS_CONTENT_ALERT, alert_data[..], rec_buf[..],
            );
            if ok_s && s_len > 0 && s_len <= rec_buf.len && io.wire_out.try_append(rec_buf[..s_len]) {
                let _ = tls::increment_record_seq_num(cs.tx_seq);
            }
        }
    }
    mark_pure_slot_fatal(cs, slot);
}

fn classify_pure_post_hs_alert(cs: const tls::CipherSlot&, plain: const u8[:]) -> tls::Alert {
    guard plain.len >= 4 else { return tls::Alert.DecodeError; }
    let msg_type = plain[0];
    let msg_len = goose_core::read_be_u24(plain, 1) as i64;
    let full_len = 4 + msg_len;
    if msg_type == rfc::TLS_HS_NEW_SESSION_TICKET {
        guard !cs.is_server else { return tls::Alert.UnexpectedMessage; }
        guard msg_len >= 0 && full_len >= 4 && full_len <= plain.len else { return tls::Alert.DecodeError; }
        return classify_nst_failure_alert(plain[4..full_len]);
    }
    if msg_type == rfc::TLS_HS_KEY_UPDATE {
        guard full_len <= plain.len && msg_len == 1 && plain.len >= 5 else { return tls::Alert.DecodeError; }
        let req_upd = plain[4];
        if req_upd > 1 { return tls::Alert.IllegalParameter; }
        return tls::Alert.UnexpectedMessage;
    }
    if msg_type == rfc::TLS_HS_CERTIFICATE_REQUEST {
        guard !cs.is_server else { return tls::Alert.UnexpectedMessage; }
        let aux_i = cs.aux_idx as i64;
        let offered = aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len &&
            g_tls_cipher_aux_pool[aux_i].pha_offered;
        return if offered { tls::Alert.DecodeError } else { tls::Alert.UnexpectedMessage };
    }
    return tls::Alert.UnexpectedMessage;
}

fn pure_handle_inplace_control_record(
    cs:         tls::CipherSlot&,
    slot:       PureTlsSlot&,
    io:         PureTlsIoBufs&,
    inner_type: u8,
    plain:      const u8[:],
) -> tls::TlsBackendStatus {
    if inner_type == rfc::TLS_CONTENT_ALERT {
        let alert_level, alert_code, is_fatal, ok_a = tls::parse_alert_message(plain);
        if ok_a && !is_fatal && alert_code == tls::Alert.CloseNotify {
            cs.peer_closed = true;
            slot.peer_closed = true;
            return tls::TlsBackendStatus.Closed;
        }
        if ok_a && !is_fatal && alert_level == 1 && alert_code == tls::Alert.UserCanceled {
            let warn_cnt = goose_core::add_sat_u64(cs.warning_alerts, 1);
            guard warn_cnt <= 4 else {
                pure_seal_app_fatal_alert(cs, slot, io, tls::Alert.UnexpectedMessage);
                return tls::TlsBackendStatus.Error;
            }
            cs.warning_alerts = warn_cnt as u8;
            return tls::TlsBackendStatus.Ok;
        }
        if !ok_a {
            let send_al = if alert_code != tls::Alert.CloseNotify { alert_code } else { tls::Alert.DecodeError };
            pure_seal_app_fatal_alert(cs, slot, io, send_al);
            return tls::TlsBackendStatus.Error;
        }
        if alert_level != 2 {
            pure_seal_app_fatal_alert(cs, slot, io, tls::Alert.DecodeError);
            return tls::TlsBackendStatus.Error;
        }
        if alert_code != tls::Alert.CloseNotify {
            slot.last_alert = alert_code;
        }
        mark_pure_slot_fatal(cs, slot);
        return tls::TlsBackendStatus.Error;
    }
    if inner_type == rfc::TLS_CONTENT_HANDSHAKE {
        let hs_st = apply_unsealed_slot_handshake_control(cs, plain, SlotLockMode.Unlocked);
        if hs_st == tls::SliceUnsealStatus.Closed {
            cs.peer_closed = true;
            slot.peer_closed = true;
            return tls::TlsBackendStatus.Closed;
        }
        if hs_st == tls::SliceUnsealStatus.Error {
            let hs_alert = classify_pure_post_hs_alert(cs, plain);
            pure_seal_app_fatal_alert(cs, slot, io, hs_alert);
            return tls::TlsBackendStatus.Error;
        }
        return pure_flush_pending_control_out(slot, cs);
    }
    pure_seal_app_fatal_alert(cs, slot, io, tls::Alert.UnexpectedMessage);
    return tls::TlsBackendStatus.Error;
}

fn pure_drain_staged_app_in(slot: PureTlsSlot&, io: PureTlsIoBufs&, dst: u8[:]) -> i64 {
    let s = slot.app_in_start;
    let e = slot.app_in_end;
    guard s >= 0 && s < e && e <= io.wire_in.len else { return 0; }
    let avail_s = io.wire_in[s..e];
    let take = min(avail_s.len, dst.len);
    let end_wipe = s + take;
    guard take >= 0 && take <= avail_s.len && take <= dst.len && end_wipe <= e && e <= io.wire_in.len else {
        return 0;
    }
    core::ct_copy_bytes(dst[..take], avail_s[..take]);
    core::secure_zeroize_slice(io.wire_in[s..end_wipe]);
    slot.app_in_start = end_wipe;
    if slot.app_in_start >= slot.app_in_end {
        slot.app_in_start = 0;
        slot.app_in_end = 0;
        if slot.wire_in_pos >= io.wire_in.len {
            zeroize_and_clear_wire_in(io);
            slot.wire_in_pos = 0;
        }
    }
    return take;
}

// Copies decrypted application plaintext from `io.wire_in[pay_start..dec_end]` into
// `dst[written..]`, zeroizes consumed bytes, and stages any unread remainder.
//
// Example:
//   pay_start = 5, dec_end = 21, rec_end = 38, dst.len = 16, written = 0
//   returns: TlsBackendStatus.Ok, written = 16
fn pure_deliver_inplace_app_plaintext(
    slot:      PureTlsSlot&,
    io:        PureTlsIoBufs&,
    pay_start: i64,
    dec_end:   i64,
    rec_end:   i64,
    dst:       u8[:],
    written:   i64&,
) -> tls::TlsBackendStatus {
    let w = written;
    guard w >= 0 && w <= dst.len && pay_start >= 0 && pay_start <= dec_end && dec_end <= io.wire_in.len else {
        return tls::TlsBackendStatus.Error;
    }
    let dst_tail = dst[w..];
    let src_plain = io.wire_in[pay_start..dec_end];
    let take = min(src_plain.len, dst_tail.len);
    let wipe_end = pay_start + take;
    guard take >= 0 &&
        take <= src_plain.len &&
        take <= dst_tail.len &&
        pay_start <= wipe_end &&
        wipe_end <= dec_end &&
        dec_end <= rec_end &&
        rec_end <= io.wire_in.len else {
        return tls::TlsBackendStatus.Error;
    }
    core::ct_copy_bytes(dst_tail[..take], src_plain[..take]);
    core::secure_zeroize_slice(io.wire_in[pay_start..wipe_end]);
    if dec_end < rec_end {
        core::secure_zeroize_slice(io.wire_in[dec_end..rec_end]);
    }
    written = goose_core::add_sat_i64(written, take);
    if take < src_plain.len {
        slot.app_in_start = wipe_end;
        slot.app_in_end = dec_end;
    }
    return tls::TlsBackendStatus.Ok;
}

// Defense(tls-fatal-latch): Latches slot.stage=Failed alongside slot.peer_closed,
// cs.peer_closed, and cs.fatal_closed so write_app and close_notify refuse sealing after
// fatal read errors (RFC 8446 Section 6.2).
inline fn mark_pure_slot_fatal(cs: tls::CipherSlot&, slot: PureTlsSlot&) {
    slot.peer_closed = true;
    slot.stage = PureHsStage.Failed;
    cs.peer_closed = true;
    cs.fatal_closed = true;
}

fn pure_handle_inplace_non_app_or_empty(
    cs:        tls::CipherSlot&,
    slot:      PureTlsSlot&,
    io:        PureTlsIoBufs&,
    inner_t:   u8,
    pay_start: i64,
    dec_len:   i64,
    dec_end:   i64,
    rec_end:   i64,
) -> tls::TlsBackendStatus, bool {
    guard pay_start >= 0 && pay_start <= dec_end && dec_end <= rec_end && rec_end <= io.wire_in.len else {
        mark_pure_slot_fatal(cs, slot);
        return tls::TlsBackendStatus.Error, true;
    }
    if inner_t != rfc::TLS_CONTENT_APPLICATION_DATA {
        let cst = pure_handle_inplace_control_record(cs, slot, io, inner_t, io.wire_in[pay_start..dec_end]);
        if pay_start >= 0 && pay_start <= rec_end && rec_end <= io.wire_in.len {
            core::secure_zeroize_slice(io.wire_in[pay_start..rec_end]);
        }
        if cst == tls::TlsBackendStatus.Error {
            mark_pure_slot_fatal(cs, slot);
        }
        return cst, true;
    }
    if dec_len == 0 {
        core::secure_zeroize_slice(io.wire_in[pay_start..rec_end]);
        let empty_cnt = goose_core::add_sat_u64(cs.empty_app_records, 1);
        guard empty_cnt <= 32 else {
            pure_seal_app_fatal_alert(cs, slot, io, tls::Alert.UnexpectedMessage);
            return tls::TlsBackendStatus.Error, true;
        }
        cs.empty_app_records = empty_cnt as u8;
        return tls::TlsBackendStatus.Ok, true;
    }
    return tls::TlsBackendStatus.Ok, false;
}

inline fn classify_app_record_header_alert(hdr: const u8[:]) -> tls::Alert {
    guard hdr.len >= rfc::TLS_RECORD_HEADER_LEN else { return tls::Alert.DecodeError; }
    let ct, _, rec_len_u16, hdr_alert, ok_hdr = tls::parse_record_header(hdr[..rfc::TLS_RECORD_HEADER_LEN]);
    if !ok_hdr {
        return if hdr_alert != tls::Alert.CloseNotify { hdr_alert } else { tls::Alert.DecodeError };
    }
    if rec_len_u16 > rfc::TLS_MAX_RECORD_CIPHERTEXT_LEN {
        return tls::Alert.RecordOverflow;
    }
    if ct != rfc::TLS_CONTENT_APPLICATION_DATA {
        return tls::Alert.UnexpectedMessage;
    }
    return tls::Alert.DecodeError;
}

fn pure_read_one_app_record_inplace(
    cs:      tls::CipherSlot&,
    slot:    PureTlsSlot&,
    io:      PureTlsIoBufs&,
    dst:     u8[:],
    written: i64&,
) -> tls::TlsBackendStatus {
    let pos = slot.wire_in_pos;
    guard pos >= 0 && pos <= io.wire_in.len else {
        mark_pure_slot_fatal(cs, slot);
        return tls::TlsBackendStatus.Error;
    }
    let rec_total, peek_st = peek_ciphertext_record_len(io.wire_in[pos..io.wire_in.len]);
    if peek_st == tls::SliceUnsealStatus.NeedMore { return tls::TlsBackendStatus.WantRead; }
    guard peek_st == tls::SliceUnsealStatus.Ok &&
        rec_total >= rfc::TLS_RECORD_HEADER_LEN &&
        rec_total <= goose_core::sub_sat_i64(io.wire_in.len, pos) else {
        let hdr_al = classify_app_record_header_alert(io.wire_in[pos..io.wire_in.len]);
        pure_seal_app_fatal_alert(cs, slot, io, hdr_al);
        return tls::TlsBackendStatus.Error;
    }
    guard !tls::aead_exceeds_hard_limit(cs.cipher_suite, cs.rx_seq) else {
        pure_seal_app_fatal_alert(cs, slot, io, tls::Alert.BadRecordMac);
        return tls::TlsBackendStatus.Error;
    }
    let rec_end = goose_core::add_sat_i64(pos, rec_total);
    let pay_start = goose_core::add_sat_i64(pos, rfc::TLS_RECORD_HEADER_LEN);
    guard pos <= pay_start && pay_start <= rec_end && rec_end <= io.wire_in.len else {
        mark_pure_slot_fatal(cs, slot);
        return tls::TlsBackendStatus.Error;
    }
    var hdr: u8[5] = [0; 5];
    core::ct_copy_bytes(hdr[..], io.wire_in[pos..pay_start]);
    let klen = cs.key_len as i64;
    guard klen >= 0 && klen <= 32 else {
        mark_pure_slot_fatal(cs, slot);
        return tls::TlsBackendStatus.Error;
    }
    let dec_len, inner_t, dec_alert, ok_dec = record_decrypt_prepared_inplace(
        cs.cipher_suite, cs.rx_key[..klen], cs.rx_aes_key, cs.rx_iv, cs.rx_seq,
        hdr[..], io.wire_in[pay_start..rec_end],
    );
    let dec_end = goose_core::add_sat_i64(pay_start, dec_len);
    guard ok_dec &&
        dec_len >= 0 &&
        pay_start >= 0 &&
        pay_start <= dec_end &&
        dec_end <= rec_end &&
        rec_end <= io.wire_in.len else {
        let fail_al = if dec_alert != tls::Alert.CloseNotify { dec_alert } else { tls::Alert.BadRecordMac };
        pure_seal_app_fatal_alert(cs, slot, io, fail_al);
        return tls::TlsBackendStatus.Error;
    }
    let _ = tls::increment_record_seq_num(cs.rx_seq);
    slot.wire_in_pos = rec_end;

    let special_st, handled = pure_handle_inplace_non_app_or_empty(
        cs, slot, io, inner_t, pay_start, dec_len, dec_end, rec_end,
    );
    if handled { return special_st; }
    cs.empty_app_records = 0;
    cs.warning_alerts = 0;
    on_key_update_app_data(cs.key_update_tracker);
    return pure_deliver_inplace_app_plaintext(slot, io, pay_start, dec_end, rec_end, dst, written);
}

fn pure_read_app_pinned(
    slot: PureTlsSlot&,
    io_i: i64,
    cs_i: i64,
    dst:  u8[:],
) -> i64, tls::TlsBackendStatus {
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    var written = pure_drain_staged_app_in(slot, io, dst);
    if written >= dst.len {
        maybe_release_pure_io_bufs_mt(slot);
        return written, tls::TlsBackendStatus.Ok;
    }

    // Defense(pure-tls-scaling): Decrypt app-data records outside global TLS_LOCK_* once `in_step` pins this slot.
    guard cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len &&
        tls::g_tls_cipher_slots[cs_i].molt.phase == core::MoltPhase.Live else {
        return written, if written > 0 { tls::TlsBackendStatus.Ok } else { tls::TlsBackendStatus.Error };
    }
    let cs .= tls::g_tls_cipher_slots[cs_i].value;
    let pending_st = pure_flush_pending_control_out(slot, cs);
    if pending_st != tls::TlsBackendStatus.Ok {
        return written, if written > 0 { tls::TlsBackendStatus.Ok } else { pending_st };
    }

    let dst_len = dst.len;
    let wire_len = io.wire_in.len;
    while written < dst_len && slot.wire_in_pos < wire_len && !slot.peer_closed {
        let st = pure_read_one_app_record_inplace(cs, slot, io, dst, written);
        if st == tls::TlsBackendStatus.WantRead { break; }
        if st == tls::TlsBackendStatus.WantWrite {
            return written, if written > 0 { tls::TlsBackendStatus.Ok } else { tls::TlsBackendStatus.WantWrite };
        }
        if st == tls::TlsBackendStatus.Closed {
            if written > 0 { break; }
            maybe_release_pure_io_bufs_mt(slot);
            return 0, tls::TlsBackendStatus.Closed;
        }
        if st == tls::TlsBackendStatus.Error {
            return written, if written > 0 { tls::TlsBackendStatus.Ok } else { tls::TlsBackendStatus.Error };
        }
        if slot.app_in_start < slot.app_in_end { break; }
    }
    if slot.app_in_start >= slot.app_in_end && slot.wire_in_pos >= io.wire_in.len {
        zeroize_and_clear_wire_in(io);
        slot.wire_in_pos = 0;
        maybe_release_pure_io_bufs_mt(slot);
    }
    if written > 0 { return written, tls::TlsBackendStatus.Ok; }
    return 0, if slot.peer_closed { tls::TlsBackendStatus.Closed } else { tls::TlsBackendStatus.WantRead };
}

// Decrypts complete TLS 1.3 records in-place inside `io.wire_in` into `dst` without intermediate
// staging copies or per-record `compact_wire_buffer` shifts.
fn pure_endpoint_read_app(ep: tls::TlsEndpoint&, dst: u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.stage != PureHsStage.Failed else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.Error;
    }
    guard !slot.in_step else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, tls::TlsBackendStatus.WantRead;
    }
    let io_i = slot.io_buf_idx as i64;
    let cs_i = slot.cipher_slot as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else {
        let st = if slot.peer_closed { tls::TlsBackendStatus.Closed } else { tls::TlsBackendStatus.WantRead };
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return 0, st;
    }
    slot.in_step = true;
    native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    defer {
        native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
        if idx >= 0 && idx < g_pure_tls_slots.len {
            g_pure_tls_slots[idx].value.in_step = false;
        }
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    };
    return pure_read_app_pinned(slot, io_i, cs_i, dst);
}

fn pure_prepare_server_cred_pem(
    cert_pem:   const u8[:],
    key_pem:    const u8[:],
    srv_cfg:    tls::ServerHandshakeConfig&,
    enc_cert:   u8[..16384]&,
    sig_scheme: u16&,
    ed_pub:     u8[32]&,
    has_ed_pub: bool&,
) -> bool {
    guard tls::load_server_credentials_pem(cert_pem, key_pem, srv_cfg) else { return false; }
    if srv_cfg.rsa_key_slot < 0 {
        sig_scheme, has_ed_pub = detect_cert_sig_scheme_and_ed25519_pub(srv_cfg.cert_der[..], ed_pub);
        guard sig_scheme != 0 && encode_server_cert_with_optional_compression(
            srv_cfg.cert_der[..], srv_cfg.extra_certs_der[..], 0, "", 0, enc_cert, "",
        ) else {
            return false;
        }
    }
    return true;
}

fn pure_install_server_cred_pem(
    slot_idx:     i32,
    expected_gen: u32,
    cert_pem:     const u8[:],
    key_pem:      const u8[:],
) -> bool {
    guard cert_pem.len > 0 && key_pem.len > 0 else { return false; }
    let idx = slot_idx as i64;
    let ch1, ch2 = pem_cache_hash_pair(cert_pem);
    let kh1, kh2 = pem_cache_hash_pair(key_pem);
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], expected_gen) else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return false;
    }
    let hit = find_cached_pure_cred(ch1, ch2, cert_pem.len, kh1, kh2, key_pem.len);
    let hit_i = hit as i64;
    if hit_i >= 0 && hit_i < g_pure_parsed_creds.len {
        pin_cached_pure_cred_locked(g_pure_tls_slots[idx].value, hit);
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return true;
    }
    native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);

    var srv_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(srv_cfg);
    var enc_cert:   u8[..16384] = [];
    var ed_pub:     u8[32]      = [0; 32];
    var sig_scheme: u16         = 0;
    var has_ed_pub = false;
    guard pure_prepare_server_cred_pem(cert_pem, key_pem, srv_cfg, enc_cert, sig_scheme, ed_pub, has_ed_pub) else {
        return false;
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], expected_gen) else {
        return false;
    }
    return pure_install_parsed_cred_locked(
        g_pure_tls_slots[idx].value, srv_cfg, enc_cert[..], sig_scheme, ed_pub, has_ed_pub,
        ch1, ch2, cert_pem.len, kh1, kh2, key_pem.len,
    );
}

fn pure_endpoint_set_server_credentials_pem(
    ep:       tls::TlsEndpoint&,
    cert_pem: const u8[:],
    key_pem:  const u8[:],
) -> tls::TlsBackendStatus {
    guard cert_pem.len > 0 && key_pem.len > 0 else { return tls::TlsBackendStatus.HandshakeError; }
    let ch1, ch2 = pem_cache_hash_pair(cert_pem);
    let kh1, kh2 = pem_cache_hash_pair(key_pem);
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return tls::TlsBackendStatus.Closed;
    }
    let slot0 .= g_pure_tls_slots[idx].value;
    guard slot0.is_server && slot0.stage == PureHsStage.ServerNeedSniCredentials else {
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return tls::TlsBackendStatus.HandshakeError;
    }
    let hit = find_cached_pure_cred(ch1, ch2, cert_pem.len, kh1, kh2, key_pem.len);
    let hit_i = hit as i64;
    if hit_i >= 0 && hit_i < g_pure_parsed_creds.len {
        pin_cached_pure_cred_locked(slot0, hit);
        slot0.defer_sni_credentials = false;
        slot0.stage = PureHsStage.ServerWaitClientHello;
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return tls::TlsBackendStatus.Ok;
    }
    native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);

    var srv_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(srv_cfg);
    var enc_cert:   u8[..16384] = [];
    var ed_pub:     u8[32]      = [0; 32];
    var sig_scheme: u16         = 0;
    var has_ed_pub = false;
    guard pure_prepare_server_cred_pem(cert_pem, key_pem, srv_cfg, enc_cert, sig_scheme, ed_pub, has_ed_pub) else {
        native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
        if idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) {
            g_pure_tls_slots[idx].value.stage = PureHsStage.Failed;
        }
        native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
        return tls::TlsBackendStatus.HandshakeError;
    }

    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.is_server && slot.stage == PureHsStage.ServerNeedSniCredentials else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    guard pure_install_parsed_cred_locked(
        slot, srv_cfg, enc_cert[..], sig_scheme, ed_pub, has_ed_pub,
        ch1, ch2, cert_pem.len, kh1, kh2, key_pem.len,
    ) else {
        slot.stage = PureHsStage.Failed;
        return tls::TlsBackendStatus.HandshakeError;
    }
    slot.defer_sni_credentials = false;
    slot.stage = PureHsStage.ServerWaitClientHello;
    return tls::TlsBackendStatus.Ok;
}

// Rejects a PureGoose server endpoint paused at `ServerNeedSniCredentials`, queuing a fatal
// TLS `unrecognized_name` (112) alert and releasing handshake state without re-locking.
fn pure_endpoint_reject_sni(ep: tls::TlsEndpoint&) -> tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len &&
        is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.is_server && slot.stage == PureHsStage.ServerNeedSniCredentials else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    slot.defer_sni_credentials = false;
    slot.last_alert = tls::Alert.UnrecognizedName;
    pure_queue_fatal_alert_with_io(slot, ensure_pure_io_bufs(slot), tls::Alert.UnrecognizedName);
    slot.stage = PureHsStage.Failed;
    wipe_pure_hs_secrets(slot);
    release_pure_hs_scratch(slot);
    release_pure_server_signing_creds(slot);
    return tls::TlsBackendStatus.HandshakeError;
}

fn pure_endpoint_peer_cert_der(ep: const tls::TlsEndpoint&) -> u8[..8192], bool {
    var out: u8[..8192] = [];
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return out, false;
    }
    let pc_i = g_pure_tls_slots[idx].value.peer_cert_idx as i64;
    guard pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len else { return out, false; }
    let leaf .= g_pure_peer_cert_pool[pc_i].der;
    guard leaf.len > 0 && out.try_set(leaf[..]) else { return out, false; }
    return out, true;
}

fn pure_endpoint_peer_cert_chain_der(ep: const tls::TlsEndpoint&, out: tls::PeerCertChain&) -> bool {
    out = tls::PeerCertChain { .. };
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return false;
    }
    let pc_i = g_pure_tls_slots[idx].value.peer_cert_idx as i64;
    guard pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len else { return false; }
    let pc .= g_pure_peer_cert_pool[pc_i];
    guard pc.der.len > 0 && out.leaf_der.try_set(pc.der[..]) else {
        out = tls::PeerCertChain { .. };
        return false;
    }
    out.extra_certs_der = copy(pc.extra_ders);
    return true;
}

fn pure_endpoint_client_authenticated(ep: const tls::TlsEndpoint&) -> bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return false;
    }
    return g_pure_tls_slots[idx].value.peer_cert_verified;
}

fn pure_endpoint_set_stapled_ocsp(ep: tls::TlsEndpoint&, ocsp: tls::OcspStapleHandle) -> bool {
    if ocsp.slot_idx >= 0 {
        guard tls::tls_ocsp_staple_retain(ocsp) else { return false; }
    }
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        if ocsp.slot_idx >= 0 { tls::tls_ocsp_staple_release(ocsp); }
        return false;
    }
    let slot .= g_pure_tls_slots[idx].value;
    tls::tls_ocsp_staple_release(slot.stapled_ocsp);
    slot.stapled_ocsp = if ocsp.slot_idx >= 0 { ocsp } else { tls::OcspStapleHandle { .. } };
    return true;
}

fn pure_endpoint_pending_wire(ep: const tls::TlsEndpoint&) -> i64 {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard !slot.in_step else { return 0; }
    let io_i = slot.io_buf_idx as i64;
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0; }
    return goose_core::sub_sat_i64(g_pure_tls_io_pool[io_i].wire_out.len, slot.wire_out_pos);
}

fn pure_endpoint_shutdown(ep: tls::TlsEndpoint&) -> tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.stage == PureHsStage.Established && !slot.peer_closed else {
        return if slot.stage == PureHsStage.Failed {
            tls::TlsBackendStatus.Error
        } else {
            tls::TlsBackendStatus.Closed
        };
    }
    guard slot.cipher_slot != 0xFFFF else { return tls::TlsBackendStatus.Ok; }
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    let avail = goose_core::sub_sat_i64(io.wire_out.cap, io.wire_out.len);
    guard avail >= 64 else { return tls::TlsBackendStatus.WantWrite; }
    guard tls::cipher_slot_seal_close_notify(slot.cipher_slot, io.wire_out) else {
        return tls::TlsBackendStatus.Error;
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_endpoint_session_reused(ep: const tls::TlsEndpoint&) -> bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return false;
    }
    return g_pure_tls_slots[idx].value.psk_resumed;
}

fn pure_endpoint_last_alert(ep: const tls::TlsEndpoint&) -> tls::Alert {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return tls::Alert.CloseNotify;
    }
    return g_pure_tls_slots[idx].value.last_alert;
}

fn pure_endpoint_key_update(ep: tls::TlsEndpoint&, request_peer_update: bool) -> tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_open_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard slot.stage == PureHsStage.Established && slot.cipher_slot != 0xFFFF else {
        return tls::TlsBackendStatus.HandshakeError;
    }
    let cs_i = slot.cipher_slot as i64;
    guard cs_i >= 0 && cs_i < tls::g_tls_cipher_slots.len else { return tls::TlsBackendStatus.Error; }
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return tls::TlsBackendStatus.Error; }
    guard seal_key_update_record_direct(
        tls::g_tls_cipher_slots[cs_i].value, g_pure_tls_io_pool[io_i].wire_out, request_peer_update,
    ) else {
        return tls::TlsBackendStatus.Error;
    }
    return tls::TlsBackendStatus.Ok;
}

fn pure_endpoint_ech_accepted(ep: const tls::TlsEndpoint&) -> bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return false;
    }
    return g_pure_tls_slots[idx].value.ech_accepted;
}

fn pure_endpoint_ech_retry_configs(ep: const tls::TlsEndpoint&) -> u8[..2048], bool {
    var out: u8[..2048] = [];
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return out, false;
    }
    let pc_i = g_pure_tls_slots[idx].value.peer_cert_idx as i64;
    guard pc_i >= 0 && pc_i < g_pure_peer_cert_pool.len else { return out, false; }
    let raw .= g_pure_peer_cert_pool[pc_i].ech_retry_configs_raw;
    guard raw.len > 0 && out.try_set(raw[..]) else { return out, false; }
    return out, true;
}

fn pure_endpoint_early_data_accepted(ep: const tls::TlsEndpoint&) -> bool {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return false;
    }
    return g_pure_tls_slots[idx].value.early_data.state == tls::EarlyDataState.Accepted;
}

fn pure_endpoint_write_early_data(ep: tls::TlsEndpoint&, plaintext: const u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    guard !slot.is_server &&
        slot.early_keys_active &&
        slot.early_data.state == tls::EarlyDataState.Offered &&
        slot.stage != PureHsStage.Failed &&
        slot.stage != PureHsStage.Established else {
        return 0, tls::TlsBackendStatus.HandshakeError;
    }
    let io_i = ensure_pure_io_bufs(slot);
    guard io_i >= 0 && io_i < g_pure_tls_io_pool.len else { return 0, tls::TlsBackendStatus.Error; }
    let io .= g_pure_tls_io_pool[io_i];
    let avail = goose_core::sub_sat_i64(io.wire_out.cap, io.wire_out.len);
    guard avail > 22 else { return 0, tls::TlsBackendStatus.WantWrite; }
    let max_budget = goose_core::sub_sat_i64(slot.early_data.max_early_data_size, slot.early_data.bytes_sent);
    guard max_budget > 0 else { return 0, tls::TlsBackendStatus.HandshakeError; }
    let max_plain = min(min(avail - 22, rfc::TLS_MAX_RECORD_PLAINTEXT_LEN), max_budget);
    let take = min(plaintext.len, max_plain);
    guard take > 0 && take <= plaintext.len else { return 0, tls::TlsBackendStatus.Ok; }
    let suite = if slot.psk_suite != 0 { slot.psk_suite } else { slot.cipher_suite };
    let klen = rfc::tls13_cipher_suite_key_len(suite) as i64;
    guard klen >= 0 && klen <= 32 else { return 0, tls::TlsBackendStatus.Error; }
    let rec_len = take + 22;
    let start = io.wire_out.len;
    let cap_end = start + rec_len;
    io.wire_out.resize(cap_end, 0);
    let s_len, _, ok_s = tls::record_seal_into(
        suite, slot.early_tx_key[..klen], slot.early_tx_iv, slot.early_tx_seq,
        rfc::TLS_CONTENT_APPLICATION_DATA, plaintext[..take], io.wire_out[start..cap_end],
    );
    guard ok_s && s_len > 0 && s_len <= rec_len &&
        early_data_record_sent(slot.early_data, take as u32) else {
        io.wire_out.resize(start);
        return 0, tls::TlsBackendStatus.Error;
    }
    io.wire_out.resize(start + s_len);
    let _ = tls::increment_record_seq_num(slot.early_tx_seq);
    return take, tls::TlsBackendStatus.Ok;
}

fn pure_read_cipher_aux_early_data(cs_i: i64, dst: u8[:]) -> i64 {
    guard cs_i >= 0 else { return 0; }
    native_tls_state_lock(TLS_LOCK_CIPHER_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_CIPHER_SLOTS);
    guard cs_i < tls::g_tls_cipher_slots.len else { return 0; }
    let aux_i = tls::g_tls_cipher_slots[cs_i].value.aux_idx as i64;
    guard aux_i >= 0 && aux_i < g_tls_cipher_aux_pool.len else { return 0; }
    let rbuf .= g_tls_cipher_aux_pool[aux_i].rx_plain_buf;
    guard rbuf.len > 0 else { return 0; }
    let take = min(rbuf.len, dst.len);
    core::ct_copy_bytes(dst[..take], rbuf[..take]);
    rbuf.compact_wire_buffer(take);
    return take;
}

fn pure_endpoint_read_early_data(ep: tls::TlsEndpoint&, dst: u8[:]) -> i64, tls::TlsBackendStatus {
    native_tls_state_lock(TLS_LOCK_ENDPOINT_SLOTS);
    defer native_tls_state_unlock(TLS_LOCK_ENDPOINT_SLOTS);
    let idx = ep.pure_slot as i64;
    guard idx >= 0 && idx < g_pure_tls_slots.len && is_live_pure_slot(g_pure_tls_slots[idx], ep.pure_gen) else {
        return 0, tls::TlsBackendStatus.Closed;
    }
    let slot .= g_pure_tls_slots[idx].value;
    let hs_i = slot.hs_scratch_idx as i64;
    if hs_i >= 0 && hs_i < g_pure_tls_hs_pool.len {
        let ext_i = g_pure_tls_hs_pool[hs_i].value.ext_idx as i64;
        if ext_i >= 0 && ext_i < g_pure_tls_hs_ext_pool.len {
            let buf .= g_pure_tls_hs_ext_pool[ext_i].early_rx_buf;
            if buf.len > 0 {
                let take = min(buf.len, dst.len);
                core::ct_copy_bytes(dst[..take], buf[..take]);
                buf.compact_wire_buffer(take);
                return take, tls::TlsBackendStatus.Ok;
            }
        }
    }
    let cs_take = pure_read_cipher_aux_early_data(slot.cipher_slot, dst);
    if cs_take > 0 { return cs_take, tls::TlsBackendStatus.Ok; }
    let fail_st = if slot.stage == PureHsStage.Failed {
        tls::TlsBackendStatus.Error
    } else {
        tls::TlsBackendStatus.WantRead
    };
    return 0, fail_st;
}

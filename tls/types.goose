// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Public domain types, enums, constants, and session storage for `tls`.
// ============================================================================
// Public TLS Types and Nest Pools (tls/types.goose)
// ----------------------------------------------------------------------------
//   PKI / ECH / CT structs -> ParsedCert, EchConfig, CtLogStore, TrustStoreHandle
//   configs                -> ClientHandshakeConfig, ServerHandshakeConfig
//   Nest arenas            -> g_tls_rsa_keys / g_tls_cipher_slots
//
// Usage:
//   let idx, gen = alloc_rsa_key_slot(n_be, e_be, d_be);
//   release_rsa_key_slot(idx, gen);
// ============================================================================
namespace wing_tls;

import std;
import core;
import .internal;
import .asn1;
import .record;

namespace core = wing_core;
namespace rfc = wing_rfc;
namespace tls_internal = wing_tls_internal;

// ---- SCT & Certificate Transparency Types (RFC 6962) ----------------------

struct ParsedSct {
    version:      u8     = 0,
    log_id:       u8[32] = [0; 32],
    timestamp_ms: u64    = 0,
    hash_alg:     u8     = 0,
    sig_alg:      u8     = 0,
    extensions:   Span16 = Span16 { offset: 0, length: 0 },
    signature:    Span16 = Span16 { offset: 0, length: 0 },
}

// Certificate Transparency enforcement policy during PureGoose TLS handshakes (RFC 6962).
enum CtPolicy {
    Disabled,
    LogValid,
    RequireQuorum,
}

// Trusted Certificate Transparency v1 log entry (RFC 6962 Section 3.2).
struct CtLogEntry {
    log_id:      u8[32]    = [0; 32],
    spki_der:    u8[..320] = [],
    operator_id: u16       = 0,
    valid:       bool      = false,
}

// Caller-configurable custom CT log trust store evaluated alongside built-in Chromium logs.
struct CtLogStore {
    logs: CtLogEntry[..8] = [],
}

// ---- X.509 / OCSP / CRL Types (RFC 5280, RFC 6960) ------------------------

// TLS peer validation role binding Extended Key Usage (RFC 5280 Section 4.2.1.12).
enum CertValidationRole {
    Server,
    Client,
    Any,
}

struct ParsedCert {
    raw_len:                          u32    = 0,
    tbs_cert:                         Span16 = Span16 { offset: 0, length: 0 },
    serial_number:                    Span16 = Span16 { offset: 0, length: 0 },
    sig_alg_oid:                      Span16 = Span16 { offset: 0, length: 0 },
    pss_hash_id:                      u8     = 0,
    issuer_raw:                       Span16 = Span16 { offset: 0, length: 0 },
    validity_not_before:              i64    = 0,
    validity_not_after:               i64    = 0,
    subject_raw:                      Span16 = Span16 { offset: 0, length: 0 },
    spki_raw:                         Span16 = Span16 { offset: 0, length: 0 },
    spki_alg_oid:                     Span16 = Span16 { offset: 0, length: 0 },
    spki_pubkey:                      Span16 = Span16 { offset: 0, length: 0 },
    extensions_raw:                   Span16 = Span16 { offset: 0, length: 0 },
    san_raw:                          Span16 = Span16 { offset: 0, length: 0 },
    has_san:                          bool   = false,
    san_is_critical:                  bool   = false,
    is_ca:                            bool   = false,
    has_basic_constraints:            bool   = false,
    bc_is_critical:                   bool   = false,
    path_len_constraint:              i32    = -1,
    key_usage:                        u16    = 0,
    has_key_usage:                    bool   = false,
    has_unsupported_critical:         bool   = false,
    akid_key_id:                      Span16 = Span16 { offset: 0, length: 0 },
    has_akid:                         bool   = false,
    has_akid_ext:                     bool   = false,
    akid_has_extra_fields:            bool   = false,
    skid_key_id:                      Span16 = Span16 { offset: 0, length: 0 },
    has_skid:                         bool   = false,
    name_constraints_raw:             Span16 = Span16 { offset: 0, length: 0 },
    has_name_constraints:             bool   = false,
    has_malformed_policy_constraints: bool   = false,
    has_must_staple:                  bool   = false,
    ocsp_url:                         Span16 = Span16 { offset: 0, length: 0 },
    has_ocsp_url:                     bool   = false,
    has_sct_list:                     bool   = false,
    sct_count:                        u8     = 0,
    sct_list_raw:                     Span16 = Span16 { offset: 0, length: 0 },
    has_eku:                          bool   = false,
    eku_is_critical:                  bool   = false,
    eku_mask:                         u8     = 0,
    signature_value:                  Span16 = Span16 { offset: 0, length: 0 },
}

struct TrustAnchor {
    subject_dn_sha256:     u8[32]    = [0; 32],
    spki_sha256:           u8[32]    = [0; 32],
    cert_der_sha256:       u8[32]    = [0; 32],
    has_cert_der_hash:     bool      = false,
    subject_raw:           u8[..384] = [],
    spki_pubkey:           u8[..600] = [],
    skid_key_id:           u8[..64]  = [],
    name_constraints_raw:  u8[..512] = [],
    key_usage:             u16       = 0,
    has_key_usage:         bool      = false,
    has_eku:               bool      = false,
    eku_mask:              u8        = 0,
    has_basic_constraints: bool      = false,
    bc_is_critical:        bool      = false,
    is_ca:                 bool      = false,
    path_len_constraint:   i32       = -1,
    has_skid:              bool      = false,
    has_name_constraints:  bool      = false,
    has_pub_material:      bool      = false,
    validity_not_before:   i64       = 0,
    validity_not_after:    i64       = 0,
    has_validity:          bool      = false,
    is_valid:              bool      = false,
}

struct TrustAnchorStore {
    anchors: TrustAnchor[..256] = [],
}

struct TrustStoreHandle {
    slot_idx:   i32 = -1,
    generation: u32 = 0,
}

struct CrlHandle {
    slot_idx:   i32 = -1,
    generation: u32 = 0,
}

struct OcspStapleHandle {
    slot_idx:   i32 = -1,
    generation: u32 = 0,
}

struct PeerCertChain {
    leaf_der:        u8[..8192]      = [],
    extra_certs_der: u8[..4096][..3] = [],
}

// Client certificate enforcement policy for TLS endpoints and SNI overrides.
enum TlsClientAuthMode {
    None,
    Optional,
    Required,
}

// Resolves effective client authentication mode, preserving `require_client_cert: true` backwards compatibility.
inline fn effective_client_auth_mode(mode: TlsClientAuthMode, require_client_cert: bool) -> TlsClientAuthMode {
    if mode != TlsClientAuthMode.None { return mode; }
    if require_client_cert { return TlsClientAuthMode.Required; }
    return TlsClientAuthMode.None;
}

enum SanType {
    Dns,
    Ip,
    Uri,
    Email,
    DirName,
    Other,
}

struct SanEntry {
    san_type: SanType     = SanType.Dns,
    val:      const u8[:] = [],
}

struct NameConstraintEntry {
    san_type:    SanType     = SanType.Dns,
    is_excluded: bool        = false,
    val:         const u8[:] = [],
}

enum OcspResponseStatus {
    Successful,
    MalformedRequest,
    InternalError,
    TryLater,
    SigRequired,
    Unauthorized,
    Unknown,
}

enum OcspCertStatus {
    Good,
    Revoked,
    Unknown,
}

struct ParsedOcspResponse {
    status:             OcspResponseStatus = OcspResponseStatus.Unknown,
    cert_status:        OcspCertStatus     = OcspCertStatus.Unknown,
    responder_id_tag:   u8                 = 0,
    responder_id:       Span16             = Span16 { offset: 0, length: 0 },
    serial_number:      Span16             = Span16 { offset: 0, length: 0 },
    issuer_name_hash:   Span16             = Span16 { offset: 0, length: 0 },
    issuer_key_hash:    Span16             = Span16 { offset: 0, length: 0 },
    hash_alg_oid:       Span16             = Span16 { offset: 0, length: 0 },
    tbs_raw:            Span16             = Span16 { offset: 0, length: 0 },
    sig_alg_oid:        Span16             = Span16 { offset: 0, length: 0 },
    pss_hash_id:        u8                 = 0,
    signature:          Span16             = Span16 { offset: 0, length: 0 },
    responder_cert_der: Span16             = Span16 { offset: 0, length: 0 },
    ocsp_sct_list_raw:  Span16             = Span16 { offset: 0, length: 0 },
    has_ocsp_sct_list:  bool               = false,
    this_update:        i64                = 0,
    next_update:        i64                = 0,
    has_next_update:    bool               = false,
}

// Parsed X.509 Certificate Revocation List (RFC 5280 Section 5.1) with sorted
// inline serial storage for O(log N) binary-search revocation lookup.
struct ParsedCrl {
    issuer:              const u8[:] = "",
    serials:             u64[..1024] = [],
    serial_count:        i32         = 0,
    this_update:         i64         = 0,
    next_update:         i64         = 0,
    has_next_update:     bool        = false,
    has_idp:             bool        = false,
    idp_only_user_certs: bool        = false,
    idp_only_ca_certs:   bool        = false,
    tbs_raw:             Span16      = Span16 { offset: 0, length: 0 },
    sig_alg_oid:         Span16      = Span16 { offset: 0, length: 0 },
    pss_hash_id:         u8          = 0,
    signature:           Span16      = Span16 { offset: 0, length: 0 },
}

enum PrivateKeyKind {
    Unknown,
    Ed25519,
    EcdsaP256,
    Rsa,
}

// ---- Stateless Session Ticket & STEK Types (RFC 8446 §4.6.1) --------------

const STEK_TICKET_PLAINTEXT_LEN: i64 = 63; // 1B psk_len + 48B psk + 2B suite + 8B issued_ms + 4B lifetime
const STEK_TICKET_WIRE_LEN:      i64 = 95; // 4B key_name + 12B iv + 63B ciphertext + 16B tag

struct CachedSessionTicket {
    in_use:               bool       = false,
    client_authenticated: bool       = false,
    server_name:          u8[..256]  = [],
    ticket:               u8[..1536] = [],
    psk:                  u8[..48]   = [],
    age_add:              u32        = 0,
    lifetime:             u32        = 0,
    max_early_data_size:  u32        = 0,
    cipher_suite:         u16        = 0,
    issued_at_ms:         i64        = 0,
    port:                 u16        = 0,
    tenant_hash:          u64        = 0,
    alpn_hash:            u64        = 0,
    policy_hash:          u64        = 0,
    ca_policy_hash:       u64        = 0,
    lru_seq:              u64        = 0,
}

struct TicketStek {
    key_name:     u8[4]  = [0; 4],
    aead_key:     u8[32] = [0; 32],
    created_sec:  i64    = 0,
    lifetime_sec: u32    = 86400,
    active:       bool   = false,
}

struct TicketKeyRing {
    keys:        TicketStek[2] = [TicketStek { .. }; 2],
    current_idx: u8            = 0,
}

// ---- ECH Types (RFC 9849) -------------------------------------------------

struct EchCipherSuite {
    kdf_id:  u16 = rfc::HPKE_KDF_HKDF_SHA256,
    aead_id: u16 = rfc::HPKE_AEAD_AES_128_GCM,
}

struct EchConfig {
    version:             u16                 = rfc::ECH_VERSION_RFC9849,
    length:              u16                 = 0,
    config_id:           u8                  = 0,
    kem_id:              u16                 = rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
    public_key:          u8[32]              = [0; 32],
    cipher_suites:       EchCipherSuite[..4] = [],
    maximum_name_length: u8                  = 0,
    public_name:         u8[..255]           = [],
    raw_bytes:           u8[..2048]          = [],
}

struct EchConfigList {
    configs: EchConfig[..4] = [],
}

enum EchHandshakeMode {
    Disabled,
    Offered,
    Accepted,
    RejectedWithRetry,
    Bypassed,
}

enum EchServerHelloType {
    ServerHello,
    HelloRetryRequest,
}

enum EchClientHelloType {
    Outer,
    Inner,
}

struct EchFsm {
    mode:              EchHandshakeMode = EchHandshakeMode.Disabled,
    has_hrr:           bool             = false,
    offered_config_id: u8               = 0,
}

// ---- Handshake State Machine & Message Types (RFC 8446 §4) ----------------

enum HandshakeMode {
    Full,
    Psk,
}

enum ClientAuthMode {
    Disabled,
    Requested,
}

enum HsState {
    ClientStart,
    ClientWaitSH,
    ClientWaitEE,
    ClientWaitCertCr,
    ClientWaitCert,
    ClientWaitCV,
    ClientWaitFinished,
    ServerWaitCH,
    ServerWaitEOED,
    ServerWaitCert,
    ServerWaitCV,
    ServerWaitFinished,
    Connected,
    Closed,
}

enum EarlyDataAccepted {
    Rejected,
    Accepted,
}

enum PostHandshakeAuth {
    Disabled,
    Offered,
}

enum CertCompressionOffer {
    NotOffered,
    Offered,
}

enum NegotiatedAlpn {
    None,
    H3,
    H2,
    Http11,
    Other,
}

struct ExtensionEntry {
    ext_type: u16         = 0,
    data:     const u8[:] = [],
}

struct CompressedCertMsg {
    algorithm:        u16 = rfc::CERT_COMPRESSION_ZSTD,
    uncompressed_len: u32 = 0,
    compressed_data:  const u8[:],
}

struct ParsedServerHello {
    cipher_suite:    u16        = 0,
    is_hrr:          bool       = false,
    selected_group:  u16        = 0,
    server_share:    u8[..2048] = [],
    hrr_cookie:      u8[..256]  = [],
    psk_resumed:     bool       = false,
    session_id_echo: u8[..32]   = [],
    has_ech_ext:     bool       = false,
    ech_ext_data:    u8[..16]   = [],
}

struct NewSessionTicketMsg {
    ticket_lifetime:     u32        = 0,
    ticket_age_add:      u32        = 0,
    ticket_nonce:        u8[..255]  = [],
    ticket:              u8[..1536] = [],
    has_early_data:      bool       = false,
    max_early_data_size: u32        = 0,
}

struct SessionTicketCache {
    tickets:        NewSessionTicketMsg[..8] = [],
    total_received: u32                      = 0,
}

struct KeyUpdateTracker {
    consecutive_updates: u32  = 0,
    pending_response:    bool = false,
    total_updates:       u32  = 0,
}

struct CertificateRequestMsg {
    context:                  u8[..255] = [],
    has_signature_algorithms: bool      = false,
    sig_algorithms:           u16[..64] = [],
}

enum EarlyDataState {
    None,
    Offered,
    Accepted,
    Rejected,
}

struct EarlyDataController {
    state:                   EarlyDataState = EarlyDataState.None,
    keys_discarded:          bool           = false,
    bytes_sent:              u32            = 0,
    max_early_data_size:     u32            = 0,
    psk_cipher_suite:        u16            = 0,
    negotiated_cipher_suite: u16            = 0,
}

// ---- Live Session, Transcript & Handshake Config Types --------------------

struct Transcript {
    sha256_ctx: core::Sha256Ctx = core::Sha256Ctx { .. },
    sha384_ctx: core::Sha384Ctx = core::Sha384Ctx { .. },
}

const MAX_CIPHER_SLOTS: i64 = 16384;

enum SliceUnsealStatus {
    Ok,
    NeedMore,
    Closed,
    ControlHandled,
    Error,
}

struct CipherSlot {
    is_server:              bool             = false,
    ktls_tx_active:         bool             = false,
    ktls_rx_active:         bool             = false,
    cipher_suite:           u16              = 0,
    hash_id:                u8               = 1,
    hash_len:               u8               = 32,
    key_len:                u16              = 16,
    rx_seq:                 u64              = 0,
    tx_seq:                 u64              = 0,
    rx_key:                 u8[32]           = [0; 32],
    tx_key:                 u8[32]           = [0; 32],
    rx_aes_key:             core::AesGcmKey  = core::AesGcmKey { .. },
    tx_aes_key:             core::AesGcmKey  = core::AesGcmKey { .. },
    rx_iv:                  u8[12]           = [0; 12],
    tx_iv:                  u8[12]           = [0; 12],
    rx_traffic_secret:      u8[48]           = [0; 48],
    tx_traffic_secret:      u8[48]           = [0; 48],
    exporter_secret:        u8[48]           = [0; 48],
    resumption_secret:      u8[48]           = [0; 48],
    peer_closed:            bool             = false,
    fatal_closed:           bool             = false,
    resumed:                bool             = false,
    client_authenticated:   bool             = false,
    enable_session_tickets: bool             = true,
    negotiated_alpn:        u8[..255]        = [],
    server_name:            u8[..256]        = [],
    aux_idx:                i32              = -1,
    bytes_sent:             u64              = 0,
    empty_app_records:      u8               = 0,
    warning_alerts:         u8               = 0,
    port:                   u16              = 0,
    tenant_hash:            u64              = 0,
    alpn_hash:              u64              = 0,
    policy_hash:            u64              = 0,
    ca_policy_hash:         u64              = 0,
    key_update_tracker:     KeyUpdateTracker = KeyUpdateTracker { .. },
}

const MAX_EXPIRED_LEAF_GRACE_SEC: i64 = 2592000;

struct ClientHandshakeConfig {
    server_name:                   u8[..256]            = [],
    port:                          u16                  = 0,
    tenant_hash:                   u64                  = 0,
    alpn:                          u8[..255]            = [],
    trust_store:                   TrustStoreHandle     = TrustStoreHandle { .. },
    use_system_roots:              bool                 = true,
    insecure_skip_verify:          bool                 = false,
    expired_leaf_grace_sec:        i64                  = 0,
    virtual_clock_sec:             i64                  = 0,
    client_cert_der:               u8[..4096]           = [],
    client_chain_der:              u8[..4096][..3]      = [],
    client_priv_seed:              u8[32]               = [0; 32],
    client_key_kind:               PrivateKeyKind       = PrivateKeyKind.Unknown,
    client_rsa_key_slot:           i32                  = -1,
    client_rsa_key_gen:            u32                  = 0,
    enable_pq_hybrid:              bool                 = false,
    ech_grease:                    bool                 = false,
    enable_early_data:             bool                 = false,
    enable_cert_compression:       bool                 = false,
    ech_config_list:               u8[..512]            = [],
    crl:                           CrlHandle            = CrlHandle { .. },
    enable_session_tickets:        bool                 = true,
    require_ocsp_stapling:         bool                 = false,
    ct_policy:                     CtPolicy             = CtPolicy.Disabled,
    ct_min_valid_scts:             u8                   = 2,
    ct_require_operator_diversity: bool                 = true,
    ct_use_default_logs:           bool                 = true,
    ct_log_store:                  CtLogStore           = CtLogStore { .. },
    handshake_timeout_ms:          u32                  = 5000,
    keylog_file:                   u8[..256]            = [],
    sni_mode:                      TlsSniMode           = TlsSniMode.SendIfValid,
    server_cert_type:              CertificateType      = CertificateType.X509,
    client_cert_type:              CertificateType      = CertificateType.X509,
    verify_mode:                   QuicClientVerifyMode = QuicClientVerifyMode.VerifyTrustAndSan,
    expected_peer_spki:            u8[..512]            = [],
}

const MAX_RSA_SERVER_KEYS: i64 = 256;

struct RsaServerKey {
    n: u8[..512] = [],
    e: u8[..512] = [],
    d: u8[..512] = [],
}

struct ServerHandshakeConfig {
    cert_der:             u8[..4096]        = [],
    extra_certs_der:      u8[..4096][..3]   = [],
    priv_seed:            u8[32]            = [0; 32],
    key_kind:             PrivateKeyKind    = PrivateKeyKind.Unknown,
    rsa_key_slot:         i32               = -1,
    rsa_key_gen:          u32               = 0,
    alpn:                 u8[..255]         = [],
    compressed_cert_algo: u16               = 0,
    compressed_cert_data: u8[..4096]        = [],
    stapled_sct_list:     u8[..1024]        = [],
    stapled_ocsp:         OcspStapleHandle  = OcspStapleHandle { .. },
    handshake_timeout_ms: u32               = 5000,
    keylog_file:          u8[..256]         = [],
    require_client_cert:  bool              = false,
    client_auth_mode:     TlsClientAuthMode = TlsClientAuthMode.None,
    require_alpn_match:   bool              = false,
    client_trust_store:   TrustStoreHandle  = TrustStoreHandle { .. },
}

enum SniOfferState {
    Omitted,
    Offered,
}

// ---- Global Lazy Cipher Slot Table & CSPRNG Pool --------------------------

var g_tls_entropy_pool: u8[32] = [0; 32];
var g_tls_entropy_counter = 0 as u64;
var g_tls_cipher_slots:    core::NestSlot<CipherSlot>[>..]   = [];
var g_tls_cipher_slots_fs: core::NestFreeState               = core::NestFreeState { .. };
var g_tls_rsa_keys:        core::NestSlot<RsaServerKey>[>..] = [];
var g_tls_rsa_keys_fs:     core::NestFreeState               = core::NestFreeState { .. };

fn zeroize_rsa_server_key(key: RsaServerKey&) {
    core::secure_zeroize_slice(key.n[..]);
    core::secure_zeroize_slice(key.e[..]);
    core::secure_zeroize_slice(key.d[..]);
    key.n.clear();
    key.e.clear();
    key.d.clear();
}

fn fill_rsa_server_key(
    key:  RsaServerKey&,
    n_be: const u8[:],
    e_be: const u8[:],
    d_be: const u8[:],
) -> bool {
    zeroize_rsa_server_key(key);
    guard key.n.try_set(n_be) && key.e.try_set(e_be) && key.d.try_set(d_be) else {
        zeroize_rsa_server_key(key);
        return false;
    }
    return true;
}

fn alloc_rsa_key_slot_locked(n_be: const u8[:], e_be: const u8[:], d_be: const u8[:]) -> i32, u32 {
    guard n_be.len >= 256 && n_be.len <= 512 &&
        e_be.len >= 1 && e_be.len <= n_be.len &&
        d_be.len >= 1 && d_be.len <= 512 else {
        return -1, 0;
    }
    if g_tls_rsa_keys_fs.next_gen == 0 || g_tls_rsa_keys_fs.next_gen >= 0xFFFFFFFF {
        g_tls_rsa_keys_fs.next_gen = 1;
    }
    let h, ok = core::nest_arena_acquire(
        g_tls_rsa_keys,
        g_tls_rsa_keys_fs,
        MAX_RSA_SERVER_KEYS as! i32,
        RsaServerKey { .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_tls_rsa_keys.len else { return -1, 0; }
    guard fill_rsa_server_key(g_tls_rsa_keys[idx].value, n_be, e_be, d_be) else {
        let _ = core::nest_release_with(g_tls_rsa_keys[..], g_tls_rsa_keys_fs, h) { slot =>
            zeroize_rsa_server_key(slot);
        };
        if g_tls_rsa_keys_fs.live_count == 0 {
            let _ = core::nest_arena_trim(g_tls_rsa_keys, g_tls_rsa_keys_fs);
        }
        return -1, 0;
    }
    return idx as! i32, h.generation as! u32;
}

fn alloc_rsa_key_slot(n_be: const u8[:], e_be: const u8[:], d_be: const u8[:]) -> i32, u32 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    return alloc_rsa_key_slot_locked(n_be, e_be, d_be);
}

fn release_rsa_key_slot_locked(slot_idx: i32, generation: u32) {
    let h = core::NestHandle { slot_idx: slot_idx, generation: generation };
    let released = core::nest_release_with(g_tls_rsa_keys[..], g_tls_rsa_keys_fs, h) { slot =>
        zeroize_rsa_server_key(slot);
    };
    if released && g_tls_rsa_keys_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_tls_rsa_keys, g_tls_rsa_keys_fs);
    }
}

fn release_rsa_key_slot(slot_idx: i32, generation: u32) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    release_rsa_key_slot_locked(slot_idx, generation);
}

fn clone_rsa_key_slot(slot_idx: i32, generation: u32) -> i32, u32 {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    let idx = core::nest_lookup(
        g_tls_rsa_keys[..],
        core::NestHandle { slot_idx: slot_idx, generation: generation },
    );
    guard idx >= 0 && idx < g_tls_rsa_keys.len else { return -1, 0; }
    let src .= g_tls_rsa_keys[idx].value;
    let n = src.n;
    let e = src.e;
    var d = src.d;
    defer core::secure_zeroize_slice(d[..]);
    return alloc_rsa_key_slot_locked(n[..], e[..], d[..]);
}

fn release_server_credentials_locked(cfg: ServerHandshakeConfig&) {
    core::secure_zeroize_32(cfg.priv_seed);
    release_rsa_key_slot_locked(cfg.rsa_key_slot, cfg.rsa_key_gen);
    cfg.rsa_key_slot = -1;
    cfg.rsa_key_gen = 0;
    cfg.key_kind = PrivateKeyKind.Unknown;
    cfg.cert_der.clear();
    cfg.extra_certs_der.clear();
}

fn release_server_credentials(cfg: ServerHandshakeConfig&) {
    tls_internal::native_tls_state_lock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    defer tls_internal::native_tls_state_unlock(tls_internal::TLS_LOCK_CIPHER_SLOTS);
    release_server_credentials_locked(cfg);
}

// ---- Pluggable TLS Backend Contract Types ---------------------------------

enum TlsBackendKind {
    PureGoose,
    SystemOpenSsl,
    SystemSchannel,
    SystemSecureTransport,
    Auto,
    SystemOnly,
}

enum TlsMinVersion {
    Tls13,
    Tls12,
}

enum TlsBackendStatus {
    Ok,
    WantRead,
    WantWrite,
    NeedSniCredentials,
    Closed,
    UnexpectedEof,
    Unavailable,
    HandshakeError,
    VerifyError,
    Error,
}

struct TlsBackendConfig {
    kind:                          TlsBackendKind    = TlsBackendKind.PureGoose,
    min_version:                   TlsMinVersion     = TlsMinVersion.Tls13,
    is_server:                     bool              = false,
    defer_sni_credentials:         bool              = false,
    server_name:                   u8[..256]         = [],
    port:                          u16               = 0,
    tenant_hash:                   u64               = 0,
    alpn_wire:                     u8[..64]          = [],
    require_alpn_match:            bool              = false,
    allow_missing_alpn:            bool              = false,
    insecure_skip_verify:          bool              = false,
    use_system_roots:              bool              = true,
    ca_file:                       u8[..256]         = [],
    cert_pem_file:                 u8[..256]         = [],
    key_pem_file:                  u8[..256]         = [],
    cert_der:                      u8[..4096]        = [],
    priv_seed:                     u8[32]            = [0; 32],
    key_kind:                      PrivateKeyKind    = PrivateKeyKind.Unknown,
    trust_store:                   TrustStoreHandle  = TrustStoreHandle { .. },
    require_client_cert:           bool              = false,
    client_auth_mode:              TlsClientAuthMode = TlsClientAuthMode.None,
    enable_pq_hybrid:              bool              = false,
    enable_session_tickets:        bool              = true,
    require_ocsp_stapling:         bool              = false,
    ct_policy:                     CtPolicy          = CtPolicy.Disabled,
    ct_min_valid_scts:             u8                = 2,
    ct_require_operator_diversity: bool              = true,
    ct_use_default_logs:           bool              = true,
    ct_log_store:                  CtLogStore        = CtLogStore { .. },
    stapled_sct_list:              u8[..1024]        = [],
    stapled_ocsp:                  OcspStapleHandle  = OcspStapleHandle { .. },
    crl:                           CrlHandle         = CrlHandle { .. },
    keylog_file:                   u8[..256]         = [],
    ech_config_list:               u8[..512]         = [],
    ech_grease:                    bool              = false,
    ech_server_config_der:         u8[..2048]        = [],
    ech_server_priv_key:           u8[32]            = [0; 32],
    ech_retry_configs:             u8[..512]         = [],
    cert_compression_algo:         u16               = 0,
    enable_cert_compression:       bool              = false,
    enable_early_data:             bool              = false,
    max_early_data_size:           u32               = 0,
    allowed_groups:                u16[..8]          = [],
}

struct TlsEndpoint {
    kind:        TlsBackendKind = TlsBackendKind.PureGoose,
    active_kind: TlsBackendKind = TlsBackendKind.PureGoose,
    is_server:   bool           = false,
    established: bool           = false,
    closed:      bool           = false,
    peer_closed: bool           = false,
    pure_slot:   i32            = -1,
    pure_gen:    u32            = 0,
    native_id:   i64            = -1,
}

// Refcounted handle to a shared OpenSSL server context with pre-built SNI and ACME cert tables.
struct TlsServerCtx {
    native_id: i64  = -1,
    closed:    bool = false,
}

// Refcounted handle to a shared OpenSSL client context with per-target session resumption cache.
struct TlsClientCtx {
    native_id: i64  = -1,
    closed:    bool = false,
}

struct TlsServerCtxConfig {
    min_version:            TlsMinVersion     = TlsMinVersion.Tls13,
    alpn_wire:              u8[..64]          = [],
    require_alpn_match:     bool              = false,
    enable_session_tickets: bool              = true,
    enable_pq_hybrid:       bool              = false,
    strict_sni:             bool              = false,
    require_client_cert:    bool              = false,
    client_auth_mode:       TlsClientAuthMode = TlsClientAuthMode.None,
    ca_file:                u8[..256]         = [],
    cert_pem_file:          u8[..256]         = [],
    key_pem_file:           u8[..256]         = [],
    keylog_file:            u8[..256]         = [],
    allowed_groups:         u16[..8]          = [],
}

struct TlsClientCtxConfig {
    min_version:          TlsMinVersion = TlsMinVersion.Tls13,
    alpn_wire:            u8[..64]      = [],
    insecure_skip_verify: bool          = false,
    use_system_roots:     bool          = true,
    enable_session_cache: bool          = true,
    enable_pq_hybrid:     bool          = false,
    ca_file:              u8[..256]     = [],
    cert_pem_file:        u8[..256]     = [],
    key_pem_file:         u8[..256]     = [],
    keylog_file:          u8[..256]     = [],
    allowed_groups:       u16[..8]      = [],
}

enum QuicTlsLevel {
    Initial,
    Handshake,
    Application,
    EarlyData,
}

enum QuicTlsStatus {
    Ok,
    WantMore,
    NeedSniCredentials,
    Established,
    AlertError,
}

enum QuicExtensionMode {
    Tcp,
    Quic,
}

enum CertificateType {
    X509,
    RawPublicKey,
}

enum TlsSniMode {
    SendIfValid,
    Omit,
}

enum QuicClientAuthMode {
    None,
    RequireRawPublicKey,
}

enum QuicClientKeyShareMode {
    SendInitialShare,
    OmitInitialShareForHrr,
}

enum QuicClientVerifyMode {
    VerifyTrustAndSan,
    InsecureSkipVerify,
    VerifyRawPublicKeyMatch,
    VerifyRawPublicKeyAny,
}

struct QuicCertTypeOffer {
    offered_srv_rpk: bool = false,
    offered_cli_rpk: bool = false,
}

enum QuicServerPqMode {
    PreferX25519Mlkem768,
    Disabled,
}

struct QuicTlsSecrets {
    level:        QuicTlsLevel = QuicTlsLevel.Initial,
    cipher_suite: u16          = 0,
    hash_len:     u8           = 32,
    read_secret:  u8[48]       = [0; 48],
    write_secret: u8[48]       = [0; 48],
    has_read:     bool         = false,
    has_write:    bool         = false,
}

struct QuicTlsServer {
    slot_idx:   i32 = -1,
    generation: u64 = 0,
}

struct QuicTlsClient {
    slot_idx:   i32 = -1,
    generation: u64 = 0,
}

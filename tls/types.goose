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
// Note: in `verify_cert_ct_policy`, `ct_quorum_satisfied` returns `true` for any policy other
// than `RequireQuorum`, so `LogValid` still sets `meets_policy = true` even with 0 valid SCTs
// (it fails only if a present TLS SCT extension is malformed).
enum CtPolicy {
    // Skip SCT solicitation and CT verification; `meets_policy` is always `true`.
    Disabled,
    // Request and verify SCTs to populate `CtVerifyResult` counts without enforcing a quorum.
    LogValid,
    // Require at least `max(1, ct_min_valid_scts)` valid SCTs (and >= 2 distinct operators when
    // `ct_require_operator_diversity` is true and minimum SCTs >= 2).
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
// Used by `validate_end_entity_constraints` to check leaf certificate EKU bits.
// Leaf certificates asserting `anyExtendedKeyUsage` (`EKU_ANY`) are rejected before checking
// the role mask.
enum CertValidationRole {
    // Accept `id-kp-serverAuth` (after `EKU_ANY` rejection).
    Server,
    // Accept `id-kp-clientAuth` (after `EKU_ANY` rejection).
    Client,
    // Accept either `id-kp-serverAuth` or `id-kp-clientAuth` (after `EKU_ANY` rejection).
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
// Distinct from `ClientAuthMode` (2-state internal FSM flag) and `QuicClientAuthMode`
// (QUIC-TLS RawPublicKey-only policy). Resolved with legacy `require_client_cert` via
// `effective_client_auth_mode`.
enum TlsClientAuthMode {
    // Do not request a client certificate (default unless `require_client_cert` is true).
    None,
    // Request a client certificate; verify it if provided, allow empty Certificate.
    Optional,
    // Request a client certificate and reject peers that omit or fail to verify it.
    Required,
}

// Resolves effective client authentication mode, preserving `require_client_cert: true` backwards compatibility.
inline fn effective_client_auth_mode(mode: TlsClientAuthMode, require_client_cert: bool) -> TlsClientAuthMode {
    if mode != TlsClientAuthMode.None { return mode; }
    if require_client_cert { return TlsClientAuthMode.Required; }
    return TlsClientAuthMode.None;
}

// X.509 GeneralName form classified from SubjectAltName and Name Constraints DER tags
// (RFC 5280 Sections 4.2.1.6 and 4.2.1.10).
enum SanType {
    // `dNSName` ([2] IMPLICIT IA5String, tag 0x82).
    Dns,
    // `iPAddress` ([7] IMPLICIT OCTET STRING, tag 0x87; 4 or 16 bytes for SAN, 8 or 32 for NC).
    Ip,
    // `uniformResourceIdentifier` ([6] IMPLICIT IA5String, tag 0x86).
    Uri,
    // `rfc822Name` ([1] IMPLICIT IA5String, tag 0x81).
    Email,
    // `directoryName` ([4] EXPLICIT Name, tag 0xA4).
    DirName,
    // Any other recognized GeneralName tag (0xA0, 0xA3, 0xA5, 0x88); unsupported by NC matching.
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

// Top-level OCSPResponseStatus parsed from an OCSPResponse (RFC 6960 Section 4.2.1).
// Package-local enum values; mapped from RFC wire codes by `x509_parse_ocsp_status`.
enum OcspResponseStatus {
    // Wire 0 (`successful`): response contains a BasicOCSPResponse with cert status.
    Successful,
    // Wire 1 (`malformedRequest`): responder rejected the request syntax.
    MalformedRequest,
    // Wire 2 (`internalError`): internal error in the OCSP responder.
    InternalError,
    // Wire 3 (`tryLater`): responder temporarily unable to reply.
    TryLater,
    // Wire 5 (`sigRequired`): request must be signed.
    SigRequired,
    // Wire 6 (`unauthorized`): client not authorized to query this responder.
    Unauthorized,
    // Default or unrecognized wire status byte; `x509_parse_ocsp_status` returns `false`.
    Unknown,
}

// Per-certificate revocation status inside a SingleResponse (RFC 6960 Section 4.2.1).
// Distinct from `OcspResponseStatus` (which reports responder-level success/error).
enum OcspCertStatus {
    // Tag [0] (0x80): certificate is not revoked as of `thisUpdate`.
    Good,
    // Tag [1] (0xA1): certificate has been revoked (`RevokedInfo` validated).
    Revoked,
    // Tag [2] (0x82) or default: responder has no status for this certificate.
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

// Local signing private-key algorithm supported for TLS 1.3 CertificateVerify.
// Note: no `EcdsaP384` variant exists (local signing covers Ed25519, ECDSA P-256, and RSA only).
enum PrivateKeyKind {
    // Unset or unrecognized private key (default; triggers key-kind inference or failure).
    Unknown,
    // Ed25519 seed (32 bytes); signs with `SIG_SCHEME_ED25519` (0x0807).
    Ed25519,
    // ECDSA P-256 scalar seed (32 bytes); signs with `SIG_SCHEME_ECDSA_SECP256R1_SHA256` (0x0403).
    EcdsaP256,
    // RSA private key stored in `g_tls_rsa_keys` (`rsa_key_slot`/`rsa_key_gen`); signs RSA-PSS.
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

// Client-side Encrypted Client Hello (ECH) state machine mode (RFC 9849 Section 6.1).
// `ech_fsm_on_server_hello` and `ech_fsm_on_hrr` move between `Offered`, `Accepted`, and
// `Bypassed`; `RejectedWithRetry` is set only by `ech_fsm_on_encrypted_extensions`.
enum EchHandshakeMode {
    // ECH was not offered on this connection (default).
    Disabled,
    // ClientHelloInner was encrypted and sent in ClientHelloOuter; awaiting SH/HRR confirmation.
    Offered,
    // Server confirmed ECH acceptance in ServerHello.random[24..32].
    Accepted,
    // Server bypassed ECH and returned valid `retry_configs` in EncryptedExtensions.
    RejectedWithRetry,
    // Server did not confirm ECH (or rejected after HRR check failed); continuing on outer CH.
    Bypassed,
}

// Distinguishes ordinary ServerHello from HelloRetryRequest for `ech_fsm_on_server_hello`
// (RFC 9849 Sections 7.2 and 7.2.1), which use different confirmation locations.
enum EchServerHelloType {
    // Regular ServerHello; confirmation is in the last 8 bytes of `ServerHello.random`.
    ServerHello,
    // HelloRetryRequest; confirmation is in the 8-byte `encrypted_client_hello` extension payload.
    HelloRetryRequest,
}

// Distinguishes outer vs inner ClientHello for ECH placement checks (RFC 9849 Section 6.1).
// In non-test code, only `Outer` is currently checked by `validate_ech_early_data_placement`.
enum EchClientHelloType {
    // Unencrypted ClientHelloOuter visible on the wire; `early_data` is forbidden here.
    Outer,
    // HPKE-encrypted ClientHelloInner protected by ECH.
    Inner,
}

struct EchFsm {
    mode:              EchHandshakeMode = EchHandshakeMode.Disabled,
    has_hrr:           bool             = false,
    offered_config_id: u8               = 0,
}

// ---- Handshake State Machine & Message Types (RFC 8446 §4) ----------------

// Key-exchange handshake mode passed to `validate_client_handshake_transition`
// (RFC 8446 Section 4). Controls whether Certificate/CertificateVerify are skipped.
enum HandshakeMode {
    // Full certificate-authenticated handshake; requires Certificate and CertificateVerify.
    Full,
    // Pre-shared key resumption handshake; EncryptedExtensions transitions directly on Finished.
    Psk,
}

// Internal 2-state client-auth flag for `server_wait_done_transition` (RFC 8446 Section 4.4.2).
// Distinct from `TlsClientAuthMode` (endpoint config) and `QuicClientAuthMode` (QUIC RPK).
enum ClientAuthMode {
    // Server did not request a client certificate; post-handshake Certificate is rejected.
    Disabled,
    // Server requested a client certificate; post-handshake Certificate is allowed.
    Requested,
}

// Abstract TLS 1.3 handshake state used by the RFC 8446 transition validators in `tls/handshake.goose`.
// Distinct from `wing_tls_internal::PureHsStage` (live PureGoose record engine).
// Note: `ClientStart` is declared for symmetry but is not handled by
// `validate_client_handshake_transition` (it falls through and returns `(Closed, false)`).
enum HsState {
    // Declared initial client state; not matched as a transition source in `tls/handshake.goose`.
    ClientStart,
    // Client sent ClientHello and awaits ServerHello or HelloRetryRequest.
    ClientWaitSH,
    // Client processed ServerHello and awaits EncryptedExtensions.
    ClientWaitEE,
    // Client processed EncryptedExtensions and awaits CertificateRequest, Certificate, or Finished.
    ClientWaitCertCr,
    // Client processed CertificateRequest and awaits Certificate (or CompressedCertificate).
    ClientWaitCert,
    // Client processed Certificate and awaits CertificateVerify.
    ClientWaitCV,
    // Client awaits server Finished.
    ClientWaitFinished,
    // Server awaits ClientHello.
    ServerWaitCH,
    // Server accepted 0-RTT early data and awaits EndOfEarlyData.
    ServerWaitEOED,
    // Server requested client auth and awaits client Certificate (or CompressedCertificate).
    ServerWaitCert,
    // Server received a non-empty client Certificate and awaits client CertificateVerify.
    ServerWaitCV,
    // Server awaits client Finished.
    ServerWaitFinished,
    // Handshake complete; post-handshake messages follow role/offer rules.
    Connected,
    // Terminal rejected or closed state returned on invalid transitions.
    Closed,
}

// Two-state flag indicating whether the server accepted 0-RTT early data in
// `validate_server_handshake_transition` (RFC 8446 Section 4.2.10).
// Distinct from `EarlyDataState` (4-state controller lifecycle).
enum EarlyDataAccepted {
    // Early data not accepted; server skips `ServerWaitEOED`.
    Rejected,
    // Early data accepted; server transitions `ServerWaitCH -> ServerWaitEOED` on ClientHello.
    Accepted,
}

// Indicates whether the client advertised `post_handshake_auth` (RFC 8446 Section 4.2.6)
// when validating incoming post-handshake CertificateRequest messages.
enum PostHandshakeAuth {
    // Extension not offered; post-handshake CertificateRequest is rejected.
    Disabled,
    // Extension offered; post-handshake CertificateRequest is accepted in `Connected`.
    Offered,
}

// Indicates whether `compress_certificate` (RFC 8879 Section 4) was advertised in ClientHello
// when validating `TLS_HS_COMPRESSED_CERTIFICATE` transitions.
enum CertCompressionOffer {
    // Extension not offered; CompressedCertificate messages are rejected.
    NotOffered,
    // Extension offered; CompressedCertificate is accepted where Certificate is valid.
    Offered,
}

// High-level ALPN protocol classification returned by `select_alpn_result` / `handshake.goose`.
// Returns `None` when no acceptable protocol matched (or when QUIC did not negotiate `h3`).
enum NegotiatedAlpn {
    // No supported ALPN matched, or parsing/validation failed.
    None,
    // Negotiated HTTP/3 (`h3`); only selected when `is_quic` is true.
    H3,
    // Negotiated HTTP/2 (`h2`) on non-QUIC connections.
    H2,
    // Negotiated HTTP/1.1 (`http/1.1`) on non-QUIC connections.
    Http11,
    // Non-QUIC ALPN list contained a valid protocol other than `h2` or `http/1.1`.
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

// Lifecycle state of 0-RTT early data on `EarlyDataController` (RFC 8446 Section 4.2.10).
// Distinct from `EarlyDataAccepted` (2-state flag for the abstract FSM transition validator).
enum EarlyDataState {
    // Early data was not offered on this connection (default).
    None,
    // Client sent `early_data` (0x002A) with a PSK ticket and awaits server acceptance/rejection.
    Offered,
    // Server accepted early data in EncryptedExtensions (matching cipher suite and limits).
    Accepted,
    // Server rejected early data (or omitted `early_data` / HRR occurred); retry payload in 1-RTT.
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

// Result of unsealing one or more TLS 1.3 ciphertext records from a slice into an output buffer
// (used by `tls_unseal_records_direct` and `step_unseal_record_direct`).
enum SliceUnsealStatus {
    // At least one application-data record was decrypted and appended to `out_plain`.
    Ok,
    // Incomplete record header/body or insufficient output space before consuming any record.
    NeedMore,
    // Valid `close_notify` alert was decrypted; slot marked `peer_closed`.
    Closed,
    // Only non-data records were processed (empty app data, `user_canceled`, KeyUpdate, NST, PHA).
    ControlHandled,
    // Decryption, framing, sequence-limit, or protocol error; output rolled back and slot failed.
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

// Tracks whether the client emitted a `server_name` (SNI) extension in ClientHello so
// `validate_ee_solicited_extensions` rejects unsolicited SNI echoes in EncryptedExtensions.
enum SniOfferState {
    // Client did not send SNI; server must not echo `server_name` in EncryptedExtensions.
    Omitted,
    // Client sent SNI; server may include an empty `server_name` extension in EncryptedExtensions.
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

// Selects the TLS implementation backend for `TlsEndpoint` (configured on `TlsBackendConfig.kind`).
// `Auto` and `SystemOnly` explicitly exclude `SystemSecureTransport`; only explicit selection
// uses SecureTransport (`resolve_native_open_kind`).
enum TlsBackendKind {
    // Built-in pure-Goose TLS 1.3 stack (supports ECH, CT, CRL, PQ hybrid, deferred SNI, 0-RTT).
    PureGoose,
    // Native OpenSSL backend via C shim.
    SystemOpenSsl,
    // Native Windows SChannel backend via C shim.
    SystemSchannel,
    // Native macOS SecureTransport backend; only used when requested explicitly.
    SystemSecureTransport,
    // Route pure-only configs (or fallback when OpenSSL is absent) to `PureGoose`; otherwise
    // prefer OpenSSL, then SChannel (client without PEM files only).
    Auto,
    // Require OpenSSL (or SChannel for clients without PEM files); return `Unavailable` if the
    // config needs pure-only features or no allowed native backend is available.
    SystemOnly,
}

// Minimum TLS protocol version permitted on a `TlsEndpoint` or shared TLS context config.
// Discriminants are package-local; mapped to native constants by `backend_native_internal.goose`.
enum TlsMinVersion {
    // Require TLS 1.3 only (default; required for 0-RTT early data).
    Tls13,
    // Permit TLS 1.2 or TLS 1.3 (native backends; incompatible with TLS 1.3-only 0-RTT).
    Tls12,
}

// Status code returned by `TlsEndpoint` open, handshake, read, write, and feed/drain calls.
// Mapped from native shim integer codes by `native_i32_to_status` (unknown codes map to `Error`).
enum TlsBackendStatus {
    // Operation completed successfully.
    Ok,
    // More inbound ciphertext bytes are required; feed/read more data and retry.
    WantRead,
    // Outbound ciphertext buffer must be drained/flushed before continuing.
    WantWrite,
    // PureGoose server parsed ClientHello1 SNI and paused for caller credentials.
    NeedSniCredentials,
    // Clean TLS shutdown (`close_notify` received or endpoint closed).
    Closed,
    // Peer closed the transport without sending TLS `close_notify`.
    UnexpectedEof,
    // Requested backend is not compiled/available or does not support the config options.
    Unavailable,
    // TLS framing, alert, or handshake protocol failure.
    HandshakeError,
    // Peer certificate, chain, SAN, CRL, OCSP, or CT verification failed.
    VerifyError,
    // Generic local/internal error or unmapped native status code (default error fallback).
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

// Encryption level used by the live `QuicTlsServer` / `QuicTlsClient` engine and `QuicTlsSecrets`.
// Distinct from `QuicEncryptionLevel` (in `tls/record.goose`), which orders `EarlyData` second
// (`Initial, EarlyData, Handshake, Application`) to match BoringSSL.
enum QuicTlsLevel {
    // Initial packet number space (ClientHello, ServerHello, HelloRetryRequest).
    Initial,
    // Handshake packet number space (EncryptedExtensions, Certificate*, Finished).
    Handshake,
    // 1-RTT packet number space (post-handshake NewSessionTicket from server to client).
    Application,
    // 0-RTT early data secret level (emitted in `QuicTlsSecrets` queue; not drained as CRYPTO).
    EarlyData,
}

// Status returned by `quic_tls_server_provide_crypto` and `quic_tls_client_provide_crypto`
// (and related QUIC-TLS progression helpers).
enum QuicTlsStatus {
    // Progress made; caller should drain outbound CRYPTO and pop queued secrets.
    Ok,
    // More inbound CRYPTO bytes are required (or empty frame at an inactive level).
    WantMore,
    // Server parsed ClientHello1 SNI with `defer_sni = true` and awaits caller credentials.
    NeedSniCredentials,
    // Handshake completed; 1-RTT secrets are queued (or already installed).
    Established,
    // Fatal failure; slot entered `Failed` and `last_alert` records the TLS alert.
    AlertError,
}

// Transport mode controlling RFC 9001 extension rules (`0x0039` transport parameters, ALPN,
// and empty `legacy_session_id`) during ClientHello and EncryptedExtensions validation.
enum QuicExtensionMode {
    // Standard TLS over TCP; rejects `quic_transport_parameters` (0x0039).
    Tcp,
    // TLS 1.3 over QUIC (RFC 9001); requires `0x0039` and empty `legacy_session_id`.
    Quic,
}

// TLS certificate format negotiated via RFC 7250 extensions (`0x0013` / `0x0014`).
enum CertificateType {
    // Standard X.509 certificate chain (default).
    X509,
    // Raw Public Key (DER SubjectPublicKeyInfo only, RFC 7250).
    RawPublicKey,
}

// Controls whether the QUIC-TLS client sends the `server_name` (SNI) extension in ClientHello.
// Note: in non-test code, only `SendIfValid` is currently referenced (`Omit` suppresses SNI).
enum TlsSniMode {
    // Send SNI if `server_name` passes `validate_sni_host_bytes` (default).
    SendIfValid,
    // Omit the `server_name` extension from ClientHello even when `server_name` is set.
    Omit,
}

// Client authentication mode for the QUIC-TLS server (`QuicTlsServer`).
// Distinct from `TlsClientAuthMode` (TCP/endpoint X.509 mTLS) and `ClientAuthMode` (abstract FSM).
enum QuicClientAuthMode {
    // Do not request a client certificate (default).
    None,
    // Request and require a client Raw Public Key (RFC 7250) certificate and CertificateVerify.
    RequireRawPublicKey,
}

// Controls whether `QuicTlsClient` sends an initial `key_share` in ClientHello1.
// `OmitInitialShareForHrr` forces a HelloRetryRequest round-trip (useful for HRR testing).
enum QuicClientKeyShareMode {
    // Include the client's preferred key share in ClientHello1 (default).
    SendInitialShare,
    // Omit `key_share` entries in ClientHello1 to trigger HelloRetryRequest from the server.
    OmitInitialShareForHrr,
}

// Server certificate/identity verification policy for `QuicTlsClient`.
// `quic_tls_client_open_with_config` validates compatibility with `server_cert_type`;
// `quic_tls_client_open` does not check that pairing at open time.
enum QuicClientVerifyMode {
    // Verify X.509 trust chain and SAN/hostname match (default; incompatible with RPK).
    VerifyTrustAndSan,
    // Skip trust/SAN/RPK identity checks (sets `insecure_skip_verify = true`).
    InsecureSkipVerify,
    // Accept RPK only if peer SPKI matches `expected_peer_spki` (requires valid RPK SPKI).
    VerifyRawPublicKeyMatch,
    // Accept any cryptographically valid RPK SPKI without pinning (RPK mode only).
    VerifyRawPublicKeyAny,
}

struct QuicCertTypeOffer {
    offered_srv_rpk: bool = false,
    offered_cli_rpk: bool = false,
}

// Post-quantum hybrid key-exchange policy passed to `quic_tls_server_open`.
// Public counterpart to internal `wing_tls_internal::ServerPqPolicy` (which lists `Disabled` first).
enum QuicServerPqMode {
    // Enable and prefer `X25519MLKEM768` (group 0x11EC) ahead of classical groups (default).
    PreferX25519Mlkem768,
    // Disable `X25519MLKEM768` and negotiate classical groups only.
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

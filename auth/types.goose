// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Public types, enums, and protocol bounds for HTTP and OAuth 2.0 authentication.
// ============================================================================
// Shared Auth Public Types (auth/types.goose)
// ----------------------------------------------------------------------------
//   ACME          -> AcmeChallenge
//   Device Grant  -> DeviceAuthResponse / DevicePollStatus / DeviceTokenResponse
//   Digest        -> DigestChallenge / DigestCredentials / DigestAuthorization / DigestAuthInfo
//   PKCE/OAuth    -> PkcePair / TokenTypeHint / IntrospectionResponse
//   DPoP/JWK/JWT  -> DPoPJwkInfo / DPoPClaims / DPoPReplayCache / Jwks / Jwt* / JweHeader
//
// Usage:
//   var claims = auth::JwtClaims { sub: "user_1", exp: 1800000000, .. };
// ============================================================================
namespace wing_auth;

import std;
import core;
import rfc.http;

namespace rfc = wing_rfc;

// ---- ACME HTTP-01 Challenges (RFC 8555 §8.1 / §8.3) ----------------------

// HTTP-01 responder table entry: one provisioned challenge per slot.
struct AcmeChallenge {
    token:    u8[..64]  = [],
    key_auth: u8[..256] = [],
}

// ---- OAuth 2.0 Device Authorization Grant (RFC 8628) ---------------------

struct DeviceAuthResponse {
    device_code:               u8[..128] = [],
    user_code:                 u8[..32]  = [],
    verification_uri:          u8[..256] = [],
    verification_uri_complete: u8[..256] = [],
    expires_in_sec:            i64       = 0,
    interval_sec:              i64       = rfc::DEFAULT_DEVICE_POLL_INTERVAL_SEC,
}

// DevicePollStatus reports the outcome of one OAuth 2.0 Device Authorization Grant poll request
// (RFC 8628 Section 3.5). Pass it to step_device_poll_interval to compute the next wait time and
// whether to keep polling.
enum DevicePollStatus {
    // User authorized the device; access_token (and optional refresh_token) are populated. Stop polling.
    Granted,
    // User has not finished approving on the second device yet. Keep polling at the same interval.
    AuthorizationPending,
    // Server asked the client to back off. step_device_poll_interval adds 5 seconds (capped at max_backoff_sec).
    SlowDown,
    // User or authorization server denied the request. Stop polling; do not retry the same device_code.
    AccessDenied,
    // The device_code expired before approval. Stop polling and start a new device authorization request.
    ExpiredToken,
    // Network error, parse failure, or unrecognized error code (parse_device_poll_error returns
    // TransportError with ok = false). step_device_poll_interval doubles the interval up to max_backoff_sec.
    TransportError,
}

struct DeviceTokenResponse {
    status:        DevicePollStatus = DevicePollStatus.TransportError,
    access_token:  u8[..4096]       = [],
    token_type:    u8[..32]         = [],
    expires_in:    i64              = -1,
    refresh_token: u8[..4096]       = [],
    scope:         u8[..256]        = [],
    error:         u8[..64]         = [],
}

// ---- HTTP Digest Access Authentication (RFC 7616) ------------------------

struct DigestChallenge {
    realm:             u8[..128] = [],
    nonce:             u8[..128] = [],
    algorithm:         u8[..32]  = "MD5", // RFC 7616 §3.4 default when omitted
    qop:               u8[..32]  = [],    // Empty by default (RFC 2069 legacy mode when omitted)
    opaque:            u8[..128] = [],
    domain:            u8[..128] = [],
    stale:             bool      = false,
    userhash:          bool      = false,
    has_explicit_algo: bool      = false,
    valid:             bool      = false,
}

struct DigestCredentials {
    username: u8[..128] = [],
    password: u8[..128] = [],
}

struct DigestAuthorization {
    username:  u8[..128] = [],
    realm:     u8[..128] = [],
    nonce:     u8[..128] = [],
    uri:       u8[..512] = [],
    response:  u8[..64]  = [],
    algorithm: u8[..32]  = "MD5",
    qop:       u8[..32]  = [],
    nc:        u8[..16]  = [],
    cnonce:    u8[..128] = [],
    opaque:    u8[..128] = [],
    userhash:  bool      = false,
    valid:     bool      = false,
}

struct DigestAuthInfo {
    nextnonce: u8[..128] = [],
    qop:       u8[..32]  = [],
    rspauth:   u8[..64]  = [],
    cnonce:    u8[..128] = [],
    nc:        u8[..16]  = [],
    valid:     bool      = false,
}

// ---- OAuth 2.0 PKCE (RFC 7636) -------------------------------------------

struct PkcePair {
    verifier:  u8[..128] = [],
    challenge: u8[..128] = [],
    method:    u8[..16]  = "S256",
}

// ---- OAuth 2.0 Introspection & Revocation (RFC 7662 / RFC 7009) ----------

// TokenTypeHint tells an OAuth 2.0 introspection (RFC 7662) or revocation (RFC 7009) endpoint
// which kind of token is being submitted so it can skip searching unrelated token stores.
// It is only an optimization hint: the server still checks both token types if the hint is wrong.
enum TokenTypeHint {
    // Omit token_type_hint from the form body.
    None,
    // Send token_type_hint=access_token.
    AccessToken,
    // Send token_type_hint=refresh_token.
    RefreshToken,
}

struct IntrospectionResponse {
    active:     bool           = false,
    scope:      u8[..256]      = [],
    client_id:  u8[..128]      = [],
    username:   u8[..128]      = [],
    token_type: u8[..32]       = [],
    sub:        u8[..128]      = [],
    iss:        u8[..128]      = [],
    jti:        u8[..128]      = [],
    aud:        u8[..128][..8] = [],
    exp:        i64            = -1,
    iat:        i64            = -1,
    nbf:        i64            = -1,
}

// ---- JSON Web Tokens & Signatures (RFC 7515 / RFC 7519 / RFC 8725) -------

const DEFAULT_JWT_LEEWAY_SECONDS: i64 = 60;
const MAX_JWT_TOKEN_LEN:          i64 = 16384;
const MAX_JWT_HEADER_PART_LEN:    i64 = 1365;
const MAX_JWT_CLAIMS_PART_LEN:    i64 = 8192;

// JwtAlg names the JWS/JWT signing algorithm declared in the JOSE "alg" header or expected by
// JwtValidationOptions.expected_alg.
//
// In practice, HS* uses a shared secret (symmetric), EdDSA/ES* use small asymmetric elliptic-curve
// signatures, and RS*/PS* use larger RSA keys (PS* uses randomized PSS padding). Always pin
// expected_alg to the algorithm your issuer actually signs with to prevent alg-confusion attacks.
enum JwtAlg {
    // "alg" was omitted in a JWK or options struct (RFC 7517 Section 4.4).
    Unspecified,
    // Explicit "none" (unsigned JWT, RFC 7518 Section 3.6). Rejected unless allow_none_alg is true
    // (RFC 8725 Section 3.1).
    None,
    // Symmetric HMAC with SHA-256 (RFC 7518 Section 3.2). Both signer and verifier hold the secret.
    HS256,
    // Symmetric HMAC with SHA-384 (RFC 7518 Section 3.2).
    HS384,
    // Symmetric HMAC with SHA-512 (RFC 7518 Section 3.2).
    HS512,
    // Asymmetric Ed25519 signature (RFC 8037 Section 3.1). Deterministic; no nonce-reuse risk.
    EdDSA,
    // Asymmetric ECDSA over P-256 with SHA-256 (RFC 7518 Section 3.4).
    ES256,
    // Asymmetric ECDSA over P-384 with SHA-384 (RFC 7518 Section 3.4).
    ES384,
    // Asymmetric RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518 Section 3.3). Widely supported legacy RSA.
    RS256,
    // Asymmetric RSASSA-PKCS1-v1_5 with SHA-384 (RFC 7518 Section 3.3).
    RS384,
    // Asymmetric RSASSA-PKCS1-v1_5 with SHA-512 (RFC 7518 Section 3.3).
    RS512,
    // Asymmetric RSASSA-PSS with SHA-256 and MGF1-SHA-256 (RFC 7518 Section 3.5).
    PS256,
    // Asymmetric RSASSA-PSS with SHA-384 and MGF1-SHA-384 (RFC 7518 Section 3.5).
    PS384,
    // Asymmetric RSASSA-PSS with SHA-512 and MGF1-SHA-512 (RFC 7518 Section 3.5).
    PS512,
    // Unrecognized or unsupported "alg" string (RFC 7515 Section 4.1.1). Verifiers reject it.
    Unknown,
}

// JwtError reports why JWT parsing or verification failed (JwtError.None on success).
// Return HTTP 401 for token-level failures in web APIs; keep the exact reason in server logs only
// if you do not want to reveal issuer/audience expectations to callers.
enum JwtError {
    // Parsing and all enabled checks passed.
    None,
    // Wrong dot-separated structure (compact JWS requires exactly 3 parts: header.claims.sig).
    MalformedToken,
    // One of the base64url segments failed decoding (or contained invalid characters/padding).
    InvalidBase64,
    // The decoded JOSE header is not valid JSON or failed header field checks.
    InvalidHeaderJson,
    // The decoded payload is not valid JSON or failed claims field checks.
    InvalidClaimsJson,
    // Header "alg" is Unknown/unsupported, or "none" when allow_none_alg is false.
    UnsupportedAlgorithm,
    // Header "alg" is valid, but does not match expected_alg or the resolved JWK's key type.
    AlgorithmMismatch,
    // Cryptographic signature or HMAC verification failed.
    SignatureInvalid,
    // Token is past exp (accounting for leeway_seconds or min_remaining_ttl_seconds), or exp is
    // missing when require_exp is true.
    TokenExpired,
    // nbf is in the future beyond now + leeway_seconds (or missing when require_nbf is true).
    TokenNotYetValid,
    // iss claim does not match expected_issuer / allowed_issuers.
    IssuerMismatch,
    // aud claim does not match expected_audience / allowed_audiences (or is unexpectedly present).
    AudienceMismatch,
    // sub claim does not match expected_subject.
    SubjectMismatch,
    // No matching key in JWKS for the token's kid (or anonymous lookup failed because JWKS does
    // not hold exactly one valid key overall, or that key has a non-empty kid).
    KeyNotFound,
    // Header "crit" lists an extension not present in supported_crit (or uses unsupported b64=false).
    CriticalHeaderUnsupported,
    // Header "typ" does not match expected_typ (RFC 8725 Section 3.11 / RFC 9068).
    TypeMismatch,
}

struct CritParam {
    name: u8[..32] = [],
}

struct JwtHeader {
    alg:     JwtAlg         = JwtAlg.HS256,
    typ:     u8[..32]       = "JWT",
    kid:     u8[..64]       = [],
    cty:     u8[..32]       = [],
    crit:    CritParam[..8] = [],
    b64:     bool           = true,
    has_b64: bool           = false,
}

struct JwtClaimItem {
    key:      u8[..64]  = [],
    val_str:  u8[..256] = [],
    val_num:  i64       = 0,
    val_bool: bool      = false,
    is_num:   bool      = false,
    is_bool:  bool      = false,
}

struct JwtClaims {
    iss:           u8[..128]          = [],
    sub:           u8[..128]          = [],
    aud:           u8[..128]          = [],
    audiences:     u8[..128][..8]     = [],
    jti:           u8[..64]           = [],
    exp:           i64                = -1,
    nbf:           i64                = -1,
    iat:           i64                = -1,
    cnf_jkt:       u8[..128]          = [],
    custom_claims: JwtClaimItem[..16] = [],
    raw_payload:   u8[..8192]         = [],
}

struct JwtValidationOptions {
    expected_alg:              JwtAlg         = JwtAlg.HS256,
    expected_issuer:           u8[..128]      = [],
    expected_audience:         u8[..128]      = [],
    expected_subject:          u8[..128]      = [],
    expected_typ:              u8[..32]       = [],  // RFC 8725 §3.11 & RFC 9068: Explicit type verification
    supported_crit:            CritParam[..8] = [],  // RFC 7515 §4.1.11 / RFC 8725 §3.8: Supported critical parameters
    allowed_issuers:           u8[..128][..4] = [],
    allowed_audiences:         u8[..128][..4] = [],
    leeway_seconds:            i64            = DEFAULT_JWT_LEEWAY_SECONDS,
    min_remaining_ttl_seconds: i64            = 0,
    require_exp:               bool           = true,
    require_nbf:               bool           = false,
    allow_none_alg:            bool           = false, // RFC 8725 §3.1: Strictly false by default
    validate_aud_when_present: bool           = true,  // RFC 7519 §4.1.3: Reject non-empty aud when unconfigured
}

// ---- JSON Web Encryption (RFC 7516 / RFC 7518) ---------------------------

struct JweHeader {
    alg:     u8[..16]  = [],
    enc:     u8[..16]  = [],
    kid:     u8[..64]  = [],
    apu:     u8[..128] = [],
    apv:     u8[..128] = [],
    epk_kty: u8[..8]   = [],
    epk_crv: u8[..16]  = [],
    epk_x:   u8[..96]  = [],
    epk_y:   u8[..96]  = [],
    has_epk: bool      = false,
}

// ---- JSON Web Keys & Key Sets (RFC 7517 / RFC 7518 / RFC 8037) -----------

// JwkKeyType identifies the key family ("kty") stored in a JwksKey (RFC 7517 / RFC 7518 / RFC 8037).
// It tells verifiers which public/symmetric fields of JwksKey are populated.
enum JwkKeyType {
    // Missing or unsupported "kty"; verify_jwt will not accept this key.
    Unknown,
    // Octet Key Pair (RFC 8037): uses public_key for Ed25519 (EdDSA).
    OKP,
    // Symmetric octet sequence (RFC 7518): uses symmetric_key for HMAC (HS256/HS384/HS512).
    Oct,
    // Elliptic Curve (RFC 7518): uses crv, ec_x, and ec_y for ECDSA (ES256/ES384).
    EC,
    // RSA key (RFC 7518): uses rsa_n and rsa_e for RS* and PS* algorithms.
    RSA,
}

const JWK_OP_SIGN:    u8 = 1;
const JWK_OP_VERIFY:  u8 = 2;
const JWK_OP_ENCRYPT: u8 = 4;

struct JwksKey {
    kty:              JwkKeyType = JwkKeyType.Unknown,
    crv:              u8[..32]   = "",
    alg:              JwtAlg     = JwtAlg.Unspecified,
    use:              u8[..16]   = "",
    kid:              u8[..64]   = [],
    symmetric_key:    u8[..128]  = [],
    public_key:       u8[32]     = [0; 32],
    ec_x:             u8[..48]   = [],
    ec_y:             u8[..48]   = [],
    rsa_n:            u8[..512]  = [],
    rsa_e:            u8[..8]    = [],
    x5t_s256:         u8[..44]   = [],
    key_ops:          u8         = 0,
    valid:            bool       = false,
    has_invalid_type: bool       = false,
}

struct Jwks {
    keys: JwksKey[..64] = [],
}

// ---- OAuth 2.0 DPoP (RFC 9449) -------------------------------------------

struct DPoPClaims {
    jti:     u8[..512]  = [],
    htm:     u8[..16]   = [],
    htu:     u8[..2048] = [],
    iat:     i64        = -1,
    nonce:   u8[..512]  = [],
    ath:     u8[..64]   = [],
    jkt:     u8[..64]   = [],
    has_iat: bool       = false,
}

struct DPoPJwkInfo {
    valid:           bool      = true,
    kty_ok:          bool      = false,
    has_private_key: bool      = false,
    kty:             u8[..8]   = [],
    alg:             u8[..16]  = [],
    crv:             u8[..16]  = [],
    x:               u8[..96]  = [],
    y:               u8[..96]  = [],
    n:               u8[..768] = [],
    e:               u8[..16]  = [],
}

struct DPoPJtiEntry {
    jkt_hash:       u8[32] = [0; 32],
    jti_hash:       u8[32] = [0; 32],
    expires_at_sec: i64    = 0,
    last_used_seq:  u64    = 0,
}

// Invariant(replay-cache): Tracks replay order solely via entries and monotonic next_seq without
// a separate head cursor that can drift out of sync during compaction.
struct DPoPReplayCache {
    entries:  DPoPJtiEntry[..1024] = [],
    next_seq: u64                  = 0,
}

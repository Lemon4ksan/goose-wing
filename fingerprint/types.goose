// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Fingerprint Shared Data Types ===
//
// Shared structs and enums for JA4/JA4H, Akamai HTTP/2, p0f v3, and client profiles.
//
// Module map:
//   types.goose (this file) -> imported by ja4, akamai, p0f, profile, and *_internal
//   JA4H types     -> Ja4hFlags
//   Akamai types   -> AkamaiSetting, AkamaiPriorityFrame, AkamaiFingerprint, AkamaiAnomaly
//   p0f v3 types   -> P0fWindowType, P0fTcpOption, P0fQuirks, P0fSignature, P0fSocketOpts
//   Profile types  -> Profile, CipherSuite, H2Settings, TlsFingerprintSpec,
//                     TlsWireConfig, H2WireConfig, TcpWireConfig, WireShapingConfig,
//                     ClientProfile, Ja4Options, Ja4hOptions
//
// Usage:
//   let flags = fingerprint::Ja4hFlags { has_cookie: false, has_referer: false };
//   var fp = fingerprint::AkamaiFingerprint { window_update: 15663105, .. };
namespace wing_fingerprint;

import std;
import http.headers;
import rfc.h3_quic;

namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- JA4H Types ------------------------------------------------------------

// Presence flags for HTTP headers excluded from the JA4H header count.
struct Ja4hFlags {
    has_cookie:  bool = false,
    has_referer: bool = false,
}

// ---- Akamai HTTP/2 Types ---------------------------------------------------

// Single HTTP/2 parameter within the initial SETTINGS frame.
struct AkamaiSetting {
    id:  u16 = 0,
    val: u32 = 0,
}

// Stream priority dependency declared during HTTP/2 connection setup.
struct AkamaiPriorityFrame {
    stream_id:     u32 = 0,
    exclusive:     u8  = 0, // 0 or 1
    dep_stream_id: u32 = 0,
    weight:        u16 = 0, // 1 to 256
}

// Complete Akamai HTTP/2 Client Fingerprint specification.
struct AkamaiFingerprint {
    settings:        AkamaiSetting[..16]      = [],
    window_update:   u32                      = 0, // Stream 0 window increment (0 if omitted)
    priority_frames: AkamaiPriorityFrame[..8] = [],
    pseudo_headers:  u8[..8]                  = [], // Initial chars: e.g. ['m', 'a', 's', 'p']
}

// Classification of HTTP/2 Akamai fingerprint mismatches returned by detect_akamai_anomaly.
// Default/success value is None. Checks run in declaration order and return the first mismatch found.
enum AkamaiAnomaly {
    // Observed pseudo-headers, stream 0 WINDOW_UPDATE, and SETTINGS match the expected profile.
    None,
    // Observed pseudo_headers does not contain all four letters 'm', 'a', 's', and 'p'.
    MissingPseudoHeaders,
    // All four pseudo-headers are present, but their order differs from a non-empty expected order.
    PseudoHeaderOrderMismatch,
    // Connection-level (stream 0) WINDOW_UPDATE increment differs from expected.window_update.
    WindowUpdateAnomaly,
    // SETTINGS parameter count, IDs, values, or frame order differ from expected.settings.
    SettingsMismatch,
}

// ---- p0f v3 TCP SYN Types --------------------------------------------------

// Window size expression kind parsed from field 4 of a p0f v3 TCP SYN signature.
// In P0fSignature the default is Mss (with window_size = 20). On parse error,
// parse_p0f_window_size returns (Normal, 0, false).
enum P0fWindowType {
    // Exact numeric window size in bytes (e.g. "65535", "8192").
    Normal,
    // Multiple of MSS (e.g. "mss*20"). Matches either the same Mss rule or Normal == mss * N.
    Mss,
    // Multiple of MTU (e.g. "mtu*4"). Uses mss + 40 (IPv4) or mss + 60 (IPv6) when matching Normal.
    Mtu,
    // Modulo constraint ("mod*N" or "%N", N >= 1). Matches when actual.window_size % N == 0.
    Mod,
    // Wildcard window ("*"). Matches any observed window size.
    Any,
}

// Canonical TCP option identifiers stored in p0f v3 layout order (P0fSignature.options).
// Variant order is package-local and does not equal raw TCP option kind numbers (e.g. TS is 8 on wire).
enum P0fTcpOption {
    // End of option list (TCP kind 0; "eol" or "eol+N"). The trailing pad byte count N is not retained.
    Eol,
    // No operation / padding (TCP kind 1; "nop").
    Nop,
    // Maximum segment size (TCP kind 2; "mss").
    Mss,
    // Window scale (TCP kind 3; "ws").
    Ws,
    // SACK permitted (TCP kind 4; "sok").
    Sok,
    // Selective acknowledgment block (TCP kind 5; "sack").
    Sack,
    // Timestamps (TCP kind 8; "ts").
    Ts,
    // Recognizes "dat" or "?N" (0..255) on parse; also returned with ok=false for invalid tokens.
    Unknown,
}

// Canonical TCP Quirks recognized in p0f v3.
struct P0fQuirks {
    df:         bool = false, // Don't Fragment bit set
    id_plus:    bool = false, // IP ID non-zero when DF set
    id_minus:   bool = false, // IP ID zero when DF NOT set
    ecn:        bool = false, // ECN flags set (ECE/CWR)
    zero_plus:  bool = false, // Reserved bits non-zero
    flow:       bool = false, // IPv6 flow label non-zero
    seq_minus:  bool = false, // Sequence number zero
    ack_plus:   bool = false, // ACK non-zero in pure SYN
    ack_minus:  bool = false, // ACK zero in SYN+ACK
    uptr_plus:  bool = false, // Urgent pointer non-zero
    urgf_plus:  bool = false, // URG flag set
    pushf_plus: bool = false, // PUSH flag set
    ts1_minus:  bool = false, // Own timestamp zero
    ts2_plus:   bool = false, // Peer timestamp non-zero in initial SYN
    opt_plus:   bool = false, // Trailing data after EOL
    expt:       bool = false, // Experimental option ID (253, 254)
    bad:        bool = false, // Malformed option
}

// Complete parsed p0f v3 TCP SYN signature structure (8 fields).
// format: ver:ittl:olen:mss:wsize,scale:olayout:quirks:pclass
struct P0fSignature {
    ip_version:    u8                 = 0,     // 4, 6, or 0 (wildcard '*')
    ttl:           u8                 = 64,    // Initial TTL (e.g. 64, 128)
    has_ttl_minus: bool               = false, // TTL tolerance wildcard (e.g. '64-')
    ip_opt_len:    u8                 = 0,     // Length of IP options (usually 0)
    mss:           i32                = -1,    // MSS value or -1 for wildcard '*'
    window_type:   P0fWindowType      = P0fWindowType.Mss,
    window_size:   i32                = 20, // Value or multiplier
    window_scale:  i16                = 10, // Scale factor (0..14, or -1 for any)
    options:       P0fTcpOption[..16] = [], // Ordered TCP options
    quirks:        P0fQuirks          = P0fQuirks { .. },
    payload:       u8[..8]            = [], // "0", "+", or "*"
}

// Concrete OS socket parameters derived from a p0f signature.
struct P0fSocketOpts {
    ttl:                 u8   = 64,
    dont_fragment:       bool = true,
    receive_buffer_size: i32  = 262144,
}

// ---- Client Persona & Settings Types ---------------------------------------

// Client identity profile mode.
// Presets configure HTTP headers, Akamai HTTP/2, p0f, JA4 calculation/export, and TLS
// shaping flags (`grease_enabled`, `compress_certificate`, PQ groups). The PureGoose TLS
// ClientHello emits a fixed TLS 1.3 cipher suite list rather than the preset cipher order.
// Default on ClientProfile is Wing.
enum Profile {
    // Authentic Wing zero-heap engine identity. Default profile.
    Wing,
    // Google Chrome 131 browser preset.
    Chrome,
    // Mozilla Firefox 133 browser preset.
    Firefox,
    // Apple Safari 18 browser preset.
    Safari,
    // Caller-supplied custom profile without built-in browser defaults.
    Custom,
    // Minimal raw client profile with no default persona headers.
    None,
}

// Named TLS 1.3 and TLS 1.2 AEAD cipher suites (RFC 8446 Appendix B.4, RFC 5289, RFC 7905).
// Distinct from net/driver/smartnic.goose SmartNicCipherSuite.
// Variant order is package-local; use u16_to_cipher_suite / cipher_suite_to_u16 for wire IDs.
enum CipherSuite {
    // Any RFC 8701 GREASE code point on decode; cipher_suite_to_u16 always emits 0x0A0A.
    Grease,
    // TLS_AES_128_GCM_SHA256 (0x1301, TLS 1.3).
    TlsAes128GcmSha256,
    // TLS_AES_256_GCM_SHA384 (0x1302, TLS 1.3).
    TlsAes256GcmSha384,
    // TLS_CHACHA20_POLY1305_SHA256 (0x1303, TLS 1.3).
    TlsChacha20Poly1305Sha256,
    // TLS_AES_128_CCM_SHA256 (0x1304, TLS 1.3).
    TlsAes128CcmSha256,
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xC02B, TLS 1.2).
    TlsEcdheEcdsaWithAes128GcmSha256,
    // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (0xC02C, TLS 1.2).
    TlsEcdheEcdsaWithAes256GcmSha384,
    // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xC02F, TLS 1.2).
    TlsEcdheRsaWithAes128GcmSha256,
    // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (0xC030, TLS 1.2).
    TlsEcdheRsaWithAes256GcmSha384,
    // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA8, TLS 1.2).
    TlsEcdheRsaWithChacha20Poly1305Sha256,
    // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCA9, TLS 1.2).
    TlsEcdheEcdsaWithChacha20Poly1305Sha256,
    // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (0x009E, TLS 1.2).
    TlsDheRsaWithAes128GcmSha256,
    // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (0x009F, TLS 1.2).
    TlsDheRsaWithAes256GcmSha384,
    // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xCCAA, TLS 1.2).
    TlsDheRsaWithChacha20Poly1305Sha256,
    // Unrecognized cipher suite ID; cipher_suite_to_u16 maps Unknown to 0.
    Unknown,
}

// HTTP/2 protocol settings for the persona.
struct H2Settings {
    header_table_size:      u32 = 65536,
    enable_push:            u32 = 0,
    max_concurrent_streams: u32 = 100,
    initial_window_size:    u32 = 6291456,
    max_frame_size:         u32 = 16384,
    max_header_list_size:   u32 = 262144,
}

// TLS ClientHello specification for JA4 fingerprinting and transport configuration.
struct TlsFingerprintSpec {
    ciphers:            u16[..32] = [],
    extensions:         u16[..32] = [],
    supported_versions: u16[..8]  = [],
    sig_algorithms:     u16[..16] = [],
    alpn:               u8[..16]  = [],
    supported_groups:   u16[..16] = [],
    ec_point_formats:   u8[..4]   = [],
    grease_enabled:     bool      = false,
}

// Wire-shaping TLS ClientHello configuration exported from a ClientProfile.
struct TlsWireConfig {
    ciphers:              u16[..32]         = [],
    cipher_suites:        CipherSuite[..32] = [],
    extensions:           u16[..32]         = [],
    supported_versions:   u16[..8]          = [],
    supported_groups:     u16[..16]         = [],
    ec_point_formats:     u8[..4]           = [],
    sig_algorithms:       u16[..16]         = [],
    alpn:                 u8[..16]          = [],
    grease_enabled:       bool              = false,
    grease_cipher:        u16               = 0,
    grease_extension:     u16               = 0,
    grease_extension_end: u16               = 0,
    grease_version:       u16               = 0,
    grease_group:         u16               = 0,
}

// Wire-shaping HTTP/2 connection and request ordering configuration exported from a ClientProfile.
struct H2WireConfig {
    settings:              AkamaiSetting[..16]      = [],
    h2_settings:           H2Settings               = H2Settings { .. },
    window_update:         u32                      = 0,
    priority_frames:       AkamaiPriorityFrame[..8] = [],
    pseudo_header_order:   u8[..8]                  = [],
    no_rfc7540_priorities: bool                     = false,
}

// Wire-shaping TCP SYN and socket configuration exported from a p0f signature.
struct TcpWireConfig {
    ip_version:          u8                 = 0,
    ttl:                 u8                 = 64,
    dont_fragment:       bool               = true,
    mss:                 i32                = 1460,
    window_size:         i32                = 65535,
    window_scale:        i16                = 10,
    receive_buffer_size: i32                = 262144,
    ecn:                 bool               = false,
    options:             P0fTcpOption[..16] = [],
    quirks:              P0fQuirks          = P0fQuirks { .. },
    tcp_nodelay:         bool               = true,
    tcp_keepalive:       bool               = true,
}

// Combined TLS, HTTP/2, and TCP wire-shaping configuration exported from a ClientProfile.
struct WireShapingConfig {
    tls: TlsWireConfig = TlsWireConfig { .. },
    h2:  H2WireConfig  = H2WireConfig { .. },
    tcp: TcpWireConfig = TcpWireConfig { .. },
}

// Client profile specification governing outbound request appearance and wire fingerprint.
struct ClientProfile {
    kind:                      Profile            = Profile.Wing,
    user_agent:                u8[..256]          = [],
    accept:                    u8[..192]          = [],
    accept_encoding:           u8[..64]           = [],
    accept_language:           u8[..64]           = [],
    upgrade_insecure_requests: u8[..8]            = [],
    extra_headers:             http::HeaderMap    = http::HeaderMap { .. },
    h2:                        H2Settings         = H2Settings { .. },
    h3:                        rfc::H3Settings    = rfc::H3Settings { .. },
    tls:                       TlsFingerprintSpec = TlsFingerprintSpec { .. },
    p0f:                       P0fSignature       = P0fSignature { .. },
    akamai:                    AkamaiFingerprint  = AkamaiFingerprint { .. },
}

// Options controlling JA4 TLS fingerprint generation from a ClientProfile.
struct Ja4Options {
    is_quic: bool = false,
    sni:     bool = true,
}

// Options controlling JA4H HTTP fingerprint generation from a ClientProfile.
struct Ja4hOptions {
    has_cookie:  bool = false,
    has_referer: bool = false,
}

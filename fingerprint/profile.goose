// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Coordinated Client Profile Engine ===
//
// Bundles TLS, Akamai HTTP/2, p0f v3, and default HTTP headers into one ClientProfile.
//
// Composition:
//   ClientProfile
//     +-- TlsFingerprintSpec -> to_tls_wire_config / ja4()
//     +-- AkamaiFingerprint  -> to_h2_wire_config  / format_akamai() / akamai_hash()
//     +-- P0fSignature       -> to_tcp_wire_config / format_p0f()
//     +-- http::HeaderMap    -> ja4h() / set_header() / set_user_agent()
//
// Usage:
//   var profile = fingerprint::wing_default_profile();
//   let ja4_str = fingerprint::ja4(profile);
//   let akamai_md5 = fingerprint::akamai_hash(profile);
//   let p0f_str = fingerprint::format_p0f(profile);
namespace wing_fingerprint;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.tls;
import rfc.h2;
import http.headers;
import http.headers.lexical;
import .types;
import .ja4;
import .p0f;
import .akamai;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- Profile Metadata ------------------------------------------------------

// Returns the canonical User-Agent string associated with a `Profile` preset.
fn user_agent(profile: Profile) -> const u8[:] {
    return match profile {
        Wing => "Wing/1.0 (Goose Zero-Heap Systems Engine) NetStack/7.0",
        Chrome => "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
        Firefox => "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
        Safari => "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Version/18.0 Safari/605.1.15",
        Custom => "Wing/1.0 (Custom Profile)",
        None => "goose-wing/0.1",
        _ => "Wing/1.0",
    };
}

// Returns the display name of a `Profile` preset.
fn name(profile: Profile) -> const u8[:] {
    return match profile {
        Wing => "Wing",
        Chrome => "Chrome",
        Firefox => "Firefox",
        Safari => "Safari",
        Custom => "Custom",
        None => "None",
        _ => "Wing",
    };
}

// ---- Profile Constructors --------------------------------------------------

inline fn try_fill_u16_list<B>(dst: B&, src: const u16[:]) -> bool {
    for v in src {
        guard dst.try_push(v) else { return false; }
    }
    return true;
}

fn try_populate_tls_spec(
    tls:            TlsFingerprintSpec&,
    versions:       const u16[:],
    ciphers:        const u16[:],
    extensions:     const u16[:],
    sig_algorithms: const u16[:],
    groups:         const u16[:],
    ec_formats:     const u8[:],
    alpn:           const u8[:],
    grease_enabled: bool,
) -> bool {
    let saved = copy(tls);
    var committed = false;
    defer if !committed { tls = saved; };

    tls = TlsFingerprintSpec { grease_enabled: grease_enabled, .. };
    guard try_fill_u16_list(tls.supported_versions, versions)
        && try_fill_u16_list(tls.ciphers, ciphers)
        && try_fill_u16_list(tls.extensions, extensions)
        && try_fill_u16_list(tls.sig_algorithms, sig_algorithms)
        && try_fill_u16_list(tls.supported_groups, groups)
        && tls.ec_point_formats.try_set(ec_formats)
        && tls.alpn.try_set(alpn) else {
        return false;
    }
    committed = true;
    return true;
}

fn try_populate_profile_headers(
    p:          ClientProfile&,
    ua:         const u8[:],
    accept:     const u8[:],
    enc:        const u8[:],
    lang:       const u8[:],
    upgrade_ir: const u8[:],
) -> bool {
    let saved = copy(p);
    var committed = false;
    defer if !committed { p = saved; };

    guard p.user_agent.try_set(ua)
        && p.accept.try_set(accept)
        && p.accept_encoding.try_set(enc)
        && p.accept_language.try_set(lang)
        && p.upgrade_insecure_requests.try_set(upgrade_ir) else {
        return false;
    }
    committed = true;
    return true;
}

// Constructs the authentic Wing profile with modern TLS 1.3/1.2 suites, HTTP/2, HTTP/3, and p0f specs.
fn wing_default_profile() -> ClientProfile {
    var p = ClientProfile {
        kind:   Profile.Wing,
        h2:     H2Settings { .. },
        h3:     rfc::H3Settings { .. },
        tls:    TlsFingerprintSpec { .. },
        p0f:    wing_p0f_signature(),
        akamai: akamai_wing_preset(),
        ..
    };

    let vers:   u16[2]  = [0x0304, 0x0303];
    let ciph:   u16[9]  = [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca8, 0xcca9];
    let exts:   u16[10] = [0x0000, 0x000a, 0x000b, 0x000d, 0x0010, 0x0017, 0x001b, 0x002b, 0x002d, 0x0033];
    let sigs:   u16[8]  = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
    let groups: u16[3]  = [rfc::GROUP_X25519, rfc::GROUP_SECP256R1, rfc::GROUP_SECP384R1];
    let ecf:    u8[1]   = [0];

    let ok_hdr = try_populate_profile_headers(
        p,
        user_agent(Profile.Wing),
        "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "zstd, gzip, br",
        "en-US,en;q=0.9",
        "1",
    );
    let ok_tls = try_populate_tls_spec(
        p.tls, vers[..], ciph[..], exts[..], sigs[..], groups[..], ecf[..], "h2", false,
    );
    assert(ok_hdr && ok_tls && validate_and_filter_profile(p));
    return p;
}

// Constructs the Google Chrome 131 browser persona with GREASE, HTTP/2, and Windows p0f specs.
fn chrome_profile() -> ClientProfile {
    var p = ClientProfile {
        kind: Profile.Chrome,
        p0f:  windows_p0f_signature(),
        ..
    };
    let ak = akamai_chrome_preset();
    set_akamai(p, ak);

    let vers: u16[3]  = [0x3A3A, 0x0304, 0x0303];
    let ciph: u16[10] = [0x0A0A, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8];
    let exts: u16[17] = [
        0x1A1A, 0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005,
        0x000D, 0x0012, 0x0033, 0x002D, 0x002B, 0x001B, 0x4469, 0x2A2A,
    ];
    let sigs:   u16[8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
    let groups: u16[4] = [0x0A0A, rfc::GROUP_X25519, rfc::GROUP_SECP256R1, rfc::GROUP_SECP384R1];
    let ecf:    u8[1]  = [0];

    let ok_hdr = try_populate_profile_headers(
        p,
        user_agent(Profile.Chrome),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "gzip, deflate, br, zstd",
        "en-US,en;q=0.9",
        "",
    );
    let ok_tls = try_populate_tls_spec(
        p.tls, vers[..], ciph[..], exts[..], sigs[..], groups[..], ecf[..], "h2", true,
    );
    assert(ok_hdr && ok_tls && validate_and_filter_profile(p));
    return p;
}

// Constructs the Mozilla Firefox 133 browser persona with TLS 1.3/1.2, HTTP/2, and Windows p0f specs.
fn firefox_profile() -> ClientProfile {
    var p = ClientProfile {
        kind: Profile.Firefox,
        p0f:  windows_p0f_signature(),
        ..
    };
    let ak = akamai_firefox_preset();
    set_akamai(p, ak);

    let vers: u16[2] = [0x0304, 0x0303];
    let ciph: u16[9] = [0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030];
    let exts: u16[14] = [
        0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0023, 0x0010, 0x0005,
        0x0022, 0x0033, 0x002B, 0x000D, 0x002D, 0x001C,
    ];
    let sigs:   u16[8] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501];
    let groups: u16[3] = [rfc::GROUP_X25519, rfc::GROUP_SECP256R1, rfc::GROUP_SECP384R1];
    let ecf:    u8[1]  = [0];

    let ok_hdr = try_populate_profile_headers(
        p,
        user_agent(Profile.Firefox),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "gzip, deflate, br, zstd",
        "en-US,en;q=0.5",
        "",
    );
    let ok_tls = try_populate_tls_spec(
        p.tls, vers[..], ciph[..], exts[..], sigs[..], groups[..], ecf[..], "h2", false,
    );
    assert(ok_hdr && ok_tls && validate_and_filter_profile(p));
    return p;
}

// Constructs the Apple Safari 18 browser persona with GREASE, HTTP/2, and Darwin p0f specs.
fn safari_profile() -> ClientProfile {
    var p = ClientProfile {
        kind: Profile.Safari,
        p0f:  darwin_p0f_signature(),
        ..
    };
    let ak = akamai_safari_preset();
    set_akamai(p, ak);

    let vers: u16[3]  = [0x7A7A, 0x0304, 0x0303];
    let ciph: u16[10] = [0x4A4A, 0x1301, 0x1302, 0x1303, 0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8];
    let exts: u16[15] = [
        0x5A5A, 0x0000, 0x0017, 0xFF01, 0x000A, 0x000B, 0x0010, 0x0005,
        0x000D, 0x0012, 0x0033, 0x002D, 0x002B, 0x001B, 0x6A6A,
    ];
    let sigs:   u16[8] = [0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0501, 0x0806];
    let groups: u16[4] = [0x4A4A, rfc::GROUP_X25519, rfc::GROUP_SECP256R1, rfc::GROUP_SECP384R1];
    let ecf:    u8[1]  = [0];

    let ok_hdr = try_populate_profile_headers(
        p,
        user_agent(Profile.Safari),
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "gzip, deflate, br",
        "en-US,en;q=0.9",
        "",
    );
    let ok_tls = try_populate_tls_spec(
        p.tls, vers[..], ciph[..], exts[..], sigs[..], groups[..], ecf[..], "h2", true,
    );
    assert(ok_hdr && ok_tls && validate_and_filter_profile(p));
    return p;
}

// Returns true only for PFS + AEAD TLS 1.3 and TLS 1.2 cipher suites (RFC 9113 Section 9.2.2).
// Rejects RSA key exchange, CBC, SHA-1, RC4, 3DES, NULL, and export/weak suites.
fn is_allowed_tls_cipher(cipher_id: u16) -> bool {
    return match cipher_id {
        0x1301 => true, // TLS_AES_128_GCM_SHA256
        0x1302 => true, // TLS_AES_256_GCM_SHA384
        0x1303 => true, // TLS_CHACHA20_POLY1305_SHA256
        0x1304 => true, // TLS_AES_128_CCM_SHA256
        0xC02B => true, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xC02C => true, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xC02F => true, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xC030 => true, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xCCA8 => true, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0xCCA9 => true, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0x009E => true, // TLS_DHE_RSA_WITH_AES_128_GCM_SHA256
        0x009F => true, // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384
        0xCCAA => true, // TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        _ => false,
    };
}

// Maps a 16-bit TLS wire cipher suite code point (or RFC 8701 GREASE value) to `CipherSuite`.
fn u16_to_cipher_suite(cipher_id: u16) -> CipherSuite {
    if rfc::is_grease_u16(cipher_id) {
        return CipherSuite.Grease;
    }
    return match cipher_id {
        0x1301 => CipherSuite.TlsAes128GcmSha256,
        0x1302 => CipherSuite.TlsAes256GcmSha384,
        0x1303 => CipherSuite.TlsChacha20Poly1305Sha256,
        0x1304 => CipherSuite.TlsAes128CcmSha256,
        0xC02B => CipherSuite.TlsEcdheEcdsaWithAes128GcmSha256,
        0xC02C => CipherSuite.TlsEcdheEcdsaWithAes256GcmSha384,
        0xC02F => CipherSuite.TlsEcdheRsaWithAes128GcmSha256,
        0xC030 => CipherSuite.TlsEcdheRsaWithAes256GcmSha384,
        0xCCA8 => CipherSuite.TlsEcdheRsaWithChacha20Poly1305Sha256,
        0xCCA9 => CipherSuite.TlsEcdheEcdsaWithChacha20Poly1305Sha256,
        0x009E => CipherSuite.TlsDheRsaWithAes128GcmSha256,
        0x009F => CipherSuite.TlsDheRsaWithAes256GcmSha384,
        0xCCAA => CipherSuite.TlsDheRsaWithChacha20Poly1305Sha256,
        _ => CipherSuite.Unknown,
    };
}

// Maps a `CipherSuite` variant to its canonical 16-bit TLS wire code point.
fn cipher_suite_to_u16(cs: CipherSuite) -> u16 {
    return match cs {
        Grease => 0x0A0A,
        TlsAes128GcmSha256 => 0x1301,
        TlsAes256GcmSha384 => 0x1302,
        TlsChacha20Poly1305Sha256 => 0x1303,
        TlsAes128CcmSha256 => 0x1304,
        TlsEcdheEcdsaWithAes128GcmSha256 => 0xC02B,
        TlsEcdheEcdsaWithAes256GcmSha384 => 0xC02C,
        TlsEcdheRsaWithAes128GcmSha256 => 0xC02F,
        TlsEcdheRsaWithAes256GcmSha384 => 0xC030,
        TlsEcdheRsaWithChacha20Poly1305Sha256 => 0xCCA8,
        TlsEcdheEcdsaWithChacha20Poly1305Sha256 => 0xCCA9,
        TlsDheRsaWithAes128GcmSha256 => 0x009E,
        TlsDheRsaWithAes256GcmSha384 => 0x009F,
        TlsDheRsaWithChacha20Poly1305Sha256 => 0xCCAA,
        Unknown => 0,
    };
}

inline fn filter_profile_ciphers(ciphers: u16[..32]&) -> bool {
    let had_ciphers = ciphers.len > 0;
    var filtered:   u16[..32] = [];
    var real_count: i64       = 0;
    for c in ciphers {
        let is_g = rfc::is_grease_u16(c);
        guard is_g || is_allowed_tls_cipher(c) else { continue; }
        guard !filtered.contains(c) else { continue; }
        guard filtered.try_push(c) else { return false; }
        if !is_g {
            real_count += 1;
        }
    }
    ciphers = filtered;
    return !had_ciphers || real_count > 0;
}

inline fn filter_profile_versions(versions: u16[..8]&) -> bool {
    let had_versions = versions.len > 0;
    var filtered:   u16[..8] = [];
    var real_count: i64      = 0;
    for v in versions {
        let is_g = rfc::is_grease_u16(v);
        guard is_g || v == 0x0304 || v == 0x0303 else { continue; }
        guard !filtered.contains(v) else { continue; }
        guard filtered.try_push(v) else { return false; }
        if !is_g {
            real_count += 1;
        }
    }
    versions = filtered;
    return !had_versions || real_count > 0;
}

// Strips disallowed TLS cipher suites and pre-TLS 1.2 versions from `profile`.
// Returns false if a non-empty cipher or version list contains zero valid entries after filtering.
fn validate_and_filter_profile(profile: ClientProfile&) -> bool {
    let ok_ciphers = filter_profile_ciphers(profile.tls.ciphers);
    let ok_versions = filter_profile_versions(profile.tls.supported_versions);
    return ok_ciphers && ok_versions;
}

inline fn grease_u16_from_nibble(idx: u64) -> u16 {
    let nib = (idx & 0x0F) as u16;
    let b = (nib << 4) | 0x0A;
    return (b << 8) | b;
}

inline fn try_prepend_grease_u16<B>(list: B&, grease_val: u16) -> bool {
    var next = copy(list);
    next.clear();
    guard next.try_push(grease_val) else { return false; }
    for v in list {
        if !rfc::is_grease_u16(v) {
            guard next.try_push(v) else { return false; }
        }
    }
    list = next;
    return true;
}

// Rotates distinct RFC 8701 GREASE values across `ciphers`, `extensions`, `supported_versions`,
// and non-empty `supported_groups`. Rolls back `profile.tls` on capacity overflow.
fn try_rotate_profile_grease(profile: ClientProfile&, seed: u64) -> bool {
    let saved_tls = copy(profile.tls);
    var committed = false;
    defer if !committed { profile.tls = saved_tls; };

    var buf: u8[9] = [0; 9];
    goose_core::write_le_u64_at(buf[..], 0, seed);
    let i0 = core::fnv1a_64(buf[..]) % 16;
    buf[8] = 1;
    let i1 = (i0 + 1 + (core::fnv1a_64(buf[..]) % 15)) % 16;
    buf[8] = 2;
    var i2 = core::fnv1a_64(buf[..]) % 16;
    for _ in 2 {
        if i2 == i0 || i2 == i1 {
            i2 = (i2 + 1) % 16;
        }
    }
    guard try_prepend_grease_u16(profile.tls.ciphers, grease_u16_from_nibble(i0))
        && try_prepend_grease_u16(profile.tls.extensions, grease_u16_from_nibble(i1))
        && try_prepend_grease_u16(profile.tls.supported_versions, grease_u16_from_nibble(i2)) else {
        return false;
    }
    if profile.tls.supported_groups.len > 0 {
        guard try_prepend_grease_u16(profile.tls.supported_groups, grease_u16_from_nibble(i0)) else {
            return false;
        }
    }
    profile.tls.grease_enabled = true;
    committed = true;
    return true;
}

// Rotates distinct RFC 8701 GREASE values across `ciphers`, `extensions`, and `supported_versions`.
fn rotate_profile_grease(profile: ClientProfile&, seed: u64) {
    let _ = try_rotate_profile_grease(profile, seed);
}

// Constructs a completely custom, blank persona for full user control.
fn custom_profile() -> ClientProfile {
    var p = ClientProfile {
        kind: Profile.Custom,
        ..
    };
    let _ = validate_and_filter_profile(p);
    return p;
}

// Constructs a minimal / bare profile without default headers.
fn none_profile() -> ClientProfile {
    return ClientProfile {
        kind: Profile.None,
        ..
    };
}

// Constructs a profile according to the specified Profile enum.
// Governs headers, Akamai/p0f/JA4 export, and TLS shaping flags; PureGoose ClientHello
// emits a fixed TLS 1.3 cipher suite list rather than the preset cipher order.
fn new_client_profile(kind: Profile) -> ClientProfile {
    return match kind {
        Chrome => chrome_profile(),
        Firefox => firefox_profile(),
        Safari => safari_profile(),
        Custom => custom_profile(),
        None => none_profile(),
        _ => wing_default_profile(),
    };
}

// ---- Wire-Shaping Config Exporters -----------------------------------------

inline fn first_grease_u16(vals: const u16[:]) -> u16 {
    for v in vals {
        if rfc::is_grease_u16(v) {
            return v;
        }
    }
    return 0;
}

inline fn last_grease_u16(vals: const u16[:]) -> u16 {
    var found: u16 = 0;
    for v in vals {
        if rfc::is_grease_u16(v) {
            found = v;
        }
    }
    return found;
}

// Exports the TLS ClientHello wire-shaping configuration (cipher suites, extensions, groups, GREASE)
// from `profile`. When `grease_seed != 0` and GREASE is enabled, rotates GREASE code points deterministically.
fn to_tls_wire_config(profile: const ClientProfile&, grease_seed: u64 = 0) -> TlsWireConfig {
    var p = copy(profile);
    let g_ciph_init = first_grease_u16(p.tls.ciphers[..]);
    let g_ext_init = first_grease_u16(p.tls.extensions[..]);
    let g_ver_init = first_grease_u16(p.tls.supported_versions[..]);
    let g_grp_init = first_grease_u16(p.tls.supported_groups[..]);
    let uses_grease = p.tls.grease_enabled
        || g_ciph_init != 0 || g_ext_init != 0 || g_ver_init != 0 || g_grp_init != 0;

    if grease_seed != 0 && uses_grease {
        let _ = try_rotate_profile_grease(p, grease_seed);
    }

    var cfg = TlsWireConfig {
        ciphers:              copy(p.tls.ciphers),
        extensions:           copy(p.tls.extensions),
        supported_versions:   copy(p.tls.supported_versions),
        supported_groups:     copy(p.tls.supported_groups),
        ec_point_formats:     copy(p.tls.ec_point_formats),
        sig_algorithms:       copy(p.tls.sig_algorithms),
        alpn:                 copy(p.tls.alpn),
        grease_enabled:       uses_grease,
        grease_cipher:        first_grease_u16(p.tls.ciphers[..]),
        grease_extension:     first_grease_u16(p.tls.extensions[..]),
        grease_extension_end: last_grease_u16(p.tls.extensions[..]),
        grease_version:       first_grease_u16(p.tls.supported_versions[..]),
        grease_group:         first_grease_u16(p.tls.supported_groups[..]),
        ..
    };
    for c in cfg.ciphers {
        let _ = cfg.cipher_suites.try_push(u16_to_cipher_suite(c));
    }
    return cfg;
}

// Exports the HTTP/2 wire-shaping configuration (ordered SETTINGS, connection window increment,
// PRIORITY frames, and pseudo-header ordering) from `profile`.
fn to_h2_wire_config(profile: const ClientProfile&) -> H2WireConfig {
    var no_prio = false;
    for &s in profile.akamai.settings {
        if s.id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES && s.val != 0 {
            no_prio = true;
        }
    }
    return H2WireConfig {
        settings:              copy(profile.akamai.settings),
        h2_settings:           profile.h2,
        window_update:         profile.akamai.window_update,
        priority_frames:       copy(profile.akamai.priority_frames),
        pseudo_header_order:   copy(profile.akamai.pseudo_headers),
        no_rfc7540_priorities: no_prio,
    };
}

// Exports the TCP wire-shaping configuration (p0f v3 options, TTL, DF, window, MSS) from `profile`.
fn to_tcp_wire_config(profile: const ClientProfile&, base_mss: i32 = 1460) -> TcpWireConfig {
    return to_tcp_wire_config(profile.p0f, base_mss);
}

// Exports coordinated TLS, HTTP/2, and TCP wire-shaping configs from `profile`.
fn to_wire_shaping_config(
    profile:     const ClientProfile&,
    grease_seed: u64 = 0,
    base_mss:    i32 = 1460,
) -> WireShapingConfig {
    return WireShapingConfig {
        tls: to_tls_wire_config(profile, grease_seed),
        h2:  to_h2_wire_config(profile),
        tcp: to_tcp_wire_config(profile, base_mss),
    };
}

// ---- Fingerprint Computation & Profile Mutators ----------------------------

// Computes the FoxIO JA4 TLS fingerprint for this profile.
fn ja4(profile: const ClientProfile&, opts: Ja4Options = Ja4Options { .. }) -> u8[..64] {
    return compute_ja4(
        profile.tls.ciphers[..],
        profile.tls.extensions[..],
        profile.tls.supported_versions[..],
        opts.sni,
        profile.tls.alpn[..],
        profile.tls.sig_algorithms[..],
        opts.is_quic,
    );
}

// Computes the FoxIO JA4H HTTP client fingerprint for this profile under given method and parameters.
fn ja4h(
    profile:       const ClientProfile&,
    method:        const u8[:],
    proto:         const u8[:],
    opts:          Ja4hOptions    = Ja4hOptions { .. },
    cookie_names:  const u8[:][:] = [],
    cookie_values: const u8[:][:] = [],
) -> u8[..64] {
    // 5 standard profile headers + HeaderMap max 128 entries = 133 max.
    var header_names: const u8[:][..136] = [];
    if profile.user_agent.len > 0 { guard header_names.try_push("user-agent") else { return ""; } }
    if profile.accept.len > 0 { guard header_names.try_push("accept") else { return ""; } }
    if profile.accept_encoding.len > 0 { guard header_names.try_push("accept-encoding") else { return ""; } }
    if profile.accept_language.len > 0 { guard header_names.try_push("accept-language") else { return ""; } }
    if profile.upgrade_insecure_requests.len > 0 {
        guard header_names.try_push("upgrade-insecure-requests") else { return ""; }
    }

    for &e in profile.extra_headers.entries {
        guard header_names.try_push(profile.extra_headers.entry_name(e)) else { break; }
    }

    return compute_ja4h(
        method,
        proto,
        header_names[..],
        Ja4hFlags { has_cookie: opts.has_cookie, has_referer: opts.has_referer },
        profile.accept_language[..],
        cookie_names,
        cookie_values,
    );
}

// Validates and adds or overrides a header in the profile, returning false on invalid input or capacity overflow.
fn try_set_header(profile: ClientProfile&, name: const u8[:], value: const u8[:]) -> bool {
    guard http::is_valid_header_value(value) else { return false; }
    if name.eq_ascii_fold("user-agent") {
        return try_set_user_agent(profile, value);
    }
    if name.eq_ascii_fold("accept") {
        return try_set_accept(profile, value);
    }
    if name.eq_ascii_fold("accept-encoding") {
        return try_set_accept_encoding(profile, value);
    }
    if name.eq_ascii_fold("accept-language") {
        return try_set_accept_language(profile, value);
    }
    if name.eq_ascii_fold("upgrade-insecure-requests") {
        return profile.upgrade_insecure_requests.try_set(value);
    }
    return profile.extra_headers.try_set_header(name, value);
}

// Adds or overrides a header in the profile.
fn set_header(profile: ClientProfile&, name: const u8[:], value: const u8[:]) {
    let _ = try_set_header(profile, name, value);
}

// Sets a custom User-Agent in the profile, returning false on invalid value or capacity overflow.
fn try_set_user_agent(profile: ClientProfile&, ua: const u8[:]) -> bool {
    guard http::is_valid_header_value(ua) else { return false; }
    return profile.user_agent.try_set(ua);
}

// Sets a custom User-Agent in the profile.
fn set_user_agent(profile: ClientProfile&, ua: const u8[:]) {
    let _ = try_set_user_agent(profile, ua);
}

// Sets Accept header in the profile, returning false on invalid value or capacity overflow.
fn try_set_accept(profile: ClientProfile&, accept_str: const u8[:]) -> bool {
    guard http::is_valid_header_value(accept_str) else { return false; }
    return profile.accept.try_set(accept_str);
}

// Sets Accept header in the profile.
fn set_accept(profile: ClientProfile&, accept_str: const u8[:]) {
    let _ = try_set_accept(profile, accept_str);
}

// Sets Accept-Encoding header in the profile, returning false on invalid value or capacity overflow.
fn try_set_accept_encoding(profile: ClientProfile&, enc: const u8[:]) -> bool {
    guard http::is_valid_header_value(enc) else { return false; }
    return profile.accept_encoding.try_set(enc);
}

// Sets Accept-Encoding header in the profile.
fn set_accept_encoding(profile: ClientProfile&, enc: const u8[:]) {
    let _ = try_set_accept_encoding(profile, enc);
}

// Sets Accept-Language header in the profile, returning false on invalid value or capacity overflow.
fn try_set_accept_language(profile: ClientProfile&, lang: const u8[:]) -> bool {
    guard http::is_valid_header_value(lang) else { return false; }
    return profile.accept_language.try_set(lang);
}

// Sets Accept-Language header in the profile.
fn set_accept_language(profile: ClientProfile&, lang: const u8[:]) {
    let _ = try_set_accept_language(profile, lang);
}

// Configures the p0f TCP SYN signature for this profile.
fn set_p0f(profile: ClientProfile&, sig: const P0fSignature&) {
    profile.p0f = sig;
}

// Computes the p0f v3 format string for this profile.
fn format_p0f(profile: const ClientProfile&) -> u8[..256] {
    return format_p0f(profile.p0f);
}

// Configures the Akamai HTTP/2 fingerprint for this profile and resets omitted H2Settings fields cleanly.
fn set_akamai(profile: ClientProfile&, fp: const AkamaiFingerprint&) {
    profile.akamai = fp;
    profile.h2 = H2Settings { .. };
    for &s in fp.settings {
        if s.id == rfc::H2_SETTING_HEADER_TABLE_SIZE { profile.h2.header_table_size = s.val; }
        else if s.id == rfc::H2_SETTING_ENABLE_PUSH { profile.h2.enable_push = s.val; }
        else if s.id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS { profile.h2.max_concurrent_streams = s.val; }
        else if s.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE { profile.h2.initial_window_size = s.val; }
        else if s.id == rfc::H2_SETTING_MAX_FRAME_SIZE { profile.h2.max_frame_size = s.val; }
        else if s.id == rfc::H2_SETTING_MAX_HEADER_LIST_SIZE { profile.h2.max_header_list_size = s.val; }
    }
}

// Formats the Akamai HTTP/2 fingerprint string for this profile.
fn format_akamai(profile: const ClientProfile&) -> u8[..640] {
    return format_akamai(profile.akamai);
}

// Computes the 32-character hexadecimal MD5 Akamai hash for this profile.
fn akamai_hash(profile: const ClientProfile&) -> u8[..32] {
    return akamai_hash(profile.akamai);
}

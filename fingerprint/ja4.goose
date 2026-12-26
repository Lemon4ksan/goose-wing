// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === FoxIO JA4 and JA4H Fingerprinting ===
//
// Conforms to the FoxIO JA4+ specification with bounded stack buffers and zero heap.
//
// Output layout:
//   JA4:  {t|q}{ver}{d|i}{ciphers:02}{exts:02}{alpn}_{cipher_hash12}_{ext_hash12}
//   JA4H: {method2}{proto2}{c|n}{r|n}{hdrs:02}{lang4}_{hdr_hash12}_{cname12}_{cval12}
//   Delegates GREASE stripping, sorting, and SHA-256 hashing to fingerprint/internal.goose.
//
// Usage:
//   let ja4 = fingerprint::compute_ja4(ciphers, exts, versions);
//   let ja4h = fingerprint::compute_ja4h("GET", "HTTP/2", header_names);
namespace wing_fingerprint;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import .types;
import .internal;

namespace core = wing_core;
namespace fingerprint_internal = wing_fingerprint_internal;

// ---- JA4 TLS Client Fingerprint --------------------------------------------

// Computes the FoxIO JA4 TLS client fingerprint into `out` in format:
// {protocol}{version}{sni}{cipher_count}{ext_count}{alpn}_{cipher_hash}_{ext_hash}
// E.g.: "t13d1516h2_8daaf6152771_e5627efa2ab1"
fn compute_ja4<B>(
    ciphers:            const u16[:],
    extensions:         const u16[:],
    supported_versions: const u16[:],
    sni:                bool,
    alpn_protocol:      const u8[:],
    sig_algorithms:     const u16[:],
    is_quic:            bool,
    out:                B&,
) {
    out.clear();
    out.push(if is_quic { 'q' } else { 't' });
    out.append(fingerprint_internal::ja4_version_string(supported_versions));
    out.push(if sni { 'd' } else { 'i' });

    let cipher_count = fingerprint_internal::count_non_grease_u16(ciphers);
    fingerprint_internal::append_two_digits(cipher_count, out);

    let ext_count = fingerprint_internal::count_non_grease_u16(extensions);
    fingerprint_internal::append_two_digits(ext_count, out);

    fingerprint_internal::ja4_alpn_string(alpn_protocol, out);
    out.push('_');
    fingerprint_internal::append_ja4_ciphers_hash(ciphers, out);
    out.push('_');
    fingerprint_internal::append_ja4_extensions_hash(extensions, sig_algorithms, out);
}

// Computes the FoxIO JA4 TLS client fingerprint returning a fixed-capacity buffer.
fn compute_ja4(
    ciphers:            const u16[:],
    extensions:         const u16[:],
    supported_versions: const u16[:],
    sni:                bool         = true,
    alpn_protocol:      const u8[:]  = "h2",
    sig_algorithms:     const u16[:] = [],
    is_quic:            bool         = false,
) -> u8[..64] {
    var out: u8[..64] = [];
    compute_ja4(ciphers, extensions, supported_versions, sni, alpn_protocol, sig_algorithms, is_quic, out);
    return out;
}

// ---- JA4H HTTP Client Fingerprint ------------------------------------------

// Computes the FoxIO JA4H HTTP client fingerprint into `out` in format:
// {method}{version}{cookie}{referer}{header_count}{lang}_{headers_hash}_{cookie_names}_{cookie_values}
// E.g.: "ge20cn04enus_1c8f3b0e29d1_000000000000_000000000000"
fn compute_ja4h<B>(
    method:          const u8[:],
    proto:           const u8[:],
    header_names:    const u8[:][:],
    flags:           Ja4hFlags,
    accept_language: const u8[:],
    cookie_names:    const u8[:][:],
    cookie_values:   const u8[:][:],
    out:             B&,
) {
    out.clear();
    if method.len >= 2 {
        out.push(goose_core::ascii_to_lower(method[0]));
        out.push(goose_core::ascii_to_lower(method[1]));
    } else {
        out.append("00");
    }

    out.append(fingerprint_internal::ja4h_proto_string(proto));

    let header_count, resolved, headers_hash = fingerprint_internal::summarize_ja4h_headers(
        header_names,
        flags,
        cookie_names.len > 0,
    );

    out.push(if resolved.has_cookie { 'c' } else { 'n' });
    out.push(if resolved.has_referer { 'r' } else { 'n' });
    fingerprint_internal::append_two_digits(header_count, out);
    fingerprint_internal::append_ja4h_language(accept_language, out);
    out.push('_');
    out.append(headers_hash[..]);
    out.push('_');
    fingerprint_internal::append_ja4h_cookies_hash(cookie_names, cookie_values, out);
}

// Computes the FoxIO JA4H HTTP client fingerprint returning a fixed-capacity buffer.
fn compute_ja4h(
    method:          const u8[:],
    proto:           const u8[:],
    header_names:    const u8[:][:],
    flags:           Ja4hFlags      = Ja4hFlags { .. },
    accept_language: const u8[:]    = "",
    cookie_names:    const u8[:][:] = [],
    cookie_values:   const u8[:][:] = [],
) -> u8[..64] {
    var out: u8[..64] = [];
    compute_ja4h(
        method,
        proto,
        header_names,
        flags,
        accept_language,
        cookie_names,
        cookie_values,
        out,
    );
    return out;
}

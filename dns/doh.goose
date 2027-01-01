// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// DNS over HTTPS (DoH, RFC 8484) wire helpers and resolver configuration.
// Supports application/dns-message payload serialization and Base64URL query formatting.
// ============================================================================
// DNS over HTTPS Wire Helpers (dns/doh.goose, RFC 8484)
// ----------------------------------------------------------------------------
//   POST: build_query -> application/dns-message body in `out`
//   GET:  build_query -> Base64URL encode -> "<server_url>?dns=<b64url>"
//
// Usage:
//   var body: u8[..512] = [];
//   let ok = dns::build_doh_post_body("example.com", rfc::DNS_QTYPE_A, 1, body);
// ============================================================================
namespace wing_dns;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs_base;
import rfc.dns;
import .wire;
import .internal;

namespace rfc = wing_rfc;

// RFC 4648 Section 5: Base64URL sextet encoder without LUT indexing (0-BCE checkfree).
checkfree inline fn doh_b64url_sextet(v: u32) -> u8 {
    let x = v & 63;
    if x < 26 { return (x + 65) as u8; }
    if x < 52 { return (x + 71) as u8; }
    if x < 62 { return (x - 4) as u8; }
    return if x == 62 { '-' } else { '_' };
}

// RFC 4648 Section 5: Base64URL encoding without padding for public DNS wire queries (RFC 8484 Section 4.1).
// Leaves `out` unchanged on capacity failure.
checkfree fn doh_encode_base64url<B>(data: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let groups = data.len / 3;
    for g in groups {
        let n = goose_core::read_be_u24(data, g * 3);
        let chunk: u8[4] = [
            doh_b64url_sextet(n >> 18),
            doh_b64url_sextet(n >> 12),
            doh_b64url_sextet(n >> 6),
            doh_b64url_sextet(n),
        ];
        guard out.try_append(chunk[..]) else { return false; }
    }
    let tail_off = groups * 3;
    guard tail_off >= 0 && tail_off <= data.len else { return false; }
    let tail = data[tail_off..];
    if tail.len == 1 {
        let n = (tail[0] as u32) << 16;
        let chunk: u8[2] = [doh_b64url_sextet(n >> 18), doh_b64url_sextet(n >> 12)];
        guard out.try_append(chunk[..]) else { return false; }
    } else if tail.len == 2 {
        let n = ((tail[0] as u32) << 16) | ((tail[1] as u32) << 8);
        let chunk: u8[3] = [
            doh_b64url_sextet(n >> 18),
            doh_b64url_sextet(n >> 12),
            doh_b64url_sextet(n >> 6),
        ];
        guard out.try_append(chunk[..]) else { return false; }
    }
    committed = true;
    return true;
}

// Configurable DNS-over-HTTPS (DoH RFC 8484) Resolver configuration.
struct DohResolver {
    endpoint: u8[..256] = "https://cloudflare-dns.com/dns-query",
    use_post: bool      = true,
}

// Formats a DoH POST application/dns-message body for querying `domain` with `qtype`.
// Leaves `out` unchanged on failure.
fn build_doh_post_body<B>(domain: const u8[:], qtype: u16, tx_id: u16, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard build_query(domain, qtype, tx_id, out) else { return false; }
    let msg_len = out.len - saved_len;
    guard msg_len >= rfc::DNS_HEADER_LEN && msg_len <= rfc::DOH_MAX_MESSAGE_OCTETS else { return false; }
    committed = true;
    return true;
}

// Formats base64url query parameter for DoH GET request (RFC 8484 Section 4.1).
// Leaves `out` unchanged on failure.
// Defense(doh-query-sep): Selects ?dns=, dns=, or &dns= based on base_url query state;
// unconditionally appending ?dns= produces malformed duplicate '?' delimiters.
fn build_doh_get_url<B>(server_url: const u8[:], domain: const u8[:], qtype: u16, out: B&) -> bool {
    // RFC 8484 Section 3: Selection of DoH Server - URI template MUST use https:// scheme
    let base_url, _ = server_url.strip_suffix("{?dns}");
    guard base_url.starts_with_fold("https://") && base_url.len > 8 else { return false; }

    var raw_query: u8[..512] = [];
    // RFC 8484 Section 4.1: The HTTP Request - DNS ID SHOULD be 0 for HTTP cacheability
    guard build_query(domain, qtype, 0, raw_query) else { return false; }

    let sep: const u8[:] = if !base_url.contains_byte('?') {
        "?dns="
    } else if base_url[base_url.len - 1] == '?' || base_url[base_url.len - 1] == '&' {
        "dns="
    } else {
        "&dns="
    };

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(base_url) else { return false; }
    guard out.try_append(sep) else { return false; }
    guard doh_encode_base64url(raw_query[..], out) else { return false; }
    committed = true;
    return true;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP header parsing and storage (RFC 9110, RFC 9112).
// Stores names and values as offset slices into a contiguous buffer with
// dedicated lookup slots for frequent standard headers.

// === HTTP header storage and overflow layout ===
//
//   HeaderMap (value; caller-owned)                OverflowArena (root; per-connection)
//   +--------------------------------------+       +-------------------------------------+
//   | raw_buf: u8[..8192]                  |       | spill_raw: u8[>..]                  |
//   |   name/value bytes for STACK entries |       |   name/value bytes for ARENA        |
//   | entries: HeaderEntry[..128]          |       |   entries                           |
//   |   reserved selects raw_buf/spill_raw |       | spill_entries: HeaderEntry[>..]     |
//   |   next_idx chains duplicate names    |       |   reserved = HEADER_SRC_ARENA       |
//   | inline_slots[64] -> first entry index|       | spill_url: u8[>..] (URL parse)      |
//   |   0xFF = absent; chain heads         |       +-------------------------------------+
//   | header_contains_comma[] mirrors flags|                        ^
//   | bloom: negative pre-filter           |                        |
//   +--------------------------------------+                        |
//       | STACK offsets index raw_buf                              |
//       +-- ARENA entries (in entries or spill_entries) -----------+
//
// Ownership and lifetime: no heap. HeaderMap and OverflowArena are values
// whose capacities persist across keep-alive resets. ARENA offsets always
// index arena.spill_raw even when the HeaderEntry sits in map.entries, so pass
// the matching arena to spill-aware accessors and keep it alive while any view
// is used. reset_for_keep_alive clears entries and zeroizes raw_buf;
// reset_overflow_arena zeroizes spill_raw and spill_url before clearing.
//
// Usage:
//   var headers = http::HeaderMap { .. };
//   let err = http::parse_request_headers(raw_wire, headers);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core.ufcs_base;
import core.crypto.ct;
import rfc.http;
import .headers.lexical;
import .headers.perfect_hash;
import http.headers.wire_internal;
import http.headers.internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- header ascii helpers (RFC 9110 Section 5.6.3) -------------------------

// Zero-copy view into parsed wire HTTP header offsets.
struct HeaderSpan {
    name_pos: u16 = 0,
    name_len: u16 = 0,
    val_pos:  u16 = 0,
    val_len:  u16 = 0,
    id:       u8  = 0,
}

// Extracts zero-copy header name slice from backing buffer.
checkfree inline fn name_slice(s: HeaderSpan, raw: const u8[:]) -> const u8[:] {
    let start: i64 = s.name_pos;
    let end:   i64 = start + s.name_len;
    if start < 0 || start > end || end > raw.len { return ""; }
    return raw[start..end];
}

// Extracts zero-copy header value slice from backing buffer.
checkfree inline fn val_slice(s: HeaderSpan, raw: const u8[:]) -> const u8[:] {
    let start: i64 = s.val_pos;
    let end:   i64 = start + s.val_len;
    if start < 0 || start > end || end > raw.len { return ""; }
    return raw[start..end];
}

checkfree fn scan_span_field_value_end(raw: const u8[:], start: i64) -> i64, HeaderParseError {
    let n = raw.len;
    var i = start;
    while i >= 0 && i <= n - 8 {
        let w = goose_core::read_le_u64(raw, i);
        if goose_core::swar_has_ctl_or_del(w) { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = raw[i];
        if b == '\r' {
            let next = i + 1;
            if next < n && raw[next] == '\n' { return i, HeaderParseError.None; }
            return i, HeaderParseError.InvalidHeaderValue;
        }
        if b == 0 { return i, HeaderParseError.EmbeddedNull; }
        if (b < 0x20 && b != '\t') || b == 0x7F { return i, HeaderParseError.InvalidHeaderValue; }
        i += 1;
    }
    return n, HeaderParseError.InvalidHeaderValue;
}

// Zero-copy HTTP/1.x header block scanner writing validated (name, value) spans into `out`
// without allocating or copying bytes (RFC 9110 Section 5.5, RFC 9112 Section 5).
// Stops on an empty CRLF terminator line or end of `raw`; resets `out_count = 0` on error.
//
// Example:
//   raw = "Host: example.com:443\r\nProxy-Connection: Keep-Alive\r\n"
//   returns: HeaderParseError.None, out_count = 2
checkfree fn parse_header_spans(
    raw:       const u8[:],
    out:       HeaderSpan[:],
    out_count: i64&,
) -> HeaderParseError {
    out_count = 0;
    let n = raw.len;
    guard n > 0 else { return HeaderParseError.EmptyInput; }
    guard n <= 65535 else { return HeaderParseError.CapacityExceeded; }

    var pos:   i64 = 0;
    var count: i64 = 0;
    while pos >= 0 && pos < n {
        let b0 = raw[pos];
        if b0 == '\r' {
            let next = pos + 1;
            guard next < n && raw[next] == '\n' else { return HeaderParseError.InvalidHeaderValue; }
            break;
        }
        if b0 == '\n' { return HeaderParseError.InvalidHeaderValue; }
        if b0 == ' ' || b0 == '\t' {
            return if count == 0 {
                HeaderParseError.LeadingWhitespaceOnFirstHeader
            } else {
                HeaderParseError.ObsFoldForbidden
            };
        }

        let name_len = scan_tchar_prefix_len(raw[pos..]);
        let col = pos + name_len;
        guard name_len > 0 && col >= pos && col < n && raw[col] == ':' else {
            return if col >= pos && col < n && raw[col] == 0 {
                HeaderParseError.EmbeddedNull
            } else {
                HeaderParseError.InvalidHeaderName
            };
        }

        var v_start = col + 1;
        while v_start >= 0 && v_start < n && (raw[v_start] == ' ' || raw[v_start] == '\t') {
            v_start += 1;
        }
        let line_end, val_err = scan_span_field_value_end(raw, v_start);
        guard val_err == HeaderParseError.None && line_end >= v_start && line_end + 1 < n else {
            return val_err;
        }
        var v_end = line_end;
        while v_end > v_start && v_end <= n && (raw[v_end - 1] == ' ' || raw[v_end - 1] == '\t') {
            v_end -= 1;
        }
        guard count >= 0 && count < out.len else { return HeaderParseError.CapacityExceeded; }
        out[count] = HeaderSpan {
            name_pos: pos as u16,
            name_len: name_len as u16,
            val_pos:  v_start as u16,
            val_len:  (v_end - v_start) as u16,
            id:       0,
        };
        count += 1;
        pos = line_end + 2;
    }
    out_count = count;
    return HeaderParseError.None;
}

// Whether name is a credential or session header that should be stripped on
// cross-origin redirects or scheme downgrades.
fn is_heuristic_sensitive_header(name: const u8[:]) -> bool {
    // RFC 9421 Section 7.2.1: Insufficient Coverage - Strip Signature and Signature-Input on cross-origin redirects
    let n = name.len;
    guard n >= 4 && n <= 20 else { return false; }
    let key = ((n as u16) << 8) | (name[0] | 0x20);
    return match key {
        0x0464 => name.eq_ascii_fold("dpop"),
        0x0663 => name.eq_ascii_fold("cookie"),
        0x0973 => name.eq_ascii_fold("signature"),
        0x0978 => name.eq_ascii_fold("x-api-key"),
        0x0C78 => name.eq_ascii_fold("x-auth-token") ||
            name.eq_ascii_fold("x-csrf-token") ||
            name.eq_ascii_fold("x-xsrf-token"),
        0x0D61 => name.eq_ascii_fold("authorization"),
        0x0E78 => name.eq_ascii_fold("x-access-token"),
        0x0F73 => name.eq_ascii_fold("signature-input"),
        0x0F78 => name.eq_ascii_fold("x-signature-256"),
        0x1077 => name.eq_ascii_fold("www-authenticate"),
        0x1270 => name.eq_ascii_fold("proxy-authenticate"),
        0x1370 => name.eq_ascii_fold("proxy-authorization"),
        0x1478 => name.eq_ascii_fold("x-amz-security-token"),
        _ => false,
    };
}

// Appends src to out with CR, LF, and NUL bytes omitted, clamped to out.cap (RFC 9110 Section 5.5).
//
// Example:
//   src = "header\r\nvalue\0", out = []
//   out becomes "headervalue"
checkfree fn sanitize_header_bytes<B>(src: const u8[:], out: B&) {
    for b in src {
        if b != '\r' && b != '\n' && b != 0 {
            guard out.len < out.cap else { return; }
            out.push(b);
        }
    }
}

const HEX_UPPER_DIGITS: const u8[16] = [
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
];

// Go #79346 log/error control-char injection defense: Escapes control characters (< 0x20 and >= 0x7F)
// in untrusted header and protocol tokens for safe diagnostic logging without CRLF injection.
//
// Example:
//   input = "foo\r\nbar\x01", out = []
//   out becomes "foo\\r\\nbar\\x01"
// Defense(diag-crlf-escape): Escapes CR, LF, NUL, and control bytes in untrusted tokens so
// diagnostic logs cannot forge entries.
fn escape_diagnostic_control_chars<B>(input: const u8[:], out: B&) {
    for b in input {
        if b == '\r' || b == '\n' || b == '\t' {
            let esc = if b == '\r' { "\\r" } else if b == '\n' { "\\n" } else { "\\t" };
            guard out.try_append(esc) else { return; }
        } else if b < 0x20 || b >= 0x7F {
            guard out.len + 4 <= out.cap else { return; }
            out.append("\\x");
            out.push(HEX_UPPER_DIGITS[(b >> 4) & 0x0F]);
            out.push(HEX_UPPER_DIGITS[b & 0x0F]);
        } else {
            guard out.try_push(b) else { return; }
        }
    }
}

// ---- 256-bit Header Bloom Filter (Keyed SipHash-1-3 Fast-Path) ------------

// 256-bit fast-rejection Bloom filter for HTTP headers using keyed SipHash-1-3 (k = 2).
// Intrinsic case-insensitivity allows O(1) non-existence verification without string comparisons.
// Invariant(header-bloom-membership): Every live header name in both map.entries and
// arena.spill_entries must be added at parse/append time and re-added after compaction;
// a missing add makes might_have_header false-negative and hides a stored header. A true
// result is only a hint because lookups still compare name_hash and folded names; stale
// bits are safe but defeat fast rejection, so reset and compaction clear and rebuild.
struct HeaderBloomFilter {
    bits: u64[4] = [0; 4],
}

checkfree fn clear(bf: HeaderBloomFilter&) {
    bf.bits = [0; 4];
}

checkfree inline fn is_empty(bf: const HeaderBloomFilter&) -> bool {
    return (bf.bits[0] | bf.bits[1] | bf.bits[2] | bf.bits[3]) == 0;
}

inline fn add_header(bf: HeaderBloomFilter&, key: const u8[:]) {
    guard key.len > 0 else { return; }
    let h = http_internal::bloom_hash(key);
    let p0 = (h & 0xFF) as i64;
    let p1 = ((h >> 8) & 0xFF) as i64;
    bf.bits[(p0 >> 6) & 3] |= (1 as u64) << (p0 & 63);
    bf.bits[(p1 >> 6) & 3] |= (1 as u64) << (p1 & 63);
}

inline fn might_have_header(bf: const HeaderBloomFilter&, key: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    let h = http_internal::bloom_hash(key);
    let p0 = (h & 0xFF) as i64;
    let p1 = ((h >> 8) & 0xFF) as i64;
    let b0 = (bf.bits[(p0 >> 6) & 3] & ((1 as u64) << (p0 & 63))) != 0;
    let b1 = (bf.bits[(p1 >> 6) & 3] & ((1 as u64) << (p1 & 63))) != 0;
    return b0 && b1;
}

// ---- header bitmask flags & persistence constants --------------------------

const HEADER_FLAG_NONE: u8 = 0;
// 0x01: Set-Cookie, WWW-Authenticate, Proxy-Authenticate (RFC 9110 Section 5.3 / RFC 6265bis)
const HEADER_FLAG_NO_COMMA_FOLD:  u8 = 1;
const HEADER_FLAG_SENSITIVE:      u8 = 2;   // 0x02: Authorization, Cookie, API Keys, etc.
const HEADER_FLAG_CONTINUATION:   u8 = 4;   // 0x04: Virtual continuation node (name_begin == name_end)
const HEADER_FLAG_CONTAINS_COMMA: u8 = 8;   // 0x08: Value contains comma (absl::InlinedVector<bool, 100> equivalent)
// 0x10: kCookieResponseHeaders (stripped on PERSIST_SANS_COOKIES & 304 merge)
const HEADER_FLAG_COOKIE_STATE: u8 = 16;
const HEADER_FLAG_CHALLENGE:    u8 = 32;    // 0x20: kChallengeResponseHeaders (stripped on PERSIST_SANS_CHALLENGES)
// 0x40: kSecurityStateHeaders (Strict-Transport-Security, x-content-*, x-webkit-*)
const HEADER_FLAG_SECURITY_STATE: u8 = 64;
// 0x80: Hop-by-hop / transient headers (connection, transfer-encoding, etc.)
const HEADER_FLAG_NON_CACHEABLE: u8 = 128;

// Storage source indicator for HeaderEntry.reserved
const HEADER_SRC_STACK: u8 = 0;
const HEADER_SRC_ARENA: u8 = 1;

// Hard ceilings for OverflowArena spill storage (prevents untrusted header/URL DoS).
const MAX_OVERFLOW_RAW_BYTES:     i64 = 65535;
const MAX_OVERFLOW_SPILL_ENTRIES: i64 = 512;
const MAX_OVERFLOW_URL_BYTES:     i64 = 65535;

// Storage root for oversized HTTP headers and URLs that exceed fixed stack limits.
// Allocated once per connection/session driver on the data stack; buffers keep
// capacity across resets. HEADER_SRC_ARENA entries reference spill_raw offsets and
// may live in map.entries or spill_entries, so their views borrow this arena and
// must not outlive a reset or compaction. spill_url is scratch for URL parsing.
root struct OverflowArena {
    spill_raw:     u8[>..]          = [],
    spill_entries: HeaderEntry[>..] = [],
    spill_url:     u8[>..]          = [],
}

// Copies all overflow spill buffers from `src` into `dst`.
fn copy_overflow_arena(dst: OverflowArena&, src: const OverflowArena&) {
    reset_overflow_arena(dst);
    if src.spill_raw.len > 0 { dst.spill_raw.append(src.spill_raw[..]); }
    for e in src.spill_entries { dst.spill_entries.push(e); }
    if src.spill_url.len > 0 { dst.spill_url.append(src.spill_url[..]); }
}

// Clears and zeroizes live overflow spill slices while preserving capacity for reuse.
// Invariant(overflow-arena-reset): the live spill_raw and spill_url slices are
// secure-zeroized before clear; spill_entries is dropped because its name/value
// bytes live in spill_raw. parse_url_with_overflow also zeroizes the live spill_url
// slice before its clear so a rejected oversized parse cannot expose the prior URL.
fn reset_overflow_arena(arena: OverflowArena&) {
    if arena.spill_raw.len > 0 {
        core::secure_zeroize_slice(arena.spill_raw[..]);
    }
    arena.spill_raw.clear();
    arena.spill_entries.clear();
    if arena.spill_url.len > 0 {
        core::secure_zeroize_slice(arena.spill_url[..]);
    }
    arena.spill_url.clear();
}

// Parses an oversized URL up to MAX_OVERFLOW_URL_BYTES using the arena's spill_url storage.
//
// Example:
//   raw_input = "https://example.com/long?token=...", arena = OverflowArena { .. }
//   returns: view.host = "example.com", view.valid = true, err = None
fn parse_url_with_overflow(raw_input: const u8[:], arena: OverflowArena&) -> url::UrlView, url::ParseError {
    if arena.spill_url.len > 0 {
        core::secure_zeroize_slice(arena.spill_url[..]);
    }
    arena.spill_url.clear();
    guard raw_input.len <= MAX_OVERFLOW_URL_BYTES else {
        return url::UrlView { .. }, url::ParseError.InputTooLong;
    }
    arena.spill_url.append(raw_input);
    return url::parse_view(arena.spill_url[..]);
}

const PERSIST_SANS_COOKIES:        u32 = 1;
const PERSIST_SANS_CHALLENGES:     u32 = 2;
const PERSIST_SANS_NON_CACHEABLE:  u32 = 4;
const PERSIST_SANS_SECURITY_STATE: u32 = 8;

// ---- header error enumeration ----------------------------------------------

// Package-local error enum returned by HTTP/1.x header-block and start-line parsers.
// `None` indicates success. Note that `Incomplete` is NOT emitted by `parse_headers*` in this
// file; it is returned by `wire/h1.goose` framing scanners when more wire bytes are needed.
enum HeaderParseError {
    // Parsing succeeded with no error.
    None,
    // Input slice was empty (`raw_input.len == 0`).
    EmptyInput,
    // Header field name contained illegal bytes, CTL, whitespace, or was empty.
    // (HTTP/1.x accepts uppercase letters such as `Content-Type`; lowercase-only checks live in
    // the separate HTTP/2 and HTTP/3 validator in `http/headers/lexical.goose`.)
    InvalidHeaderName,
    // Header field value contained forbidden control characters or invalid bytes.
    InvalidHeaderValue,
    // Input contained a NUL (`0x00`) byte; reject to prevent C-string truncation smuggling.
    EmbeddedNull,
    // A line contained only SP/HTAB before CRLF instead of being an empty header terminator.
    WhitespaceOnlyLine,
    // Obsolete line folding (SP/HTAB continuation line) appeared with `allow_obs_fold == false`.
    ObsFoldForbidden,
    // First header line started with SP/HTAB (RFC 9112 Section 5.2 forbids leading whitespace).
    LeadingWhitespaceOnFirstHeader,
    // Input or header count exceeded inline `HeaderMap` / `OverflowArena` capacity (e.g. > 65535 B).
    CapacityExceeded,
    // Wire buffer ended before headers completed (emitted by `wire/h1.goose`, not `parse_headers`).
    Incomplete,
    // Request line or HTTP response status line failed syntax or version checks.
    MalformedStatusLine,
    // `Content-Length` was non-numeric, negative, malformed, or conflicted with TE / another CL.
    InvalidContentLength,
}

checkfree fn is_ok(err: HeaderParseError) -> bool {
    return err == HeaderParseError.None;
}

// Go #79346 log/error control-char injection defense: Sanitize untrusted user input
// before formatting into error strings or logs.
// Replaces control characters (< 0x20, CR, LF, DEL) and non-printable bytes with safe visual representation '?'.
//
// Example:
//   input = "bad\x00input\r\n", out = []
//   out becomes "bad?input??"
// Defense(err-token-sanitize): Replaces CTL, CR, LF, DEL, and non-printable bytes with '?' in
// untrusted error text.
checkfree fn sanitize_untrusted_for_error<B>(input: const u8[:], out: B&) {
    out.clear();
    for b in input {
        let ch: u8 = if b >= 0x20 && b <= 0x7E && b != '\\' && b != '"' { b } else { '?' };
        guard out.len < out.cap else { return; }
        out.push(ch);
    }
}

// ---- well-known headers (64 static slots for O(1) envoy/qt dispatch) --------

// Canonical 64-slot index enum backing `HeaderMap.inline_slots[64]` for O(1) header lookup.
// Slots `0..62` correspond positionally to `WELL_KNOWN_HEADER_NAMES` (lowercase names); slot `63`
// is `Unknown`. Use `well_known_to_slot` / `slot_to_well_known` to convert between enum and slot.
// Differs from `KnownHeaderId` (`http/headers/perfect_hash.goose`), which covers only 15 hot-path
// headers for a u32 presence mask.
enum WellKnownHeader {
    // HTTP `host` header (RFC 9110 Section 7.2).
    Host,                           // 0
    // HTTP `content-type` header (RFC 9110 Section 8.3).
    ContentType,                    // 1
    // HTTP `content-length` header (RFC 9110 Section 8.6).
    ContentLength,                  // 2
    // HTTP `content-disposition` header (RFC 6266).
    ContentDisposition,             // 3
    // HTTP `content-encoding` header (RFC 9110 Section 8.4).
    ContentEncoding,                // 4
    // HTTP `content-language` header (RFC 9110 Section 8.5).
    ContentLanguage,                // 5
    // HTTP `content-location` header (RFC 9110 Section 8.7).
    ContentLocation,                // 6
    // HTTP `content-range` header (RFC 9110 Section 14.4).
    ContentRange,                   // 7
    // HTTP `accept` header (RFC 9110 Section 12.5.1).
    Accept,                         // 8
    // HTTP `accept-charset` header (RFC 9110 Section 12.5.2).
    AcceptCharset,                  // 9
    // HTTP `accept-encoding` header (RFC 9110 Section 12.5.3).
    AcceptEncoding,                 // 10
    // HTTP `accept-language` header (RFC 9110 Section 12.5.4).
    AcceptLanguage,                 // 11
    // HTTP `accept-ranges` header (RFC 9110 Section 14.3).
    AcceptRanges,                   // 12
    // HTTP `authorization` header (RFC 9110 Section 11.6.2).
    Authorization,                  // 13
    // HTTP `proxy-authorization` header (RFC 9110 Section 11.7.2).
    ProxyAuthorization,             // 14
    // HTTP `www-authenticate` header (RFC 9110 Section 11.6.1).
    WwwAuthenticate,                // 15
    // HTTP `proxy-authenticate` header (RFC 9110 Section 11.7.1).
    ProxyAuthenticate,              // 16
    // HTTP `cookie` request header (RFC 6265bis).
    Cookie,                         // 17
    // HTTP `set-cookie` response header (RFC 6265bis).
    SetCookie,                      // 18
    // Legacy `set-cookie2` response header (obsoleted RFC 2965).
    SetCookie2,                     // 19
    // Fetch/W3C `clear-site-data` response header.
    ClearSiteData,                  // 20
    // HTTP `cache-control` header (RFC 9111 Section 5.2).
    CacheControl,                   // 21
    // HTTP `age` response header (RFC 9111 Section 5.1).
    Age,                            // 22
    // HTTP `expires` response header (RFC 9111 Section 5.3).
    Expires,                        // 23
    // HTTP `date` header (RFC 9110 Section 6.6.1).
    Date,                           // 24
    // HTTP `etag` response header (RFC 9110 Section 8.8.3).
    ETag,                           // 25
    // HTTP `if-match` precondition header (RFC 9110 Section 13.1.1).
    IfMatch,                        // 26
    // HTTP `if-none-match` precondition header (RFC 9110 Section 13.1.2).
    IfNoneMatch,                    // 27
    // HTTP `if-modified-since` precondition header (RFC 9110 Section 13.1.3).
    IfModifiedSince,                // 28
    // HTTP `if-unmodified-since` precondition header (RFC 9110 Section 13.1.4).
    IfUnmodifiedSince,              // 29
    // HTTP `if-range` conditional range header (RFC 9110 Section 13.1.5).
    IfRange,                        // 30
    // HTTP `last-modified` response header (RFC 9110 Section 8.8.2).
    LastModified,                   // 31
    // HTTP `location` response header (RFC 9110 Section 10.2.2).
    Location,                       // 32
    // HTTP `range` request header (RFC 9110 Section 14.2).
    Range,                          // 33
    // HTTP `vary` response header (RFC 9110 Section 12.5.5).
    Vary,                           // 34
    // HTTP `via` header (RFC 9110 Section 7.6.3).
    Via,                            // 35
    // HTTP `connection` hop-by-hop header (RFC 9110 Section 7.6.1).
    Connection,                     // 36
    // HTTP `keep-alive` hop-by-hop header (RFC 9112 Section 9.3).
    KeepAlive,                      // 37
    // HTTP `transfer-encoding` header (RFC 9112 Section 6.1).
    TransferEncoding,               // 38
    // HTTP `te` request header (RFC 9110 Section 10.1.4).
    TE,                             // 39
    // HTTP `trailer` header (RFC 9110 Section 6.6.2).
    Trailer,                        // 40
    // HTTP `upgrade` header (RFC 9110 Section 7.8).
    Upgrade,                        // 41
    // HTTP `user-agent` request header (RFC 9110 Section 10.1.5).
    UserAgent,                      // 42
    // HTTP `server` response header (RFC 9110 Section 10.2.4).
    Server,                         // 43
    // HTTP `referer` request header (RFC 9110 Section 10.1.3).
    Referer,                        // 44
    // CORS/Fetch `origin` request header (RFC 6454).
    OriginHeader,                   // 45
    // HSTS `strict-transport-security` response header (RFC 6797).
    StrictTransportSecurity,        // 46
    // CSP `content-security-policy` response header.
    ContentSecurityPolicy,          // 47
    // Fetch `x-content-type-options` response header (`nosniff`).
    XContentTypeOptions,            // 48
    // Legacy clickjacking `x-frame-options` response header (RFC 7034).
    XFrameOptions,                  // 49
    // Legacy WebKit `x-webkit-csp` response header.
    XWebkitCsp,                     // 50
    // CORS `access-control-allow-origin` response header.
    AccessControlAllowOrigin,       // 51
    // CORS `access-control-allow-credentials` response header.
    AccessControlAllowCredentials,  // 52
    // CORS `access-control-allow-headers` response header.
    AccessControlAllowHeaders,      // 53
    // CORS `access-control-allow-methods` response header.
    AccessControlAllowMethods,      // 54
    // CORS `access-control-expose-headers` response header.
    AccessControlExposeHeaders,     // 55
    // CORS `access-control-max-age` response header.
    AccessControlMaxAge,            // 56
    // CORS preflight `access-control-request-headers` request header.
    AccessControlRequestHeaders,    // 57
    // CORS preflight `access-control-request-method` request header.
    AccessControlRequestMethod,     // 58
    // HTTP `alt-svc` response header (RFC 7838).
    AltSvc,                         // 59
    // HTTP `retry-after` response header (RFC 9110 Section 10.2.3).
    RetryAfter,                     // 60
    // HTTP `priority` header (RFC 9218).
    Priority,                       // 61
    // HTTP `expect` request header (RFC 9110 Section 10.1.1).
    Expect,                         // 62
    // Header name not in the 63-entry table; stored without an inline slot.
    Unknown,                        // 63
}

checkfree fn well_known_to_slot(id: WellKnownHeader) -> i64 {
    var idx: i64 = 0;
    const for <N, V> in variants<WellKnownHeader> {
        if id == default<V>() { return idx; }
        idx += 1;
    }
    return 63;
}

checkfree fn slot_to_well_known(slot: i64) -> WellKnownHeader {
    var idx: i64 = 0;
    const for <N, V> in variants<WellKnownHeader> {
        if slot == idx { return default<V>(); }
        idx += 1;
    }
    return WellKnownHeader.Unknown;
}

const WELL_KNOWN_HEADER_NAMES: const u8[:][63] = [
    "host", "content-type", "content-length", "content-disposition",
    "content-encoding", "content-language", "content-location", "content-range",
    "accept", "accept-charset", "accept-encoding", "accept-language",
    "accept-ranges", "authorization", "proxy-authorization", "www-authenticate",
    "proxy-authenticate", "cookie", "set-cookie", "set-cookie2",
    "clear-site-data", "cache-control", "age", "expires", "date", "etag",
    "if-match", "if-none-match", "if-modified-since", "if-unmodified-since",
    "if-range", "last-modified", "location", "range", "vary", "via",
    "connection", "keep-alive", "transfer-encoding", "te", "trailer",
    "upgrade", "user-agent", "server", "referer", "origin",
    "strict-transport-security", "content-security-policy",
    "x-content-type-options", "x-frame-options", "x-webkit-csp",
    "access-control-allow-origin", "access-control-allow-credentials",
    "access-control-allow-headers", "access-control-allow-methods",
    "access-control-expose-headers", "access-control-max-age",
    "access-control-request-headers", "access-control-request-method",
    "alt-svc", "retry-after", "priority", "expect",
];

const WK_HEADER_HASH_SLOTS: const u8[256] = [
    63, 63, 63, 63, 63, 8, 63, 63, 63, 63, 27, 63, 63, 63, 63, 63, 1, 63, 63, 63, 63, 51, 63, 63,
    63, 63, 53, 63, 63, 63, 63, 3, 63, 63, 12, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
    63, 63, 63, 63, 63, 63, 59, 63, 63, 63, 63, 63, 63, 36, 22, 63, 63, 14, 40, 63, 63, 63, 63, 42,
    63, 63, 63, 63, 63, 37, 46, 63, 16, 20, 4, 33, 15, 63, 25, 50, 5, 63, 63, 63, 63, 63, 43, 63,
    63, 63, 63, 63, 63, 62, 63, 63, 63, 63, 63, 63, 63, 52, 63, 24, 63, 63, 63, 63, 39, 30, 63, 63,
    63, 35, 63, 63, 21, 2, 63, 63, 63, 63, 29, 63, 63, 63, 63, 63, 63, 63, 63, 63, 48, 17, 60, 63,
    63, 9, 63, 63, 63, 63, 10, 18, 63, 63, 63, 63, 55, 11, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
    23, 63, 63, 57, 63, 63, 0, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63, 63,
    63, 63, 32, 63, 63, 31, 63, 63, 63, 63, 63, 63, 7, 13, 54, 63, 63, 63, 63, 63, 63, 58, 63, 34,
    44, 63, 63, 26, 28, 38, 61, 63, 47, 63, 41, 63, 63, 63, 63, 63, 63, 56, 19, 63, 63, 63, 63, 6,
    63, 63, 63, 49, 63, 63, 63, 63, 63, 45, 63, 63, 63, 63, 63, 63,
];

checkfree fn classify_well_known_slot(name: const u8[:]) -> i64 {
    let n = name.len;
    guard n >= 2 && n <= 32 else { return 63; }
    let b0 = (name[0] | 32) as u32;
    let b1 = (name[1] | 32) as u32;
    let b2 = (name[n - 2] | 32) as u32;
    let b3 = (name[n - 1] | 32) as u32;
    let mid_idx = n - 1 - (n >> 2);
    guard mid_idx >= 0 && mid_idx < name.len else { return 63; }
    let bm = (name[mid_idx] | 32) as u32;
    let sig = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) ^ (bm << 12) ^ ((n as u32) * 0x9e3779b1);
    let slot = WK_HEADER_HASH_SLOTS[(((sig * 0x442d425d) >> 24) & 0xFF) as i64];
    guard slot < 63 else { return 63; }
    if name.eq_ascii_fold(WELL_KNOWN_HEADER_NAMES[slot]) {
        return slot;
    }
    return 63;
}

checkfree fn classify_well_known_header(name: const u8[:]) -> WellKnownHeader {
    let slot = classify_well_known_slot(name);
    if slot >= 63 { return WellKnownHeader.Unknown; }
    return slot_to_well_known(slot);
}

// ---- header entry (16 bytes aligned) ---------------------------------------

// HeaderEntry stores u16 byte offsets into one backing buffer selected by
// `reserved`: HEADER_SRC_STACK indexes map.raw_buf, HEADER_SRC_ARENA indexes
// arena.spill_raw. `well_known_id` is the 0..62 slot for standard names (0xFF
// otherwise) and keys inline_slots heads. `next_idx` is the 0xFF-terminated
// duplicate chain into map.entries; spill entries are not chained. Compaction
// rebuilds chains because removing an entry shifts every later index. Reading an
// ARENA entry against map.raw_buf returns unrelated bytes or trips bounds guards,
// so callers must use the spill-aware resolvers.
struct HeaderEntry {
    name_begin:    u16 = 0,
    name_end:      u16 = 0,
    values_begin:  u16 = 0,
    values_end:    u16 = 0,
    next_idx:      u8  = 0xFF,
    flags:         u8  = 0,
    well_known_id: u8  = 0xFF,
    reserved:      u8  = 0,
    name_hash:     u32 = 0,
}

let EMPTY_HEADER_ENTRY: HeaderEntry = HeaderEntry { .. };
const EMPTY_HEADER_ENTRY_ARR: const HeaderEntry[1] = [HeaderEntry { .. }];

// Zero-copy read-only view over contiguous header entries and backing byte slice.
struct HeaderView {
    entries: const HeaderEntry[:] = EMPTY_HEADER_ENTRY_ARR[..0],
    raw:     const u8[:]          = "",
}

checkfree fn is_continuation(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_CONTINUATION) != 0 || entry.name_begin == entry.name_end;
}

checkfree fn is_sensitive(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_SENSITIVE) != 0;
}

checkfree fn is_cookie_state(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_COOKIE_STATE) != 0;
}

checkfree fn is_challenge(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_CHALLENGE) != 0;
}

checkfree fn is_security_state(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_SECURITY_STATE) != 0;
}

checkfree fn is_non_cacheable(entry: const HeaderEntry&) -> bool {
    return (entry.flags & HEADER_FLAG_NON_CACHEABLE) != 0;
}

// ---- headermap data structure (two-phase zero-heap container) ---------------

// Invariant(header-map-index-sync): `inline_slots` maps each well-known slot to the
// first index in `entries` (0xFF = absent) and `next_idx` links duplicates.
// `header_contains_comma` mirrors CONTAINS_COMMA per entry and must stay parallel on
// push, overwrite, and compaction. `bloom` must include every live name from
// `entries` and `arena.spill_entries`; a missing bit hides a header, while stale
// slot/chain indices after compaction read the wrong entry or loop. `valid` is
// cleared before parsing and set only on full success so callers discard partial maps.
struct HeaderMap {
    raw_buf:               u8[..8192]         = [],
    entries:               HeaderEntry[..128] = [],
    inline_slots:          u8[64]             = [0xFF; 64],
    header_contains_comma: bool[..128]        = [],
    bloom:                 HeaderBloomFilter  = HeaderBloomFilter { .. },
    status_code:           i32                = 200,
    http_major:            i32                = 1,
    http_minor:            i32                = 1,
    valid:                 bool               = true,
}

const HEADER_WIPE_MASK: u8 = HEADER_FLAG_SENSITIVE | HEADER_FLAG_COOKIE_STATE | HEADER_FLAG_CHALLENGE;

// Resets map for keep-alive reuse with capacity retained. Clears slots reachable
// from current entries (all 64 once entries >= 32); when entries is empty every
// slot is already 0xFF by invariant. Invalidates entries, comma mirror, bloom, and
// metadata together. Zeroizes raw_buf before clear whenever any sensitive/cookie/challenge
// header was stored or the map was left invalid (partial/failed parse).
checkfree fn reset_for_keep_alive(map: HeaderMap&) {
    var needs_wipe = !map.valid;
    if map.entries.len > 0 && map.entries.len < 32 {
        for &e in map.entries {
            if e.well_known_id < 64 {
                map.inline_slots[(e.well_known_id & 63) as i64] = 0xFF;
            }
            if (e.flags & HEADER_WIPE_MASK) != 0 {
                needs_wipe = true;
            }
        }
    } else if map.entries.len >= 32 {
        map.inline_slots = [0xFF; 64];
        needs_wipe = true;
    }
    // Defense(header-keepalive-zeroize): Zeroizes raw_buf before clearing whenever sensitive credentials
    // (Authorization, Cookie, Set-Cookie, challenges) or unparsed failed wire bytes were present.
    if needs_wipe && map.raw_buf.len > 0 {
        core::secure_zeroize_slice(map.raw_buf[..]);
    }
    map.raw_buf.clear();
    map.entries.clear();
    map.header_contains_comma.clear();
    map.bloom.clear();
    map.status_code = rfc::STATUS_OK;
    map.http_major = 1;
    map.http_minor = 1;
    map.valid = true;
}

// ---- wire parser -----------------------------------------------------------

struct ObsFoldPolicy {
    is_first_header: bool = false,
    allow_obs_fold:  bool = false,
}

fn handle_obs_fold_arena(
    trimmed_continuation: const u8[:],
    map:                  HeaderMap&,
    arena:                OverflowArena&,
    in_spill:             bool,
) -> HeaderParseError {
    var entry = HeaderEntry { .. };
    if in_spill {
        let s_idx = arena.spill_entries.len - 1;
        guard s_idx >= 0 && s_idx < arena.spill_entries.len else {
            map.valid = false;
            return HeaderParseError.InvalidHeaderValue;
        }
        entry = arena.spill_entries[s_idx];
    } else {
        let m_idx = map.entries.len - 1;
        guard m_idx >= 0 && m_idx < map.entries.len else {
            map.valid = false;
            return HeaderParseError.InvalidHeaderValue;
        }
        entry = map.entries[m_idx];
    }
    let orig_name = entry_name_spill(map, arena, entry);
    let orig_val = entry_value_spill(map, arena, entry);
    let migrate_name = entry.reserved != HEADER_SRC_ARENA;
    let needed = (if migrate_name { orig_name.len } else { 0 }) + orig_val.len + 1 + trimmed_continuation.len;
    guard (arena.spill_raw.len + needed) <= 65535 else {
        map.valid = false;
        return HeaderParseError.CapacityExceeded;
    }

    let saved_spill_len = arena.spill_raw.len;
    if migrate_name {
        entry.name_begin = arena.spill_raw.len as u16;
        arena.spill_raw.append(orig_name);
        entry.name_end = arena.spill_raw.len as u16;
    }

    entry.values_begin = arena.spill_raw.len as u16;
    arena.spill_raw.append(orig_val);
    arena.spill_raw.push(' ');
    arena.spill_raw.append(trimmed_continuation);
    entry.values_end = arena.spill_raw.len as u16;

    guard http_internal::validate_folded_framing(
        arena.spill_raw[..], entry.values_begin, entry.values_end, entry.well_known_id,
    ) else {
        arena.spill_raw.resize(saved_spill_len);
        map.valid = false;
        return HeaderParseError.InvalidContentLength;
    }

    let cont_has_comma = trimmed_continuation.contains_byte(',');
    entry.reserved = HEADER_SRC_ARENA;
    if cont_has_comma {
        entry.flags |= HEADER_FLAG_CONTAINS_COMMA;
    }
    if in_spill {
        let s_idx = arena.spill_entries.len - 1;
        guard s_idx >= 0 && s_idx < arena.spill_entries.len else {
            map.valid = false;
            return HeaderParseError.InvalidHeaderValue;
        }
        arena.spill_entries[s_idx] = entry;
    } else {
        let m_idx = map.entries.len - 1;
        guard m_idx >= 0 && m_idx < map.entries.len && m_idx < map.header_contains_comma.len else {
            map.valid = false;
            return HeaderParseError.InvalidHeaderValue;
        }
        map.entries[m_idx] = entry;
        if cont_has_comma {
            map.header_contains_comma[m_idx] = true;
        }
    }
    return HeaderParseError.None;
}

struct HeaderFramingState {
    has_te:   bool = false,
    has_cl:   bool = false,
    has_host: bool = false,
}

fn validate_content_length_conflict(
    map:             HeaderMap&,
    val_trimmed:     const u8[:],
    is_dup_cl:       bool&,
    existing_cl_str: const u8[:],
    state:           HeaderFramingState,
) -> HeaderParseError {
    if state.has_te {
        map.valid = false;
        return HeaderParseError.InvalidContentLength;
    }
    let parsed_cl, ok_cl = validate_content_length_value(val_trimmed);
    guard ok_cl else {
        map.valid = false;
        return HeaderParseError.InvalidContentLength;
    }
    guard state.has_cl else { return HeaderParseError.None; }
    let existing_cl, ok_existing = validate_content_length_value(existing_cl_str);
    guard ok_existing && parsed_cl == existing_cl else {
        map.valid = false;
        return HeaderParseError.InvalidContentLength;
    }
    is_dup_cl = true;
    return HeaderParseError.None;
}

fn validate_host_header_conflict(
    map:         HeaderMap&,
    val_trimmed: const u8[:],
    has_host:    bool,
) -> HeaderParseError {
    // RFC 9112 Section 7.2: Duplicate Host header is forbidden (request smuggling protection)
    if has_host {
        map.valid = false;
        return HeaderParseError.InvalidHeaderName;
    }
    // RFC 9112 Section 7.2, RFC 3986 Section 3.2.2 & uWS #1949:
    // Host MUST NOT contain path ('/'), query ('?'), fragment ('#'), userinfo ('@'),
    // whitespace, DEL (0x7F), or comma (',')
    for b in val_trimmed {
        if b <= 0x20 || b == 0x7F || b == '/' || b == '?' || b == '#' || b == '@' || b == ',' {
            map.valid = false;
            return HeaderParseError.InvalidHeaderValue;
        }
    }
    return HeaderParseError.None;
}

fn validate_header_framing_conflicts_resolved(
    map:             HeaderMap&,
    wk_id:           WellKnownHeader,
    val_trimmed:     const u8[:],
    is_dup_cl:       bool&,
    existing_cl_str: const u8[:],
    state:           HeaderFramingState,
) -> HeaderParseError {
    if wk_id == WellKnownHeader.ContentLength {
        return validate_content_length_conflict(map, val_trimmed, is_dup_cl, existing_cl_str, state);
    }
    if wk_id == WellKnownHeader.TransferEncoding {
        if state.has_cl || state.has_te || !validate_transfer_encoding_value(val_trimmed) {
            map.valid = false;
            return HeaderParseError.InvalidContentLength;
        }
        return HeaderParseError.None;
    }
    if wk_id == WellKnownHeader.Host {
        return validate_host_header_conflict(map, val_trimmed, state.has_host);
    }
    return HeaderParseError.None;
}

const SLOT_HOST:              u8 = 0;  // WellKnownHeader.Host
const SLOT_CONTENT_TYPE:      u8 = 1;  // WellKnownHeader.ContentType
const SLOT_CONTENT_LENGTH:    u8 = 2;  // WellKnownHeader.ContentLength
const SLOT_CONTENT_ENCODING:  u8 = 4;  // WellKnownHeader.ContentEncoding
const SLOT_SET_COOKIE:        u8 = 18; // WellKnownHeader.SetCookie
const SLOT_CACHE_CONTROL:     u8 = 21; // WellKnownHeader.CacheControl
const SLOT_ETAG:              u8 = 25; // WellKnownHeader.ETag
const SLOT_VARY:              u8 = 34; // WellKnownHeader.Vary
const SLOT_TRANSFER_ENCODING: u8 = 38; // WellKnownHeader.TransferEncoding
const SLOT_HSTS:              u8 = 46; // WellKnownHeader.StrictTransportSecurity
const SLOT_CSP:               u8 = 47; // WellKnownHeader.ContentSecurityPolicy
const SLOT_ACAO:              u8 = 51; // WellKnownHeader.AccessControlAllowOrigin
const SLOT_ACAC:              u8 = 52; // WellKnownHeader.AccessControlAllowCredentials

checkfree inline fn has_inline_slot(map: const HeaderMap&, slot: u8) -> bool {
    let idx = map.inline_slots[slot & 63];
    return idx != 0xFF && idx < map.entries.len;
}

fn validate_header_framing_conflicts(
    map:         HeaderMap&,
    wk_id:       WellKnownHeader,
    val_trimmed: const u8[:],
    is_dup_cl:   bool&,
) -> HeaderParseError {
    is_dup_cl = false;
    if wk_id == WellKnownHeader.Host {
        return validate_host_header_conflict(map, val_trimmed, has_inline_slot(map, SLOT_HOST));
    }
    if wk_id != WellKnownHeader.ContentLength && wk_id != WellKnownHeader.TransferEncoding {
        return HeaderParseError.None;
    }
    let state = HeaderFramingState {
        has_te:   has_inline_slot(map, SLOT_TRANSFER_ENCODING),
        has_cl:   has_inline_slot(map, SLOT_CONTENT_LENGTH),
        has_host: false,
    };
    let existing_cl_str = if state.has_cl { get_inline(map, WellKnownHeader.ContentLength) } else { "" };
    return validate_header_framing_conflicts_resolved(map, wk_id, val_trimmed, is_dup_cl, existing_cl_str, state);
}

fn validate_header_framing_conflicts_spill(
    map:         HeaderMap&,
    wk_id:       WellKnownHeader,
    val_trimmed: const u8[:],
    is_dup_cl:   bool&,
    arena:       const OverflowArena&,
) -> HeaderParseError {
    is_dup_cl = false;
    if wk_id == WellKnownHeader.Host {
        return validate_host_header_conflict(map, val_trimmed, has_header_spill(map, arena, "host"));
    }
    if wk_id != WellKnownHeader.ContentLength && wk_id != WellKnownHeader.TransferEncoding {
        return HeaderParseError.None;
    }
    let state = HeaderFramingState {
        has_te:   has_header_spill(map, arena, "transfer-encoding"),
        has_cl:   has_header_spill(map, arena, "content-length"),
        has_host: false,
    };
    let existing_cl_str = if state.has_cl { get_header_spill(map, arena, "content-length") } else { "" };
    return validate_header_framing_conflicts_resolved(map, wk_id, val_trimmed, is_dup_cl, existing_cl_str, state);
}

// Controls strictness of HTTP/1.x start-line, line-ending, and header-name parsing.
// Defaults to `Strict` in `parse_headers`, `parse_response_headers`, and `parse_request_headers`.
// Use `ClientCompat` only on client-side receive paths dealing with legacy origins; keep `Strict`
// for servers and proxies to prevent HTTP request smuggling.
enum H1ResponseParseMode {
    // Enforces `HTTP/` status-line prefix (min length 13), strict CRLF on status and header lines,
    // and no space before `:`.
    Strict,
    // Allows bare LF endings, `ICY ` status lines (min length 7), relaxed `HTTP/` status spacing
    // (min length 12), and whitespace between a header name and `:`.
    ClientCompat,
    // Allows bare LF endings while keeping strict status-line and header-name-colon rules; used
    // when parsing multipart part headers (`http/multipart.goose`, `http/internal.goose`).
    AllowBareLf,
}

// Parses an HTTP/1.x header block into map (RFC 9112 Section 5.2).
// Header names and values are indexed as offsets into the map's buffer.
// Obsolete line folding (obs-fold) is rejected unless allow_obs_fold is set.
// Fails with `CapacityExceeded` above 8192 B / 128 entries; call `parse_headers_with_overflow`
// when larger blocks must spill into an `OverflowArena`.
//
// Example:
//   raw_input = "Host: example.com\r\nContent-Length: 0\r\n\r\n", map = HeaderMap { .. }
//   returns: HeaderParseError.None, populates map.entries
fn parse_headers(
    raw_input:      const u8[:],
    map:            HeaderMap&,
    allow_obs_fold: bool                = false,
    mode:           H1ResponseParseMode = H1ResponseParseMode.Strict,
) -> HeaderParseError {
    reset_for_keep_alive(map);
    map.valid = false;
    guard raw_input.len > 0 else {
        return HeaderParseError.EmptyInput;
    }
    if http_internal::has_embedded_nulls(raw_input) {
        return HeaderParseError.EmbeddedNull;
    }
    return http_internal::parse_headers_body_validated(raw_input, map, allow_obs_fold, mode);
}

// Parses an HTTP/1.x header block into map, spilling into arena if headers exceed 8192 B or 128 entries.
// Resets map and arena before parsing; on failure the defer resets both and
// leaves map.valid false. Input longer than 8192 B is copied wholesale into
// arena.spill_raw, so entries queued in map.entries carry HEADER_SRC_ARENA
// offsets and must be resolved against the arena.
//
// Example:
//   raw_input = "Host: api\r\nAuthorization: Bearer <jwt...>\r\n\r\n"
//   returns: HeaderParseError.None, headers stored in map (or arena if oversized)
fn parse_headers_with_overflow(
    raw_input:      const u8[:],
    map:            HeaderMap&,
    arena:          OverflowArena&,
    allow_obs_fold: bool = false,
) -> HeaderParseError {
    reset_for_keep_alive(map);
    reset_overflow_arena(arena);
    map.valid = false;
    defer if !map.valid {
        reset_for_keep_alive(map);
        reset_overflow_arena(arena);
        map.valid = false;
    };
    guard raw_input.len > 0 else {
        return HeaderParseError.EmptyInput;
    }
    guard raw_input.len <= 65535 else {
        return HeaderParseError.CapacityExceeded;
    }
    if http_internal::has_embedded_nulls(raw_input) {
        return HeaderParseError.EmbeddedNull;
    }

    let use_arena_buf = raw_input.len > 8192;
    if use_arena_buf {
        arena.spill_raw.append(raw_input);
    } else {
        map.raw_buf.append(raw_input);
    }

    let src_type: u8 = if use_arena_buf { HEADER_SRC_ARENA } else { HEADER_SRC_STACK };
    return http_internal::parse_overflow_headers_loop(raw_input, src_type, map, arena, allow_obs_fold);
}

// Scans `raw[start..]` for the first CR ('\r') or LF ('\n') byte using 64-bit SWAR.
// Returns the absolute byte offset in `raw`, or `raw.len` if neither byte is present.
//
// Example:
//   raw = "GET / HTTP/1.1\r\nHost: a\r\n\r\n", start = 0
//   returns: 14
checkfree inline fn find_line_end_idx(raw: const u8[:], start: i64) -> i64 {
    let n = raw.len;
    guard start < n else { return n; }
    var rest = if start > 0 { raw[start..] } else { raw };
    while rest.len >= 8 {
        let w = goose_core::read_le_u64(rest, 0);
        let xr = w ^ 0x0D0D0D0D0D0D0D0D;
        let xn = w ^ 0x0A0A0A0A0A0A0A0A;
        let mr = (xr - 0x0101010101010101) & (~xr) & 0x8080808080808080;
        let mn = (xn - 0x0101010101010101) & (~xn) & 0x8080808080808080;
        let hit = mr | mn;
        if hit != 0 {
            return (n - rest.len) + (ctz(hit) >> 3);
        }
        rest = rest[8..];
    }
    for b, k in rest {
        if b == '\r' || b == '\n' { return (n - rest.len) + k; }
    }
    return n;
}

// Defense(h1-request-line-syntax): Validates request-line = method SP request-target SP
// HTTP-version and requires CRLF so malformed request lines cannot reach body framing
// (RFC 9112 §3, §3.1, §2.3).
inline fn is_valid_request_line(line: const u8[:]) -> bool {
    let sp1 = line.index_of_byte(' ');
    guard sp1 > 0 && sp1 < line.len else { return false; }
    let rest = line[sp1 + 1..];
    let sp2 = rest.index_of_byte(' ');
    guard sp2 > 0 && sp2 < rest.len else { return false; }
    let method = line[..sp1];
    let target = rest[..sp2];
    let version = rest[sp2 + 1..];
    guard is_valid_token_swar(method) else { return false; }
    guard version == "HTTP/1.1" || version == "HTTP/1.0" else { return false; }
    for b in target {
        guard b > 0x20 && b != 0x7F else { return false; }
    }
    return true;
}

// Validates non-empty NUL-free request input and locates the byte offset after the request-line CRLF.
//
// Example:
//   raw_input = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
//   returns: 16, HeaderParseError.None
fn locate_request_header_start(raw_input: const u8[:]) -> i64, HeaderParseError {
    guard raw_input.len > 0 else { return 0, HeaderParseError.EmptyInput; }
    if http_internal::has_embedded_nulls(raw_input) { return 0, HeaderParseError.EmbeddedNull; }
    let line_start = http_internal::skip_single_preamble_empty_line(raw_input);
    let line_end = find_line_end_idx(raw_input, line_start);
    guard line_end >= line_start && line_end <= raw_input.len &&
        is_valid_request_line(raw_input[line_start..line_end]) else {
        return 0, HeaderParseError.MalformedStatusLine;
    }
    var header_start = line_end;
    guard advance_crlf(raw_input, header_start, line_end, false) else {
        return 0, HeaderParseError.MalformedStatusLine;
    }
    return header_start, HeaderParseError.None;
}

// Parses full HTTP/1.1 response status line and header block with configurable compatibility mode.
//
// Example:
//   raw_input = "ICY 200 OK\r\nicy-name : stream\r\n\r\n", map = HeaderMap { .. }, mode = H1ResponseParseMode.ClientCompat
//   returns: HeaderParseError.None, map.status_code = 200
fn parse_response_headers_with_mode(
    raw_input:      const u8[:],
    map:            HeaderMap&,
    mode:           H1ResponseParseMode,
    allow_obs_fold: bool = false,
) -> HeaderParseError {
    reset_for_keep_alive(map);
    map.valid = false;
    guard raw_input.len > 0 else { return HeaderParseError.EmptyInput; }
    if http_internal::has_embedded_nulls(raw_input) { return HeaderParseError.EmbeddedNull; }

    let line_end = find_line_end_idx(raw_input, 0);
    guard line_end >= 0 && line_end <= raw_input.len else {
        return HeaderParseError.MalformedStatusLine;
    }
    var major: i32 = 0;
    var minor: i32 = 0;
    var code:  i32 = 0;
    let st_err = http_internal::parse_http_status_line(raw_input[..line_end], major, minor, code, mode);
    guard is_ok(st_err) else { return st_err; }

    var header_start = line_end;
    guard advance_crlf(raw_input, header_start, line_end, mode != H1ResponseParseMode.Strict) else {
        return HeaderParseError.MalformedStatusLine;
    }
    let h_start = header_start;
    guard h_start >= 0 && h_start <= raw_input.len else {
        return HeaderParseError.MalformedStatusLine;
    }

    let err = http_internal::parse_headers_body_validated(raw_input[h_start..], map, allow_obs_fold, mode);
    guard is_ok(err) else { return err; }
    map.status_code = code;
    map.http_major = major;
    map.http_minor = minor;
    return HeaderParseError.None;
}

// Parses full HTTP/1.1 response status line and header block
//
// Example:
//   raw_input = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", map = HeaderMap { .. }
//   returns: HeaderParseError.None, map.status_code = 200
fn parse_response_headers(raw_input: const u8[:], map: HeaderMap&, allow_obs_fold: bool = false) -> HeaderParseError {
    return parse_response_headers_with_mode(raw_input, map, H1ResponseParseMode.Strict, allow_obs_fold);
}

// Parses full HTTP/1.1 response status line and header block with overflow spill fallback.
//
// Example:
//   raw_input = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
//   returns: HeaderParseError.None, map.status_code = 200
fn parse_response_headers_with_overflow(
    raw_input:      const u8[:],
    map:            HeaderMap&,
    arena:          OverflowArena&,
    allow_obs_fold: bool = false,
) -> HeaderParseError {
    reset_for_keep_alive(map);
    reset_overflow_arena(arena);
    map.valid = false;
    guard raw_input.len > 0 else { return HeaderParseError.EmptyInput; }
    if http_internal::has_embedded_nulls(raw_input) { return HeaderParseError.EmbeddedNull; }

    let line_end = find_line_end_idx(raw_input, 0);
    var major: i32 = 0;
    var minor: i32 = 0;
    var code:  i32 = 0;
    let st_err = http_internal::parse_http_status_line(raw_input[..line_end], major, minor, code);
    guard is_ok(st_err) else { return st_err; }

    var header_start = line_end;
    guard advance_crlf(raw_input, header_start, line_end, false) else {
        return HeaderParseError.MalformedStatusLine;
    }

    let err = parse_headers_with_overflow(raw_input[header_start..], map, arena, allow_obs_fold);
    guard is_ok(err) else { return err; }
    map.status_code = code;
    map.http_major = major;
    map.http_minor = minor;
    return HeaderParseError.None;
}

// Parses full HTTP/1.1 request line (METHOD /path HTTP/1.1) and header block
//
// Example:
//   raw_input = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n", map = HeaderMap { .. }
//   returns: HeaderParseError.None, populates map.entries
fn parse_request_headers(raw_input: const u8[:], map: HeaderMap&, allow_obs_fold: bool = false) -> HeaderParseError {
    reset_for_keep_alive(map);
    map.valid = false;
    let header_start, err = locate_request_header_start(raw_input);
    guard is_ok(err) else { return err; }
    guard header_start >= 0 && header_start <= raw_input.len else {
        return HeaderParseError.MalformedStatusLine;
    }
    return http_internal::parse_headers_body_validated(
        raw_input[header_start..], map, allow_obs_fold, H1ResponseParseMode.Strict,
    );
}

// Parses full HTTP/1.1 request line and header block with overflow spill fallback.
//
// Example:
//   raw_input = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
//   returns: HeaderParseError.None
fn parse_request_headers_with_overflow(
    raw_input:      const u8[:],
    map:            HeaderMap&,
    arena:          OverflowArena&,
    allow_obs_fold: bool = false,
) -> HeaderParseError {
    reset_for_keep_alive(map);
    reset_overflow_arena(arena);
    map.valid = false;
    let header_start, err = locate_request_header_start(raw_input);
    guard is_ok(err) else { return err; }
    return parse_headers_with_overflow(raw_input[header_start..], map, arena, allow_obs_fold);
}

// ---- headermap accessors & mutations ---------------------------------------

fn has_header(map: const HeaderMap&, name: const u8[:]) -> bool {
    let slot = classify_well_known_slot(name);
    if slot < 63 {
        return has_inline_slot(map, slot as u8);
    }
    guard !map.bloom.is_empty() && map.bloom.might_have_header(name) else { return false; }
    let hname = hash_header_name(name);
    for &entry in map.entries {
        if entry.name_hash == hname {
            let ename = entry_name(map, entry);
            if ename.eq_ascii_fold(name) {
                return true;
            }
        }
    }
    return false;
}

fn get_header(map: const HeaderMap&, name: const u8[:]) -> const u8[:] {
    let slot = classify_well_known_slot(name);
    if slot < 63 {
        let idx = map.inline_slots[slot & 63];
        if idx != 0xFF && idx < map.entries.len {
            return entry_value(map, map.entries[idx]);
        }
        return "";
    }
    guard !map.bloom.is_empty() && map.bloom.might_have_header(name) else { return ""; }

    let hname = hash_header_name(name);
    for &entry in map.entries {
        if entry.name_hash == hname {
            let ename = entry_name(map, entry);
            if ename.eq_ascii_fold(name) {
                return entry_value(map, entry);
            }
        }
    }
    return "";
}

// Defense(header-arena-slice-guard): Dispatches HEADER_SRC_ARENA against spill_raw bounds instead
// of map.raw_buf so compaction and has_header never OOB-slice spilled entries.
checkfree inline fn resolve_entry_name_buf(
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    entry:     const HeaderEntry&,
) -> const u8[:] {
    let b: i64 = entry.name_begin;
    let e: i64 = entry.name_end;
    if entry.reserved == HEADER_SRC_ARENA {
        guard b >= 0 && b <= e && e <= spill_raw.len else { return ""; }
        return spill_raw[b..e];
    }
    guard entry.reserved == HEADER_SRC_STACK && b >= 0 && b <= e && e <= stack_raw.len else { return ""; }
    return stack_raw[b..e];
}

checkfree inline fn resolve_entry_value_buf(
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    entry:     const HeaderEntry&,
) -> const u8[:] {
    let b: i64 = entry.values_begin;
    let e: i64 = entry.values_end;
    if entry.reserved == HEADER_SRC_ARENA {
        guard b >= 0 && b <= e && e <= spill_raw.len else { return ""; }
        return spill_raw[b..e];
    }
    guard entry.reserved == HEADER_SRC_STACK && b >= 0 && b <= e && e <= stack_raw.len else { return ""; }
    return stack_raw[b..e];
}

checkfree fn entry_name_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    entry: const HeaderEntry&,
) -> const u8[:] {
    return resolve_entry_name_buf(map.raw_buf[..], arena.spill_raw[..], entry);
}

checkfree fn entry_value_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    entry: const HeaderEntry&,
) -> const u8[:] {
    return resolve_entry_value_buf(map.raw_buf[..], arena.spill_raw[..], entry);
}

checkfree fn header_count_spill(map: const HeaderMap&, arena: const OverflowArena&) -> i64 {
    return goose_core::add_sat_i64(map.entries.len, arena.spill_entries.len);
}

checkfree fn header_entry_at_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    idx:   i64,
) -> const HeaderEntry&, bool {
    guard idx >= 0 else { return EMPTY_HEADER_ENTRY, false; }
    let stack_len = map.entries.len;
    if idx < stack_len {
        return map.entries[idx], true;
    }
    let spill_idx = goose_core::sub_sat_i64(idx, stack_len);
    guard spill_idx >= 0 && spill_idx < arena.spill_entries.len else { return EMPTY_HEADER_ENTRY, false; }
    return arena.spill_entries[spill_idx], true;
}

checkfree fn header_view_name(v: const HeaderView&, entry: const HeaderEntry&) -> const u8[:] {
    let b: i64 = entry.name_begin;
    let e: i64 = entry.name_end;
    guard b >= 0 && b <= e && e <= v.raw.len else { return ""; }
    return v.raw[b..e];
}

checkfree fn header_view_value(v: const HeaderView&, entry: const HeaderEntry&) -> const u8[:] {
    let b: i64 = entry.values_begin;
    let e: i64 = entry.values_end;
    guard b >= 0 && b <= e && e <= v.raw.len else { return ""; }
    return v.raw[b..e];
}

fn header_view_get(v: const HeaderView&, name: const u8[:]) -> const u8[:], bool {
    guard name.len > 0 else { return "", false; }
    let hname = hash_header_name(name);
    for &entry in v.entries {
        guard entry.name_hash == hname || entry.name_hash == 0 else { continue; }
        if header_view_name(v, entry).eq_ascii_fold(name) {
            return header_view_value(v, entry), true;
        }
    }
    return "", false;
}

fn header_view_copy_to_spill(
    v:         const HeaderView&,
    out_map:   HeaderMap&,
    out_arena: OverflowArena&,
) -> bool {
    reset_for_keep_alive(out_map);
    reset_overflow_arena(out_arena);
    var committed = false;
    defer if !committed {
        reset_for_keep_alive(out_map);
        reset_overflow_arena(out_arena);
    };
    for &entry in v.entries {
        let nb: i64 = entry.name_begin;
        let ne: i64 = entry.name_end;
        let vb: i64 = entry.values_begin;
        let ve: i64 = entry.values_end;
        guard nb >= 0 && nb <= ne && ne <= v.raw.len else { return false; }
        guard vb >= 0 && vb <= ve && ve <= v.raw.len else { return false; }
        guard append_header_spill(
            out_map, out_arena, v.raw[nb..ne], v.raw[vb..ve], entry.flags & HEADER_FLAG_SENSITIVE,
        ) else {
            return false;
        }
    }
    out_map.valid = true;
    committed = true;
    return true;
}

fn entries_have_header_name(
    entries:   const HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    name:      const u8[:],
    hname:     u32,
) -> bool {
    for &entry in entries {
        if entry.name_hash == hname && resolve_entry_name_buf(stack_raw, spill_raw, entry).eq_ascii_fold(name) {
            return true;
        }
    }
    return false;
}

fn get_header_slices(
    map:           const HeaderMap&,
    spill_entries: const HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
) -> const u8[:] {
    let slot = classify_well_known_slot(name);
    if slot < 63 {
        let idx = map.inline_slots[slot & 63];
        if idx != 0xFF && idx < map.entries.len {
            return resolve_entry_value_buf(map.raw_buf[..], spill_raw, map.entries[idx]);
        }
        if spill_entries.len == 0 { return ""; }
    }
    guard !map.bloom.is_empty() && map.bloom.might_have_header(name) else { return ""; }
    let hname = hash_header_name(name);
    let val1, found1 = http_internal::find_entry_in_entries(
        map.entries[..], map.raw_buf[..], spill_raw, name, hname,
    );
    if found1 { return val1; }
    let val2, _ = http_internal::find_entry_in_entries(
        spill_entries, map.raw_buf[..], spill_raw, name, hname,
    );
    return val2;
}

// Defense(header-presence-empty-val): Checks inline slots and entry names instead of value length
// so empty first Host headers cannot bypass duplicate Host rejection.
fn has_header_slices(
    map:           const HeaderMap&,
    spill_entries: const HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
) -> bool {
    let slot = classify_well_known_slot(name);
    if slot < 63 {
        if has_inline_slot(map, slot as u8) { return true; }
        if spill_entries.len == 0 { return false; }
    }
    guard !map.bloom.is_empty() && map.bloom.might_have_header(name) else { return false; }
    let hname = hash_header_name(name);
    return entries_have_header_name(map.entries[..], map.raw_buf[..], spill_raw, name, hname) ||
        entries_have_header_name(spill_entries, map.raw_buf[..], spill_raw, name, hname);
}

// Case-insensitive header lookup resolving from either stack map or arena spill storage.
fn get_header_spill(map: const HeaderMap&, arena: const OverflowArena&, name: const u8[:]) -> const u8[:] {
    return get_header_slices(map, arena.spill_entries[..], arena.spill_raw[..], name);
}

// Case-insensitive presence check for a header resolving from either stack map or arena spill storage.
fn has_header_spill(map: const HeaderMap&, arena: const OverflowArena&, name: const u8[:]) -> bool {
    return has_header_slices(map, arena.spill_entries[..], arena.spill_raw[..], name);
}

checkfree fn get_inline(map: const HeaderMap&, id: WellKnownHeader) -> const u8[:] {
    guard id != WellKnownHeader.Unknown else { return ""; }
    let idx = map.inline_slots[well_known_to_slot(id) & 63];
    guard idx != 0xFF && idx < map.entries.len else { return ""; }
    return entry_value(map, map.entries[idx]);
}

fn make_header_entry_by_slot(
    slot:           i64,
    name:           const u8[:],
    n_begin:        u16,
    n_end:          u16,
    v_begin:        u16,
    v_end:          u16,
    src_type:       u8,
    extra_flags:    u8,
    contains_comma: bool,
) -> HeaderEntry, u32 {
    let is_wk = slot >= 0 && slot < 63;
    let flags = if is_wk {
        http_internal::WELL_KNOWN_HEADER_FLAGS_LUT[slot & 63]
    } else {
        http_internal::well_known_header_flags(WellKnownHeader.Unknown, name)
    };
    let check_heur = !is_wk && (extra_flags & HEADER_FLAG_SENSITIVE) == 0;
    let sens_flag: u8 = if check_heur && is_heuristic_sensitive_header(name) {
        HEADER_FLAG_SENSITIVE
    } else {
        0
    };
    let hname = if is_wk {
        http_internal::WELL_KNOWN_HEADER_HASH_LUT[slot & 63]
    } else {
        hash_header_name(name)
    };
    let comma_flag = if contains_comma { HEADER_FLAG_CONTAINS_COMMA } else { 0 };
    let entry_flags = flags | sens_flag | comma_flag | extra_flags;
    let entry = HeaderEntry {
        name_begin:    n_begin,
        name_end:      n_end,
        values_begin:  v_begin,
        values_end:    v_end,
        next_idx:      0xFF,
        flags:         entry_flags,
        well_known_id: if is_wk { slot as u8 } else { 0xFF },
        reserved:      src_type,
        name_hash:     hname,
    };
    return entry, hname;
}

fn make_header_entry(
    name:        const u8[:],
    trimmed:     const u8[:],
    n_begin:     u16,
    n_end:       u16,
    v_begin:     u16,
    v_end:       u16,
    src_type:    u8,
    extra_flags: u8,
) -> HeaderEntry, WellKnownHeader, u32 {
    let slot = classify_well_known_slot(name);
    let wk_id = if slot < 63 { slot_to_well_known(slot) } else { WellKnownHeader.Unknown };
    let entry, hname = make_header_entry_by_slot(
        slot, name, n_begin, n_end, v_begin, v_end, src_type, extra_flags, trimmed.contains_byte(','),
    );
    return entry, wk_id, hname;
}

fn append_slot_to_stack_raw(
    map:            HeaderMap&,
    spill_raw:      const u8[:],
    slot:           i64,
    name:           const u8[:],
    trimmed:        const u8[:],
    extra_flags:    u8,
    contains_comma: bool,
) {
    let n_begin = map.raw_buf.len as u16;
    map.raw_buf.append(name);
    let n_end = map.raw_buf.len as u16;
    map.raw_buf.append(trimmed);
    let v_end = map.raw_buf.len as u16;
    let entry, hname = make_header_entry_by_slot(
        slot, name, n_begin, n_end, n_end, v_end, HEADER_SRC_STACK, extra_flags, contains_comma,
    );
    let new_idx = map.entries.len as u8;
    http_internal::link_header_entry_by_slot(map, slot, name, hname, new_idx, spill_raw);
    map.entries.push(entry);
    map.header_contains_comma.push(contains_comma);
    if slot >= 63 {
        map.bloom.add_header(name);
    }
}

fn append_to_stack_raw(
    map:         HeaderMap&,
    spill_raw:   const u8[:],
    name:        const u8[:],
    trimmed:     const u8[:],
    extra_flags: u8,
) {
    let slot = classify_well_known_slot(name);
    append_slot_to_stack_raw(
        map, spill_raw, slot, name, trimmed, extra_flags, trimmed.contains_byte(','),
    );
}

fn append_validated_header(map: HeaderMap&, name: const u8[:], trimmed: const u8[:]) -> bool {
    guard map.entries.len < 128 else { return false; }
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    guard goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 else { return false; }
    append_to_stack_raw(map, "", name, trimmed, 0);
    return true;
}

fn append_validated_header_spill(
    map:         HeaderMap&,
    arena:       OverflowArena&,
    name:        const u8[:],
    trimmed:     const u8[:],
    extra_flags: u8,
) -> bool {
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    let direct_spill = needed > 2048;
    if !direct_spill && arena.spill_entries.len == 0 && map.entries.len < 128 &&
        goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 {
        append_to_stack_raw(map, arena.spill_raw[..], name, trimmed, extra_flags);
        return true;
    }

    guard goose_core::add_sat_i64(arena.spill_raw.len, needed) <= MAX_OVERFLOW_RAW_BYTES else {
        return false;
    }
    let use_stack_entries = arena.spill_entries.len == 0 && map.entries.len < 128;
    if !use_stack_entries {
        guard arena.spill_entries.len < MAX_OVERFLOW_SPILL_ENTRIES else { return false; }
    }

    let saved_map_entries = map.entries.len;
    let saved_spill_raw = arena.spill_raw.len;
    let saved_spill_entries = arena.spill_entries.len;
    var committed = false;
    defer if !committed {
        map.entries.resize(saved_map_entries);
        map.header_contains_comma.resize(saved_map_entries);
        arena.spill_raw.resize(saved_spill_raw);
        arena.spill_entries.resize(saved_spill_entries);
    };

    let n_begin = arena.spill_raw.len as u16;
    arena.spill_raw.append(name);
    let n_end = arena.spill_raw.len as u16;
    arena.spill_raw.append(trimmed);
    let v_end = arena.spill_raw.len as u16;
    let entry, wk_id, hname = make_header_entry(
        name, trimmed, n_begin, n_end, n_end, v_end, HEADER_SRC_ARENA, extra_flags,
    );
    if use_stack_entries {
        let new_idx = map.entries.len as u8;
        http_internal::link_header_entry(map, wk_id, name, hname, new_idx, arena.spill_raw[..]);
        map.entries.push(entry);
        map.header_contains_comma.push((entry.flags & HEADER_FLAG_CONTAINS_COMMA) != 0);
        if wk_id == WellKnownHeader.Unknown {
            map.bloom.add_header(name);
        }
    } else {
        arena.spill_entries.push(entry);
        map.bloom.add_header(name);
    }
    committed = true;
    return true;
}

fn append_header(map: HeaderMap&, name: const u8[:], value: const u8[:]) -> bool {
    let valid_name = is_valid_header_name(name) || is_valid_header_name_h2(name);
    var has_comma = false;
    let trimmed = value.trim_lws();
    guard valid_name && scan_hdr_val_and_comma(value, has_comma) else { return false; }
    guard map.entries.len < 128 else { return false; }
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    guard goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 else { return false; }
    let slot = classify_well_known_slot(name);
    append_slot_to_stack_raw(map, "", slot, name, trimmed, 0, has_comma);
    return true;
}

fn append_header_spill(
    map:   HeaderMap&,
    arena: OverflowArena&,
    name:  const u8[:],
    val:   const u8[:],
    flags: u8 = 0,
) -> bool {
    let valid_name = is_valid_header_name(name) || is_valid_header_name_h2(name);
    guard valid_name && is_valid_header_value(val) else { return false; }
    return append_validated_header_spill(map, arena, name, val.trim_lws(), flags);
}

const HASH_HDR_CONTENT_ENCODING: u32 = 0x03E2ED88; // "content-encoding"
const HASH_HDR_ETAG:             u32 = 0x06C857C0; // "etag"
const HASH_HDR_SERVER_TIMING:    u32 = 0x9BBE871F; // "server-timing"
const HASH_HDR_X_MATCHED_ROUTE:  u32 = 0x40F015F2; // "x-matched-route"

fn append_known_pipeline_header(
    map:            HeaderMap&,
    name:           const u8[:],
    val:            const u8[:],
    slot:           u8,
    flags:          u8,
    hname:          u32,
    contains_comma: bool,
) -> bool {
    let needed = goose_core::add_sat_i64(name.len, val.len);
    guard map.entries.len < 128 && goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 else {
        return false;
    }
    if slot < 64 && map.inline_slots[slot as i64] != 0xFF {
        return false;
    }
    let n_begin = map.raw_buf.len as u16;
    map.raw_buf.append(name);
    let n_end = map.raw_buf.len as u16;
    map.raw_buf.append(val);
    let v_end = map.raw_buf.len as u16;
    let new_idx = map.entries.len as u8;
    if slot < 64 {
        map.inline_slots[slot as i64] = new_idx;
    }
    map.entries.push(HeaderEntry {
        name_begin:    n_begin,
        name_end:      n_end,
        values_begin:  n_end,
        values_end:    v_end,
        next_idx:      0xFF,
        flags:         flags,
        well_known_id: slot,
        reserved:      0,
        name_hash:     hname,
    });
    map.header_contains_comma.push(contains_comma);
    if slot >= 64 {
        map.bloom.add_header(name);
    }
    return true;
}

inline fn append_known_vary(map: HeaderMap&, val: const u8[:]) -> bool {
    return map.append_known_pipeline_header(
        rfc::HEADER_VARY,
        val,
        SLOT_VARY,
        0,
        rfc::HASH_HDR_VARY,
        false,
    );
}

inline fn update_single_vary_value(map: HeaderMap&, new_val: const u8[:]) -> bool {
    guard is_valid_header_value(new_val) else { return false; }
    let v_idx = map.inline_slots[SLOT_VARY as i64] as i64;
    guard v_idx >= 0 && v_idx < map.entries.len && v_idx < map.header_contains_comma.len &&
        map.entries[v_idx].next_idx == 0xFF &&
        map.entries[v_idx].reserved == HEADER_SRC_STACK else { return false; }
    guard goose_core::add_sat_i64(map.raw_buf.len, new_val.len) <= 8192 else { return false; }
    map.header_contains_comma[v_idx] = true;
    let new_v_begin = map.raw_buf.len as u16;
    map.raw_buf.append(new_val);
    map.entries[v_idx].values_begin = new_v_begin;
    map.entries[v_idx].values_end = map.raw_buf.len as u16;
    map.entries[v_idx].flags |= HEADER_FLAG_CONTAINS_COMMA;
    return true;
}

checkfree fn entry_name(map: const HeaderMap&, entry: const HeaderEntry&) -> const u8[:] {
    let b: i64 = entry.name_begin;
    let e: i64 = entry.name_end;
    guard entry.reserved == HEADER_SRC_STACK && b >= 0 && b <= e && e <= map.raw_buf.len else { return ""; }
    return map.raw_buf[b..e];
}

checkfree fn entry_value(map: const HeaderMap&, entry: const HeaderEntry&) -> const u8[:] {
    let b: i64 = entry.values_begin;
    let e: i64 = entry.values_end;
    guard entry.reserved == HEADER_SRC_STACK && b >= 0 && b <= e && e <= map.raw_buf.len else { return ""; }
    return map.raw_buf[b..e];
}

checkfree fn clear(map: HeaderMap&) {
    reset_for_keep_alive(map);
}

fn find_header(map: const HeaderMap&, name: const u8[:]) -> const u8[:] {
    guard name.len > 0 else { return ""; }
    return get_header(map, name);
}

fn find_header_index(map: const HeaderMap&, name: const u8[:]) -> i64 {
    return http_internal::find_first_header_index(map, "", name);
}

// Invariant(header-raw-shift-offsets): Shifts values_begin/values_end independently of name_begin
// so obs-folded values relocated past from_offset stay in bounds after compaction.
fn shift_raw_buf_left(map: HeaderMap&, from_offset: u16, delta: u16) {
    let start = from_offset as i64;
    let d = delta as i64;
    let total = map.raw_buf.len;
    guard d > 0 && start >= d && start <= total else { return; }
    for pos in start..total {
        let dst = pos - d;
        guard dst >= 0 && dst < map.raw_buf.len && pos >= 0 && pos < map.raw_buf.len else { break; }
        map.raw_buf[dst] = map.raw_buf[pos];
    }
    let target_len = max(total - d, 0);
    map.raw_buf.resize(target_len);
    for i in map.entries.len {
        if map.entries[i].reserved == HEADER_SRC_STACK {
            if map.entries[i].name_begin >= from_offset {
                map.entries[i].name_begin -= delta;
                map.entries[i].name_end -= delta;
            }
            if map.entries[i].values_begin >= from_offset {
                map.entries[i].values_begin -= delta;
                map.entries[i].values_end -= delta;
            }
        }
    }
}

inline fn is_header_absent_fast(map: const HeaderMap&, slot: i64, name: const u8[:]) -> bool {
    if slot >= 0 && slot < 63 {
        return !has_inline_slot(map, slot as u8);
    }
    return map.bloom.is_empty() || !map.bloom.might_have_header(name);
}

fn replace_header_with_flags(map: HeaderMap&, name: const u8[:], value: const u8[:], extra_flags: u8) -> bool {
    let valid_name = is_valid_header_name(name) || is_valid_header_name_h2(name);
    var has_comma = false;
    guard valid_name && scan_hdr_val_and_comma(value, has_comma) else { return false; }
    let trimmed = value.trim_lws();
    let slot = classify_well_known_slot(name);
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);
    if is_header_absent_fast(map, slot, name) {
        guard map.entries.len < 128 && goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 else {
            return false;
        }
        append_slot_to_stack_raw(map, "", slot, name, trimmed, extra_flags, has_comma);
        return true;
    }
    if http_internal::try_overwrite_single_header_in_place(map, name, trimmed, extra_flags != 0) {
        return true;
    }
    guard http_internal::can_insert_header(map, name, trimmed) else { return false; }
    // Defense(header-arena-replace): Custom HEADER_SRC_ARENA names cannot be verified without
    // OverflowArena&; fail closed instead of removing an unrelated header on FNV-1a hash collision.
    if slot >= 63 {
        let hname = hash_header_name(name);
        for &e in map.entries {
            if e.reserved == HEADER_SRC_ARENA && e.name_hash == hname {
                return false;
            }
        }
    }
    let _ = map.remove_header(name);
    guard map.entries.len < 128 && goose_core::add_sat_i64(map.raw_buf.len, needed) <= 8192 else {
        return false;
    }
    append_slot_to_stack_raw(map, "", slot, name, trimmed, extra_flags, has_comma);
    return true;
}

fn insert_header(map: HeaderMap&, name: const u8[:], value: const u8[:]) -> bool {
    return replace_header_with_flags(map, name, value, 0);
}

fn set_or_replace(map: HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool = false) -> bool {
    let extra: u8 = if is_sensitive { HEADER_FLAG_SENSITIVE } else { 0 };
    return replace_header_with_flags(map, name, value, extra);
}

fn set_header(map: HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool = false) {
    if !http_internal::needs_header_byte_sanitization(name) && !http_internal::needs_header_byte_sanitization(value) {
        guard name.len > 0 else { return; }
        let cname_len = min(name.len, 128);
        guard cname_len >= 0 && cname_len <= name.len else { return; }
        let cname = name[..cname_len];
        let cval_len = min(value.len, 4096);
        guard cval_len >= 0 && cval_len <= value.len else { return; }
        let cval = value[..cval_len];
        let _ = set_or_replace(map, cname, cval, is_sensitive);
        return;
    }
    http_internal::set_header_sanitized(map, name, value, is_sensitive);
}

// Validates and sets a header in `map`, returning `false` on invalid name/value or capacity overflow.
fn try_set_header(map: HeaderMap&, name: const u8[:], value: const u8[:], is_sensitive: bool = false) -> bool {
    guard name.len > 0 && name.len <= 128 else { return false; }
    let valid_name = is_valid_header_name(name) || is_valid_header_name_h2(name);
    guard valid_name && is_valid_header_value(value) else { return false; }
    let trimmed = value.trim_lws();
    guard trimmed.len <= 4096 else { return false; }
    return set_or_replace(map, name, trimmed, is_sensitive);
}

fn set_inline(map: HeaderMap&, id: WellKnownHeader, value: const u8[:]) -> bool {
    guard id != WellKnownHeader.Unknown else { return false; }
    let name = http_internal::well_known_header_name(id);
    return map.insert_header(name, value);
}

fn compact_kept_entry_into(
    map:           HeaderMap&,
    read_i:        i64,
    write_entry_i: i64&,
    new_raw:       u8[..8192]&,
) {
    let w = write_entry_i;
    guard read_i >= 0 && read_i < map.entries.len && read_i < map.header_contains_comma.len &&
        w >= 0 && w < map.entries.len && w < map.header_contains_comma.len else {
        return;
    }
    var e = map.entries[read_i];
    let has_comma = map.header_contains_comma[read_i];
    let nb: i64 = e.name_begin;
    let ne: i64 = e.name_end;
    let vb: i64 = e.values_begin;
    let ve: i64 = e.values_end;
    if e.reserved == HEADER_SRC_STACK && nb >= 0 && nb <= ne && ne <= map.raw_buf.len &&
        vb >= 0 && vb <= ve && ve <= map.raw_buf.len {
        let n_slice = map.raw_buf[nb..ne];
        let v_slice = map.raw_buf[vb..ve];
        let new_n_begin = new_raw.len as u16;
        let _ = new_raw.try_append(n_slice);
        let new_n_end = new_raw.len as u16;
        let _ = new_raw.try_append(v_slice);
        let new_v_end = new_raw.len as u16;
        e.name_begin = new_n_begin;
        e.name_end = new_n_end;
        e.values_begin = new_n_end;
        e.values_end = new_v_end;
    }
    e.next_idx = 0xFF;
    map.entries[w] = e;
    map.header_contains_comma[w] = has_comma;
    write_entry_i = w + 1;
}

// Commits a compaction: swaps compacted bytes into raw_buf after zeroizing old and
// scratch buffers, rebuilds inline_slots/next_idx chains, and refreshes bloom.
// If spill_raw is empty while ARENA entries remain, their names cannot be reloaded
// so existing bloom bits are kept; callers must pass the arena slice whenever
// spilled entries can survive. Missing bloom adds hide surviving headers, and
// skipping chain rebuild leaves dangling lookup indices.
fn finish_compaction(
    map:           HeaderMap&,
    write_entry_i: i64,
    new_raw:       u8[..8192]&,
    spill_raw:     const u8[:] = "",
) {
    map.entries.resize(write_entry_i);
    map.header_contains_comma.resize(write_entry_i);
    core::secure_zeroize_slice(map.raw_buf[..]);
    let _ = map.raw_buf.try_set(new_raw[..]);
    core::secure_zeroize_slice(new_raw[..]);
    new_raw.clear();
    http_internal::rebuild_inline_slots_and_chains(map, spill_raw);
    var has_unresolved_arena = false;
    if spill_raw.len == 0 {
        for &e in map.entries {
            if e.reserved == HEADER_SRC_ARENA {
                has_unresolved_arena = true;
                break;
            }
        }
    }
    if !has_unresolved_arena {
        map.bloom.clear();
    }
    for &e in map.entries {
        if e.well_known_id >= 64 {
            let ename = resolve_entry_name_buf(map.raw_buf[..], spill_raw, e);
            if ename.len > 0 {
                map.bloom.add_header(ename);
            }
        }
    }
}

fn relocate_arena_entry(entry: HeaderEntry&, src_raw: const u8[:], dst_raw: u8[>..]&) {
    guard entry.reserved == HEADER_SRC_ARENA else { return; }
    let nb: i64 = entry.name_begin;
    let ne: i64 = entry.name_end;
    let vb: i64 = entry.values_begin;
    let ve: i64 = entry.values_end;
    let new_nb = dst_raw.len as u16;
    if nb >= 0 && nb <= ne && ne <= src_raw.len {
        dst_raw.append(src_raw[nb..ne]);
    }
    let new_ne = dst_raw.len as u16;
    if vb >= 0 && vb <= ve && ve <= src_raw.len {
        dst_raw.append(src_raw[vb..ve]);
    }
    let new_ve = dst_raw.len as u16;
    entry.name_begin = new_nb;
    entry.name_end = new_ne;
    entry.values_begin = new_ne;
    entry.values_end = new_ve;
}

// Relocates surviving ARENA entry offsets from spill_raw into compacted tmp_raw,
// then swaps the buffer and zeroizes both old and scratch bytes so dropped secret
// values do not linger. Caller must remove unwanted entries from both map.entries
// and spill_entries first and rebuild bloom/chains afterwards.
fn compact_arena_spill_raw(map: HeaderMap&, arena: OverflowArena&, kept_map_count: i64) {
    guard arena.spill_raw.len > 0 else { return; }
    var tmp_raw: u8[>..] = [];
    let map_limit = min(max(kept_map_count, 0), map.entries.len);
    for i in map_limit {
        relocate_arena_entry(map.entries[i], arena.spill_raw[..], tmp_raw);
    }
    for si in 0..arena.spill_entries.len {
        relocate_arena_entry(arena.spill_entries[si], arena.spill_raw[..], tmp_raw);
    }
    core::secure_zeroize_slice(arena.spill_raw[..]);
    arena.spill_raw.clear();
    arena.spill_raw.append(tmp_raw[..]);
    core::secure_zeroize_slice(tmp_raw[..]);
}

fn entry_matches_for_remove(
    map:     const HeaderMap&,
    e:       const HeaderEntry&,
    name:    const u8[:],
    wk_slot: u8,
    hname:   u32,
) -> bool {
    if e.reserved == HEADER_SRC_ARENA {
        if wk_slot != 0xFF {
            return e.well_known_id == wk_slot;
        }
        // Defense(header-arena-remove): Without OverflowArena& the custom arena-backed
        // name bytes cannot be verified; do not remove on FNV-1a hash collision alone.
        return false;
    }
    return entry_name(map, e).eq_ascii_fold(name);
}

fn has_matching_header_for_remove(
    map:     const HeaderMap&,
    name:    const u8[:],
    wk_slot: u8,
    hname:   u32,
) -> bool {
    for &e in map.entries {
        if entry_matches_for_remove(map, e, name, wk_slot, hname) {
            return true;
        }
    }
    return false;
}

fn remove_header(map: HeaderMap&, name: const u8[:]) -> bool {
    let total_entries = map.entries.len;
    guard total_entries > 0 && name.len > 0 else { return false; }
    let wk_id = classify_well_known_header(name);
    let wk_slot: u8 = if wk_id != WellKnownHeader.Unknown { well_known_to_slot(wk_id) as u8 } else { 0xFF };
    let hname = hash_header_name(name);
    guard has_matching_header_for_remove(map, name, wk_slot, hname) else { return false; }

    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);

    for read_i in total_entries {
        guard read_i >= 0 && read_i < map.entries.len else { break; }
        if entry_matches_for_remove(map, map.entries[read_i], name, wk_slot, hname) {
            continue;
        }
        compact_kept_entry_into(map, read_i, write_entry_i, new_raw);
    }

    finish_compaction(map, write_entry_i, new_raw);
    return true;
}

fn remove_header_spill(map: HeaderMap&, arena: OverflowArena&, name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    var has_match = false;
    for &e in map.entries {
        if entry_name_spill(map, arena, e).eq_ascii_fold(name) {
            has_match = true;
            break;
        }
    }
    if !has_match {
        for &se in arena.spill_entries {
            if entry_name_spill(map, arena, se).eq_ascii_fold(name) {
                has_match = true;
                break;
            }
        }
    }
    guard has_match else { return false; }

    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);
    for read_i in map.entries.len {
        guard read_i >= 0 && read_i < map.entries.len else { break; }
        let e .= map.entries[read_i];
        if entry_name_spill(map, arena, e).eq_ascii_fold(name) {
            continue;
        }
        compact_kept_entry_into(map, read_i, write_entry_i, new_raw);
    }
    var spill_write: i64 = 0;
    for si in arena.spill_entries.len {
        guard si >= 0 && si < arena.spill_entries.len else { break; }
        let se = arena.spill_entries[si];
        if entry_name_spill(map, arena, se).eq_ascii_fold(name) {
            continue;
        }
        guard spill_write < arena.spill_entries.len else { break; }
        arena.spill_entries[spill_write] = se;
        spill_write += 1;
    }
    arena.spill_entries.resize(spill_write);
    compact_arena_spill_raw(map, arena, write_entry_i);
    finish_compaction(map, write_entry_i, new_raw, arena.spill_raw[..]);
    for &se in arena.spill_entries {
        let sname = entry_name_spill(map, arena, se);
        if sname.len > 0 {
            map.bloom.add_header(sname);
        }
    }
    return true;
}

fn entry_byte_cost(entry: const HeaderEntry&) -> i64 {
    let n_len = goose_core::sub_sat_i64(entry.name_end, entry.name_begin);
    let v_len = goose_core::sub_sat_i64(entry.values_end, entry.values_begin);
    return goose_core::add_sat_i64(n_len, v_len);
}

fn accumulate_kept_slice(
    entries:        const HeaderEntry[:],
    map:            const HeaderMap&,
    arena:          const OverflowArena&,
    target_name:    const u8[:],
    has_match:      bool&,
    kept_count:     i64&,
    kept_stack_raw: i64&,
    kept_arena_raw: i64&,
) {
    for &e in entries {
        if entry_name_spill(map, arena, e).eq_ascii_fold(target_name) {
            has_match = true;
            continue;
        }
        kept_count += 1;
        let cost = entry_byte_cost(e);
        if e.reserved == HEADER_SRC_ARENA {
            kept_arena_raw += cost;
        } else {
            kept_stack_raw += cost;
        }
    }
}

fn set_or_replace_spill(
    map:   HeaderMap&,
    arena: OverflowArena&,
    name:  const u8[:],
    value: const u8[:],
    flags: u8 = 0,
) -> bool {
    let valid_name = is_valid_header_name(name) || is_valid_header_name_h2(name);
    guard valid_name && is_valid_header_value(value) else { return false; }
    let trimmed = value.trim_lws();
    let needed = goose_core::add_sat_i64(name.len, trimmed.len);

    var has_match = false;
    var kept_map_cnt:   i64 = 0;
    var kept_spill_cnt: i64 = 0;
    var kept_stack_raw: i64 = 0;
    var kept_arena_raw: i64 = 0;
    accumulate_kept_slice(
        map.entries[..], map, arena, name, has_match, kept_map_cnt, kept_stack_raw, kept_arena_raw,
    );
    accumulate_kept_slice(
        arena.spill_entries[..], map, arena, name, has_match, kept_spill_cnt, kept_stack_raw, kept_arena_raw,
    );

    let post_stack_raw = if has_match { kept_stack_raw } else { map.raw_buf.len };
    let post_arena_raw = if has_match { kept_arena_raw } else { arena.spill_raw.len };
    let can_stack = needed <= 2048
        && kept_spill_cnt == 0
        && kept_map_cnt < 128
        && goose_core::add_sat_i64(post_stack_raw, needed) <= 8192;
    let can_spill = goose_core::add_sat_i64(post_arena_raw, needed) <= MAX_OVERFLOW_RAW_BYTES
        && (kept_spill_cnt == 0 && kept_map_cnt < 128 || kept_spill_cnt < MAX_OVERFLOW_SPILL_ENTRIES);
    guard can_stack || can_spill else { return false; }

    if has_match {
        let _ = remove_header_spill(map, arena, name);
    }
    return append_validated_header_spill(map, arena, name, trimmed, flags);
}

fn remove_header_by_name(map: HeaderMap&, target_name: const u8[:]) -> bool {
    guard target_name.len > 0 else { return false; }
    return remove_header(map, target_name);
}

// Re-appends a header with HEADER_FLAG_SENSITIVE preserved; dropping the flag
// during copy lets later redirect stripping miss credentials.
inline fn append_header_preserving_sensitive(
    dst:   HeaderMap&,
    name:  const u8[:],
    val:   const u8[:],
    flags: u8,
) {
    let ok = dst.append_header(name, val);
    if ok && (flags & HEADER_FLAG_SENSITIVE) != 0 && dst.entries.len > 0 {
        dst.entries[dst.entries.len - 1].flags |= HEADER_FLAG_SENSITIVE;
    }
}

fn copy_headers(src: const HeaderMap&, dst: HeaderMap&) {
    dst.reset_for_keep_alive();
    append_all_headers(src, dst);
}

fn append_all_headers(src: const HeaderMap&, dst: HeaderMap&) {
    for &e in src.entries {
        let name = entry_name(src, e);
        let val = entry_value(src, e);
        if name.len > 0 {
            append_header_preserving_sensitive(dst, name, val, e.flags);
        }
    }
}

// Keep in lockstep with is_heuristic_sensitive_header: ARENA entries use this
// hash form when their name bytes live in spill_raw, so list drift lets sensitive
// credentials survive redirect stripping or spill compaction.
inline fn is_heuristic_sensitive_hash(h: u32) -> bool {
    return h == hash_header_name("authorization") ||
        h == hash_header_name("proxy-authorization") ||
        h == hash_header_name("cookie") ||
        h == hash_header_name("dpop") ||
        h == hash_header_name("signature") ||
        h == hash_header_name("signature-input") ||
        h == hash_header_name("x-api-key") ||
        h == hash_header_name("x-auth-token") ||
        h == hash_header_name("x-access-token") ||
        h == hash_header_name("x-signature-256") ||
        h == hash_header_name("x-csrf-token") ||
        h == hash_header_name("x-xsrf-token") ||
        h == hash_header_name("www-authenticate") ||
        h == hash_header_name("proxy-authenticate") ||
        h == hash_header_name("x-amz-security-token");
}

fn is_sensitive_entry_no_arena(map: const HeaderMap&, e: const HeaderEntry&) -> bool {
    if (e.flags & HEADER_FLAG_SENSITIVE) != 0 {
        return true;
    }
    if e.reserved == HEADER_SRC_ARENA {
        return is_heuristic_sensitive_hash(e.name_hash);
    }
    return is_heuristic_sensitive_header(entry_name(map, e));
}

fn is_sensitive_entry_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    e:     const HeaderEntry&,
) -> bool {
    return (e.flags & HEADER_FLAG_SENSITIVE) != 0 ||
        is_heuristic_sensitive_header(entry_name_spill(map, arena, e));
}

fn has_sensitive_spill_entry(map: const HeaderMap&, arena: const OverflowArena&) -> bool {
    for &e in map.entries {
        if is_sensitive_entry_spill(map, arena, e) {
            return true;
        }
    }
    for &se in arena.spill_entries {
        if is_sensitive_entry_spill(map, arena, se) {
            return true;
        }
    }
    return false;
}

fn filter_spill_entries_sensitive(map: HeaderMap&, arena: OverflowArena&) {
    var spill_write: i64 = 0;
    for si in arena.spill_entries.len {
        guard si >= 0 && si < arena.spill_entries.len else { break; }
        let se = arena.spill_entries[si];
        if is_sensitive_entry_spill(map, arena, se) {
            continue;
        }
        guard spill_write < arena.spill_entries.len else { break; }
        arena.spill_entries[spill_write] = se;
        spill_write += 1;
    }
    arena.spill_entries.resize(spill_write);
}

fn readd_spill_entries_to_bloom(map: HeaderMap&, arena: const OverflowArena&) {
    for &se in arena.spill_entries {
        let sname = entry_name_spill(map, arena, se);
        if sname.len > 0 {
            map.bloom.add_header(sname);
        }
    }
}

// Defense(sensitive-header-strip): Removes entries marked sensitive or matching
// the credential heuristic from stack entries, rewriting kept bytes through a
// zeroized scratch buffer. ARENA entries whose names live in spill_raw are checked
// by name_hash; skipping that path or clearing the flag on copy leaks secrets.
fn remove_sensitive_headers(map: HeaderMap&) {
    let total_entries = map.entries.len;
    guard total_entries > 0 else { return; }
    var has_match = false;
    for &e in map.entries {
        if is_sensitive_entry_no_arena(map, e) {
            has_match = true;
            break;
        }
    }
    guard has_match else { return; }

    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);

    for read_i in total_entries {
        guard read_i >= 0 && read_i < map.entries.len else { break; }
        if is_sensitive_entry_no_arena(map, map.entries[read_i]) {
            continue;
        }
        compact_kept_entry_into(map, read_i, write_entry_i, new_raw);
    }

    finish_compaction(map, write_entry_i, new_raw);
}

// Defense(sensitive-header-strip-arena): Same strip across map.entries and
// arena.spill_entries, then compacts spill_raw and re-adds surviving spill names
// to bloom. Omitting bloom re-add hides kept spilled headers; failing to filter
// either table leaves credentials reachable.
fn remove_sensitive_headers_spill(map: HeaderMap&, arena: OverflowArena&) {
    guard has_sensitive_spill_entry(map, arena) else { return; }

    var write_entry_i: i64        = 0;
    var new_raw:       u8[..8192] = [];
    defer core::secure_zeroize_slice(new_raw[..]);
    for read_i in map.entries.len {
        guard read_i >= 0 && read_i < map.entries.len else { break; }
        if is_sensitive_entry_spill(map, arena, map.entries[read_i]) {
            continue;
        }
        compact_kept_entry_into(map, read_i, write_entry_i, new_raw);
    }
    filter_spill_entries_sensitive(map, arena);
    compact_arena_spill_raw(map, arena, write_entry_i);
    finish_compaction(map, write_entry_i, new_raw, arena.spill_raw[..]);
    readd_spill_entries_to_bloom(map, arena);
}

fn append_combined_from_entries<B>(
    entries:     const HeaderEntry[:],
    stack_raw:   const u8[:],
    spill_raw:   const u8[:],
    name:        const u8[:],
    hname:       u32,
    sep_ch:      u8,
    max_out_len: i64,
    first:       bool&,
    found:       bool&,
    out:         B&,
) -> bool {
    for &entry in entries {
        guard entry.name_hash == hname else { continue; }
        guard resolve_entry_name_buf(stack_raw, spill_raw, entry).eq_ascii_fold(name) else { continue; }
        found = true;
        if !first {
            guard max_out_len >= 2 && out.len <= max_out_len - 2 &&
                out.try_push(sep_ch) && out.try_push(' ') else {
                out.clear();
                return false;
            }
        }
        first = false;
        let val = resolve_entry_value_buf(stack_raw, spill_raw, entry);
        guard val.len <= max_out_len && out.len <= max_out_len - val.len && out.try_append(val) else {
            out.clear();
            return false;
        }
    }
    return true;
}

fn get_combined_slices<B>(
    map:           const HeaderMap&,
    spill_entries: const HeaderEntry[:],
    spill_raw:     const u8[:],
    name:          const u8[:],
    out:           B&,
    max_out_len:   i64,
) -> bool {
    let wk_id = classify_well_known_header(name);
    let flags = http_internal::well_known_header_flags(wk_id, name);
    guard (flags & HEADER_FLAG_NO_COMMA_FOLD) == 0 else {
        out.clear();
        return false;
    }

    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };

    var first = true;
    var found = false;
    let hname = hash_header_name(name);
    // RFC 9113 Section 8.2.3: Compressing the Cookie Header Field - Join multiple Cookie fields with "; "
    let sep_ch: u8 = if name.eq_ascii_fold("cookie") { ';' } else { ',' };

    guard append_combined_from_entries(
        map.entries[..], map.raw_buf[..], spill_raw, name, hname, sep_ch, max_out_len, first, found, out,
    ) else {
        out.clear();
        return false;
    }
    guard append_combined_from_entries(
        spill_entries, map.raw_buf[..], spill_raw, name, hname, sep_ch, max_out_len, first, found, out,
    ) else {
        out.clear();
        return false;
    }
    if !found {
        out.clear();
        return false;
    }
    committed = true;
    return true;
}

// RFC 9110 Section 5.3 comma combining across stack map + OverflowArena. BLOCKS Set-Cookie & NO_COMMA_FOLD headers.
fn get_combined_spill<B>(
    map:         const HeaderMap&,
    arena:       const OverflowArena&,
    name:        const u8[:],
    out:         B&,
    max_out_len: i64 = 65535,
) -> bool {
    return get_combined_slices(map, arena.spill_entries[..], arena.spill_raw[..], name, out, max_out_len);
}

// RFC 9110 Section 5.3 comma combining. BLOCKS Set-Cookie & NO_COMMA_FOLD headers.
fn get_combined<B>(map: const HeaderMap&, name: const u8[:], out: B&, max_out_len: i64 = 8192) -> bool {
    return get_combined_slices(map, map.entries[..0], "", name, out, max_out_len);
}

// Iterates multi-value headers by following intrusive next_idx collision chains.
// Advances cursor to the next matching entry index, or -1 when exhausted.
//
// Example:
//   map with 2 "set-cookie" headers at entries 3 and 7
//   cursor = 0 -> returns: "a=1", true, cursor = 7
//   cursor = 7 -> returns: "b=2", true, cursor = -1
//   cursor = -1 -> returns: "", false, cursor = -1
fn next_header_value(
    map:    const HeaderMap&,
    raw:    const u8[:],
    name:   const u8[:],
    cursor: i64&,
) -> const u8[:], bool {
    guard cursor >= 0 else {
        cursor = -1;
        return "", false;
    }

    let cur_idx = if cursor == 0 {
        http_internal::find_first_header_index(map, raw, name)
    } else {
        cursor
    };

    guard cur_idx >= 0 && cur_idx < map.entries.len else {
        cursor = -1;
        return "", false;
    }

    let entry .= map.entries[cur_idx];
    let wk_id = classify_well_known_header(name);
    let hdr_ok = if wk_id != WellKnownHeader.Unknown {
        entry.well_known_id == well_known_to_slot(wk_id)
    } else {
        entry.name_hash == hash_header_name(name)
    };
    guard hdr_ok else {
        cursor = -1;
        return "", false;
    }

    let is_arena = entry.reserved == HEADER_SRC_ARENA;
    let src_ok = if is_arena { raw.len > 0 } else { entry.reserved == HEADER_SRC_STACK };
    let buf = if is_arena { raw } else { map.raw_buf[..] };
    let val_begin: i64 = entry.values_begin;
    let val_end:   i64 = entry.values_end;
    guard src_ok && val_begin >= 0 && val_begin <= val_end && val_end <= buf.len else {
        cursor = -1;
        return "", false;
    }
    cursor = if entry.next_idx < map.entries.len { entry.next_idx } else { -1 };
    return buf[val_begin..val_end], true;
}

// Deprecated: Use zero-allocation `next_header_value` cursor iterator instead of copying into dynamic vectors.
fn get_all_values(map: const HeaderMap&, name: const u8[:], out_values: u8[..256][>..]&) {
    let hname = hash_header_name(name);
    for &entry in map.entries {
        guard entry.name_hash == hname else { continue; }
        let ename = entry_name(map, entry);
        guard ename.len > 0 && ename.eq_ascii_fold(name) else { continue; }
        let val = entry_value(map, entry);
        var item: u8[..256] = [];
        let v_len = min(val.len, item.cap);
        item.append(val[..v_len]);
        out_values.push(item);
    }
}

// Retrieves all header values across both stack map and overflow arena
fn get_all_values_spill(
    map:        const HeaderMap&,
    arena:      const OverflowArena&,
    name:       const u8[:],
    out_values: u8[..256][>..]&,
) {
    let hname = hash_header_name(name);
    let total = header_count_spill(map, arena);
    for i in total {
        let entry, ok = header_entry_at_spill(map, arena, i);
        guard ok && entry.name_hash == hname else { continue; }
        guard entry_name_spill(map, arena, entry).eq_ascii_fold(name) else { continue; }
        let val = entry_value_spill(map, arena, entry);
        var item: u8[..256] = [];
        let v_len = min(val.len, item.cap);
        item.append(val[..v_len]);
        out_values.push(item);
    }
}

// Zero-allocation retrieval of Set-Cookie header lines
fn get_set_cookie(map: const HeaderMap&, out_cookies: u8[..1024][>..]&) {
    let slot = well_known_to_slot(WellKnownHeader.SetCookie) & 63;
    var cur = map.inline_slots[slot];
    for _ in map.entries.len {
        guard cur < map.entries.len else { break; }
        let entry .= map.entries[cur];
        cur = entry.next_idx;
        guard entry.reserved == HEADER_SRC_STACK else { continue; }
        let val = entry_value(map, entry);
        var cookie_str: u8[..1024] = [];
        let copy_len = min(val.len, cookie_str.cap);
        cookie_str.append(val[..copy_len]);
        out_cookies.push(cookie_str);
    }
}

// Extracts all `Set-Cookie` values up to 4096 B each, rolling back `out_cookies` on overflow.
fn try_get_set_cookie(map: const HeaderMap&, out_cookies: u8[..4096][>..]&) -> bool {
    let saved_len = out_cookies.len;
    var committed = false;
    defer if !committed { out_cookies.resize(saved_len); };
    let slot = well_known_to_slot(WellKnownHeader.SetCookie) & 63;
    var cur = map.inline_slots[slot];
    for _ in map.entries.len {
        guard cur < map.entries.len else { break; }
        let entry .= map.entries[cur];
        cur = entry.next_idx;
        guard entry.reserved == HEADER_SRC_STACK else { continue; }
        let val = entry_value(map, entry);
        var cookie_str: u8[..4096] = [];
        guard cookie_str.try_set(val) else { return false; }
        out_cookies.push(cookie_str);
    }
    committed = true;
    return true;
}

// Chromium raw_headers_ format: lines separated by \0, terminated by \0\0
fn raw_headers(map: const HeaderMap&, out: u8[>..]&) {
    for &entry in map.entries {
        let name = entry_name(map, entry);
        guard name.len > 0 else { continue; }
        let val = entry_value(map, entry);
        out.append(name);
        out.push(':');
        out.push(' ');
        out.append(val);
        out.push(0);
    }
    out.push(0);
}

// Chromium raw_headers_ format with overflow arena support
fn raw_headers_spill(map: const HeaderMap&, arena: const OverflowArena&, out: u8[>..]&) {
    let total = header_count_spill(map, arena);
    for i in total {
        let entry, ok = header_entry_at_spill(map, arena, i);
        guard ok else { break; }
        let name = entry_name_spill(map, arena, entry);
        let val = entry_value_spill(map, arena, entry);
        out.append(name);
        out.push(':');
        out.push(' ');
        out.append(val);
        out.push(0);
    }
    out.push(0);
}

// Wire serialization with RFC 9110 comma folding for list fields and separate lines for Set-Cookie
fn serialize_headers(map: const HeaderMap&, out: u8[>..]&) {
    var visited: bool[128] = [false; 128];

    for i in map.entries.len {
        if visited[i] { continue; }

        let entry .= map.entries[i];
        let name = entry_name(map, entry);
        guard name.len > 0 else {
            visited[i] = true;
            continue;
        }

        if http_internal::has_no_comma_fold(entry) {
            // Emit as distinct lines (e.g. Set-Cookie: ...\r\n)
            let val = entry_value(map, entry);
            out.append(name);
            out.append(": ");
            out.append(val);
            out.append("\r\n");
            visited[i] = true;
        } else {
            // Combine comma-foldable headers
            out.append(name);
            out.append(": ");
            http_internal::append_folded_header_values(map, i, entry, name, visited, out);
            out.append("\r\n");
        }
    }
}

// ---- chromium 304 not modified merge & cache persistence --------------------

// RFC 9110 Section 15.4.5, RFC 9111 Section 3.2: 304 refreshes only cacheable
// representation metadata; Set-Cookie, challenges, security state, hop-by-hop
// headers, and content-* fields rejected by should_update_header_304 must not
// overwrite cached values. Embedded NULs and invalid values are skipped.
inline fn should_merge_header_304(flags: u8, name: const u8[:], val: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    guard !http_internal::has_embedded_nulls(name) &&
          !http_internal::has_embedded_nulls(val) &&
          is_valid_header_value(val) else {
        return false;
    }
    return http_internal::should_update_header_304(flags, name);
}

inline fn is_persisted_header_excluded(persist_flags: u32, entry_flags: u8) -> bool {
    if (persist_flags & PERSIST_SANS_COOKIES) != 0 && (entry_flags & HEADER_FLAG_COOKIE_STATE) != 0 {
        return true;
    }
    if (persist_flags & PERSIST_SANS_CHALLENGES) != 0 && (entry_flags & HEADER_FLAG_CHALLENGE) != 0 {
        return true;
    }
    if (persist_flags & PERSIST_SANS_NON_CACHEABLE) != 0 && (entry_flags & HEADER_FLAG_NON_CACHEABLE) != 0 {
        return true;
    }
    return (persist_flags & PERSIST_SANS_SECURITY_STATE) != 0 &&
        (entry_flags & HEADER_FLAG_SECURITY_STATE) != 0;
}

// Merges fresh headers from a 304 Not Modified response into cached headers, rolling back on overflow.
// Invariant(header-304-merge-rollback): Snapshots cached_headers and restores it
// if any replacement append fails capacity, so callers see the complete merged
// cache or the original. The first pass removes cached headers only for names
// supplied by mergeable 304 entries; the second appends fresh values. Removing
// either pass or the rollback leaves duplicate or partially merged cache state.
fn try_merge_with_headers_304(cached_headers: HeaderMap&, response_304: const HeaderMap&) -> bool {
    let saved = copy(cached_headers);
    var committed = false;
    defer if !committed { cached_headers = copy(saved); };
    for &entry in response_304.entries {
        let name = entry_name(response_304, entry);
        let val = entry_value(response_304, entry);
        if should_merge_header_304(entry.flags, name, val) && cached_headers.has_header(name) {
            let _ = cached_headers.remove_header(name);
        }
    }
    for &entry in response_304.entries {
        let name = entry_name(response_304, entry);
        let val = entry_value(response_304, entry);
        if should_merge_header_304(entry.flags, name, val) {
            guard cached_headers.append_header(name, val) else { return false; }
        }
    }
    committed = true;
    return true;
}

// Merges fresh headers from a 304 Not Modified response into cached headers.
// Best-effort wrapper around try_merge_with_headers_304; on failure the cache is
// already restored to its pre-merge state.
fn merge_with_headers_304(cached_headers: HeaderMap&, response_304: const HeaderMap&) {
    let _ = try_merge_with_headers_304(cached_headers, response_304);
}

// Filters headers according to Chromium persistence flags
fn persist_headers(src: const HeaderMap&, dst: HeaderMap&, flags: u32) {
    dst.reset_for_keep_alive();
    for &entry in src.entries {
        let name = entry_name(src, entry);
        guard name.len > 0 && !is_persisted_header_excluded(flags, entry.flags) else { continue; }
        let val = entry_value(src, entry);
        append_header_preserving_sensitive(dst, name, val, entry.flags);
    }
}

// ---- hop-by-hop stripping -------------------------------------------------

// RFC 9110 Section 7.6.1: Standard hop-by-hop headers identification
fn is_hop_by_hop_header_name(name: const u8[:]) -> bool {
    let id = classify_well_known_header(name);
    if id != WellKnownHeader.Unknown {
        let slot = well_known_to_slot(id) & 63;
        return (http_internal::WELL_KNOWN_HEADER_FLAGS_LUT[slot] & HEADER_FLAG_NON_CACHEABLE) != 0;
    }
    return name.eq_ascii_fold("proxy-connection");
}

const PROTECTED_E2E_HEADER_NAMES: const u8[:][65] = [
    "host", "content-length", "content-type", "authorization", "cookie",
    "set-cookie", "set-cookie2", "origin", "referer", "vary",
    "cache-control", "date", "etag", "location", "content-encoding",
    "content-range", "range", "if-match", "if-none-match",
    "if-modified-since", "if-unmodified-since", "if-range", "content-digest",
    "repr-digest", "want-content-digest", "want-repr-digest", "digest",
    "signature", "signature-input", "dpop", "dpop-nonce",
    "www-authenticate", "forwarded", "x-forwarded-for", "x-forwarded-host",
    "x-forwarded-proto", "x-forwarded-port", "x-forwarded-ssl",
    "x-forwarded-scheme", "x-real-ip", "true-client-ip", "cf-connecting-ip",
    "x-client-ip", "fastly-client-ip", "x-cluster-client-ip", "client-cert",
    "client-cert-chain", "x-ssl-client-cert", "x-client-cert",
    "x-authenticated-user", "x-api-key", "x-frame-options",
    "x-content-type-options", "x-csrf-token", "x-xsrf-token",
    "x-request-id", "strict-transport-security", "x-webkit-csp",
    "cache-groups", "cache-group-invalidation", "age", "expires",
    "last-modified", "cdn-cache-control", "no-vary-search",
];

// RFC 9110 Section 7.6.1: Protects framing, security, and forwarding headers
// from client-supplied Connection header stripping.
fn is_protected_end_to_end_header(name: const u8[:]) -> bool {
    if name.starts_with_fold("access-control-")
        || name.starts_with_fold("content-security-policy")
        || name.starts_with_fold("cross-origin-") {
        return true;
    }
    if name.starts_with_fold("sec-") && !name.starts_with_fold("sec-websocket-") {
        return true;
    }
    for hdr in PROTECTED_E2E_HEADER_NAMES {
        if name.eq_ascii_fold(hdr) {
            return true;
        }
    }
    return false;
}

fn collect_connection_tokens(src: const HeaderMap&, out_tokens: u8[..64][..32]&) {
    for &entry in src.entries {
        let name = entry_name(src, entry);
        guard name.eq_ascii_fold("connection") else { continue; }

        let val = entry_value(src, entry);
        var tok = goose_core::make_byte_tokenizer(val, ',');
        loop {
            let raw_tok, ok = goose_core::token_next(tok);
            guard ok else { break; }
            let token = raw_tok.trim_lws();
            let is_valid_token = token.len > 0 &&
                !is_hop_by_hop_header_name(token) &&
                !token.eq_ascii_fold("close");
            guard is_valid_token else { continue; }
            var tok_buf: u8[..64] = [];
            guard tok_buf.try_set(token) && out_tokens.try_push(tok_buf) else { continue; }
        }
    }
}

fn entries_have_connection_token(
    entries:   const HeaderEntry[:],
    stack_raw: const u8[:],
    spill_raw: const u8[:],
    token:     const u8[:],
) -> bool {
    for &entry in entries {
        guard resolve_entry_name_buf(stack_raw, spill_raw, entry).eq_ascii_fold("connection") else {
            continue;
        }
        let val = resolve_entry_value_buf(stack_raw, spill_raw, entry);
        if http_internal::connection_val_has_token(val, token) {
            return true;
        }
    }
    return false;
}

fn is_token_in_connection_header_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    token: const u8[:],
) -> bool {
    return entries_have_connection_token(map.entries[..], map.raw_buf[..], arena.spill_raw[..], token) ||
        entries_have_connection_token(arena.spill_entries[..], map.raw_buf[..], arena.spill_raw[..], token);
}

fn is_token_in_connection_header_map(src: const HeaderMap&, target_name: const u8[:]) -> bool {
    return entries_have_connection_token(src.entries[..], src.raw_buf[..], "", target_name);
}

// Copies headers from src to dst, omitting standard hop-by-hop headers (RFC 9110 Section 7.6.1).
fn strip_hop_by_hop_headers(src: const HeaderMap&, dst: HeaderMap&) {
    dst.reset_for_keep_alive();

    for &entry in src.entries {
        let name = entry_name(src, entry);
        guard name.len > 0 else { continue; }
        let val = entry_value(src, entry);

        if is_hop_by_hop_header_name(name) {
            // RFC 9110 §7.6.1, RFC 9113 §8.2.2 & Go #21096:
            // "An intermediary MUST remove any received TE header field prior to forwarding the message,
            // EXCEPT that the presence of the keyword 'trailers' MAY be forwarded (and is required by gRPC)."
            if name.eq_ascii_fold("te") && val.trim_lws().eq_ascii_fold("trailers") {
                dst.append_header(name, val);
            }
            continue;
        }
        if is_token_in_connection_header_map(src, name) && !is_protected_end_to_end_header(name) {
            continue;
        }

        append_header_preserving_sensitive(dst, name, val, entry.flags);
    }
}

// RFC 9112 Section 2.1: Message Format - Incrementally scans HTTP/1.1 raw bytes for the CRLFCRLF
// header block terminator starting at (last_len < 3) ? 0 : last_len - 3 to prevent O(N^2) Slowloris rescans.
// On success (ok == true), updates `cursor` to the byte offset immediately after "\r\n\r\n" and returns (cursor, true).
// On incomplete input (ok == false), advances `cursor` to the safe resume offset (raw.len < 3 ? 0 : raw.len - 3)
// and returns (0, false).
//
// Example:
//   raw = "GET / HTTP/1.1\r\nHost: a\r\n\r\n", last_len = 16, cursor = 0
//   returns: 27, true, cursor = 27
fn scan_http1_headers(raw: const u8[:], last_len: u32, cursor: i64&) -> i64, bool {
    guard raw.len >= 4 else {
        cursor = 0;
        return 0, false;
    }
    let resume_pos: i64 = if last_len < 3 { 0 } else { last_len - 3 };
    let start_pos:  i64 = min(resume_pos, raw.len - 4);
    let rel = goose_core::fast_find_crlfcrlf(raw[start_pos..]);
    if rel >= 0 {
        let end_offset = start_pos + rel + 4;
        cursor = end_offset;
        return end_offset, true;
    }
    cursor = raw.len - 3;
    return 0, false;
}

// Checks whether a comma-separated header value contains the target token (case-insensitive).
//
// Example:
//   hdr = "gzip, deflate, br", token = "deflate"
//   returns: true
fn header_has_token(hdr: const u8[:], token: const u8[:]) -> bool {
    var offset: i64 = 0;
    loop {
        guard offset >= 0 && offset < hdr.len else { break; }
        let comma = hdr[offset..].index_of_byte(',');
        let token_end = if comma >= 0 { offset + comma } else { hdr.len };
        guard token_end >= offset && token_end <= hdr.len else { break; }
        if hdr[offset..token_end].trim_lws().eq_ascii_fold(token) {
            return true;
        }
        offset = token_end + 1;
    }
    return false;
}

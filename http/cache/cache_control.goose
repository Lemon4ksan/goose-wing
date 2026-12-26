// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9111 Section 5.2: Cache-Control and Pragma zero-heap parser.
// Compresses directives into a 16-bit bitmask and handles delta-seconds overflow clamping.
// === Cache-Control & Pragma Parser (http/cache/cache_control.goose, RFC 9111) ===
//
//   HeaderMap / field text -> parse_cache_control_{str,headers{,_spill}}
//     -> CacheControl (bitmask flags + delta-seconds)
//     -> is_* / has_* / is_private_field / is_no_cache_field
//
// Usage:
//   let cc = http::parse_cache_control_headers(resp.headers);
//   let no_store = http::is_no_store(cc);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.headers;
import http.cache.internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- cache-control bitmask flags -------------------------------------------

const CC_NO_STORE:               u32 = 0x0001;  // no-store
const CC_NO_CACHE:               u32 = 0x0002;  // no-cache (unqualified or qualified)
const CC_MUST_REVALIDATE:        u32 = 0x0004;  // must-revalidate
const CC_PROXY_REVALIDATE:       u32 = 0x0008;  // proxy-revalidate
const CC_MUST_UNDERSTAND:        u32 = 0x0010;  // must-understand (RFC 9111 Section 5.2.2.3)
const CC_PRIVATE:                u32 = 0x0020;  // private (unqualified or qualified)
const CC_PUBLIC:                 u32 = 0x0040;  // public
const CC_IMMUTABLE:              u32 = 0x0080;  // immutable (RFC 8246)
const CC_ONLY_IF_CACHED:         u32 = 0x0100;  // only-if-cached (RFC 9111 Section 5.2.1)
const CC_NO_TRANSFORM:           u32 = 0x0200;  // no-transform
const CC_INVALID_FRESHNESS:      u32 = 0x0400;  // corrupted/non-digit max-age/s-maxage/min-fresh -> lifetime = 0
const CC_HAS_MAX_AGE:            u32 = 0x0800;  // max-age=delta-seconds
const CC_HAS_S_MAXAGE:           u32 = 0x1000;  // s-maxage=delta-seconds
const CC_HAS_MAX_STALE:          u32 = 0x2000;  // max-stale[=delta-seconds]
const CC_HAS_MIN_FRESH:          u32 = 0x4000;  // min-fresh=delta-seconds
const CC_STALE_WHILE_REVALIDATE: u32 = 0x8000;  // stale-while-revalidate=delta-seconds (RFC 5861 Section 3)
const CC_STALE_IF_ERROR:         u32 = 0x10000; // stale-if-error=delta-seconds (RFC 5861 Section 4)

// ---- cache-control structure -----------------------------------------------

// Structured representation of parsed HTTP Cache-Control directives.
struct CacheControl {
    flags:                  u32            = 0,
    max_age:                i32            = -1,
    s_maxage:               i32            = -1,
    max_stale:              i32            = -1, // -1 with CC_HAS_MAX_STALE means unbounded max-stale
    min_fresh:              i32            = -1,
    stale_while_revalidate: i32            = -1,
    stale_if_error:         i32            = -1,
    private_overflow:       bool           = false,
    no_cache_overflow:      bool           = false,
    private_fields:         u8[..64][..16] = [],
    no_cache_fields:        u8[..64][..16] = [],
}

// ---- flag inspectors -------------------------------------------------------

// Returns true if no-store directive is set.
fn is_no_store(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_NO_STORE) != 0;
}

// Returns true if no-cache directive is set.
fn is_no_cache(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_NO_CACHE) != 0;
}

// Returns true if must-revalidate directive is set.
fn is_must_revalidate(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_MUST_REVALIDATE) != 0;
}

// Returns true if proxy-revalidate directive is set.
fn is_proxy_revalidate(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_PROXY_REVALIDATE) != 0;
}

// Returns true if must-understand directive is set (RFC 9111 Section 5.2.2.3).
fn is_must_understand(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_MUST_UNDERSTAND) != 0;
}

// Returns true if private directive is set.
fn is_private(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_PRIVATE) != 0;
}

// Returns true if public directive is set.
fn is_public(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_PUBLIC) != 0;
}

// Returns true if immutable directive is set (RFC 8246).
fn is_immutable(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_IMMUTABLE) != 0;
}

// RFC 9111 Section 5.2.1: Request Directives - Returns true if only-if-cached directive is set.
fn is_only_if_cached(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_ONLY_IF_CACHED) != 0;
}

// Returns true if no-transform directive is set.
fn is_no_transform(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_NO_TRANSFORM) != 0;
}

// Returns true if non-digit or corrupted delta-seconds forced freshness invalidation.
fn has_invalid_freshness(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_INVALID_FRESHNESS) != 0;
}

// Returns true if max-age directive was present.
fn has_max_age(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_HAS_MAX_AGE) != 0;
}

// Returns true if s-maxage directive was present.
fn has_s_maxage(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_HAS_S_MAXAGE) != 0;
}

// Returns true if max-stale directive was present.
fn has_max_stale(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_HAS_MAX_STALE) != 0;
}

// Returns true if min-fresh directive was present.
fn has_min_fresh(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_HAS_MIN_FRESH) != 0;
}

// Returns true if stale-while-revalidate directive was present (RFC 5861 Section 3).
fn has_stale_while_revalidate(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_STALE_WHILE_REVALIDATE) != 0;
}

// Returns true if stale-if-error directive was present (RFC 5861 Section 4).
fn has_stale_if_error(cc: const CacheControl&) -> bool {
    return (cc.flags & CC_STALE_IF_ERROR) != 0;
}

// Checks if a given field name is covered by qualified private="field1, field2".
fn is_private_field(cc: const CacheControl&, field_name: const u8[:]) -> bool {
    guard (cc.flags & CC_PRIVATE) != 0 else { return false; }
    if cc.private_overflow || cc.private_fields.len == 0 { return true; }
    for &f in cc.private_fields {
        if f[..].eq_ascii_fold(field_name) {
            return true;
        }
    }
    return false;
}

// Checks if a given field name is covered by qualified no-cache="field1, field2".
fn is_no_cache_field(cc: const CacheControl&, field_name: const u8[:]) -> bool {
    guard (cc.flags & CC_NO_CACHE) != 0 else { return false; }
    if cc.no_cache_overflow || cc.no_cache_fields.len == 0 { return true; }
    for &f in cc.no_cache_fields {
        if f[..].eq_ascii_fold(field_name) {
            return true;
        }
    }
    return false;
}

// ---- delta-seconds parsing with overflow clamp ------------------------------

// Parses a non-negative decimal delta-seconds token, clamping overflow to i32::MAX.
// Strips optional surrounding double quotes.
//
// Example:
//   raw_val = "3600"
//   returns: 3600, ok = true
fn parse_delta_seconds(raw_val: const u8[:]) -> i32, bool {
    let s = raw_val.trim_lws().trim_byte('"').trim_lws();
    guard s.len > 0 else { return 0, false; }

    var acc: i64 = 0;
    for b in s {
        guard b >= '0' && b <= '9' else {
            return 0, false;
        }
        let digit = (b - '0');
        acc = min(acc * 10 + digit, rfc::MAX_DELTA_SECONDS);
    }
    return acc as i32, true;
}

// ---- cache-control string parser -------------------------------------------

inline fn has_unclosed_quote_cc(s: const u8[:]) -> bool {
    var in_q = false;
    var esc = false;
    for b in s {
        if esc { esc = false; continue; }
        if in_q && b == '\\' { esc = true; continue; }
        if b == '"' { in_q = !in_q; }
    }
    return in_q;
}

// Finds the comma separator ending the next directive in `rem`. If an unclosed
// double quote swallows the remainder of the header, falls back to plain ','.
fn split_cache_control_directive(rem: const u8[:]) -> const u8[:], const u8[:] {
    var tok_len = rem.find_unquoted_byte(',');
    if tok_len >= rem.len && has_unclosed_quote_cc(rem) {
        let plain_comma = rem.index_of_byte(',');
        if plain_comma >= 0 { tok_len = plain_comma; }
    }
    guard tok_len >= 0 && tok_len < rem.len else {
        return rem.trim_lws(), "";
    }
    let next_start = tok_len + 1;
    return rem[..tok_len].trim_lws(), rem[next_start..];
}

// Parses a single Cache-Control header line or comma-separated token stream.
//
// Example:
//   raw = "max-age=3600, no-transform"
//   populates cc.max_age=3600, sets CC_NO_TRANSFORM flag
fn parse_cache_control_str(raw: const u8[:], cc: CacheControl&, ignore_cargo_cult: bool = true) {
    var rem = raw;
    while rem.len > 0 {
        rem = rem.trim_start_bytes(" \t,");
        guard rem.len > 0 else { break; }

        let directive_slice, next_rem = split_cache_control_directive(rem);
        rem = next_rem;
        guard directive_slice.len > 0 else { continue; }

        let name_raw, val_raw, has_eq = directive_slice.split_once_byte('=');
        let name = name_raw.trim_lws();
        let val = if has_eq { val_raw.trim_lws() } else { "" };

        http_internal::apply_directive(name, val, cc, ignore_cargo_cult);
    }
}

// Checks if a Pragma header contains the no-cache directive.
fn contains_pragma_no_cache(pragma_val: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(pragma_val, ',');
    loop {
        let item, ok = tok.token_next();
        guard ok else { break; }
        if item.trim_lws().eq_ascii_fold("no-cache") {
            return true;
        }
    }
    return false;
}

// Options for parsing cache-control headers across requests and responses.
struct CacheControlParseOptions {
    is_request:        bool = false,
    ignore_cargo_cult: bool = true,
}

fn collect_cache_control_entries(
    entries:           const HeaderEntry[:],
    stack_raw:         const u8[:],
    spill_raw:         const u8[:],
    cc_slot_u8:        u8,
    ignore_cargo_cult: bool,
    cc:                CacheControl&,
    has_cc_header:     bool&,
) {
    for &entry in entries {
        if entry.well_known_id == cc_slot_u8 {
            guard entry.reserved == HEADER_SRC_STACK || spill_raw.len > 0 else { continue; }
            has_cc_header = true;
            let val = resolve_entry_value_buf(stack_raw, spill_raw, entry);
            parse_cache_control_str(val, cc, ignore_cargo_cult);
        }
    }
}

// Parses all Cache-Control (and optional Pragma fallback) headers from HeaderMap.
//
// Example:
//   map = headers with "Cache-Control: max-age=60"
//   returns: cc with max_age=60
fn parse_cache_control_headers(
    map:  const HeaderMap&,
    opts: CacheControlParseOptions = CacheControlParseOptions { .. },
) -> CacheControl {
    var cc = CacheControl { .. };
    var has_cc_header = false;

    let cc_slot = well_known_to_slot(WellKnownHeader.CacheControl) & 63;
    if map.inline_slots[cc_slot] != 0xFF {
        collect_cache_control_entries(
            map.entries[..], map.raw_buf[..], "", cc_slot as u8, opts.ignore_cargo_cult, cc, has_cc_header,
        );
    }

    if !has_cc_header {
        let pragma_val = get_header(map, "pragma");
        if pragma_val.len > 0 && contains_pragma_no_cache(pragma_val) {
            cc.flags |= CC_NO_CACHE;
        }
    }

    return cc;
}

// Parses all Cache-Control (and optional Pragma fallback) headers across HeaderMap and OverflowArena.
//
// Example:
//   map/arena = overflowed headers with "Cache-Control: no-store" in arena.spill_entries
//   returns: cc with CC_NO_STORE set
fn parse_cache_control_headers_spill(
    map:   const HeaderMap&,
    arena: const OverflowArena&,
    opts:  CacheControlParseOptions = CacheControlParseOptions { .. },
) -> CacheControl {
    var cc = CacheControl { .. };
    var has_cc_header = false;

    let cc_slot = well_known_to_slot(WellKnownHeader.CacheControl) & 63;
    let cc_slot_u8 = cc_slot as u8;
    if map.inline_slots[cc_slot] != 0xFF {
        collect_cache_control_entries(
            map.entries[..], map.raw_buf[..], arena.spill_raw[..],
            cc_slot_u8, opts.ignore_cargo_cult, cc, has_cc_header,
        );
    }
    if arena.spill_entries.len > 0 {
        collect_cache_control_entries(
            arena.spill_entries[..], map.raw_buf[..], arena.spill_raw[..],
            cc_slot_u8, opts.ignore_cargo_cult, cc, has_cc_header,
        );
    }

    if !has_cc_header {
        let pragma_val = get_header_spill(map, arena, "pragma");
        if pragma_val.len > 0 && contains_pragma_no_cache(pragma_val) {
            cc.flags |= CC_NO_CACHE;
        }
    }

    return cc;
}

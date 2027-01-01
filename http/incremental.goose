// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 10036: Incremental Forwarding of HTTP Messages.
// Defines the "Incremental" HTTP header field which instructs intermediaries
// to forward messages incrementally rather than buffering the entire message.
// === Incremental Forwarding Header (http/incremental.goose, RFC 10036) ===
//
//   SFV boolean -> parse_incremental_header / is_incremental_requested
//   output -> append_incremental_header / format_incremental_*_proxy_status
//
// Usage:
//   let inc, ok = http::parse_incremental_header("?1");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import .headers;
import .sfv;

namespace core = wing_core;
namespace rfc = wing_rfc;

// ---- RFC 10036 Constants --------------------------------------------------

// Parses an RFC 10036 Incremental header field value.
// Per RFC 10036 Section 2:
// - Must be an RFC 9651 Structured Fields Item with Boolean type (?1 or ?0).
// - Recipients MUST ignore the field if it contains any type other than a Boolean.
// Returns (is_incremental, is_valid_boolean).
//
// Example:
//   val = "?1"
//   returns: true, ok = true
fn parse_incremental_header(val: const u8[:]) -> bool, bool {
    let parsed, ok = parse_sf_item(val);
    guard ok && parsed.item.kind == SfType.Boolean else { return false, false; }
    return parsed.item.bool_val, true;
}

// Inspects a HeaderMap to determine whether incremental forwarding was requested.
fn is_incremental_requested(headers: const HeaderMap&) -> bool {
    guard has_header(headers, rfc::HEADER_INCREMENTAL) else { return false; }
    var combined: u8[..256] = [];
    guard headers.get_combined(rfc::HEADER_INCREMENTAL, combined, 256) else { return false; }
    guard combined.len > 0 else { return false; }
    let is_inc, ok = parse_incremental_header(combined[..]);
    return ok && is_inc;
}

// Appends `Incremental: ?1` or `Incremental: ?0` to outgoing headers.
fn append_incremental_header(out_headers: HeaderMap&, incremental: bool) -> bool {
    return append_header(out_headers, rfc::HEADER_INCREMENTAL, if incremental { "?1" } else { "?0" });
}

// ---- Intermediary Error Handling (RFC 10036 Section 3) --------------------

inline fn format_proxy_status_with_error<B>(
    out:        B&,
    proxy_name: const u8[:],
    err_code:   const u8[:],
) -> bool {
    guard proxy_name.len > 0 && (goose_core::is_ascii_alpha(proxy_name[0]) || proxy_name[0] == '*') else {
        return false;
    }
    for b in proxy_name {
        guard goose_core::is_tchar(b) || b == ':' || b == '/' else { return false; }
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(proxy_name) &&
          out.try_append("; error=") &&
          out.try_append(err_code) else {
        return false;
    }
    committed = true;
    return true;
}

// Formats `Proxy-Status` header value with `incremental_refused` (RFC 10036 Section 3).
fn format_incremental_refused_proxy_status<B>(out: B&, proxy_name: const u8[:]) -> bool {
    return format_proxy_status_with_error(out, proxy_name, rfc::PROXY_ERROR_INCREMENTAL_REFUSED);
}

// Formats `Proxy-Status` header value with `connection_limit_reached` (RFC 10036 Section 3).
fn format_incremental_limit_reached_proxy_status<B>(out: B&, proxy_name: const u8[:]) -> bool {
    return format_proxy_status_with_error(out, proxy_name, rfc::PROXY_ERROR_CONNECTION_LIMIT_REACHED);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HPACK Huffman codec tables and static table (RFC 7541 Appendix A & B).
// ============================================================================
// Internal HPACK Static Table & Ring Constants (http2/hpack_tables_internal.goose)
// ----------------------------------------------------------------------------
//   HPACK_STATIC_TABLE[62] (RFC 7541 Appendix A)
//     -> get_hpack_static_field(idx) / find_hpack_static_field(name, val)
//
// Usage:
//   let field, ok = h2_internal::get_hpack_static_field(2);
// ============================================================================
namespace wing_h2_internal;

import std;
import core;
import rfc.h2;

namespace core = wing_core;
namespace rfc = wing_rfc;

// ---- HPACK Constants & Static Tables (RFC 7541 Appendix A & B) -----------

const HPACK_MAX_RING_ENTRIES: u64 = 2048; // 65536 / 32 = 2048 (power of two)
const HPACK_RING_MASK:        u64 = 2047;

struct HpackStaticField {
    name: const u8[:] = "",
    val:  const u8[:] = "",
}

const HPACK_STATIC_TABLE: HpackStaticField[62] = [
    HpackStaticField { name: "", val: "" },
    HpackStaticField { name: ":authority", val: "" },
    HpackStaticField { name: ":method", val: "GET" },
    HpackStaticField { name: ":method", val: "POST" },
    HpackStaticField { name: ":path", val: "/" },
    HpackStaticField { name: ":path", val: "/index.html" },
    HpackStaticField { name: ":scheme", val: "http" },
    HpackStaticField { name: ":scheme", val: "https" },
    HpackStaticField { name: ":status", val: "200" },
    HpackStaticField { name: ":status", val: "204" },
    HpackStaticField { name: ":status", val: "206" },
    HpackStaticField { name: ":status", val: "304" },
    HpackStaticField { name: ":status", val: "400" },
    HpackStaticField { name: ":status", val: "404" },
    HpackStaticField { name: ":status", val: "500" },
    HpackStaticField { name: "accept-charset", val: "" },
    HpackStaticField { name: "accept-encoding", val: "gzip, deflate" },
    HpackStaticField { name: "accept-language", val: "" },
    HpackStaticField { name: "accept-ranges", val: "" },
    HpackStaticField { name: "accept", val: "" },
    HpackStaticField { name: "access-control-allow-origin", val: "" },
    HpackStaticField { name: "age", val: "" },
    HpackStaticField { name: "allow", val: "" },
    HpackStaticField { name: "authorization", val: "" },
    HpackStaticField { name: "cache-control", val: "" },
    HpackStaticField { name: "content-disposition", val: "" },
    HpackStaticField { name: "content-encoding", val: "" },
    HpackStaticField { name: "content-language", val: "" },
    HpackStaticField { name: "content-length", val: "" },
    HpackStaticField { name: "content-location", val: "" },
    HpackStaticField { name: "content-range", val: "" },
    HpackStaticField { name: "content-type", val: "" },
    HpackStaticField { name: "cookie", val: "" },
    HpackStaticField { name: "date", val: "" },
    HpackStaticField { name: "etag", val: "" },
    HpackStaticField { name: "expect", val: "" },
    HpackStaticField { name: "expires", val: "" },
    HpackStaticField { name: "from", val: "" },
    HpackStaticField { name: "host", val: "" },
    HpackStaticField { name: "if-match", val: "" },
    HpackStaticField { name: "if-modified-since", val: "" },
    HpackStaticField { name: "if-none-match", val: "" },
    HpackStaticField { name: "if-range", val: "" },
    HpackStaticField { name: "if-unmodified-since", val: "" },
    HpackStaticField { name: "last-modified", val: "" },
    HpackStaticField { name: "link", val: "" },
    HpackStaticField { name: "location", val: "" },
    HpackStaticField { name: "max-forwards", val: "" },
    HpackStaticField { name: "proxy-authenticate", val: "" },
    HpackStaticField { name: "proxy-authorization", val: "" },
    HpackStaticField { name: "range", val: "" },
    HpackStaticField { name: "referer", val: "" },
    HpackStaticField { name: "refresh", val: "" },
    HpackStaticField { name: "retry-after", val: "" },
    HpackStaticField { name: "server", val: "" },
    HpackStaticField { name: "set-cookie", val: "" },
    HpackStaticField { name: "strict-transport-security", val: "" },
    HpackStaticField { name: "transfer-encoding", val: "" },
    HpackStaticField { name: "user-agent", val: "" },
    HpackStaticField { name: "vary", val: "" },
    HpackStaticField { name: "via", val: "" },
    HpackStaticField { name: "www-authenticate", val: "" },
];

checkfree fn get_hpack_static_field(idx: u64) -> HpackStaticField, bool {
    guard idx >= 1 && idx <= rfc::HPACK_STATIC_TABLE_ENTRIES else {
        return HpackStaticField { .. }, false;
    }
    let idx_i = idx as i64;
    guard idx_i >= 1 && idx_i < 62 else {
        return HpackStaticField { .. }, false;
    }
    return HPACK_STATIC_TABLE[idx_i], true;
}

const HPACK_STATIC_NAMES: const u8[:][61] = [
    ":authority", ":method", ":method", ":path", ":path",
    ":scheme", ":scheme", ":status", ":status", ":status",
    ":status", ":status", ":status", ":status", "accept-charset",
    "accept-encoding", "accept-language", "accept-ranges", "accept",
    "access-control-allow-origin", "age", "allow", "authorization",
    "cache-control", "content-disposition", "content-encoding",
    "content-language", "content-length", "content-location",
    "content-range", "content-type", "cookie", "date", "etag",
    "expect", "expires", "from", "host", "if-match",
    "if-modified-since", "if-none-match", "if-range",
    "if-unmodified-since", "last-modified", "link", "location",
    "max-forwards", "proxy-authenticate", "proxy-authorization",
    "range", "referer", "refresh", "retry-after", "server",
    "set-cookie", "strict-transport-security", "transfer-encoding",
    "user-agent", "vary", "via", "www-authenticate",
];

const HPACK_STATIC_VALS: const u8[:][16] = [
    "", "GET", "POST", "/", "/index.html",
    "http", "https", "200", "204", "206",
    "304", "400", "404", "500", "",
    "gzip, deflate",
];

// Static table candidate 1-based indices grouped by name length (52 distinct static names).
const HPACK_LEN_CANDIDATES: u8[52] = [
    21, 60,                                         // len 3:  age, via
    33, 34, 37, 38, 45, 59,                         // len 4:  date, etag, from, host, link, vary
    4, 22, 50,                                      // len 5:  :path, allow, range
    19, 32, 35, 54,                                 // len 6:  accept, cookie, expect, server
    2, 6, 8, 36, 51, 52,                            // len 7:  :method, :scheme, :status, expires, referer, refresh
    39, 42, 46,                                     // len 8:  if-match, if-range, location
    1, 55, 58,                                      // len 10: :authority, set-cookie, user-agent
    53,                                             // len 11: retry-after
    31, 47,                                         // len 12: content-type, max-forwards
    18, 23, 24, 30, 41, 44,                         // len 13 (6 names)
    15, 28,                                         // len 14: accept-charset, content-length
    16, 17,                                         // len 15: accept-encoding, accept-language
    26, 27, 29, 61,                                 // len 16 (4 names)
    40, 57,                                         // len 17: if-modified-since, transfer-encoding
    48,                                             // len 18: proxy-authenticate
    25, 43, 49,                                     // len 19 (3 names)
    56,                                             // len 25: strict-transport-security
    20,                                             // len 27: access-control-allow-origin
];

const HPACK_LEN_START: u8[28] = [
    0, 0, 0, 0, 2, 8, 11, 15, 21, 24, 24, 27, 28, 30, 36, 38, 40, 44, 46, 47,
    50, 50, 50, 50, 50, 50, 51, 51,
];

const HPACK_LEN_END: u8[28] = [
    0, 0, 0, 2, 8, 11, 15, 21, 24, 24, 27, 28, 30, 36, 38, 40, 44, 46, 47, 50,
    50, 50, 50, 50, 50, 51, 51, 52,
];

checkfree fn match_hpack_static_multi_val(idx1: u64, val: const u8[:]) -> u64, bool {
    if idx1 == 2 {
        if val == "GET" { return 2, true; }
        if val == "POST" { return 3, true; }
        return 2, false;
    }
    if idx1 == 4 {
        if val == "/" { return 4, true; }
        if val == "/index.html" { return 5, true; }
        return 4, false;
    }
    if idx1 == 6 {
        if val == "http" { return 6, true; }
        if val == "https" { return 7, true; }
        return 6, false;
    }
    if idx1 == 8 {
        if val == "200" { return 8, true; }
        if val == "204" { return 9, true; }
        if val == "206" { return 10, true; }
        if val == "304" { return 11, true; }
        if val == "400" { return 12, true; }
        if val == "404" { return 13, true; }
        if val == "500" { return 14, true; }
        return 8, false;
    }
    if idx1 == 16 {
        return 16, val == "gzip, deflate";
    }
    return idx1, val.len == 0;
}

// Searches static table via O(1) name-length bucket dispatch (RFC 7541 Appendix A).
// Returns (1-based index, exact_value_match).
checkfree fn find_hpack_static_field(name: const u8[:], val: const u8[:]) -> u64, bool {
    let nlen = name.len;
    guard nlen >= 3 && nlen <= 27 else { return 0, false; }
    let start = HPACK_LEN_START[nlen] as i64;
    let end = HPACK_LEN_END[nlen] as i64;
    guard start >= 0 && end >= start && end <= 52 else { return 0, false; }
    let c0 = name[0];
    for pos in start..end {
        let idx1 = HPACK_LEN_CANDIDATES[pos] as i64;
        guard idx1 >= 1 && idx1 <= 61 else { continue; }
        let entry_name = HPACK_STATIC_NAMES[idx1 - 1];
        if entry_name.len > 0 && entry_name[0] == c0 && entry_name == name {
            return match_hpack_static_multi_val(idx1 as u64, val);
        }
    }
    return 0, false;
}

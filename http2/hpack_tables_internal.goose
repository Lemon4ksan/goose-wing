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

// Searches static table for matching name and optional value (RFC 7541 Appendix A).
// Returns (1-based index, exact_value_match).
checkfree fn find_hpack_static_field(name: const u8[:], val: const u8[:]) -> u64, bool {
    guard name.len > 0 else { return 0, false; }
    var name_match_idx: i64 = 0;
    for i in 61 {
        let entry_name = HPACK_STATIC_NAMES[i];
        guard entry_name.len == name.len && entry_name.len > 0 && entry_name[0] == name[0] && entry_name == name else {
            continue;
        }
        let idx1 = i + 1;
        let entry_val = if i < 16 { HPACK_STATIC_VALS[i] } else { "" };
        if entry_val == val {
            return idx1 as u64, true;
        }
        if name_match_idx == 0 {
            name_match_idx = idx1;
        }
    }
    return name_match_idx as u64, false;
}

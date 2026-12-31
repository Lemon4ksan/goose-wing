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
import core.ufcs_base;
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

abortfree fn get_hpack_static_field(idx: u64) -> HpackStaticField, bool {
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

// 128-slot Minimal Perfect Hash over all 52 distinct RFC 7541 Appendix A static names.
// Entry format: (name_len << 8) | first_static_idx1 (0x0000 for empty slots).
const HPACK_MPH_MUL: u32 = 0xA4CFD88B;

const HPACK_MPH_META: u16[128] = [
    0x0000, 0x0724, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0734,
    0x0000, 0x0000, 0x0000, 0x101D, 0x0000, 0x0000, 0x0706, 0x0000,
    0x0000, 0x0516, 0x0000, 0x0532, 0x0000, 0x033C, 0x1319, 0x0733,
    0x0000, 0x132B, 0x0315, 0x0000, 0x0D18, 0x0425, 0x0000, 0x0000,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x082E, 0x0000,
    0x0613, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0A37, 0x0C1F,
    0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0000, 0x0827, 0x0000,
    0x0000, 0x0702, 0x0000, 0x0000, 0x0000, 0x101A, 0x0C2F, 0x0000,
    0x0620, 0x0000, 0x0000, 0x0D29, 0x0000, 0x0504, 0x0000, 0x0708,
    0x0000, 0x0000, 0x0426, 0x1938, 0x1139, 0x0000, 0x0000, 0x042D,
    0x0D17, 0x0000, 0x1128, 0x0F10, 0x0636, 0x0D2C, 0x0421, 0x0000,
    0x0000, 0x1331, 0x0000, 0x0000, 0x0000, 0x103D, 0x0000, 0x0000,
    0x0000, 0x0000, 0x1B14, 0x101B, 0x0000, 0x0000, 0x0000, 0x043B,
    0x0000, 0x0000, 0x0000, 0x0E1C, 0x1230, 0x0000, 0x0000, 0x0422,
    0x0000, 0x0000, 0x0623, 0x0A01, 0x0000, 0x0D1E, 0x0000, 0x0000,
    0x0D12, 0x0F11, 0x0000, 0x0000, 0x0E0F, 0x0A3A, 0x0B35, 0x082A,
];

// Marks RFC 7541 static indices 15..61 that are guaranteed valid regular non-trailer HTTP/2 headers
// (excludes pseudo-headers 1..14, content-length 28, cookie 32, host 38, and transfer-encoding 57).
const HPACK_STATIC_SAFE_REG: u8[62] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1,
    0, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1,
];

abortfree fn match_hpack_static_multi_val(idx1: u64, val: const u8[:]) -> u64, bool {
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

// Searches static table via O(1) 128-slot Minimal Perfect Hash (RFC 7541 Appendix A).
// Returns (1-based index, exact_value_match).
abortfree fn find_hpack_static_field(name: const u8[:], val: const u8[:]) -> u64, bool {
    let nlen = name.len;
    guard nlen >= 3 && nlen <= 27 else { return 0, false; }
    let key = ((nlen as u32) << 24)
        | ((name[nlen >> 1] as u32) << 16)
        | ((name[nlen - 1] as u32) << 8)
        | name[0];
    let slot = ((key * HPACK_MPH_MUL) >> 25) as i64;
    guard slot >= 0 && slot < 128 else { return 0, false; }
    let meta = HPACK_MPH_META[slot];
    if (meta >> 8) != nlen {
        return 0, false;
    }
    let idx1 = (meta & 0xFF) as i64;
    guard idx1 >= 1 && idx1 <= 61 else { return 0, false; }
    if HPACK_STATIC_NAMES[idx1 - 1] != name {
        return 0, false;
    }
    return match_hpack_static_multi_val(idx1 as u64, val);
}

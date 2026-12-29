// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Minimal Perfect Hashing & O(1) Dispatcher for Well-Known HTTP Headers.
// Replaces multi-pass string comparisons and case-folding loops with a
// deterministic length + leading-byte discriminator and single-shot verification.
// === Well-Known Header Dispatch (http/headers/perfect_hash.goose) ===
//
//   (name.len, lowercase name[0]) -> identify_known_header -> KnownHeaderId
//     -> header_id_to_bit (32-bit presence mask flag)
//
// Usage:
//   let id = http::identify_known_header("Content-Length");
//   let bit = http::header_id_to_bit(id);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.ufcs_base;

namespace core = wing_core;

// Identifies 15 hot-path HTTP headers for O(1) lookup via a u32 presence bitmask.
// Unlike `WellKnownHeader` (64 slots in `http/headers.goose` backing `HeaderMap.inline_slots`),
// this enum covers only headers matched by `identify_known_header`'s (len, lowercase name[0])
// dispatch. Variants start with `Unknown` at index 0, which `header_id_to_bit` maps to 0.
enum KnownHeaderId {
    // Header name is outside the 4..17 byte window or did not match any known header; bit 0.
    Unknown,
    // HTTP `Host` header (RFC 9110 Section 7.2); bit 1.
    Host,
    // HTTP `Date` header (RFC 9110 Section 6.6.1); bit 2.
    Date,
    // HTTP `Accept` header (RFC 9110 Section 12.5.1); bit 3.
    Accept,
    // HTTP `Cookie` header (RFC 6265bis); bit 4.
    Cookie,
    // HTTP `Origin` header (RFC 6454); bit 5.
    Origin,
    // HTTP `Server` header (RFC 9110 Section 10.2.4); bit 6.
    Server,
    // HTTP `Connection` header (RFC 9110 Section 7.6.1); bit 7.
    Connection,
    // HTTP `User-Agent` header (RFC 9110 Section 10.1.5); bit 8.
    UserAgent,
    // HTTP `Content-Type` header (RFC 9110 Section 8.3); bit 9.
    ContentType,
    // HTTP `Content-Length` header (RFC 9110 Section 8.6); bit 10.
    ContentLength,
    // HTTP `Authorization` header (RFC 9110 Section 11.6.2); bit 11.
    Authorization,
    // HTTP `Transfer-Encoding` header (RFC 9112 Section 6.1); bit 12.
    TransferEncoding,
    // WebSocket opening handshake `Sec-WebSocket-Key` header (RFC 6455); bit 13.
    SecWebSocketKey,
    // HTTP `Upgrade` header (RFC 9110 Section 7.8); bit 14.
    Upgrade,
    // HTTP `Expect` header (RFC 9110 Section 10.1.1); bit 15.
    Expect,
}

// Converts a KnownHeaderId to a bit flag for 32-bit presence masks.
checkfree inline fn header_id_to_bit(id: KnownHeaderId) -> u32 {
    var bit: u32 = 0;
    const for <N, V> in variants<KnownHeaderId> {
        let v: KnownHeaderId = default<V>();
        if id == v { return if bit == 0 { 0 } else { (1 as u32) << bit }; }
        bit += 1;
    }
    return 0;
}

checkfree inline fn eq_hdr6(s: const u8[:], e0: u32, e1: u16) -> bool {
    guard s.len >= 6 else { return false; }
    let d0 = (goose_core::read_le_u32(s, 0) | 0x20202020) ^ e0;
    let d1 = ((goose_core::read_le_u16(s, 4) | 0x2020) ^ e1) as u32;
    return (d0 | d1) == 0;
}

checkfree inline fn eq_hdr7(s: const u8[:], e0: u32, e1: u32) -> bool {
    guard s.len >= 7 else { return false; }
    let d0 = (goose_core::read_le_u32(s, 0) | 0x20202020) ^ e0;
    let d1 = (goose_core::read_le_u32(s, 3) | 0x20202020) ^ e1;
    return (d0 | d1) == 0;
}

checkfree inline fn eq_hdr10(s: const u8[:], m0: u64, e0: u64, e1: u16) -> bool {
    guard s.len >= 10 else { return false; }
    let d0 = (goose_core::read_le_u64(s, 0) | m0) ^ e0;
    let d1 = ((goose_core::read_le_u16(s, 8) | 0x2020) ^ e1) as u64;
    return (d0 | d1) == 0;
}

checkfree inline fn eq_hdr_2w(s: const u8[:], off2: i64, m0: u64, e0: u64, m1: u64, e1: u64) -> bool {
    guard off2 >= 0 && s.len >= 8 && off2 <= s.len - 8 else { return false; }
    let d0 = (goose_core::read_le_u64(s, 0) | m0) ^ e0;
    let d1 = (goose_core::read_le_u64(s, off2) | m1) ^ e1;
    return (d0 | d1) == 0;
}

checkfree inline fn eq_hdr17(
    s:        const u8[:],
    m0:       u64,
    e0:       u64,
    mid_mask: u8,
    mid_exp:  u8,
    m1:       u64,
    e1:       u64,
) -> bool {
    guard s.len >= 17 else { return false; }
    let d0 = (goose_core::read_le_u64(s, 0) | m0) ^ e0;
    let dm = ((s[8] | mid_mask) ^ mid_exp) as u64;
    let d1 = (goose_core::read_le_u64(s, 9) | m1) ^ e1;
    return (d0 | dm | d1) == 0;
}

// Identifies hot-path HTTP headers in O(1) via (len, lowercase first byte) dispatch
// and branchless masked little-endian integer comparisons (0x00 mask on '-' to prevent '\r' alias).
//
// Example:
//   name = "Content-Length"
//   returns: KnownHeaderId.ContentLength
checkfree fn identify_known_header(name: const u8[:]) -> KnownHeaderId {
    let n = name.len;
    guard n >= 4 && n <= 17 else { return KnownHeaderId.Unknown; }
    let key = ((n as u16) << 8) | (name[0] | 0x20);
    return match key {
        0x0468 => if (goose_core::read_le_u32(name, 0) | 0x20202020) == 0x74736F68 {
            KnownHeaderId.Host
        } else {
            KnownHeaderId.Unknown
        },
        0x0464 => if (goose_core::read_le_u32(name, 0) | 0x20202020) == 0x65746164 {
            KnownHeaderId.Date
        } else {
            KnownHeaderId.Unknown
        },
        0x0661 => if eq_hdr6(name, 0x65636361, 0x7470) {
            KnownHeaderId.Accept
        } else {
            KnownHeaderId.Unknown
        },
        0x0663 => if eq_hdr6(name, 0x6B6F6F63, 0x6569) {
            KnownHeaderId.Cookie
        } else {
            KnownHeaderId.Unknown
        },
        0x066F => if eq_hdr6(name, 0x6769726F, 0x6E69) {
            KnownHeaderId.Origin
        } else {
            KnownHeaderId.Unknown
        },
        0x0673 => if eq_hdr6(name, 0x76726573, 0x7265) {
            KnownHeaderId.Server
        } else {
            KnownHeaderId.Unknown
        },
        0x0665 => if eq_hdr6(name, 0x65707865, 0x7463) {
            KnownHeaderId.Expect
        } else {
            KnownHeaderId.Unknown
        },
        0x0775 => if eq_hdr7(name, 0x72677075, 0x65646172) {
            KnownHeaderId.Upgrade
        } else {
            KnownHeaderId.Unknown
        },
        0x0A63 => if eq_hdr10(name, 0x2020202020202020, 0x697463656E6E6F63, 0x6E6F) {
            KnownHeaderId.Connection
        } else {
            KnownHeaderId.Unknown
        },
        0x0A75 => if eq_hdr10(name, 0x2020200020202020, 0x6567612D72657375, 0x746E) {
            KnownHeaderId.UserAgent
        } else {
            KnownHeaderId.Unknown
        },
        0x0C63 => if eq_hdr_2w(
            name, 4, 0x0020202020202020, 0x2D746E65746E6F63, 0x2020202000202020, 0x657079742D746E65,
        ) {
            KnownHeaderId.ContentType
        } else {
            KnownHeaderId.Unknown
        },
        0x0D61 => if eq_hdr_2w(
            name, 5, 0x2020202020202020, 0x7A69726F68747561, 0x2020202020202020, 0x6E6F6974617A6972,
        ) {
            KnownHeaderId.Authorization
        } else {
            KnownHeaderId.Unknown
        },
        0x0E63 => if eq_hdr_2w(
            name, 6, 0x0020202020202020, 0x2D746E65746E6F63, 0x2020202020200020, 0x6874676E656C2D74,
        ) {
            KnownHeaderId.ContentLength
        } else {
            KnownHeaderId.Unknown
        },
        0x1174 => if eq_hdr17(
            name, 0x2020202020202020, 0x726566736E617274, 0x00, '-',
            0x2020202020202020, 0x676E69646F636E65,
        ) {
            KnownHeaderId.TransferEncoding
        } else {
            KnownHeaderId.Unknown
        },
        0x1173 => if eq_hdr17(
            name, 0x2020202000202020, 0x736265772D636573, 0x20, 'o',
            0x2020200020202020, 0x79656B2D74656B63,
        ) {
            KnownHeaderId.SecWebSocketKey
        } else {
            KnownHeaderId.Unknown
        },
        _ => KnownHeaderId.Unknown,
    };
}

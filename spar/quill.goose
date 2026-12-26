// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Module map: wire / HPACK -> lookup_known_header -> quill_push_validated -> Quill -> QuillView
// Usage:
//   quill_reset(q, scratch);
//   let err = quill_push_validated(q, entry, name, val, false);
//   let view = quill_view(q, wire, scratch[..]);
//
// Non-goals: dynamic allocation, header value rewriting, multi-frame accumulation.
//
// ============================================================================
// Quill Zero-Copy Offset Layout
// ----------------------------------------------------------------------------
//   wire:    const u8[:]     (caller RX buffer; H1 headers & raw H2 literals)
//   scratch: u8[..16384]     (decoded HPACK dynamic/Huffman strings only)
//   static:  HPACK_STATIC_*  (RFC 7541 Appendix A, indices 1..61)
//
//   QuillEntry (12 B packed, max 128 = 1,536 B):
//     +----------+----------+----------+----------+---------+-------+-----+-------+
//     | name_off | name_len | val_off  | val_len  | name_id | s_idx | src | flags |
//     |   u16    |   u16    |   u16    |   u16    |   u8    |  u8   |  u8 |  u8   |
//     +----------+----------+----------+----------+---------+-------+-----+-------+
//   src_kind: 0=wire, 1=scratch, 2=static name + scratch val, 3=static both
//   known_mask: bit (name_id) for KnownId 0..37; bloom: 2-bit folded FNV-1a
// ============================================================================
namespace wing_spar;

import std;
import core.bytes.case;
import core.bytes.trim;
import core.bytes.search;
import core.bytes.split;
import core.bytes.parse;
import core.math.bits;

namespace core = wing_core;

// DSE-proof wipe from shim/simd.c (avoids core.crypto.ct and goose-crypto).
extern fn native_secure_zeroize(slice: u8[:]) = "wing_secure_zeroize";

const MAX_QUILL_HEADERS:       i64 = 128;   // 128 * 12 B = 1,536 B
const MAX_QUILL_WIRE_BYTES:    i64 = 65535; // u16 offset/len ceiling
const MAX_QUILL_SCRATCH_BYTES: i64 = 16384; // RFC 9113 Section 4.2 default MAX_FRAME_SIZE

const QUILL_SRC_WIRE:        u8 = 0; // offset into QuillView.wire
const QUILL_SRC_SCRATCH:     u8 = 1; // offset into QuillView.scratch
const QUILL_SRC_STATIC_NAME: u8 = 2; // name = HPACK static[static_idx], val = scratch
const QUILL_SRC_STATIC_BOTH: u8 = 3; // name + val = HPACK static[static_idx]

const QUILL_FLAG_NEVER_INDEX: u8 = 1 << 0; // authorization/cookie/set-cookie/HPACK 0001xxxx
const QUILL_FLAG_HOP_BY_HOP:  u8 = 1 << 1; // connection/keep-alive/proxy-connection/upgrade/te

const QUILL_MSG_HAS_SENSITIVE: u16 = 1 << 0; // triggers scratch zeroize on reset
const QUILL_MSG_IS_TRAILER:    u16 = 1 << 1;
const QUILL_MSG_HAS_REGULAR:   u16 = 1 << 2;
const QUILL_MSG_CONN_CLOSE:    u16 = 1 << 3;
const QUILL_MSG_TE_CHUNKED:    u16 = 1 << 4;

const KNOWN_ID_UNKNOWN:   u8  = 63; // sentinel for KnownId.Unknown (outside bits 0..37)
const HPACK_STATIC_COUNT: i64 = 61; // RFC 7541 Appendix A entry count
const FNV_OFFSET_BASIS:   u64 = 0xCBF29CE484222325;
const FNV_PRIME:          u64 = 0x00000100000001B3;
const MAX_CL_I64:         u64 = 0x7FFFFFFFFFFFFFFF;

const QUILL_SLOT_METHOD:     u8 = 0;
const QUILL_SLOT_SCHEME:     u8 = 1;
const QUILL_SLOT_AUTHORITY:  u8 = 2;
const QUILL_SLOT_PATH:       u8 = 3;
const QUILL_SLOT_STATUS:     u8 = 4;
const QUILL_SLOT_PROTOCOL:   u8 = 5;
const QUILL_SLOT_HOST:       u8 = 6;
const QUILL_SLOT_CL:         u8 = 7;
const QUILL_SLOT_TE:         u8 = 8;
const QUILL_SLOT_CONN:       u8 = 9;
const QUILL_SLOT_KEEP_ALIVE: u8 = 10;
const QUILL_SLOT_UPGRADE:    u8 = 11;
const QUILL_SLOT_PROXY_CONN: u8 = 12;
const QUILL_SLOT_TE_HDR:     u8 = 13;
const QUILL_SLOT_AUTH:       u8 = 19;
const QUILL_SLOT_PROXY_AUTH: u8 = 20;
const QUILL_SLOT_COOKIE:     u8 = 21;
const QUILL_SLOT_SET_COOKIE: u8 = 22;

const QCLS_TCHAR:   u8 = 0x01;
const QCLS_H2_NAME: u8 = 0x02;
const QCLS_FVAL:    u8 = 0x04;
const QCLS_AUTH:    u8 = 0x08;
const QCLS_TARGET:  u8 = 0x10;
const QCLS_SCHEME:  u8 = 0x20;

// Precomputed 2-bit folded FNV-1a Bloom masks for KnownId slots 0..37.
const QUILL_KNOWN_BLOOM_LUT: const u64[38] = [
    0x0000010000080000, 0x0000000020000400, 0x4000000001000000, 0x0020000000004000,
    0x0088000000000000, 0x0020000020000000, 0x0020800000000000, 0x2200000000000000,
    0x0000100000000001, 0x0000200002000000, 0x0000800100000000, 0x00C0000000000000,
    0x0000000000004040, 0x0004000002000000, 0x0100000000000001, 0x0000080001000000,
    0x0020000000000100, 0x0000100000000200, 0x0000002002000000, 0x0000000040400000,
    0x0000000008040000, 0x8000000000000002, 0x0100000000000000, 0x0000400004000000,
    0x0800000000040000, 0x0200000000001000, 0x0000040000002000, 0x8000000000000001,
    0x0000804000000000, 0x0000000000088000, 0x0200004000000000, 0x4000002000000000,
    0x0004000000000000, 0x0000000000000900, 0x0000840000000000, 0x0000000000080800,
    0x2000000000800000, 0x0028000000000000,
];

// Single-byte class bitmask: QCLS_TCHAR | QCLS_H2_NAME | QCLS_FVAL | QCLS_AUTH | QCLS_TARGET |
// QCLS_SCHEME.
const QUILL_BYTE_CLS: const u8[256] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x04, 0x1F, 0x14, 0x17, 0x1F, 0x1F, 0x1F, 0x1F, 0x1C, 0x1C, 0x1F, 0x3F, 0x14, 0x3F, 0x3F, 0x14,
    0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x1C, 0x1C, 0x14, 0x1C, 0x14, 0x14,
    0x14, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D,
    0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x3D, 0x1C, 0x14, 0x1C, 0x17, 0x1F,
    0x17, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F,
    0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x14, 0x17, 0x14, 0x1F, 0x00,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
    0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14, 0x14,
];

// Quirk(HPACK Static Table): index 0 is unused so RFC 7541 1-based indices map directly.
//   Both quill.goose and hpack.goose share this single source of truth.
const HPACK_STATIC_NAMES: const u8[:][62] = [
    "",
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

const HPACK_STATIC_VALS: const u8[:][62] = [
    "",
    "", "GET", "POST", "/", "/index.html",
    "http", "https", "200", "204", "206",
    "304", "400", "404", "500", "",
    "gzip, deflate", "", "", "",
    "", "", "", "",
    "", "", "",
    "", "", "",
    "", "", "", "", "",
    "", "", "", "", "",
    "", "", "",
    "", "", "", "",
    "", "", "",
    "", "", "", "", "",
    "", "", "",
    "", "", "", "",
];

// Protocol, framing, limit, and lifecycle errors returned by spar codecs.
enum ProtoError {
    None,
    Incomplete,
    BadFrame,
    FrameSize,
    FlowControl,
    ProtocolError,
    CompressionError,
    SmuggleClTe,
    DuplicateHost,
    InvalidHeader,
    HeadersTooLarge,
    BodyTooLarge,
    RapidReset,
    ContinuationFlood,
    Timeout,
    PeerClosed,
    OutputFull,
}

enum KnownId {
    Method, Scheme, Authority, Path, Status, Protocol, // 0..5 pseudo
    Host, ContentLength, TransferEncoding, Connection, KeepAlive,
    Upgrade, ProxyConnection, TE, Trailer, Expect,     // 6..15 framing/hop
    ContentType, Accept, AcceptEncoding, Authorization, ProxyAuthorization,
    Cookie, SetCookie, UserAgent, Server, Date, CacheControl, ETag,
    Location, Origin, Referer, Vary, Range, ContentEncoding,
    ContentRange, LastModified, IfNoneMatch, Via,      // 16..37 common
    Unknown,                                           // sentinel (63 in u8)
}

// 12 B packed entry (128 entries = 1,536 B).
struct QuillEntry {
    name_off:   u16 = 0,
    name_len:   u16 = 0,
    val_off:    u16 = 0,
    val_len:    u16 = 0,
    name_id:    u8  = 63,
    static_idx: u8  = 0,
    src_kind:   u8  = 0,
    flags:      u8  = 0,
}

const EMPTY_QUILL: const QuillEntry[1] = [QuillEntry { .. }];

struct Quill {
    entries:     QuillEntry[..128] = [],
    known_mask:  u64               = 0,
    bloom:       u64               = 0,
    cl_val:      i64               = -1,
    status_code: i32               = 0,
    msg_flags:   u16               = 0,
    method_idx:  i16               = -1,
    path_idx:    i16               = -1,
    auth_idx:    i16               = -1,
    scheme_idx:  i16               = -1,
}

// Read-only zero-copy view delivered inside HttpEvent.
// Invariant(Lifetime): wire, scratch, and entries slices borrow caller/codec storage and
//   remain valid only until the next step() call or quill_reset() on that codec.
struct QuillView {
    wire:        const u8[:]         = "",
    scratch:     const u8[:]         = "",
    entries:     const QuillEntry[:] = EMPTY_QUILL[..0],
    known_mask:  u64                 = 0,
    bloom:       u64                 = 0,
    cl_val:      i64                 = -1,
    status_code: i32                 = 0,
    msg_flags:   u16                 = 0,
}

// Maps KnownId to its bit slot (0..37), or KNOWN_ID_UNKNOWN (63) for Unknown.
checkfree inline fn known_id_slot(id: KnownId) -> u8 {
    if id == KnownId.Unknown { return KNOWN_ID_UNKNOWN; }
    var slot: u8 = 0;
    const for <N, V> in variants<KnownId> {
        let v: KnownId = default<V>();
        if id == v { return slot; }
        slot += 1;
    }
    return KNOWN_ID_UNKNOWN;
}

inline fn quill_bloom_bits(name: const u8[:]) -> u64 {
    var h = FNV_OFFSET_BASIS;
    for b in name {
        h = (h ^ core::to_lower_ascii_byte(b)) * FNV_PRIME;
    }
    let b1 = (1 as u64) << (h & 63);
    let b2 = (1 as u64) << ((h >> 6) & 63);
    return b1 | b2;
}

checkfree inline fn slice_u16_span(buf: const u8[:], off: u16, len: u16) -> const u8[:] {
    let start = off as i64;
    let end = start + len;
    guard start >= 0 && end >= start && end <= buf.len else { return ""; }
    return buf[start..end];
}

checkfree inline fn quill_case_mask(is_h2: bool) -> u64 {
    return if is_h2 { 0x2020202020202020 } else { 0 };
}

checkfree inline fn q_eq_u16(s: const u8[:], off: i64, exp: u16, mask: u16, cm64: u64) -> bool {
    return ((core::read_le_u16(s, off) ^ exp) & (mask | (cm64 as! u16))) == 0;
}

checkfree inline fn q_eq_via(s: const u8[:], cm64: u64) -> bool {
    guard s.len >= 3 else { return false; }
    let m8:  u8  = 0xDF | (cm64 as! u8);
    let m16: u16 = 0xDFDF | (cm64 as! u16);
    return (((s[0] ^ 'v') & m8) | ((core::read_le_u16(s, 1) ^ 0x6169) & m16)) == 0;
}

checkfree inline fn q_eq_u32(s: const u8[:], off: i64, exp: u32, mask: u32, cm64: u64) -> bool {
    return ((core::read_le_u32(s, off) ^ exp) & (mask | (cm64 as! u32))) == 0;
}

checkfree inline fn q_eq2_u32(
    s:    const u8[:],
    o1:   i64,
    e1:   u32,
    m1:   u32,
    o2:   i64,
    e2:   u32,
    m2:   u32,
    cm64: u64,
) -> bool {
    let cm32 = cm64 as! u32;
    return (((core::read_le_u32(s, o1) ^ e1) & (m1 | cm32)) |
        ((core::read_le_u32(s, o2) ^ e2) & (m2 | cm32))) == 0;
}

checkfree inline fn q_eq_u64(s: const u8[:], off: i64, exp: u64, mask: u64) -> bool {
    return ((core::read_le_u64(s, off) ^ exp) & mask) == 0;
}

checkfree inline fn q_eq2_u64(
    s:  const u8[:],
    o1: i64,
    e1: u64,
    m1: u64,
    o2: i64,
    e2: u64,
    m2: u64,
) -> bool {
    return (((core::read_le_u64(s, o1) ^ e1) & m1) |
        ((core::read_le_u64(s, o2) ^ e2) & m2)) == 0;
}

checkfree inline fn q_eq3_u64(
    s:  const u8[:],
    e0: u64,
    m0: u64,
    e1: u64,
    m1: u64,
    o2: i64,
    e2: u64,
    m2: u64,
) -> bool {
    return (((core::read_le_u64(s, 0) ^ e0) & m0) |
        ((core::read_le_u64(s, 8) ^ e1) & m1) |
        ((core::read_le_u64(s, o2) ^ e2) & m2)) == 0;
}

// Dispatches well-known HTTP headers via (len, lower(first_byte)) and masked LE word compares.
// Returns (slot 0..37 or KNOWN_ID_UNKNOWN, static_idx). Pass `cm64 = 0x2020202020202020` for
// HTTP/2 exact lowercase or `0` for HTTP/1.1 case-insensitive matching.
//
// Example:
//   name = "Content-Length", cm64 = 0
//   returns: slot = 7 (ContentLength), static_idx = 28
inline fn lookup_known_header(name: const u8[:], cm64: u64) -> u8, u8 {
    let n = name.len;
    guard n >= 2 && n <= 19 else { return KNOWN_ID_UNKNOWN, 0; }
    let key = ((n as u16) << 8) | core::to_lower_ascii_byte(name[0]);
    match key {
        0x0274 => {
            if q_eq_u16(name, 0, 0x6574, 0xDFDF, cm64) { return QUILL_SLOT_TE_HDR, 0; }
        },
        0x0376 => {
            if q_eq_via(name, cm64) { return 37, 60; }
        },
        0x0468 => {
            if q_eq_u32(name, 0, 0x74736F68, 0xDFDFDFDF, cm64) { return QUILL_SLOT_HOST, 38; }
        },
        0x0464 => {
            if q_eq_u32(name, 0, 0x65746164, 0xDFDFDFDF, cm64) { return 25, 33; }
        },
        0x0465 => {
            if q_eq_u32(name, 0, 0x67617465, 0xDFDFDFDF, cm64) { return 27, 34; }
        },
        0x0476 => {
            if q_eq_u32(name, 0, 0x79726176, 0xDFDFDFDF, cm64) { return 31, 59; }
        },
        0x053A => {
            if q_eq2_u32(name, 0, 0x7461703A, 0xDFDFDFFF, 1, 0x68746170, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_PATH, 4;
            }
        },
        0x0572 => {
            if q_eq2_u32(name, 0, 0x676E6172, 0xDFDFDFDF, 1, 0x65676E61, 0xDFDFDFDF, cm64) {
                return 32, 50;
            }
        },
        0x0661 => {
            if q_eq2_u32(name, 0, 0x65636361, 0xDFDFDFDF, 2, 0x74706563, 0xDFDFDFDF, cm64) {
                return 17, 19;
            }
        },
        0x0663 => {
            if q_eq2_u32(name, 0, 0x6B6F6F63, 0xDFDFDFDF, 2, 0x65696B6F, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_COOKIE, 32;
            }
        },
        0x0665 => {
            if q_eq2_u32(name, 0, 0x65707865, 0xDFDFDFDF, 2, 0x74636570, 0xDFDFDFDF, cm64) {
                return 15, 35;
            }
        },
        0x066F => {
            if q_eq2_u32(name, 0, 0x6769726F, 0xDFDFDFDF, 2, 0x6E696769, 0xDFDFDFDF, cm64) {
                return 29, 0;
            }
        },
        0x0673 => {
            if q_eq2_u32(name, 0, 0x76726573, 0xDFDFDFDF, 2, 0x72657672, 0xDFDFDFDF, cm64) {
                return 24, 54;
            }
        },
        0x073A => {
            if q_eq2_u32(name, 0, 0x74656D3A, 0xDFDFDFFF, 3, 0x646F6874, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_METHOD, 2;
            }
            if q_eq2_u32(name, 0, 0x6863733A, 0xDFDFDFFF, 3, 0x656D6568, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_SCHEME, 6;
            }
            if q_eq2_u32(name, 0, 0x6174733A, 0xDFDFDFFF, 3, 0x73757461, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_STATUS, 8;
            }
        },
        0x0772 => {
            if q_eq2_u32(name, 0, 0x65666572, 0xDFDFDFDF, 3, 0x72657265, 0xDFDFDFDF, cm64) {
                return 30, 51;
            }
        },
        0x0774 => {
            if q_eq2_u32(name, 0, 0x69617274, 0xDFDFDFDF, 3, 0x72656C69, 0xDFDFDFDF, cm64) {
                return 14, 0;
            }
        },
        0x0775 => {
            if q_eq2_u32(name, 0, 0x72677075, 0xDFDFDFDF, 3, 0x65646172, 0xDFDFDFDF, cm64) {
                return QUILL_SLOT_UPGRADE, 0;
            }
        },
        0x086C => {
            if q_eq_u64(name, 0, 0x6E6F697461636F6C, 0xDFDFDFDFDFDFDFDF | cm64) { return 28, 46; }
        },
        0x093A => {
            if q_eq2_u64(
                name, 0, 0x6F636F746F72703A, 0xDFDFDFDFDFDFDFFF | cm64,
                1, 0x6C6F636F746F7270, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_PROTOCOL, 0; }
        },
        0x0A3A => {
            if q_eq2_u64(
                name, 0, 0x69726F687475613A, 0xDFDFDFDFDFDFDFFF | cm64,
                2, 0x797469726F687475, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_AUTHORITY, 1; }
        },
        0x0A63 => {
            if q_eq2_u64(
                name, 0, 0x697463656E6E6F63, 0xDFDFDFDFDFDFDFDF | cm64,
                2, 0x6E6F697463656E6E, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_CONN, 0; }
        },
        0x0A6B => {
            if q_eq2_u64(
                name, 0, 0x696C612D7065656B, 0xDFDFDFFFDFDFDFDF | cm64,
                2, 0x6576696C612D7065, 0xDFDFDFDFDFFFDFDF | cm64,
            ) { return QUILL_SLOT_KEEP_ALIVE, 0; }
        },
        0x0A73 => {
            if q_eq2_u64(
                name, 0, 0x6B6F6F632D746573, 0xDFDFDFDFFFDFDFDF | cm64,
                2, 0x65696B6F6F632D74, 0xDFDFDFDFDFDFFFDF | cm64,
            ) { return QUILL_SLOT_SET_COOKIE, 55; }
        },
        0x0A75 => {
            if q_eq2_u64(
                name, 0, 0x6567612D72657375, 0xDFDFDFFFDFDFDFDF | cm64,
                2, 0x746E6567612D7265, 0xDFDFDFDFDFFFDFDF | cm64,
            ) { return 23, 58; }
        },
        0x0C63 => {
            if q_eq2_u64(
                name, 0, 0x2D746E65746E6F63, 0xFFDFDFDFDFDFDFDF | cm64,
                4, 0x657079742D746E65, 0xDFDFDFDFFFDFDFDF | cm64,
            ) { return 16, 31; }
        },
        0x0D61 => {
            if q_eq2_u64(
                name, 0, 0x7A69726F68747561, 0xDFDFDFDFDFDFDFDF | cm64,
                5, 0x6E6F6974617A6972, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_AUTH, 23; }
        },
        0x0D63 => {
            if q_eq2_u64(
                name, 0, 0x6F632D6568636163, 0xDFDFFFDFDFDFDFDF | cm64,
                5, 0x6C6F72746E6F632D, 0xDFDFDFDFDFDFDFFF | cm64,
            ) { return 26, 24; }
            if q_eq2_u64(
                name, 0, 0x2D746E65746E6F63, 0xFFDFDFDFDFDFDFDF | cm64,
                5, 0x65676E61722D746E, 0xDFDFDFDFDFFFDFDF | cm64,
            ) { return 34, 30; }
        },
        0x0D69 => {
            if q_eq2_u64(
                name, 0, 0x2D656E6F6E2D6669, 0xFFDFDFDFDFFFDFDF | cm64,
                5, 0x686374616D2D656E, 0xDFDFDFDFDFFFDFDF | cm64,
            ) { return 36, 41; }
        },
        0x0D6C => {
            if q_eq2_u64(
                name, 0, 0x646F6D2D7473616C, 0xDFDFDFFFDFDFDFDF | cm64,
                5, 0x6465696669646F6D, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return 35, 44; }
        },
        0x0E63 => {
            if q_eq2_u64(
                name, 0, 0x2D746E65746E6F63, 0xFFDFDFDFDFDFDFDF | cm64,
                6, 0x6874676E656C2D74, 0xDFDFDFDFDFDFFFDF | cm64,
            ) { return QUILL_SLOT_CL, 28; }
        },
        0x0F61 => {
            if q_eq2_u64(
                name, 0, 0x652D747065636361, 0xDFFFDFDFDFDFDFDF | cm64,
                7, 0x676E69646F636E65, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return 18, 16; }
        },
        0x1063 => {
            if q_eq2_u64(
                name, 0, 0x2D746E65746E6F63, 0xFFDFDFDFDFDFDFDF | cm64,
                8, 0x676E69646F636E65, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return 33, 26; }
        },
        0x1070 => {
            if q_eq2_u64(
                name, 0, 0x6F632D79786F7270, 0xDFDFFFDFDFDFDFDF | cm64,
                8, 0x6E6F697463656E6E, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_PROXY_CONN, 0; }
        },
        0x1174 => {
            if q_eq3_u64(
                name, 0x726566736E617274, 0xDFDFDFDFDFDFDFDF | cm64,
                0x6E69646F636E652D, 0xDFDFDFDFDFDFDFFF | cm64,
                9, 0x676E69646F636E65, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_TE, 57; }
        },
        0x1370 => {
            if q_eq3_u64(
                name, 0x75612D79786F7270, 0xDFDFFFDFDFDFDFDF | cm64,
                0x74617A69726F6874, 0xDFDFDFDFDFDFDFDF | cm64,
                11, 0x6E6F6974617A6972, 0xDFDFDFDFDFDFDFDF | cm64,
            ) { return QUILL_SLOT_PROXY_AUTH, 49; }
        },
        _ => {},
    }
    return KNOWN_ID_UNKNOWN, 0;
}

// Defense(Credential Remanence): wipes decoded scratch before reuse when any header carried
//   QUILL_FLAG_NEVER_INDEX (authorization, cookie, set-cookie, or HPACK 0001xxxx).
fn quill_reset(q: Quill&, scratch: u8[..16384]&) {
    if (q.msg_flags & QUILL_MSG_HAS_SENSITIVE) != 0 && scratch.len > 0 {
        native_secure_zeroize(scratch[..]);
    }
    scratch.clear();
    q.entries.clear();
    q.known_mask = 0;
    q.bloom = 0;
    q.cl_val = -1;
    q.status_code = 0;
    q.msg_flags = 0;
    q.method_idx = -1;
    q.path_idx = -1;
    q.auth_idx = -1;
    q.scheme_idx = -1;
}

inline fn quill_view(
    q:       const Quill&,
    wire:    const u8[:],
    scratch: const u8[:],
) -> QuillView {
    return QuillView {
        wire:        wire,
        scratch:     scratch,
        entries:     q.entries[..],
        known_mask:  q.known_mask,
        bloom:       q.bloom,
        cl_val:      q.cl_val,
        status_code: q.status_code,
        msg_flags:   q.msg_flags,
    };
}

checkfree inline fn quill_name(v: const QuillView&, e: QuillEntry) -> const u8[:] {
    if e.src_kind == QUILL_SRC_STATIC_NAME || e.src_kind == QUILL_SRC_STATIC_BOTH {
        let sidx = e.static_idx as i64;
        guard sidx >= 1 && sidx <= HPACK_STATIC_COUNT else { return ""; }
        return HPACK_STATIC_NAMES[sidx];
    }
    if e.src_kind == QUILL_SRC_SCRATCH {
        return slice_u16_span(v.scratch, e.name_off, e.name_len);
    }
    return slice_u16_span(v.wire, e.name_off, e.name_len);
}

checkfree inline fn quill_val(v: const QuillView&, e: QuillEntry) -> const u8[:] {
    if e.src_kind == QUILL_SRC_STATIC_BOTH {
        let sidx = e.static_idx as i64;
        guard sidx >= 1 && sidx <= HPACK_STATIC_COUNT else { return ""; }
        return HPACK_STATIC_VALS[sidx];
    }
    if e.src_kind == QUILL_SRC_SCRATCH || e.src_kind == QUILL_SRC_STATIC_NAME {
        return slice_u16_span(v.scratch, e.val_off, e.val_len);
    }
    return slice_u16_span(v.wire, e.val_off, e.val_len);
}

checkfree inline fn quill_find_id(v: const QuillView&, id: KnownId) -> i64 {
    let slot = known_id_slot(id);
    guard slot < 38 else { return -1; }
    guard (v.known_mask & ((1 as u64) << slot)) != 0 else { return -1; }
    for e, i in v.entries {
        if e.name_id == slot { return i; }
    }
    return -1;
}

inline fn quill_might_have(v: const QuillView&, name: const u8[:]) -> bool {
    let bits = quill_bloom_bits(name);
    return (v.bloom & bits) == bits;
}

// Appends `s` to `scratch`, returning `(offset, len, true)` or `(0, 0, false)` on overflow.
// Leaves `scratch` unchanged when remaining capacity is insufficient.
//
// Example:
//   scratch = "foo", s = "bar"
//   returns: off = 3, len = 3, ok = true (scratch = "foobar")
fn quill_scratch_append(scratch: u8[..16384]&, s: const u8[:]) -> u16, u16, bool {
    let saved_len = scratch.len;
    guard s.len >= 0 && s.len <= MAX_QUILL_SCRATCH_BYTES &&
          saved_len <= MAX_QUILL_SCRATCH_BYTES - s.len else {
        return 0, 0, false;
    }
    var committed = false;
    defer if !committed { scratch.resize(saved_len); };
    scratch.append(s);
    committed = true;
    return saved_len as! u16, s.len as! u16, true;
}

// RFC 9110 Section 6.5.1: Limitations on Use of Trailers - rejects framing/routing/auth fields.
// RFC 9112 Section 7.1.2: Chunked Trailer Section - matches H1 and H2 trailer exclusion rules.
inline fn is_disallowed_trailer(name: const u8[:]) -> bool {
    guard name.len > 0 && name[0] != ':' else { return true; }
    return match name.len {
        2 => core::eq_ascii_fold(name, "te"),
        3 => core::eq_ascii_fold(name, "age"),
        4 => core::eq_ascii_fold(name, "host") || core::eq_ascii_fold(name, "vary") ||
            core::eq_ascii_fold(name, "date"),
        5 => core::eq_ascii_fold(name, "range"),
        6 => core::eq_ascii_fold(name, "expect") || core::eq_ascii_fold(name, "pragma") ||
            core::eq_ascii_fold(name, "cookie"),
        7 => core::eq_ascii_fold(name, "trailer") || core::eq_ascii_fold(name, "upgrade") ||
            core::eq_ascii_fold(name, "warning") || core::eq_ascii_fold(name, "expires"),
        8 => core::eq_ascii_fold(name, "location") || core::eq_ascii_fold(name, "if-match") ||
            core::eq_ascii_fold(name, "if-range"),
        10 => core::eq_ascii_fold(name, "connection") || core::eq_ascii_fold(name, "keep-alive") ||
            core::eq_ascii_fold(name, "set-cookie"),
        11 => core::eq_ascii_fold(name, "retry-after"),
        12 => core::eq_ascii_fold(name, "max-forwards") ||
            core::eq_ascii_fold(name, "content-type"),
        13 => core::eq_ascii_fold(name, "authorization") ||
            core::eq_ascii_fold(name, "cache-control") ||
            core::eq_ascii_fold(name, "content-range") ||
            core::eq_ascii_fold(name, "if-none-match"),
        14 => core::eq_ascii_fold(name, "content-length"),
        16 => core::eq_ascii_fold(name, "proxy-connection") ||
            core::eq_ascii_fold(name, "www-authenticate") ||
            core::eq_ascii_fold(name, "content-encoding"),
        17 => core::eq_ascii_fold(name, "transfer-encoding") ||
            core::eq_ascii_fold(name, "if-modified-since"),
        18 => core::eq_ascii_fold(name, "proxy-authenticate"),
        19 => core::eq_ascii_fold(name, "proxy-authorization") ||
            core::eq_ascii_fold(name, "if-unmodified-since"),
        _ => false,
    };
}

// RFC 9110 Section 5.6.2 & RFC 9113 Section 8.2.1: validates header name bytes.
checkfree inline fn is_valid_quill_name(name: const u8[:], is_h2: bool) -> bool {
    guard name.len > 0 else { return false; }
    let start = if name[0] == ':' { 1 } else { 0 };
    guard start < name.len else { return false; }
    let mask = if is_h2 { QCLS_H2_NAME } else { QCLS_TCHAR };
    for b in name[start..] {
        guard (QUILL_BYTE_CLS[b] & mask) != 0 else { return false; }
    }
    return true;
}

// RFC 9110 Section 5.5: Field Values - rejects NUL, CR, LF, CTLs (except HTAB), and DEL.
checkfree inline fn is_valid_quill_val(val: const u8[:], is_h2: bool) -> bool {
    let n = val.len;
    if is_h2 && n > 0 && (core::is_lws(val[0]) || core::is_lws(val[n - 1])) {
        return false;
    }
    var i: i64 = 0;
    while i <= n - 8 {
        let w = core::read_le_u64(val, i);
        let lt20 = (w - 0x2020202020202020) & ~w & 0x8080808080808080;
        let d7f = w ^ 0x7F7F7F7F7F7F7F7F;
        let eq7f = (d7f - 0x0101010101010101) & ~d7f & 0x8080808080808080;
        if (lt20 | eq7f) != 0 { break; }
        i += 8;
    }
    while i < n {
        guard (QUILL_BYTE_CLS[val[i]] & QCLS_FVAL) != 0 else { return false; }
        i += 1;
    }
    return true;
}

// RFC 9113 Section 8.3.1: rejects CTL, SP, DEL, userinfo ('@'), and URI delimiters in authority.
checkfree inline fn is_valid_authority(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_AUTH) != 0 else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: `:method` uses the HTTP token syntax.
checkfree fn is_valid_h2_method(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_TCHAR) != 0 else { return false; }
    }
    return true;
}

// RFC 3986 Section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
checkfree fn is_valid_h2_scheme(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    let first = val[0];
    guard (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') else { return false; }
    for b in val[1..] {
        guard (QUILL_BYTE_CLS[b] & QCLS_SCHEME) != 0 else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: `:path` is origin-form (absolute path plus optional query) or `*`.
// Absolute-form targets are rejected so H2->H1 transcoding cannot emit a conflicting target.
checkfree fn is_valid_h2_path(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    if val.len == 1 && val[0] == '*' { return true; }
    guard val[0] == '/' else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_TARGET) != 0 && b != '#' else { return false; }
    }
    return true;
}

inline fn has_conn_close_token(val: const u8[:]) -> bool {
    if val.len == 10 && q_eq_u64(val, 0, 0x696C612D7065656B, 0xDFDFDFFFDFDFDFDF) &&
       q_eq_u64(val, 2, 0x6576696C612D7065, 0xDFDFDFDFDFFFDFDF) {
        return false;
    }
    if val.len == 5 && q_eq_u32(val, 0, 0x736F6C63, 0xDFDFDFDF, 0) &&
       ((val[4] ^ 'e') & 0xDF) == 0 {
        return true;
    }
    var tok = core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = core::token_next(tok);
        guard ok else { break; }
        if core::eq_ascii_fold(core::trim_lws(part), "close") { return true; }
    }
    return false;
}

inline fn validate_quill_pseudo_value(slot: u8, val: const u8[:]) -> ProtoError {
    if slot == QUILL_SLOT_METHOD {
        return if is_valid_h2_method(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    if slot == QUILL_SLOT_SCHEME {
        return if is_valid_h2_scheme(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    if slot == QUILL_SLOT_AUTHORITY {
        return if is_valid_authority(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    return ProtoError.None;
}

inline fn validate_quill_pseudo(
    q:     const Quill&,
    slot:  u8,
    val:   const u8[:],
    is_h2: bool,
) -> i32, ProtoError {
    guard is_h2 else { return q.status_code, ProtoError.InvalidHeader; }
    guard (q.msg_flags & (QUILL_MSG_IS_TRAILER | QUILL_MSG_HAS_REGULAR)) == 0 else {
        return q.status_code, ProtoError.ProtocolError;
    }
    // RFC 9113 Section 8.3.1: Request Pseudo-Header Fields - known, unique, before regulars.
    guard slot < 6 else { return q.status_code, ProtoError.ProtocolError; }
    guard (q.known_mask & ((1 as u64) << slot)) == 0 else {
        return q.status_code, ProtoError.ProtocolError;
    }
    let verr = validate_quill_pseudo_value(slot, val);
    guard verr == ProtoError.None else { return q.status_code, verr; }
    if slot != QUILL_SLOT_STATUS { return q.status_code, ProtoError.None; }
    guard val.len == 3 else { return q.status_code, ProtoError.InvalidHeader; }
    let code, ok = core::parse_u64_dec(val);
    guard ok && code >= 100 && code <= 999 else { return q.status_code, ProtoError.InvalidHeader; }
    return code as! i32, ProtoError.None;
}

inline fn validate_quill_regular(
    q:     const Quill&,
    slot:  u8,
    name:  const u8[:],
    val:   const u8[:],
    is_h2: bool,
) -> i64, u8, u16, ProtoError {
    var cl = q.cl_val;
    var flags: u8 = 0;
    var mflags = q.msg_flags | QUILL_MSG_HAS_REGULAR;
    let bad_err = if is_h2 { ProtoError.ProtocolError } else { ProtoError.InvalidHeader };
    if (mflags & QUILL_MSG_IS_TRAILER) != 0 && is_disallowed_trailer(name) {
        return cl, flags, mflags, bad_err;
    }
    if slot > QUILL_SLOT_TE_HDR {
        if slot >= QUILL_SLOT_AUTH && slot <= QUILL_SLOT_SET_COOKIE {
            flags = QUILL_FLAG_NEVER_INDEX;
        }
        return cl, flags, mflags, ProtoError.None;
    }
    // Defense(CL+TE Smuggling): reject conflicting Transfer-Encoding and Content-Length in H1,
    //   and reject RFC 9113 Section 8.2.2 connection-specific headers in H2.
    match slot {
        QUILL_SLOT_CONN, QUILL_SLOT_KEEP_ALIVE, QUILL_SLOT_UPGRADE, QUILL_SLOT_PROXY_CONN => {
            guard !is_h2 else { return cl, flags, mflags, ProtoError.ProtocolError; }
            flags |= QUILL_FLAG_HOP_BY_HOP;
            if slot == QUILL_SLOT_CONN && has_conn_close_token(val) {
                mflags |= QUILL_MSG_CONN_CLOSE;
            }
        },
        QUILL_SLOT_TE_HDR => {
            flags |= QUILL_FLAG_HOP_BY_HOP;
            let status_bit = (1 as u64) << QUILL_SLOT_STATUS;
            if is_h2 && ((q.known_mask & status_bit) != 0 || val != "trailers") {
                return cl, flags, mflags, ProtoError.ProtocolError;
            }
        },
        QUILL_SLOT_TE => {
            flags |= QUILL_FLAG_HOP_BY_HOP;
            guard !is_h2 else { return cl, flags, mflags, ProtoError.ProtocolError; }
            guard cl < 0 else { return cl, flags, mflags, ProtoError.SmuggleClTe; }
            guard (mflags & QUILL_MSG_TE_CHUNKED) == 0 else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            guard core::eq_ascii_fold(core::trim_lws(val), "chunked") else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            mflags |= QUILL_MSG_TE_CHUNKED;
        },
        QUILL_SLOT_CL => {
            // RFC 9110 Section 8.6 & RFC 9112 Section 6.3: Message Body Length.
            guard (mflags & QUILL_MSG_TE_CHUNKED) == 0 else {
                return cl, flags, mflags, ProtoError.SmuggleClTe;
            }
            let parsed, ok = core::parse_u64_dec(val);
            guard ok && parsed <= MAX_CL_I64 else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            let cl_new = parsed as! i64;
            guard cl < 0 || cl == cl_new else { return cl, flags, mflags, ProtoError.InvalidHeader; }
            cl = cl_new;
        },
        QUILL_SLOT_HOST => {
            let host_bit = (1 as u64) << QUILL_SLOT_HOST;
            guard (q.known_mask & host_bit) == 0 else {
                return cl, flags, mflags, ProtoError.DuplicateHost;
            }
            guard is_valid_authority(val) else { return cl, flags, mflags, bad_err; }
        },
        _ => {},
    }
    return cl, flags, mflags, ProtoError.None;
}

// Validates and appends one header entry transactionally into `q`.
// Leaves `q` unchanged whenever any validation or capacity check returns an error.
//
// Example:
//   e = QuillEntry { name_off: 0, name_len: 4, val_off: 6, val_len: 7, src_kind: QUILL_SRC_WIRE }
//   name = "Host", val = "a.local", is_h2 = false -> ProtoError.None
inline fn quill_push_validated(
    q:     Quill&,
    e:     QuillEntry,
    name:  const u8[:],
    val:   const u8[:],
    is_h2: bool,
    buf:   const u8[:] = "",
) -> ProtoError {
    guard q.entries.len < MAX_QUILL_HEADERS else { return ProtoError.HeadersTooLarge; }
    guard e.src_kind <= QUILL_SRC_STATIC_BOTH else { return ProtoError.InvalidHeader; }
    if e.src_kind == QUILL_SRC_STATIC_NAME || e.src_kind == QUILL_SRC_STATIC_BOTH {
        let sidx = e.static_idx as i64;
        guard sidx >= 1 && sidx <= HPACK_STATIC_COUNT else { return ProtoError.InvalidHeader; }
    }
    guard name.len > 0 && name.len <= MAX_QUILL_WIRE_BYTES &&
          val.len <= MAX_QUILL_WIRE_BYTES else {
        return ProtoError.InvalidHeader;
    }
    let bad_err = if is_h2 { ProtoError.ProtocolError } else { ProtoError.InvalidHeader };
    let slot, auto_sidx = lookup_known_header(name, quill_case_mask(is_h2));
    guard (slot < 38 || is_valid_quill_name(name, is_h2)) && is_valid_quill_val(val, is_h2) else {
        return bad_err;
    }
    var next_cl = q.cl_val;
    var next_status = q.status_code;
    var next_mflags = q.msg_flags;
    var entry = e;
    if name[0] == ':' {
        let st, err = validate_quill_pseudo(q, slot, val, is_h2);
        guard err == ProtoError.None else { return err; }
        next_status = st;
    } else {
        let cl, extra_flags, mf, err = validate_quill_regular(q, slot, name, val, is_h2);
        guard err == ProtoError.None else { return err; }
        next_cl = cl;
        next_mflags = mf;
        entry.flags |= extra_flags;
    }
    if is_h2 && slot == QUILL_SLOT_HOST && q.auth_idx >= 0 {
        let auth_idx = q.auth_idx as i64;
        guard auth_idx >= 0 && auth_idx < q.entries.len else { return ProtoError.ProtocolError; }
        let qv = quill_view(q, buf, buf);
        let auth_val = quill_val(qv, q.entries[auth_idx]);
        guard core::eq_ascii_fold(auth_val, val) else { return ProtoError.ProtocolError; }
    }
    if (entry.flags & QUILL_FLAG_NEVER_INDEX) != 0 { next_mflags |= QUILL_MSG_HAS_SENSITIVE; }
    entry.name_id = slot;
    if entry.static_idx == 0 { entry.static_idx = auto_sidx; }
    let idx16 = q.entries.len as! i16;
    match slot {
        QUILL_SLOT_METHOD => { q.method_idx = idx16; },
        QUILL_SLOT_PATH => { q.path_idx = idx16; },
        QUILL_SLOT_AUTHORITY => { q.auth_idx = idx16; },
        QUILL_SLOT_SCHEME => { q.scheme_idx = idx16; },
        _ => {},
    }
    q.entries.push(entry);
    let slot_i = slot as i64;
    if slot_i >= 0 && slot_i < 38 {
        q.known_mask |= (1 as u64) << slot;
        q.bloom |= QUILL_KNOWN_BLOOM_LUT[slot_i];
    } else {
        q.bloom |= quill_bloom_bits(name);
    }
    q.cl_val = next_cl;
    q.status_code = next_status;
    q.msg_flags = next_mflags;
    return ProtoError.None;
}

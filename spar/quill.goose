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
import goose_core from "Lemon4ksan/goose-core@v0.1.2";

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

const QUILL_MSG_HAS_SENSITIVE:  u16 = 1 << 0; // triggers scratch zeroize on reset
const QUILL_MSG_IS_TRAILER:     u16 = 1 << 1;
const QUILL_MSG_HAS_REGULAR:    u16 = 1 << 2;
const QUILL_MSG_CONN_CLOSE:     u16 = 1 << 3;
const QUILL_MSG_TE_CHUNKED:     u16 = 1 << 4;
const QUILL_MSG_H1_WIRE:        u16 = 1 << 5; // strictly validated H1 wire buffer with contiguous lines
const QUILL_MSG_H1_VER11:       u16 = 1 << 6; // H1 start-line version is HTTP/1.1
const QUILL_MSG_CONN_CUSTOM:    u16 = 1 << 7; // Connection carried custom field-name token(s)
const QUILL_MSG_METHOD_HEAD:    u16 = 1 << 8; // request :method == HEAD
const QUILL_MSG_METHOD_CONNECT: u16 = 1 << 9; // request :method == CONNECT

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

const QUILL_MPH_MUL: u32 = 0xEFA67B59;

// Packed 32-byte word-verify spec for KnownId slots 0..37 (zero padding, 2 per cache line).
struct KnownHdrSpec {
    w0: u64 = 0, // LE u64@0 (n>=8), u32@0 (n=4..7), or u16@0 (n=2..3)
    m0: u64 = 0, // case mask for w0 (0xDF on ASCII letters, 0xFF elsewhere)
    w1: u64 = 0, // LE u64@(n-8) (n>=8), u32@(n-4) (n=4..7), or u8@(n-1) (n=2..3)
    m1: u64 = 0, // case mask for w1
}

// 64-slot MPH metadata: (expected_len << 8) | slot; 0x003F marks empty buckets.
const QUILL_MPH_META: const u16[64] = [
    0x041B, 0x0F12, 0x0D22, 0x1021, 0x081C, 0x070E, 0x003F, 0x003F,
    0x061D, 0x0A02, 0x0611, 0x0701, 0x0520, 0x003F, 0x003F, 0x041F,
    0x0D24, 0x1108, 0x003F, 0x0905, 0x0D1A, 0x0A09, 0x0618, 0x003F,
    0x003F, 0x003F, 0x0D13, 0x003F, 0x003F, 0x070B, 0x0A16, 0x003F,
    0x003F, 0x0325, 0x003F, 0x100C, 0x060F, 0x1314, 0x003F, 0x0615,
    0x020D, 0x003F, 0x003F, 0x0A17, 0x0C10, 0x003F, 0x003F, 0x0419,
    0x071E, 0x003F, 0x003F, 0x0700, 0x0406, 0x0E07, 0x003F, 0x003F,
    0x0D23, 0x003F, 0x003F, 0x0704, 0x003F, 0x003F, 0x0503, 0x0A0A,
];

const QUILL_KNOWN_SIDX: const u8[38] = [
    2, 6, 1, 4, 8, 0, 38, 28, 57, 0,
    0, 0, 0, 0, 0, 35, 31, 19, 16, 23,
    49, 32, 55, 58, 54, 33, 24, 34, 46, 0,
    51, 59, 50, 26, 30, 44, 41, 60,
];

const QUILL_KNOWN_SPEC: const KnownHdrSpec[38] = [
    KnownHdrSpec { w0: 0x0000000074656D3A, m0: 0x00000000DFDFDFFF,
        w1: 0x00000000646F6874, m1: 0x00000000DFDFDFDF }, // 0: :method
    KnownHdrSpec { w0: 0x000000006863733A, m0: 0x00000000DFDFDFFF,
        w1: 0x00000000656D6568, m1: 0x00000000DFDFDFDF }, // 1: :scheme
    KnownHdrSpec { w0: 0x69726F687475613A, m0: 0xDFDFDFDFDFDFDFFF,
        w1: 0x797469726F687475, m1: 0xDFDFDFDFDFDFDFDF }, // 2: :authority
    KnownHdrSpec { w0: 0x000000007461703A, m0: 0x00000000DFDFDFFF,
        w1: 0x0000000068746170, m1: 0x00000000DFDFDFDF }, // 3: :path
    KnownHdrSpec { w0: 0x000000006174733A, m0: 0x00000000DFDFDFFF,
        w1: 0x0000000073757461, m1: 0x00000000DFDFDFDF }, // 4: :status
    KnownHdrSpec { w0: 0x6F636F746F72703A, m0: 0xDFDFDFDFDFDFDFFF,
        w1: 0x6C6F636F746F7270, m1: 0xDFDFDFDFDFDFDFDF }, // 5: :protocol
    KnownHdrSpec { w0: 0x0000000074736F68, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000074736F68, m1: 0x00000000DFDFDFDF }, // 6: host
    KnownHdrSpec { w0: 0x2D746E65746E6F63, m0: 0xFFDFDFDFDFDFDFDF,
        w1: 0x6874676E656C2D74, m1: 0xDFDFDFDFDFDFFFDF }, // 7: content-length
    KnownHdrSpec { w0: 0x726566736E617274, m0: 0xDFDFDFDFDFDFDFDF,
        w1: 0x676E69646F636E65, m1: 0xDFDFDFDFDFDFDFDF }, // 8: transfer-encoding
    KnownHdrSpec { w0: 0x697463656E6E6F63, m0: 0xDFDFDFDFDFDFDFDF,
        w1: 0x6E6F697463656E6E, m1: 0xDFDFDFDFDFDFDFDF }, // 9: connection
    KnownHdrSpec { w0: 0x696C612D7065656B, m0: 0xDFDFDFFFDFDFDFDF,
        w1: 0x6576696C612D7065, m1: 0xDFDFDFDFDFFFDFDF }, // 10: keep-alive
    KnownHdrSpec { w0: 0x0000000072677075, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000065646172, m1: 0x00000000DFDFDFDF }, // 11: upgrade
    KnownHdrSpec { w0: 0x6F632D79786F7270, m0: 0xDFDFFFDFDFDFDFDF,
        w1: 0x6E6F697463656E6E, m1: 0xDFDFDFDFDFDFDFDF }, // 12: proxy-connection
    KnownHdrSpec { w0: 0x0000000000006574, m0: 0x000000000000DFDF,
        w1: 0x0000000000000065, m1: 0x00000000000000DF }, // 13: te
    KnownHdrSpec { w0: 0x0000000069617274, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000072656C69, m1: 0x00000000DFDFDFDF }, // 14: trailer
    KnownHdrSpec { w0: 0x0000000065707865, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000074636570, m1: 0x00000000DFDFDFDF }, // 15: expect
    KnownHdrSpec { w0: 0x2D746E65746E6F63, m0: 0xFFDFDFDFDFDFDFDF,
        w1: 0x657079742D746E65, m1: 0xDFDFDFDFFFDFDFDF }, // 16: content-type
    KnownHdrSpec { w0: 0x0000000065636361, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000074706563, m1: 0x00000000DFDFDFDF }, // 17: accept
    KnownHdrSpec { w0: 0x652D747065636361, m0: 0xDFFFDFDFDFDFDFDF,
        w1: 0x676E69646F636E65, m1: 0xDFDFDFDFDFDFDFDF }, // 18: accept-encoding
    KnownHdrSpec { w0: 0x7A69726F68747561, m0: 0xDFDFDFDFDFDFDFDF,
        w1: 0x6E6F6974617A6972, m1: 0xDFDFDFDFDFDFDFDF }, // 19: authorization
    KnownHdrSpec { w0: 0x75612D79786F7270, m0: 0xDFDFFFDFDFDFDFDF,
        w1: 0x6E6F6974617A6972, m1: 0xDFDFDFDFDFDFDFDF }, // 20: proxy-authorization
    KnownHdrSpec { w0: 0x000000006B6F6F63, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000065696B6F, m1: 0x00000000DFDFDFDF }, // 21: cookie
    KnownHdrSpec { w0: 0x6B6F6F632D746573, m0: 0xDFDFDFDFFFDFDFDF,
        w1: 0x65696B6F6F632D74, m1: 0xDFDFDFDFDFDFFFDF }, // 22: set-cookie
    KnownHdrSpec { w0: 0x6567612D72657375, m0: 0xDFDFDFFFDFDFDFDF,
        w1: 0x746E6567612D7265, m1: 0xDFDFDFDFDFFFDFDF }, // 23: user-agent
    KnownHdrSpec { w0: 0x0000000076726573, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000072657672, m1: 0x00000000DFDFDFDF }, // 24: server
    KnownHdrSpec { w0: 0x0000000065746164, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000065746164, m1: 0x00000000DFDFDFDF }, // 25: date
    KnownHdrSpec { w0: 0x6F632D6568636163, m0: 0xDFDFFFDFDFDFDFDF,
        w1: 0x6C6F72746E6F632D, m1: 0xDFDFDFDFDFDFDFFF }, // 26: cache-control
    KnownHdrSpec { w0: 0x0000000067617465, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000067617465, m1: 0x00000000DFDFDFDF }, // 27: etag
    KnownHdrSpec { w0: 0x6E6F697461636F6C, m0: 0xDFDFDFDFDFDFDFDF,
        w1: 0x6E6F697461636F6C, m1: 0xDFDFDFDFDFDFDFDF }, // 28: location
    KnownHdrSpec { w0: 0x000000006769726F, m0: 0x00000000DFDFDFDF,
        w1: 0x000000006E696769, m1: 0x00000000DFDFDFDF }, // 29: origin
    KnownHdrSpec { w0: 0x0000000065666572, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000072657265, m1: 0x00000000DFDFDFDF }, // 30: referer
    KnownHdrSpec { w0: 0x0000000079726176, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000079726176, m1: 0x00000000DFDFDFDF }, // 31: vary
    KnownHdrSpec { w0: 0x00000000676E6172, m0: 0x00000000DFDFDFDF,
        w1: 0x0000000065676E61, m1: 0x00000000DFDFDFDF }, // 32: range
    KnownHdrSpec { w0: 0x2D746E65746E6F63, m0: 0xFFDFDFDFDFDFDFDF,
        w1: 0x676E69646F636E65, m1: 0xDFDFDFDFDFDFDFDF }, // 33: content-encoding
    KnownHdrSpec { w0: 0x2D746E65746E6F63, m0: 0xFFDFDFDFDFDFDFDF,
        w1: 0x65676E61722D746E, m1: 0xDFDFDFDFDFFFDFDF }, // 34: content-range
    KnownHdrSpec { w0: 0x646F6D2D7473616C, m0: 0xDFDFDFFFDFDFDFDF,
        w1: 0x6465696669646F6D, m1: 0xDFDFDFDFDFDFDFDF }, // 35: last-modified
    KnownHdrSpec { w0: 0x2D656E6F6E2D6669, m0: 0xFFDFDFDFDFFFDFDF,
        w1: 0x686374616D2D656E, m1: 0xDFDFDFDFDFFFDFDF }, // 36: if-none-match
    KnownHdrSpec { w0: 0x0000000000006976, m0: 0x000000000000DFDF,
        w1: 0x0000000000000061, m1: 0x00000000000000DF }, // 37: via
];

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
// Distinct from `core::IoError`: represents HTTP/1.1, HTTP/2, and HPACK rules rather than socket
// errors. Mapped to HTTP/2 wire codes and HTTP/1.1 statuses in `spar/effect.goose`.
enum ProtoError {
    // No error occurred. Non-fatal (`is_fatal_proto_err` returns false).
    None,
    // More wire bytes are required to complete the current line or frame. Non-fatal.
    Incomplete,
    // Malformed chunk framing or syntax error emitted by `spar/h1.goose`. Maps to H2
    // `PROTOCOL_ERROR` (0x01) and HTTP 400.
    BadFrame,
    // Invalid HTTP/2 frame length or payload exceeding `H2_DEFAULT_MAX_FRAME`. Maps to
    // `FRAME_SIZE_ERROR` (0x06) and HTTP 400.
    FrameSize,
    // Flow-control window underflow or overflow (RFC 9113 Section 6.9). Maps to
    // `FLOW_CONTROL_ERROR` (0x03) and HTTP 400.
    FlowControl,
    // General HTTP/1.1 or HTTP/2 protocol violation (unexpected frame, pseudo-header order, etc.).
    // Maps to `PROTOCOL_ERROR` (0x01) and HTTP 400.
    ProtocolError,
    // HPACK decoding failure (bad index, Huffman EOS/padding, late table-size update, etc.).
    // Maps to `COMPRESSION_ERROR` (0x09) and HTTP 400.
    CompressionError,
    // Conflicting `Content-Length` and `Transfer-Encoding` headers (request smuggling defense).
    // Maps to `PROTOCOL_ERROR` (0x01) and HTTP 400.
    SmuggleClTe,
    // Duplicate `Host` header detected by `quill_push_validated`. Maps to `PROTOCOL_ERROR` and 400.
    DuplicateHost,
    // Invalid header name, value, target, status, or missing required `Host` header.
    InvalidHeader,
    // Header count, wire/scratch size, or HPACK list size exceeded configured cap.
    // Maps to `ENHANCE_YOUR_CALM` (0x0B) and HTTP 431.
    HeadersTooLarge,
    // Send-side only in `spar/h1.goose`: `h1_on_send_data` received more bytes than the declared
    // outbound `Content-Length` (`tx_body_rem`). Maps to `ENHANCE_YOUR_CALM` (0x0B) and HTTP 413.
    BodyTooLarge,
    // Inbound RST_STREAM or forced stream-reject flood exceeded the GCRA budget (CVE-2023-44487 /
    // CVE-2025-8671). Maps to `ENHANCE_YOUR_CALM` (0x0B) and HTTP 429.
    RapidReset,
    // Consecutive CONTINUATION frames exceeded `max_cont_frames`. Maps to `ENHANCE_YOUR_CALM` / 431.
    ContinuationFlood,
    // Header (H1 Slowloris) or CONTINUATION (H2) deadline expired. Maps to `SETTINGS_TIMEOUT`
    // (0x04) in H2 and HTTP 408 in H1.
    Timeout,
    // Peer closed the transport cleanly or sent GOAWAY. Maps to `NO_ERROR` (0x00) and status 0.
    PeerClosed,
    // Caller-supplied `out` slice could not hold the full outbound frame or head without truncating.
    // Maps to `INTERNAL_ERROR` (0x02) and HTTP 500.
    OutputFull,
}

// Well-known HTTP/1.1 and HTTP/2 header names recognized by Quill's 64-slot minimal perfect hash.
// Slots 0..37 correspond to bits in `Quill.known_mask`; `Unknown` maps to sentinel `63`.
enum KnownId {
    // Pseudo-header `:method` (slot 0).
    Method,
    // Pseudo-header `:scheme` (slot 1).
    Scheme,
    // Pseudo-header `:authority` (slot 2).
    Authority,
    // Pseudo-header `:path` (slot 3).
    Path,
    // Pseudo-header `:status` (slot 4).
    Status,
    // Pseudo-header `:protocol` (slot 5, RFC 8441 extended CONNECT).
    Protocol,
    // Header `host` (slot 6).
    Host,
    // Header `content-length` (slot 7).
    ContentLength,
    // Header `transfer-encoding` (slot 8, hop-by-hop).
    TransferEncoding,
    // Header `connection` (slot 9, hop-by-hop).
    Connection,
    // Header `keep-alive` (slot 10, hop-by-hop).
    KeepAlive,
    // Header `upgrade` (slot 11, hop-by-hop).
    Upgrade,
    // Header `proxy-connection` (slot 12, hop-by-hop).
    ProxyConnection,
    // Header `te` (slot 13, hop-by-hop; H2 allows only `trailers` in requests).
    TE,
    // Header `trailer` (slot 14).
    Trailer,
    // Header `expect` (slot 15).
    Expect,
    // Header `content-type` (slot 16).
    ContentType,
    // Header `accept` (slot 17).
    Accept,
    // Header `accept-encoding` (slot 18).
    AcceptEncoding,
    // Header `authorization` (slot 19, marked `QUILL_FLAG_NEVER_INDEX`).
    Authorization,
    // Header `proxy-authorization` (slot 20, marked `QUILL_FLAG_NEVER_INDEX`).
    ProxyAuthorization,
    // Header `cookie` (slot 21, marked `QUILL_FLAG_NEVER_INDEX`).
    Cookie,
    // Header `set-cookie` (slot 22, marked `QUILL_FLAG_NEVER_INDEX`).
    SetCookie,
    // Header `user-agent` (slot 23).
    UserAgent,
    // Header `server` (slot 24).
    Server,
    // Header `date` (slot 25).
    Date,
    // Header `cache-control` (slot 26).
    CacheControl,
    // Header `etag` (slot 27).
    ETag,
    // Header `location` (slot 28).
    Location,
    // Header `origin` (slot 29).
    Origin,
    // Header `referer` (slot 30).
    Referer,
    // Header `vary` (slot 31).
    Vary,
    // Header `range` (slot 32).
    Range,
    // Header `content-encoding` (slot 33).
    ContentEncoding,
    // Header `content-range` (slot 34).
    ContentRange,
    // Header `last-modified` (slot 35).
    LastModified,
    // Header `if-none-match` (slot 36).
    IfNoneMatch,
    // Header `via` (slot 37).
    Via,
    // Header name not in the 38-entry MPH table. Encoded as `KNOWN_ID_UNKNOWN` (63) in `u8`.
    Unknown,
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
    hop_mask_lo: u64               = 0,
    hop_mask_hi: u64               = 0,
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
    hop_mask_lo: u64                 = 0,
    cl_val:      i64                 = -1,
    status_code: i32                 = 0,
    msg_flags:   u16                 = 0,
}

// Maps KnownId to its bit slot (0..37), or KNOWN_ID_UNKNOWN (63) for Unknown.
abortfree inline fn known_id_slot(id: KnownId) -> u8 {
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
        h = (h ^ goose_core::ascii_to_lower(b)) * FNV_PRIME;
    }
    let b1 = (1 as u64) << (h & 63);
    let b2 = (1 as u64) << ((h >> 6) & 63);
    return b1 | b2;
}

abortfree inline fn slice_u16_span(buf: const u8[:], off: u16, len: u16) -> const u8[:] {
    let start = off as i64;
    let end = start + len;
    guard start >= 0 && end >= start && end <= buf.len else { return ""; }
    return buf[start..end];
}

abortfree inline fn quill_case_mask(is_h2: bool) -> u64 {
    return if is_h2 { 0x2020202020202020 } else { 0 };
}

abortfree inline fn q_eq_u32(s: const u8[:], off: i64, exp: u32, mask: u32, cm64: u64) -> bool {
    return ((goose_core::read_le_u32(s, off) ^ exp) & (mask | (cm64 as! u32))) == 0;
}

abortfree inline fn q_eq_u64(s: const u8[:], off: i64, exp: u64, mask: u64) -> bool {
    return ((goose_core::read_le_u64(s, off) ^ exp) & mask) == 0;
}

// Dispatches well-known HTTP headers via a 64-slot MPH on (len, b0, b1, b_last) and branchless
// overlapping LE word verification. Pass `cm64 = 0x2020202020202020` for HTTP/2 exact lowercase
// or `0` for HTTP/1.1 case-insensitive matching.
//
// Example:
//   name = "Content-Length", cm64 = 0
//   returns: slot = 7 (ContentLength), static_idx = 28
abortfree inline fn lookup_known_header(name: const u8[:], cm64: u64) -> u8, u8 {
    let n = name.len;
    guard n >= 2 && n <= 19 else { return KNOWN_ID_UNKNOWN, 0; }
    let w01 = (goose_core::read_le_u16(name, 0) | 0x2020) as u32;
    let bl = (name[n - 1] | 0x20) as u32;
    let key: u32 = ((n as! u32) << 24) | (bl << 16) | w01;
    let h = (((key * QUILL_MPH_MUL) >> 26) as i64) & 63;
    let meta = QUILL_MPH_META[h];
    guard (meta >> 8) == (n as! u16) else { return KNOWN_ID_UNKNOWN, 0; }
    let slot = (meta & 0xFF) as! u8;
    let si = slot as i64;
    guard si >= 0 && si < 38 else { return KNOWN_ID_UNKNOWN, 0; }
    let spec = QUILL_KNOWN_SPEC[si];
    let matched = if n >= 8 {
        let d0 = (goose_core::read_le_u64(name, 0) ^ spec.w0) & (spec.m0 | cm64);
        let d1 = (goose_core::read_le_u64(name, n - 8) ^ spec.w1) & (spec.m1 | cm64);
        if (d0 | d1) != 0 {
            false
        } else if n <= 16 {
            true
        } else if slot == QUILL_SLOT_TE {
            name[8] == '-'
        } else {
            q_eq_u32(name, 8, 0x726F6874, 0xDFDFDFDF, cm64)
        }
    } else if n >= 4 {
        let cm32 = cm64 as! u32;
        let d0 = (goose_core::read_le_u32(name, 0) ^ (spec.w0 as! u32)) & ((spec.m0 as! u32) | cm32);
        let d1 = (goose_core::read_le_u32(name, n - 4) ^ (spec.w1 as! u32)) & ((spec.m1 as! u32) | cm32);
        (d0 | d1) == 0
    } else {
        let cm16 = cm64 as! u16;
        let cm8 = cm64 as! u8;
        let d0 = (goose_core::read_le_u16(name, 0) ^ (spec.w0 as! u16)) & ((spec.m0 as! u16) | cm16);
        let d1 = (name[n - 1] ^ (spec.w1 as! u8)) & ((spec.m1 as! u8) | cm8);
        (d0 | d1) == 0
    };
    guard matched else { return KNOWN_ID_UNKNOWN, 0; }
    return slot, QUILL_KNOWN_SIDX[si];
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
    q.hop_mask_lo = 0;
    q.hop_mask_hi = 0;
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
        hop_mask_lo: q.hop_mask_lo,
        cl_val:      q.cl_val,
        status_code: q.status_code,
        msg_flags:   q.msg_flags,
    };
}

abortfree inline fn quill_name(v: const QuillView&, e: QuillEntry) -> const u8[:] {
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

abortfree inline fn quill_val(v: const QuillView&, e: QuillEntry) -> const u8[:] {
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

abortfree inline fn quill_find_id(v: const QuillView&, id: KnownId) -> i64 {
    let slot = known_id_slot(id);
    guard slot < 38 else { return -1; }
    guard (v.known_mask & ((1 as u64) << slot)) != 0 else { return -1; }
    if slot == QUILL_SLOT_METHOD && v.entries.len > 0 && v.entries[0].name_id == QUILL_SLOT_METHOD {
        return 0;
    }
    if (slot == QUILL_SLOT_PATH || slot == QUILL_SLOT_AUTHORITY) &&
       v.entries.len > 1 && v.entries[1].name_id == slot {
        return 1;
    }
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
fn is_disallowed_trailer(name: const u8[:]) -> bool {
    guard name.len > 0 && name[0] != ':' else { return true; }
    return match name.len {
        2 => goose_core::eq_ascii_fold(name, "te"),
        3 => goose_core::eq_ascii_fold(name, "age"),
        4 => goose_core::eq_ascii_fold(name, "host") || goose_core::eq_ascii_fold(name, "vary") ||
            goose_core::eq_ascii_fold(name, "date"),
        5 => goose_core::eq_ascii_fold(name, "range"),
        6 => goose_core::eq_ascii_fold(name, "expect") || goose_core::eq_ascii_fold(name, "pragma") ||
            goose_core::eq_ascii_fold(name, "cookie"),
        7 => goose_core::eq_ascii_fold(name, "trailer") || goose_core::eq_ascii_fold(name, "upgrade") ||
            goose_core::eq_ascii_fold(name, "warning") || goose_core::eq_ascii_fold(name, "expires"),
        8 => goose_core::eq_ascii_fold(name, "location") || goose_core::eq_ascii_fold(name, "if-match") ||
            goose_core::eq_ascii_fold(name, "if-range"),
        10 => goose_core::eq_ascii_fold(name, "connection") || goose_core::eq_ascii_fold(name, "keep-alive") ||
            goose_core::eq_ascii_fold(name, "set-cookie"),
        11 => goose_core::eq_ascii_fold(name, "retry-after"),
        12 => goose_core::eq_ascii_fold(name, "max-forwards") ||
            goose_core::eq_ascii_fold(name, "content-type"),
        13 => goose_core::eq_ascii_fold(name, "authorization") ||
            goose_core::eq_ascii_fold(name, "cache-control") ||
            goose_core::eq_ascii_fold(name, "content-range") ||
            goose_core::eq_ascii_fold(name, "if-none-match"),
        14 => goose_core::eq_ascii_fold(name, "content-length"),
        16 => goose_core::eq_ascii_fold(name, "proxy-connection") ||
            goose_core::eq_ascii_fold(name, "www-authenticate") ||
            goose_core::eq_ascii_fold(name, "content-encoding"),
        17 => goose_core::eq_ascii_fold(name, "transfer-encoding") ||
            goose_core::eq_ascii_fold(name, "if-modified-since"),
        18 => goose_core::eq_ascii_fold(name, "proxy-authenticate"),
        19 => goose_core::eq_ascii_fold(name, "proxy-authorization") ||
            goose_core::eq_ascii_fold(name, "if-unmodified-since"),
        _ => false,
    };
}

// RFC 9110 Section 5.6.2 & RFC 9113 Section 8.2.1: validates header name bytes.
abortfree inline fn is_valid_quill_name(name: const u8[:], is_h2: bool) -> bool {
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
abortfree inline fn is_valid_quill_val(val: const u8[:], is_h2: bool) -> bool {
    let n = val.len;
    if is_h2 && n > 0 && (goose_core::is_lws(val[0]) || goose_core::is_lws(val[n - 1])) {
        return false;
    }
    var i: i64 = 0;
    while i <= n - 8 {
        let w = goose_core::read_le_u64(val, i);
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
abortfree inline fn is_valid_authority(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_AUTH) != 0 else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: `:method` uses the HTTP token syntax.
abortfree fn is_valid_h2_method(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_TCHAR) != 0 else { return false; }
    }
    return true;
}

// RFC 3986 Section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
abortfree fn is_valid_h2_scheme(val: const u8[:]) -> bool {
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
abortfree fn is_valid_h2_path(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    if val.len == 1 && val[0] == '*' { return true; }
    guard val[0] == '/' else { return false; }
    for b in val {
        guard (QUILL_BYTE_CLS[b] & QCLS_TARGET) != 0 && b != '#' else { return false; }
    }
    return true;
}

fn classify_conn_flags_slow(val: const u8[:]) -> u16 {
    var flags: u16 = 0;
    var tok = goose_core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = goose_core::token_next(tok);
        guard ok else { break; }
        let t = goose_core::trim_lws(part);
        if t.len == 0 || goose_core::eq_ascii_fold(t, "keep-alive") { continue; }
        if goose_core::eq_ascii_fold(t, "close") {
            flags |= QUILL_MSG_CONN_CLOSE;
        } else {
            flags |= QUILL_MSG_CONN_CUSTOM;
        }
    }
    return flags;
}

inline fn classify_conn_flags(val: const u8[:]) -> u16 {
    if val.len == 10 && q_eq_u64(val, 0, 0x696C612D7065656B, 0xDFDFDFFFDFDFDFDF) &&
       q_eq_u64(val, 2, 0x6576696C612D7065, 0xDFDFDFDFDFFFDFDF) {
        return 0;
    }
    if val.len == 5 && q_eq_u32(val, 0, 0x736F6C63, 0xDFDFDFDF, 0) &&
       ((val[4] ^ 'e') & 0xDF) == 0 {
        return QUILL_MSG_CONN_CLOSE;
    }
    return classify_conn_flags_slow(val);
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
    let code, ok = goose_core::parse_u64_dec(val);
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
            if slot == QUILL_SLOT_CONN {
                mflags |= classify_conn_flags(val);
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
            guard goose_core::eq_ascii_fold(goose_core::trim_lws(val), "chunked") else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            mflags |= QUILL_MSG_TE_CHUNKED;
        },
        QUILL_SLOT_CL => {
            // RFC 9110 Section 8.6 & RFC 9112 Section 6.3: Message Body Length.
            guard (mflags & QUILL_MSG_TE_CHUNKED) == 0 else {
                return cl, flags, mflags, ProtoError.SmuggleClTe;
            }
            let parsed, ok = goose_core::parse_u64_dec(val);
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
        let auth_e = q.entries[auth_idx];
        let qv = quill_view(q, buf, buf);
        let auth_val = quill_val(qv, auth_e);
        guard goose_core::eq_ascii_fold(auth_val, val) else { return ProtoError.ProtocolError; }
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
    if (entry.flags & QUILL_FLAG_HOP_BY_HOP) != 0 {
        let ei = idx16 as i64;
        if ei >= 0 && ei < 64 {
            q.hop_mask_lo |= (1 as u64) << (ei as u64);
        } else if ei >= 64 && ei < 128 {
            q.hop_mask_hi |= (1 as u64) << ((ei - 64) as u64);
        }
    }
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

// Validates and hashes an unknown HTTP/1.x header name in a single pass.
abortfree inline fn quill_validate_and_bloom_tchar(name: const u8[:]) -> u64, bool {
    var h = FNV_OFFSET_BASIS;
    for b in name {
        guard (QUILL_BYTE_CLS[b] & QCLS_TCHAR) != 0 else { return 0, false; }
        let lc: u8 = if b >= 'A' && b <= 'Z' { b | 0x20 } else { b };
        h = (h ^ lc) * FNV_PRIME;
    }
    return ((1 as u64) << (h & 63)) | ((1 as u64) << ((h >> 6) & 63)), true;
}

// Register-hoisted header accumulators synced back to Quill once per H1 message.
struct QuillH1Acc {
    known_mask:  u64 = 0,
    bloom:       u64 = 0,
    hop_mask_lo: u64 = 0,
    hop_mask_hi: u64 = 0,
    cl_val:      i64 = -1,
    msg_flags:   u16 = 0,
}

// Cold non-inline validator for infrequent H1 framing/hop/trailer headers (CL, TE, trailers,
// Keep-Alive, Upgrade, Proxy-Connection, TE-hdr, and custom multi-token Connection values).
// Takes scalars by value so the hot parse loop keeps accumulators in registers (never address-taken).
fn validate_h1_cold_header(
    known_mask: u64,
    cl_val:     i64,
    msg_flags:  u16,
    slot:       u8,
    name:       const u8[:],
    val:        const u8[:],
) -> i64, u8, u16, ProtoError {
    var cl = cl_val;
    var flags: u8 = 0;
    var mflags = msg_flags;
    if (mflags & QUILL_MSG_IS_TRAILER) != 0 && is_disallowed_trailer(name) {
        return cl, flags, mflags, ProtoError.InvalidHeader;
    }
    match slot {
        QUILL_SLOT_CONN, QUILL_SLOT_KEEP_ALIVE, QUILL_SLOT_UPGRADE, QUILL_SLOT_PROXY_CONN => {
            flags |= QUILL_FLAG_HOP_BY_HOP;
            if slot == QUILL_SLOT_CONN { mflags |= classify_conn_flags(val); }
        },
        QUILL_SLOT_TE_HDR => {
            flags |= QUILL_FLAG_HOP_BY_HOP;
        },
        QUILL_SLOT_TE => {
            flags |= QUILL_FLAG_HOP_BY_HOP;
            guard cl < 0 else { return cl, flags, mflags, ProtoError.SmuggleClTe; }
            guard (mflags & QUILL_MSG_TE_CHUNKED) == 0 else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            guard goose_core::eq_ascii_fold(goose_core::trim_lws(val), "chunked") else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            mflags |= QUILL_MSG_TE_CHUNKED;
        },
        QUILL_SLOT_CL => {
            guard (mflags & QUILL_MSG_TE_CHUNKED) == 0 else {
                return cl, flags, mflags, ProtoError.SmuggleClTe;
            }
            let parsed, ok = goose_core::parse_u64_dec(val);
            guard ok && parsed <= MAX_CL_I64 else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
            let cl_new = parsed as! i64;
            guard cl < 0 || cl == cl_new else { return cl, flags, mflags, ProtoError.InvalidHeader; }
            cl = cl_new;
        },
        QUILL_SLOT_HOST => {
            let host_bit = (1 as u64) << QUILL_SLOT_HOST;
            guard (known_mask & host_bit) == 0 else {
                return cl, flags, mflags, ProtoError.DuplicateHost;
            }
            guard is_valid_authority(val) else {
                return cl, flags, mflags, ProtoError.InvalidHeader;
            }
        },
        _ => {},
    }
    return cl, flags, mflags, ProtoError.None;
}

// Fast-path H1 wire header push when the caller already proved `val` is RFC 9110 field-value
// valid and `name` contains no `:` or CTL bytes during the single-pass SWAR line scan.
// Inlines Host and Connection: keep-alive/close to avoid register spills in the header loop.
//
// Example:
//   e = QuillEntry { name_off: 45, name_len: 4, val_off: 51, val_len: 15, src_kind: QUILL_SRC_WIRE }
//   name = "Host", val = "api.example.com" -> ProtoError.None
inline fn quill_push_h1_wire(
    entries: QuillEntry[..128]&,
    acc:     QuillH1Acc&,
    e:       QuillEntry,
    name:    const u8[:],
    val:     const u8[:],
) -> ProtoError {
    let idx_i = entries.len;
    guard idx_i < MAX_QUILL_HEADERS else { return ProtoError.HeadersTooLarge; }
    let slot, auto_sidx = lookup_known_header(name, 0);
    var bloom_bits: u64 = 0;
    if slot < 38 {
        bloom_bits = QUILL_KNOWN_BLOOM_LUT[slot as i64];
    } else {
        let bb, ok_n = quill_validate_and_bloom_tchar(name);
        guard ok_n else { return ProtoError.InvalidHeader; }
        bloom_bits = bb;
    }
    var extra_flags: u8 = 0;
    acc.msg_flags |= QUILL_MSG_HAS_REGULAR;
    let is_trailer = (acc.msg_flags & QUILL_MSG_IS_TRAILER) != 0;
    if !is_trailer && slot == QUILL_SLOT_HOST {
        guard (acc.known_mask & ((1 as u64) << QUILL_SLOT_HOST)) == 0 else {
            return ProtoError.DuplicateHost;
        }
        guard is_valid_authority(val) else { return ProtoError.InvalidHeader; }
    } else if !is_trailer && slot == QUILL_SLOT_CONN {
        extra_flags = QUILL_FLAG_HOP_BY_HOP;
        acc.msg_flags |= classify_conn_flags(val);
    } else if is_trailer || slot <= QUILL_SLOT_TE_HDR {
        let scl, sfl, smf, serr = validate_h1_cold_header(
            acc.known_mask, acc.cl_val, acc.msg_flags, slot, name, val,
        );
        guard serr == ProtoError.None else { return serr; }
        acc.cl_val = scl;
        extra_flags = sfl;
        acc.msg_flags = smf;
    } else if slot >= QUILL_SLOT_AUTH && slot <= QUILL_SLOT_SET_COOKIE {
        extra_flags = QUILL_FLAG_NEVER_INDEX;
        acc.msg_flags |= QUILL_MSG_HAS_SENSITIVE;
    }
    var entry = e;
    entry.flags |= extra_flags;
    entry.name_id = slot;
    if entry.static_idx == 0 { entry.static_idx = auto_sidx; }
    entries.push(entry);
    if (extra_flags & QUILL_FLAG_HOP_BY_HOP) != 0 {
        if idx_i < 64 {
            acc.hop_mask_lo |= (1 as u64) << (idx_i as u64);
        } else if idx_i < 128 {
            acc.hop_mask_hi |= (1 as u64) << ((idx_i - 64) as u64);
        }
    }
    if slot < 38 { acc.known_mask |= (1 as u64) << slot; }
    acc.bloom |= bloom_bits;
    return ProtoError.None;
}

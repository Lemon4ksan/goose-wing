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

// Dispatches well-known HTTP headers via (len, lower(first_byte)) to (KnownId, static_idx).
//
// Example:
//   name = "Content-Length"
//   returns: KnownId.ContentLength, static_idx = 28
inline fn lookup_known_header(name: const u8[:]) -> KnownId, u8 {
    let n = name.len;
    guard n >= 2 && n <= 19 else { return KnownId.Unknown, 0; }
    let key = ((n as u16) << 8) | core::to_lower_ascii_byte(name[0]);
    match key {
        0x0274 => { if core::eq_ascii_fold(name, "te") { return KnownId.TE, 0; } },
        0x0376 => { if core::eq_ascii_fold(name, "via") { return KnownId.Via, 60; } },
        0x0468 => { if core::eq_ascii_fold(name, "host") { return KnownId.Host, 38; } },
        0x0464 => { if core::eq_ascii_fold(name, "date") { return KnownId.Date, 33; } },
        0x0465 => { if core::eq_ascii_fold(name, "etag") { return KnownId.ETag, 34; } },
        0x0476 => { if core::eq_ascii_fold(name, "vary") { return KnownId.Vary, 59; } },
        0x053A => { if core::eq_ascii_fold(name, ":path") { return KnownId.Path, 4; } },
        0x0572 => { if core::eq_ascii_fold(name, "range") { return KnownId.Range, 50; } },
        0x0661 => { if core::eq_ascii_fold(name, "accept") { return KnownId.Accept, 19; } },
        0x0663 => { if core::eq_ascii_fold(name, "cookie") { return KnownId.Cookie, 32; } },
        0x0665 => { if core::eq_ascii_fold(name, "expect") { return KnownId.Expect, 35; } },
        0x066F => { if core::eq_ascii_fold(name, "origin") { return KnownId.Origin, 0; } },
        0x0673 => { if core::eq_ascii_fold(name, "server") { return KnownId.Server, 54; } },
        0x073A => {
            if core::eq_ascii_fold(name, ":method") { return KnownId.Method, 2; }
            if core::eq_ascii_fold(name, ":scheme") { return KnownId.Scheme, 6; }
            if core::eq_ascii_fold(name, ":status") { return KnownId.Status, 8; }
        },
        0x0772 => { if core::eq_ascii_fold(name, "referer") { return KnownId.Referer, 51; } },
        0x0774 => { if core::eq_ascii_fold(name, "trailer") { return KnownId.Trailer, 0; } },
        0x0775 => { if core::eq_ascii_fold(name, "upgrade") { return KnownId.Upgrade, 0; } },
        0x086C => { if core::eq_ascii_fold(name, "location") { return KnownId.Location, 46; } },
        0x093A => { if core::eq_ascii_fold(name, ":protocol") { return KnownId.Protocol, 0; } },
        0x0A3A => { if core::eq_ascii_fold(name, ":authority") { return KnownId.Authority, 1; } },
        0x0A63 => {
            if core::eq_ascii_fold(name, "connection") { return KnownId.Connection, 0; }
        },
        0x0A6B => { if core::eq_ascii_fold(name, "keep-alive") { return KnownId.KeepAlive, 0; } },
        0x0A73 => { if core::eq_ascii_fold(name, "set-cookie") { return KnownId.SetCookie, 55; } },
        0x0A75 => { if core::eq_ascii_fold(name, "user-agent") { return KnownId.UserAgent, 58; } },
        0x0C63 => {
            if core::eq_ascii_fold(name, "content-type") { return KnownId.ContentType, 31; }
        },
        0x0D61 => {
            if core::eq_ascii_fold(name, "authorization") { return KnownId.Authorization, 23; }
        },
        0x0D63 => {
            if core::eq_ascii_fold(name, "cache-control") { return KnownId.CacheControl, 24; }
            if core::eq_ascii_fold(name, "content-range") { return KnownId.ContentRange, 30; }
        },
        0x0D69 => {
            if core::eq_ascii_fold(name, "if-none-match") { return KnownId.IfNoneMatch, 41; }
        },
        0x0D6C => {
            if core::eq_ascii_fold(name, "last-modified") { return KnownId.LastModified, 44; }
        },
        0x0E63 => {
            if core::eq_ascii_fold(name, "content-length") { return KnownId.ContentLength, 28; }
        },
        0x0F61 => {
            if core::eq_ascii_fold(name, "accept-encoding") { return KnownId.AcceptEncoding, 16; }
        },
        0x1063 => {
            if core::eq_ascii_fold(name, "content-encoding") { return KnownId.ContentEncoding, 26; }
        },
        0x1070 => {
            if core::eq_ascii_fold(name, "proxy-connection") { return KnownId.ProxyConnection, 0; }
        },
        0x1174 => {
            if core::eq_ascii_fold(name, "transfer-encoding") {
                return KnownId.TransferEncoding, 57;
            }
        },
        0x1370 => {
            if core::eq_ascii_fold(name, "proxy-authorization") {
                return KnownId.ProxyAuthorization, 49;
            }
        },
        _ => {},
    }
    return KnownId.Unknown, 0;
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
inline fn is_valid_quill_name(name: const u8[:], is_h2: bool) -> bool {
    guard name.len > 0 else { return false; }
    let start = if name[0] == ':' { 1 } else { 0 };
    guard start < name.len else { return false; }
    for b in name[start..] {
        guard core::is_tchar(b) else { return false; }
        if is_h2 && b >= 'A' && b <= 'Z' { return false; }
    }
    return true;
}

// RFC 9110 Section 5.5: Field Values - rejects NUL, CR, LF, CTLs (except HTAB), and DEL.
inline fn is_valid_quill_val(val: const u8[:], is_h2: bool) -> bool {
    if is_h2 && val.len > 0 && (core::is_lws(val[0]) || core::is_lws(val[val.len - 1])) {
        return false;
    }
    for b in val {
        guard (b >= 0x20 || b == '\t') && b != 0x7F else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: rejects CTL, SP, DEL, userinfo ('@'), and URI delimiters in authority.
checkfree inline fn is_forbidden_authority_byte(b: u8) -> bool {
    return b <= 0x20 || b >= 0x7F || b == '/' || b == '?' || b == '#' || b == '@' || b == ','
        || b == '\\' || b == '"' || b == '<' || b == '>' || b == '^' || b == '`'
        || b == '{' || b == '|' || b == '}';
}

checkfree inline fn is_valid_authority(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard !is_forbidden_authority_byte(b) else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: `:method` uses the HTTP token syntax.
fn is_valid_h2_method(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    for b in val {
        guard core::is_tchar(b) else { return false; }
    }
    return true;
}

// RFC 3986 Section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
fn is_valid_h2_scheme(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    let first = val[0];
    guard (first >= 'A' && first <= 'Z') || (first >= 'a' && first <= 'z') else { return false; }
    for b in val[1..] {
        let ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
            (b >= '0' && b <= '9') || b == '+' || b == '-' || b == '.';
        guard ok else { return false; }
    }
    return true;
}

// RFC 9113 Section 8.3.1: `:path` is origin-form (absolute path plus optional query) or `*`.
// Absolute-form targets are rejected so H2->H1 transcoding cannot emit a conflicting target.
fn is_valid_h2_path(val: const u8[:]) -> bool {
    guard val.len > 0 else { return false; }
    if val.len == 1 && val[0] == '*' { return true; }
    guard val[0] == '/' else { return false; }
    for b in val {
        guard b > 0x20 && b != 0x7F && b != '#' else { return false; }
    }
    return true;
}

inline fn has_conn_close_token(val: const u8[:]) -> bool {
    var tok = core::make_byte_tokenizer(val, ',');
    while true {
        let part, ok = core::token_next(tok);
        guard ok else { break; }
        if core::eq_ascii_fold(core::trim_lws(part), "close") { return true; }
    }
    return false;
}

inline fn validate_quill_pseudo_value(id: KnownId, val: const u8[:]) -> ProtoError {
    if id == KnownId.Method {
        return if is_valid_h2_method(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    if id == KnownId.Scheme {
        return if is_valid_h2_scheme(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    if id == KnownId.Authority {
        return if is_valid_authority(val) { ProtoError.None } else { ProtoError.ProtocolError };
    }
    return ProtoError.None;
}

inline fn validate_quill_pseudo(
    q:     const Quill&,
    slot:  u8,
    id:    KnownId,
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
    let verr = validate_quill_pseudo_value(id, val);
    guard verr == ProtoError.None else { return q.status_code, verr; }
    if id != KnownId.Status { return q.status_code, ProtoError.None; }
    guard val.len == 3 else { return q.status_code, ProtoError.InvalidHeader; }
    let code, ok = core::parse_u64_dec(val);
    guard ok && code >= 100 && code <= 999 else { return q.status_code, ProtoError.InvalidHeader; }
    return code as! i32, ProtoError.None;
}

inline fn validate_quill_regular(
    q:     const Quill&,
    id:    KnownId,
    name:  const u8[:],
    val:   const u8[:],
    is_h2: bool,
) -> i64, u8, u16, ProtoError {
    var cl = q.cl_val;
    var flags: u8 = 0;
    var mflags = q.msg_flags | QUILL_MSG_HAS_REGULAR;
    if (mflags & QUILL_MSG_IS_TRAILER) != 0 && is_disallowed_trailer(name) {
        return cl, flags, mflags, if is_h2 { ProtoError.ProtocolError } else {
            ProtoError.InvalidHeader
        };
    }
    // Defense(CL+TE Smuggling): reject conflicting Transfer-Encoding and Content-Length in H1,
    //   and reject RFC 9113 Section 8.2.2 connection-specific headers in H2.
    if id == KnownId.Connection || id == KnownId.KeepAlive ||
       id == KnownId.Upgrade || id == KnownId.ProxyConnection {
        guard !is_h2 else { return cl, flags, mflags, ProtoError.ProtocolError; }
        flags |= QUILL_FLAG_HOP_BY_HOP;
        if id == KnownId.Connection && has_conn_close_token(val) {
            mflags |= QUILL_MSG_CONN_CLOSE;
        }
    } else if id == KnownId.TE {
        flags |= QUILL_FLAG_HOP_BY_HOP;
        let status_bit = (1 as u64) << known_id_slot(KnownId.Status);
        if is_h2 && ((q.known_mask & status_bit) != 0 || val != "trailers") {
            return cl, flags, mflags, ProtoError.ProtocolError;
        }
    } else if id == KnownId.TransferEncoding {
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
    } else if id == KnownId.ContentLength {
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
    } else if id == KnownId.Host {
        let host_bit = (1 as u64) << known_id_slot(KnownId.Host);
        guard (q.known_mask & host_bit) == 0 else {
            return cl, flags, mflags, ProtoError.DuplicateHost;
        }
        guard is_valid_authority(val) else {
            return cl, flags, mflags, if is_h2 { ProtoError.ProtocolError } else {
                ProtoError.InvalidHeader
            };
        }
    } else if id == KnownId.Authorization || id == KnownId.ProxyAuthorization ||
              id == KnownId.Cookie || id == KnownId.SetCookie {
        flags |= QUILL_FLAG_NEVER_INDEX;
    }
    return cl, flags, mflags, ProtoError.None;
}

// Validates and appends one header entry transactionally into `q`.
// Leaves `q` unchanged whenever any validation or capacity check returns an error.
//
// Example:
//   e = QuillEntry { name_off: 0, name_len: 4, val_off: 6, val_len: 7, src_kind: QUILL_SRC_WIRE }
//   name = "Host", val = "a.local", is_h2 = false -> ProtoError.None
fn quill_push_validated(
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
    guard is_valid_quill_name(name, is_h2) && is_valid_quill_val(val, is_h2) else {
        return bad_err;
    }
    let id, auto_sidx = lookup_known_header(name);
    let slot = known_id_slot(id);
    var next_cl = q.cl_val;
    var next_status = q.status_code;
    var next_mflags = q.msg_flags;
    var entry = e;
    if name[0] == ':' {
        let st, err = validate_quill_pseudo(q, slot, id, val, is_h2);
        guard err == ProtoError.None else { return err; }
        next_status = st;
    } else {
        let cl, extra_flags, mf, err = validate_quill_regular(q, id, name, val, is_h2);
        guard err == ProtoError.None else { return err; }
        next_cl = cl;
        next_mflags = mf;
        entry.flags |= extra_flags;
    }
    if is_h2 && id == KnownId.Host && q.auth_idx >= 0 {
        let auth_idx = q.auth_idx as i64;
        guard auth_idx >= 0 && auth_idx < q.entries.len else { return ProtoError.ProtocolError; }
        let qv = quill_view(q, buf, buf);
        let auth_val = quill_val(qv, q.entries[auth_idx]);
        guard core::eq_ascii_fold(auth_val, val) else { return ProtoError.ProtocolError; }
    }
    if (entry.flags & QUILL_FLAG_NEVER_INDEX) != 0 { next_mflags |= QUILL_MSG_HAS_SENSITIVE; }
    let saved_len = q.entries.len;
    let saved_mask = q.known_mask;
    let saved_bloom = q.bloom;
    let saved_cl = q.cl_val;
    let saved_status = q.status_code;
    let saved_mflags = q.msg_flags;
    let saved_method = q.method_idx;
    let saved_path = q.path_idx;
    let saved_auth = q.auth_idx;
    let saved_scheme = q.scheme_idx;
    var committed = false;
    defer if !committed {
        q.entries.resize(saved_len);
        q.known_mask = saved_mask;
        q.bloom = saved_bloom;
        q.cl_val = saved_cl;
        q.status_code = saved_status;
        q.msg_flags = saved_mflags;
        q.method_idx = saved_method;
        q.path_idx = saved_path;
        q.auth_idx = saved_auth;
        q.scheme_idx = saved_scheme;
    };
    entry.name_id = slot;
    if entry.static_idx == 0 { entry.static_idx = auto_sidx; }
    let idx16 = q.entries.len as! i16;
    if id == KnownId.Method {
        q.method_idx = idx16;
    } else if id == KnownId.Path {
        q.path_idx = idx16;
    } else if id == KnownId.Authority {
        q.auth_idx = idx16;
    } else if id == KnownId.Scheme {
        q.scheme_idx = idx16;
    }
    q.entries.push(entry);
    if slot < 38 { q.known_mask |= (1 as u64) << slot; }
    q.bloom |= quill_bloom_bits(name);
    q.cl_val = next_cl;
    q.status_code = next_status;
    q.msg_flags = next_mflags;
    committed = true;
    return ProtoError.None;
}

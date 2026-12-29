// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP header lexical validation, SWAR scanning, and framing checks (RFC 9110, RFC 9112, RFC 9113).
// === Header Lexical Validation (http/headers/lexical.goose, RFC 9110/9112/9113) ===
//
//   SWAR scans -> swar_to_lower_64 / is_valid_token_swar / scan_header_field_*
//   validators -> is_valid_header_{name,name_h2,value}
//     / validate_{content_length,transfer_encoding}_value
//
// Usage:
//   let ok = http::is_valid_header_name("Content-Type");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core.math;
import core.ufcs_base;
import rfc.http;
import http.headers.wire_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

let CRLF_BYTES: const u8[2] = ['\r', '\n'];
let CRLF_SET:   ByteSet     = byte_set(CRLF_BYTES[..]);

let COLON_BYTES: const u8[1] = [':'];
let COLON_SET:   ByteSet     = byte_set(COLON_BYTES[..]);

let NULL_BYTES: const u8[1] = [0];
let NULL_SET:   ByteSet     = byte_set(NULL_BYTES[..]);

// ---- lexical validation & fast word operations -----------------------------

// 64-bit SWAR parallel ASCII lowercase (Alex Hultman / uWebSockets HttpParser.h)
// Evaluates 8 ASCII bytes in parallel, translating 'A'..'Z' to 'a'..'z' in 4 CPU cycles without branches.
checkfree fn swar_to_lower_64(v: u64) -> u64 {
    let ascii = v & 0x7F7F7F7F7F7F7F7F;
    let not_high = ~v & 0x8080808080808080;
    let is_upper = (ascii + 0x3F3F3F3F3F3F3F3F) & ~(ascii + 0x2525252525252525) & not_high;
    return v | (is_upper >> 2);
}

// Fast-path header field byte lowercasing matching uWebSockets isFieldNameByteFastLowercased
checkfree inline fn is_field_name_byte_fast_lowercased(b: u8&) -> bool {
    if (b >= 'a' && b <= 'z') || b == '-' {
        return true;
    }
    if b >= 'A' && b <= 'Z' {
        b |= 32;
        return true;
    }
    return goose_core::is_tchar(b);
}

const HDR_PRESENCE_HOST:              u32 = 0x0002;
const HDR_PRESENCE_COOKIE:            u32 = 0x0010;
const HDR_PRESENCE_CONNECTION:        u32 = 0x0080;
const HDR_PRESENCE_CONTENT_TYPE:      u32 = 0x0200;
const HDR_PRESENCE_CONTENT_LENGTH:    u32 = 0x0400;
const HDR_PRESENCE_AUTHORIZATION:     u32 = 0x0800;
const HDR_PRESENCE_TRANSFER_ENCODING: u32 = 0x1000;
const HDR_PRESENCE_SEC_WEBSOCKET_KEY: u32 = 0x2000;
const HDR_PRESENCE_UPGRADE:           u32 = 0x4000;
const HDR_PRESENCE_EXPECT:            u32 = 0x8000;
const HDR_PRESENCE_SMUGGLING_MASK:    u32 = 0x0400 | 0x1000;

struct HeaderPresenceTracker {
    mask:                   u32  = 0,
    host_idx:               i16  = -1,
    cl_idx:                 i16  = -1,
    te_idx:                 i16  = -1,
    conn_idx:               i16  = -1,
    upgrade_idx:            i16  = -1,
    parsed_cl:              i64  = -1,
    has_duplicate_host:     bool = false,
    has_duplicate_cl:       bool = false,
    has_duplicate_te:       bool = false,
    has_smuggling_conflict: bool = false,
    has_capacity_overflow:  bool = false,
}

// Tracks header presence and detects duplicates/smuggling in O(1) via bitmask (uWebSockets pattern)
fn track_known_header_presence(
    tracker: HeaderPresenceTracker&,
    id:      KnownHeaderId,
    val:     const u8[:],
    hdr_idx: i16,
) -> bool {
    return match id {
        Host => {
            if (tracker.mask & HDR_PRESENCE_HOST) != 0 {
                tracker.has_duplicate_host = true;
                return false; // RFC 9112 Section 3.2: Duplicate Host MUST be rejected immediately!
            }
            tracker.mask |= HDR_PRESENCE_HOST;
            tracker.host_idx = hdr_idx;
            true
        },
        ContentLength => {
            let parsed_val, ok_cl = validate_content_length_value(val);
            guard ok_cl else { return false; }
            if (tracker.mask & HDR_PRESENCE_CONTENT_LENGTH) != 0 {
                tracker.has_duplicate_cl = true;
                guard tracker.parsed_cl < 0 || tracker.parsed_cl == parsed_val else { return false; }
            } else {
                tracker.mask |= HDR_PRESENCE_CONTENT_LENGTH;
                tracker.cl_idx = hdr_idx;
                tracker.parsed_cl = parsed_val;
            }
            if (tracker.mask & HDR_PRESENCE_SMUGGLING_MASK) == HDR_PRESENCE_SMUGGLING_MASK {
                tracker.has_smuggling_conflict = true;
                return false;
            }
            true
        },
        TransferEncoding => {
            if (tracker.mask & HDR_PRESENCE_TRANSFER_ENCODING) != 0 {
                tracker.has_duplicate_te = true;
                return false;
            }
            guard validate_transfer_encoding_value(val) else { return false; }
            tracker.mask |= HDR_PRESENCE_TRANSFER_ENCODING;
            tracker.te_idx = hdr_idx;
            if (tracker.mask & HDR_PRESENCE_SMUGGLING_MASK) == HDR_PRESENCE_SMUGGLING_MASK {
                tracker.has_smuggling_conflict = true;
                return false;
            }
            true
        },
        Connection => {
            tracker.mask |= HDR_PRESENCE_CONNECTION;
            tracker.conn_idx = hdr_idx;
            true
        },
        Upgrade => {
            tracker.mask |= HDR_PRESENCE_UPGRADE;
            tracker.upgrade_idx = hdr_idx;
            true
        },
        _ => {
            tracker.mask |= header_id_to_bit(id);
            true
        },
    };
}

inline fn track_header_presence(
    tracker: HeaderPresenceTracker&,
    name:    const u8[:],
    val:     const u8[:],
    hdr_idx: i16,
) -> bool {
    let id = identify_known_header(name);
    return track_known_header_presence(tracker, id, val, hdr_idx);
}

// Combined RFC 9110/9113 byte-class LUT (bit0: tchar, bit1: field-val, bit2: h2 lowercase tchar).
const HDR_LEX_CLS: const u8[256] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x02, 0x07, 0x02, 0x07, 0x07, 0x07, 0x07, 0x07, 0x02, 0x02, 0x07, 0x07, 0x02, 0x07, 0x07, 0x02,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03,
    0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x03, 0x02, 0x02, 0x02, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07,
    0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x02, 0x07, 0x02, 0x07, 0x00,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
    0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02,
];

checkfree inline fn is_valid_header_value_byte(b: u8) -> bool {
    return (HDR_LEX_CLS[b] & 0x02) != 0;
}

// RFC 9112 Section 3: Request Line - Matches common HTTP methods via 32-bit little-endian integer bitcasting.
// Returns (method_slice, consumed_len_including_space, ok).
//
// Example:
//   raw = "GET /index.html HTTP/1.1\r\n"
//   returns: "GET", 4, true
checkfree fn match_http_method_u32(raw: const u8[:]) -> const u8[:], i64, bool {
    guard raw.len >= 4 else { return "", 0, false; }
    let w = http_internal::h1_read_le_u32(raw);
    if w == rfc::METHOD_GET_U32 || w == rfc::METHOD_PUT_U32 {
        return raw[0..3], 4, true;
    }
    if w == rfc::METHOD_POST_U32 || w == rfc::METHOD_HEAD_U32 {
        guard raw.len >= 5 && raw[4] == ' ' else { return "", 0, false; }
        return raw[0..4], 5, true;
    }
    if w == rfc::METHOD_TRAC_U32 {
        guard raw.len >= 6 && raw[4] == 'E' && raw[5] == ' ' else { return "", 0, false; }
        return raw[0..5], 6, true;
    }
    if w == rfc::METHOD_PATC_U32 {
        guard raw.len >= 6 && raw[4] == 'H' && raw[5] == ' ' else { return "", 0, false; }
        return raw[0..5], 6, true;
    }
    if w == rfc::METHOD_DELE_U32 {
        guard raw.len >= 7 && raw[4] == 'T' && raw[5] == 'E' && raw[6] == ' ' else { return "", 0, false; }
        return raw[0..6], 7, true;
    }
    if w == rfc::METHOD_CONN_U32 {
        guard raw.len >= 8 && http_internal::h1_read_le_u32(raw[4..]) == rfc::METHOD_ECT_SP_U32 else {
            return "", 0, false;
        }
        return raw[0..7], 8, true;
    }
    if w == rfc::METHOD_OPTI_U32 {
        guard raw.len >= 8 && http_internal::h1_read_le_u32(raw[4..]) == rfc::METHOD_ONS_SP_U32 else {
            return "", 0, false;
        }
        return raw[0..7], 8, true;
    }
    return "", 0, false;
}

// RFC 9110 Section 5.6.2: Tokens - Branchless 8-byte tchar chunk check via HDR_LEX_CLS.
checkfree inline fn is_valid_token_word_swar(src: const u8[:], i: i64) -> bool {
    guard i >= 0 && i <= src.len - 8 else { return false; }
    let lo = HDR_LEX_CLS[src[i]] & HDR_LEX_CLS[src[i + 1]] &
        HDR_LEX_CLS[src[i + 2]] & HDR_LEX_CLS[src[i + 3]];
    let hi = HDR_LEX_CLS[src[i + 4]] & HDR_LEX_CLS[src[i + 5]] &
        HDR_LEX_CLS[src[i + 6]] & HDR_LEX_CLS[src[i + 7]];
    return ((lo & hi) & 0x01) != 0;
}

// RFC 9110 Section 5.6.2: Tokens - Validates an HTTP token using 4/1-byte branchless LUT steps.
checkfree fn is_valid_token_swar(src: const u8[:]) -> bool {
    let n = src.len;
    guard n > 0 else { return false; }
    var i: i64 = 0;
    while i >= 0 && i <= n - 4 {
        let m = HDR_LEX_CLS[src[i]] & HDR_LEX_CLS[src[i + 1]] &
            HDR_LEX_CLS[src[i + 2]] & HDR_LEX_CLS[src[i + 3]];
        guard (m & 0x01) != 0 else { return false; }
        i += 4;
    }
    while i >= 0 && i < n {
        guard (HDR_LEX_CLS[src[i]] & 0x01) != 0 else { return false; }
        i += 1;
    }
    return true;
}

// RFC 9110 Section 5.6.2: Tokens - Scans a valid tchar prefix and returns its byte length.
//
// Example:
//   src = "Content-Length: 42\r\n" -> returns 14
checkfree inline fn scan_tchar_prefix_len(src: const u8[:]) -> i64 {
    let n = src.len;
    var i: i64 = 0;
    while i >= 0 && i < n && (HDR_LEX_CLS[src[i]] & 0x01) != 0 { i += 1; }
    return i;
}

// RFC 9110 Section 5.6.2: Tokens - Scans a valid token prefix using LUT classification.
//
// Example:
//   src = "Content-Length: 42\r\n"
//   returns: 14, true
checkfree fn scan_token_swar(src: const u8[:]) -> i64, bool {
    let i = scan_tchar_prefix_len(src);
    guard i > 0 else { return 0, false; }
    return i, true;
}

checkfree fn is_valid_header_name(name: const u8[:]) -> bool {
    guard name.len > 0 && name.len <= 8192 else { return false; }
    return is_valid_token_swar(name);
}

// RFC 9113 Section 8.2.1: Wire lowercase ASCII validation for HTTP/2 & HTTP/3 headers.
checkfree fn is_valid_header_name_h2(name: const u8[:]) -> bool {
    guard name.len > 0 else { return false; }
    let body = if name[0] == ':' { name[1..] } else { name };
    let n = body.len;
    guard n > 0 else { return false; }
    var i: i64 = 0;
    while i >= 0 && i <= n - 4 {
        let m = HDR_LEX_CLS[body[i]] & HDR_LEX_CLS[body[i + 1]] &
            HDR_LEX_CLS[body[i + 2]] & HDR_LEX_CLS[body[i + 3]];
        guard (m & 0x04) != 0 else { return false; }
        i += 4;
    }
    while i >= 0 && i < n {
        guard (HDR_LEX_CLS[body[i]] & 0x04) != 0 else { return false; }
        i += 1;
    }
    return true;
}

// Branchless 32-byte SIMD field-value validator (RFC 9110 Section 5.5).
// Bit 7 of each lane is 1 iff the byte is CTL (other than HTAB) or DEL (0x7F).
checkfree simd fn hdr_val_valid_blocks_simd(val: const u8[:]) -> i64, bool {
    let n = val.len;
    var i:   i64    = 0;
    var acc: u8[32] = [0; 32];
    while i >= 0 && i <= n - 32 {
        let blk = val[i..i + 32];
        for j in 32 {
            let b = blk[j];
            let lt20 = (b - 0x20) & (~b);
            let eq09 = ~((b - 0x09) | (0x09 - b));
            let eq7f = ~((b - 0x7F) | (0x7F - b));
            acc[j] |= (lt20 & (~eq09)) | eq7f;
        }
        i += 32;
    }
    var bad: u8 = 0;
    for j in 32 { bad |= acc[j]; }
    return i, (bad & 0x80) == 0;
}

checkfree fn is_valid_header_value(val: const u8[:]) -> bool {
    let n = val.len;
    var i: i64 = 0;
    // Dispatch SIMD above 128 B so short headers stay on the 64-bit SWAR fast path.
    if n >= 128 {
        let next_i, ok_simd = hdr_val_valid_blocks_simd(val);
        guard ok_simd else { return false; }
        i = next_i;
    }
    while i >= 0 && i <= n - 8 {
        let w = goose_core::read_le_u64(val, i);
        if goose_core::swar_has_ctl_or_del(w) { break; }
        i += 8;
    }
    while i >= 0 && i < n {
        guard (HDR_LEX_CLS[val[i]] & 0x02) != 0 else { return false; }
        i += 1;
    }
    return true;
}

// Single-pass 64-bit SWAR header-value validator and comma detector (RFC 9110 Section 5.5).
//
// Example:
//   val = "gzip, br" -> returns true, has_comma = true
checkfree inline fn scan_hdr_val_and_comma(val: const u8[:], has_comma: bool&) -> bool {
    has_comma = false;
    let n = val.len;
    var i: i64 = 0;
    while i >= 0 && i <= n - 8 {
        let w = goose_core::read_le_u64(val, i);
        if goose_core::swar_has_ctl_or_del(w) { break; }
        let xc = w ^ 0x2C2C2C2C2C2C2C2C;
        if ((xc - 0x0101010101010101) & (~xc) & 0x8080808080808080) != 0 {
            has_comma = true;
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = val[i];
        guard (HDR_LEX_CLS[b] & 0x02) != 0 else { return false; }
        if b == ',' { has_comma = true; }
        i += 1;
    }
    return true;
}

fn validate_content_length_value(val: const u8[:]) -> i64, bool {
    let trimmed = val.trim_lws();
    guard trimmed.len > 0 else { return 0, false; }

    if !trimmed.contains_byte(',') {
        var single_val: i64 = 0;
        let ok = http_internal::parse_cl_digits(trimmed, single_val);
        return single_val, ok;
    }

    guard trimmed[0] != ',' && trimmed[trimmed.len - 1] != ',' else { return 0, false; }

    var first_parsed = false;
    var target_val: i64 = 0;
    var cursor:     i64 = 0;
    let limit = trimmed.len;

    while cursor < limit {
        var comma_idx = cursor;
        while comma_idx < limit && trimmed[comma_idx] != ',' {
            comma_idx++;
        }

        let piece = trimmed[cursor..comma_idx].trim_lws();
        guard piece.len > 0 else { return 0, false; }

        var piece_num: i64 = 0;
        guard http_internal::parse_cl_digits(piece, piece_num) else { return 0, false; }

        if !first_parsed {
            target_val = piece_num;
            first_parsed = true;
        } else {
            guard piece_num == target_val else { return 0, false; }
        }

        cursor = comma_idx + 1;
    }

    guard first_parsed else { return 0, false; }
    return target_val, true;
}

// RFC 9112 Section 7: Validates a transfer-coding element (e.g. "chunked", "gzip", "identity", "gzip;q=1.0").
// transfer-coding = token *( OWS ";" OWS transfer-parameter )
fn is_valid_transfer_coding(coding: const u8[:]) -> bool {
    let trimmed = coding.trim_lws();
    guard trimmed.len > 0 else { return false; }

    let semi_idx = trimmed.find_unquoted_byte(';');
    guard semi_idx >= 0 && semi_idx <= trimmed.len else { return false; }
    let name = trimmed[..semi_idx].trim_lws();
    guard name.len > 0 && is_valid_token_swar(name) else { return false; }

    // RFC 9112 Section 6.1: Reject unrecognized transfer codings (must be chunked, gzip, deflate, compress, br, zstd, or identity)
    let is_known = name.eq_ascii_fold("chunked") ||
                   name.eq_ascii_fold("gzip") ||
                   name.eq_ascii_fold("deflate") ||
                   name.eq_ascii_fold("compress") ||
                   name.eq_ascii_fold("br") ||
                   name.eq_ascii_fold("zstd") ||
                   name.eq_ascii_fold("identity");
    guard is_known else { return false; }

    // RFC 9112 Section 7.1: chunked transfer-coding has no parameters
    if name.eq_ascii_fold("chunked") {
        return semi_idx == trimmed.len;
    }

    // If parameters present, validate transfer-parameter = token BWS "=" BWS ( token / quoted-string )
    guard semi_idx < trimmed.len else { return true; }
    var rem = trimmed[semi_idx + 1..];
    while rem.len > 0 {
        let p_end = rem.find_unquoted_byte(';');
        guard p_end >= 0 && p_end <= rem.len else { return false; }
        let p_str = rem[..p_end].trim_lws();
        guard p_str.len > 0 else { return false; }
        let k_raw, v_raw, has_eq = p_str.split_once_byte('=');
        guard has_eq else { return false; }
        let k = k_raw.trim_lws();
        let v = v_raw.trim_lws();
        guard k.len > 0 && v.len > 0 && is_valid_token_swar(k) else { return false; }
        let ok_val = if v[0] == '"' {
            http_internal::is_valid_rfc9110_quoted_string(v)
        } else {
            is_valid_token_swar(v)
        };
        guard ok_val else { return false; }
        if p_end >= rem.len { break; }
        rem = rem[p_end + 1..];
    }

    return true;
}

// Validates a Transfer-Encoding header value (RFC 9112 Section 6.1, Section 7.1 & uWebSockets #1941 / #1943).
// Allows comma-separated list of transfer codings (e.g. gzip, identity, br, deflate),
// but requires that 'chunked' (case-insensitive) be the final coding and appear exactly once.
// Defense(te-chunked-final): Requires chunked to appear exactly once and last in
// Transfer-Encoding to prevent desync (RFC 9112 Section 6.1).
fn validate_transfer_encoding_value(val: const u8[:]) -> bool {
    let trimmed = val.trim_lws();
    guard trimmed.len > 0 else { return false; }
    guard trimmed[0] != ',' && trimmed[trimmed.len - 1] != ',' else { return false; }

    var cursor:        i64 = 0;
    var count:         i32 = 0;
    var chunked_count: i32 = 0;
    var last_is_chunked = false;
    let limit = trimmed.len;

    while cursor >= 0 && cursor <= limit {
        let rel_comma = trimmed[cursor..].find_unquoted_byte(',');
        guard rel_comma >= 0 && rel_comma <= trimmed.len - cursor else { return false; }
        let comma_idx = cursor + rel_comma;
        guard cursor >= 0 && cursor <= comma_idx && comma_idx <= trimmed.len else { return false; }
        let piece = trimmed[cursor..comma_idx].trim_lws();
        guard piece.len > 0 && is_valid_transfer_coding(piece) else { return false; }

        let semi_idx = piece.find_unquoted_byte(';');
        guard semi_idx >= 0 && semi_idx <= piece.len else { return false; }
        let coding_name = piece[..semi_idx].trim_lws();

        let is_chunked = coding_name.eq_ascii_fold("chunked");
        if is_chunked {
            chunked_count++;
            last_is_chunked = true;
        } else {
            last_is_chunked = false;
        }
        count++;

        if comma_idx == limit {
            break;
        }
        cursor = comma_idx + 1;
    }

    guard count > 0 else { return false; }
    // RFC 9112 Section 7.1: Chunked must not be applied more than once
    guard chunked_count == 1 else { return false; }
    // RFC 9112 Section 6.1: If present in a request, chunked must be the final encoding
    guard last_is_chunked else { return false; }

    return true;
}

// Fast header name hash (FNV-1a 32-bit case-folded)
checkfree inline fn hash_header_name(name: const u8[:]) -> u32 {
    var h: u32 = core::FNV1A_32_OFFSET;
    for b in name {
        let folded = if b >= 'A' && b <= 'Z' { b | 0x20 } else { b };
        h = (h ^ folded) * core::FNV1A_32_PRIME;
    }
    return h;
}

// ---- wire parser lexical helpers -------------------------------------------

checkfree fn advance_crlf(
    buf:           const u8[:],
    cursor:        i64&,
    line_end:      i64,
    allow_bare_lf: bool = true,
) -> bool {
    cursor = line_end;
    guard line_end >= 0 && line_end <= buf.len else {
        return false;
    }
    let rem = buf[line_end..];
    if rem.len == 0 {
        return true;
    }
    if rem[0] == '\r' {
        guard rem.len >= 2 && rem[1] == '\n' else {
            return false;
        }
        cursor = line_end + 2;
        return true;
    }
    if rem[0] == '\n' {
        guard allow_bare_lf else { return false; }
        cursor = line_end + 1;
        return true;
    }
    return false;
}

// Scans header field name characters up to ':' or whitespace, validating RFC 9110 tchars.
// Returns consumed length up to delimiter, and ok = true if valid and stopped at ':'.
//
// Example:
//   src = "Host: example.com\r\n"
//   returns: 4, ok = true (points to ':')
// Defense(h1-swar-tchar): Validates every header-name byte against RFC 9110 Section 5.6.2
// tchar classes so non-tchar delimiters cannot bypass header parsing.
checkfree fn scan_header_field_name_swar(src: const u8[:]) -> i64, bool {
    let i = scan_tchar_prefix_len(src);
    guard i > 0 && i < src.len && src[i] == ':' else { return 0, false; }
    return i, true;
}

// Scans header field value characters up to CRLF or LF, validating RFC 9110 field values.
// Returns (consumed_val_len, crlf_len, ok).
//
// Example:
//   src = "example.com\r\nNext: val"
//   returns: 11, 2, ok = true
checkfree fn scan_header_field_value_swar(src: const u8[:]) -> i64, i64, bool {
    let n = src.len;
    var i: i64 = 0;
    while i >= 0 && i <= n && i + 8 <= n {
        let w = goose_core::read_le_u64(src, i);
        if goose_core::swar_has_ctl_or_del(w) {
            break;
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let b = src[i];
        if b == '\r' {
            let tail = src[i..];
            guard tail.len >= 2 && tail[1] == '\n' else { return 0, 0, false; }
            return i, 2, true;
        }
        if b == '\n' {
            return i, 1, true;
        }
        if b < 0x20 {
            guard b == 0x09 else { return 0, 0, false; }
        } else if b == 0x7F {
            return 0, 0, false;
        }
        i++;
    }
    return 0, 0, false;
}

// Checks whether a semicolon-separated quality parameter string (`;q=0`, `;q=0.000`) sets q=0 (RFC 9110 §12.4.2).
fn is_zero_qvalue(params: const u8[:]) -> bool {
    var rem = params;
    while rem.len > 0 {
        let head, _, tail = rem.partition_byte(';');
        rem = tail;
        let item = head.trim_lws();
        if item.starts_with_fold("q=") {
            guard item.len >= 2 else { continue; }
            let qv = item[2..].trim_lws();
            if qv == "0" || qv == "0." || qv == "0.0" || qv == "0.00" || qv == "0.000" {
                return true;
            }
        }
    }
    return false;
}

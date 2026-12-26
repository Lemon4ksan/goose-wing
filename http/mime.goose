// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Media types (RFC 9110 Section 8.3) and Content-Disposition (RFC 6266, RFC 7578).
// Provides media type and disposition parameter parsing, strict unquoting,
// and case-insensitive parameter lookup.
// === Media Types & Content-Disposition (http/mime.goose, RFC 9110/6266/7578) ===
//
//   header value -> parse_{media_type,content_disposition} -> MediaType
//     -> param / has_param / is_multipart / boundary / charset / filename
//   quoted-string -> strict_unquote / decode_rfc5987_ext_value
//
// Usage:
//   let mt, ok = http::parse_media_type("text/plain; charset=utf-8");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import http.message_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;

// ---- string unquoting ------------------------------------------------------

// Unquotes a double-quoted string (RFC 9110 Section 5.6.4).
// Rejects unclosed quotes, escaped trailing delimiters, and control characters.
// Defense(mime-param-strict): Rejects unescaped interior quotes, empty/whitespace unquoted
// values, and all duplicate parameter names to prevent Content-Disposition smuggling.
fn strict_unquote<B>(input: const u8[:], out: B&, max_out_len: i64 = 65536) -> bool {
    guard input.len >= 2 else { return false; }
    guard input[0] == '"' && input[input.len - 1] == '"' else { return false; }

    // Check terminal quote escaping: count trailing backslashes immediately before closing quote
    var slash_count: i64 = 0;
    var idx = input.len - 2;
    while idx >= 1 && input[idx] == '\\' {
        slash_count++;
        idx--;
    }
    // If odd number of slashes precedes terminal quote, the terminal quote is escaped!
    guard (slash_count & 1) == 0 else { return false; }

    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    var i: i64 = 1;
    let end_idx = input.len - 1;
    while i < end_idx {
        let b = input[i];
        if b == '\\' {
            guard i + 1 < end_idx else { return false; }
            let next_b = input[i + 1];
            // Quoted-pair allows visible ASCII and space
            guard (next_b >= 0x20 && next_b <= 0x7E) || next_b == '\t' else { return false; }
            guard out.len < max_out_len && out.try_push(next_b) else { return false; }
            i += 2;
        } else {
            // Rejects unescaped interior double-quote and CTLs except HTAB (RFC 9110 §5.6.4)
            if b == '"' || b == 0x7F {
                return false;
            }
            if b < 0x20 {
                guard b == '\t' else { return false; }
            }
            guard out.len < max_out_len && out.try_push(b) else { return false; }
            i++;
        }
    }
    committed = true;
    return true;
}

// ---- media type parsing ----------------------------------------------------

struct MediaTypeParam {
    name:  u8[..64]  = [],
    value: u8[..256] = [],
}

struct MediaType {
    mime_type: u8[..161]            = [],
    type_name: u8[..32]             = [],
    subtype:   u8[..128]            = [],
    params:    MediaTypeParam[..16] = [],
    valid:     bool                 = false,
}

// Parses a Content-Type or media type header value (RFC 9110 Section 8.3).
//
// Example:
//   raw = "text/html; charset=utf-8"
//   returns: MediaType { type_name: "text", subtype: "html", valid: true, .. }, true
// Defense(mime-quoted-escape): Handles escaped quotes and semicolons inside quoted MIME
// parameters without splitting early (RFC 9110 Section 5.6.4).
fn parse_media_type(raw: const u8[:]) -> MediaType, bool {
    var mt = MediaType { .. };
    defer if !mt.valid { mt = MediaType { .. }; };
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 else { return mt, false; }
    if http_internal::has_embedded_nulls(trimmed) { return mt, false; }

    let mime_part_raw, params_part, has_semi = trimmed.split_once_byte(';');
    let mime_part = mime_part_raw.trim_lws();

    let raw_type, raw_sub, has_slash = mime_part.split_once_byte('/');
    guard has_slash && raw_type.len > 0 && raw_sub.len > 0 else { return mt, false; }
    guard is_valid_header_name(raw_type) && is_valid_header_name(raw_sub) else { return mt, false; }
    guard mt.type_name.try_append(raw_type) && mt.subtype.try_append(raw_sub) else { return mt, false; }

    to_lower(mt.type_name[..]);
    to_lower(mt.subtype[..]);

    guard mt.mime_type.try_append(mt.type_name[..]) &&
          mt.mime_type.try_push('/' as u8) &&
          mt.mime_type.try_append(mt.subtype[..]) else {
        return mt, false;
    }

    // Parse parameters
    if has_semi {
        guard http_internal::parse_media_parameters(params_part, mt) else { return mt, false; }
    }

    mt.valid = true;
    return mt, true;
}

// RFC 6266 / RFC 7578: Content-Disposition parser
// disposition = disposition-type *( ";" disposition-parm )
//
// Example:
//   raw = "form-data; name=\"upload\"; filename=\"file.txt\""
//   returns: MediaType { type_name: "form-data", valid: true, .. }, true
fn parse_content_disposition(raw: const u8[:]) -> MediaType, bool {
    var mt = MediaType { .. };
    defer if !mt.valid { mt = MediaType { .. }; };
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 else { return mt, false; }
    if http_internal::has_embedded_nulls(trimmed) { return mt, false; }

    let disp_part_raw, params_part, has_semi = trimmed.split_once_byte(';');
    let disp_part = disp_part_raw.trim_lws();
    guard is_valid_header_name(disp_part) && mt.type_name.try_append(disp_part) else { return mt, false; }

    to_lower(mt.type_name[..]);
    guard mt.mime_type.try_append(mt.type_name[..]) else { return mt, false; }

    if has_semi {
        guard http_internal::parse_media_parameters(params_part, mt) else { return mt, false; }
    }

    mt.valid = true;
    return mt, true;
}

fn param(mt: const MediaType&, key: const u8[:]) -> const u8[:] {
    for &p in mt.params {
        if p.name[..].eq_ascii_fold(key) {
            return p.value[..];
        }
    }
    return "";
}

fn has_param(mt: const MediaType&, key: const u8[:]) -> bool {
    for &p in mt.params {
        if p.name[..].eq_ascii_fold(key) {
            return true;
        }
    }
    return false;
}

fn is_multipart(mt: const MediaType&) -> bool {
    return mt.type_name[..].eq_ascii_fold("multipart");
}

fn boundary(mt: const MediaType&) -> const u8[:] {
    return param(mt, "boundary");
}

fn charset(mt: const MediaType&) -> const u8[:] {
    return param(mt, "charset");
}

// Decodes an RFC 5987 ext-value (`charset'lang'percent-encoded-bytes`) into `out`.
// Supports `UTF-8` and `ISO-8859-1`; rejects invalid percent escapes or NUL/CR/LF bytes.
//
// Example:
//   raw = "UTF-8''na%C3%AFve%20file.txt", out = []
//   returns: true, out = "naïve file.txt"
fn decode_rfc5987_ext_value<B>(raw: const u8[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    let cs, rest1, ok1 = raw.split_once_byte('\'');
    guard ok1 && cs.len > 0 else { return false; }
    let _, encoded, ok2 = rest1.split_once_byte('\'');
    guard ok2 else { return false; }
    let is_utf8 = cs.eq_ascii_fold("utf-8");
    let is_latin1 = cs.eq_ascii_fold("iso-8859-1");
    guard is_utf8 || is_latin1 else { return false; }

    var decoded: u8[..256] = [];
    let enc_n = encoded.len;
    var i: i64 = 0;
    while i < enc_n {
        var b = encoded[i];
        if b == '%' {
            guard i + 2 < encoded.len else { return false; }
            let dec, ok_hex = encoded[i + 1..i + 3].parse_u8_hex();
            guard ok_hex else { return false; }
            b = dec;
            i += 3;
        } else {
            i += 1;
        }
        guard b >= 0x20 && b != 0x7F else { return false; }
        if is_latin1 && b >= 0x80 {
            guard decoded.try_push((0xC0 | (b >> 6)) as u8) &&
                  decoded.try_push((0x80 | (b & 0x3F)) as u8) else {
                return false;
            }
        } else {
            guard decoded.try_push(b) else { return false; }
        }
    }
    guard goose_core::validate_utf8(decoded[..]) && out.try_append(decoded[..]) else { return false; }
    committed = true;
    return true;
}

// Extracts the effective filename from a parsed Content-Disposition `MediaType` (RFC 6266 §4.3),
// preferring decoded `filename*` (RFC 5987) over `filename`.
fn filename<B>(mt: const MediaType&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if has_param(mt, "filename*") {
        let ext_val = param(mt, "filename*");
        guard decode_rfc5987_ext_value(ext_val, out) else { return false; }
        committed = true;
        return true;
    }
    if has_param(mt, "filename") {
        let plain_val = param(mt, "filename");
        guard out.try_append(plain_val) else { return false; }
        committed = true;
        return true;
    }
    return false;
}

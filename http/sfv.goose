// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 8941 & RFC 9651 Structured Field Values for HTTP.
// Provides zero-allocation parsing, inspection, and serialization of HTTP
// structured fields (sf-item, sf-list, sf-dictionary, sf-inner-list, sf-parameters).
// === Structured Field Values (http/sfv.goose, RFC 8941/9651) ===
//
//   decode -> parse_sf_{item,list,dict} / parse_sfv_{key,item,list,dict}
//   encode -> sf_serialize_{item,parameters,inner_list,dict_entry,list,dict}
//   inspect -> sf_dict_get_{int,bool,token,string} / sf_dict_has_key
//
// Usage:
//   let item, ok = http::parse_sf_item("?1;foo=bar");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs_base;
import core.crypto.base64;
import http.sfv_sig_internal;
import http.sfv_wire_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;

// ---- Data Types & Enums --------------------------------------------------

// Bare value type tag for the zero-copy borrowed SFV parser family (`parse_sf_item`,
// `parse_sf_list`, `parse_sf_dict`, `sf_serialize_*`, `sf_dict_get_*`) per RFC 8941/9651.
// Differs from `SfvType` in three ways: (1) byte sequences are named `Binary` and keep raw
// base64 text in `str_val`; (2) `String` and `DisplayString` keep raw wire-encoded slices in
// `str_val` rather than unescaped/percent-decoded bytes; (3) `Decimal` populates both `dec_val`
// (f64) and `int_val` (milliths). Differs from `SigSfType`, which tags container shapes.
// Default field initializers vary by struct (`SfBareValue`/`SfItem` default to `Token`,
// `SfItemParam` defaults to `Boolean`).
enum SfType {
    // RFC 8941 Section 3.3.1 signed integer in `int_val` (15 decimal digits max).
    Integer,
    // RFC 8941 Section 3.3.2 decimal; `dec_val` holds f64 and `int_val` holds value * 1000.
    Decimal,
    // RFC 8941 Section 3.3.3 quoted ASCII string; `str_val` keeps raw wire escapes (`\"`, `\\`).
    String,
    // RFC 8941 Section 3.3.4 unquoted token slice in `str_val`.
    Token,
    // RFC 8941 Section 3.3.5 byte sequence; `str_val` holds raw base64 between `:` delimiters.
    Binary,
    // RFC 8941 Section 3.3.6 boolean (`?0`/`?1`) in `bool_val`.
    Boolean,
    // RFC 9651 Section 3.3.7 Unix timestamp integer (`@<secs>`) in `int_val`.
    Date,
    // RFC 9651 Section 3.3.8 display string (`%"..."`); `str_val` keeps raw `%xx` escapes.
    DisplayString,
}

// Bare SFV value without nested parameters (RFC 8941 Section 3.1.2 forbids nested params).
struct SfBareValue {
    kind:        SfType      = SfType.Token,
    int_val:     i64         = 0,
    dec_val:     f64         = 0.0,
    str_val:     const u8[:] = "",
    bool_val:    bool        = false,
    raw_escaped: bool        = false,
}

struct SfItemParam {
    key:      u8[..32] = [],
    kind:     SfType   = SfType.Boolean,
    int_val:  i64      = 0,
    dec_val:  f64      = 0.0,
    str_val:  u8[..64] = [],
    bool_val: bool     = true,
}

struct SfItem {
    kind:        SfType           = SfType.Token,
    int_val:     i64              = 0,
    dec_val:     f64              = 0.0,
    str_val:     const u8[:]      = "",
    bool_val:    bool             = false,
    params:      SfItemParam[..4] = [],
    raw_escaped: bool             = false,
}

struct SfParameter {
    key:  const u8[:] = "",
    item: SfBareValue = SfBareValue { .. },
}

struct SfParameterizedItem {
    item:          SfItem           = SfItem { .. },
    params:        SfParameter[..8] = [],
    is_inner_list: bool             = false,
    inner_items:   SfItem[..16]     = [],
}

struct SfDictEntry {
    key:           const u8[:]      = "",
    is_inner_list: bool             = false,
    item:          SfItem           = SfItem { .. },
    params:        SfParameter[..8] = [],
    inner_items:   SfItem[..16]     = [],
}

// Bare value type tag for the owned, decoded SFV model (`parse_sfv_item`, `parse_sfv_list`,
// `parse_sfv_dict`, `sfv_serialize_*`) per RFC 8941/9651. Unlike the borrowed `SfType` view:
// `ByteSequence` stores base64-decoded bytes in `text` (capped at 1088 raw base64 chars on
// parse), `String` stores unescaped bytes in `text`, `DisplayString` stores percent-decoded
// UTF-8-validated bytes in `text`, and `Decimal` stores only milliths in `int_val`.
// Note: `sfv_serialize_bare` passes `DisplayString.text` directly to `validate_display_string`,
// so re-serializing decoded non-ASCII UTF-8 bytes fails unless already percent-encoded.
// `SfvBareItem.kind` defaults to `Boolean`.
enum SfvType {
    // Signed integer in `int_val` (15 decimal digits max).
    Integer,
    // Fixed-point decimal scaled by 1000 (milliths) in `int_val`.
    Decimal,
    // Unescaped ASCII string bytes in `text`.
    String,
    // Token bytes in `text`.
    Token,
    // Base64-decoded raw byte sequence in `text` (named `Binary` in `SfType`).
    ByteSequence,
    // Boolean (`?0`/`?1`) in `bool_val`.
    Boolean,
    // Unix timestamp integer (`@<secs>`) in `int_val`.
    Date,
    // Percent-decoded UTF-8 display string bytes in `text`.
    DisplayString,
}

struct SfvBareItem {
    kind:     SfvType    = SfvType.Boolean,
    int_val:  i64        = 0,       // For Integer, Date, and Decimal (scaled * 1000 in milliths)
    bool_val: bool       = false,   // For Boolean
    text:     u8[..1088] = [],      // For String, Token, ByteSequence, DisplayString (>= 1024 bytes per RFC 8941)
}

struct SfvParam {
    key:   u8[..64]    = [],
    value: SfvBareItem = SfvBareItem { .. },
}

struct SfvItem {
    bare:   SfvBareItem    = SfvBareItem { .. },
    params: SfvParam[..16] = [],
}

struct SfvMember {
    is_inner_list: bool           = false,
    item:          SfvItem        = SfvItem { .. },
    inner_list:    SfvItem[..32]  = [],
    inner_params:  SfvParam[..16] = [],
}

struct SfvList {
    members: SfvMember[..64] = [],
    valid:   bool            = true,
}

struct SfvDictEntry {
    key:    u8[..64]  = [],
    member: SfvMember = SfvMember { .. },
}

struct SfvDict {
    entries: SfvDictEntry[..64] = [],
    valid:   bool               = true,
}

// ---- Whitespace & Index Scanners -----------------------------------------

fn sf_skip_ws_and_commas(src: const u8[:], pos: i64) -> i64 {
    var p = pos;
    let total = src.len;
    while p < total {
        let ch = src[p];
        if goose_core::is_lws(ch) || ch == ',' {
            p = p + 1;
        } else {
            break;
        }
    }
    return p;
}

// ---- Primitive Parsers ---------------------------------------------------

const SF_LC_HEX_LUT: const u8[256] = [
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 10, 11, 12, 13, 14, 15, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
];

const UTF8_DFA_CLASS: const i64[256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    8, 8, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    10, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 4, 3, 3, 11, 6, 6, 6, 5, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
];

const UTF8_DFA_TRANS: const i64[108] = [
    0, 12, 24, 36, 60, 96, 84, 12, 12, 12, 48, 72, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
    12, 0, 12, 12, 12, 12, 12, 0, 12, 0, 12, 12, 12, 24, 12, 12, 12, 12, 12, 24, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12, 12, 24, 12, 12, 12, 12, 12, 12, 12, 24, 12, 12,
    12, 12, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12, 12, 36, 12, 12, 12, 12, 12, 36, 12, 36, 12, 12,
    12, 36, 12, 12, 12, 12, 12, 12, 12, 12, 12, 12,
];

// Unescapes an RFC 9651 Structured Field String body (handling `\"` and `\\`) into `out`.
//
// Example:
//   raw = "hello \\\"world\\\"", out = []
//   returns: true, out = "hello \"world\""
fn sf_unescape_string<B>(raw: const u8[:], out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    var i: i64 = 0;
    let total = raw.len;
    let esc_limit = total - 2;
    while i < total {
        let ch = raw[i];
        if ch == '\\' {
            guard i <= esc_limit else { return false; }
            let esc = raw[i + 1];
            guard (esc == '"' || esc == '\\') && out.try_push(esc) else { return false; }
            i += 2;
        } else if ch == '"' || !goose_core::is_ascii_printable(ch) {
            return false;
        } else {
            guard out.try_push(ch) else { return false; }
            i += 1;
        }
    }
    committed = true;
    return true;
}

// Decodes an RFC 9651 Display String body (percent-decoding `%xx` and validating UTF-8) into `out`.
//
// Example:
//   raw = "hello%20%c3%bc", out = []
//   returns: true, out = "hello \xc3\xbc"
fn sf_decode_display_string<B>(raw: const u8[:], out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    var state: i64 = 0;
    var i:     i64 = 0;
    let total = raw.len;
    let pct_limit = total - 3;
    while i < total {
        var dec_b = raw[i];
        var step: i64 = 1;
        if dec_b == '%' {
            guard i <= pct_limit else { return false; }
            let pct = http_internal::sf_decode_pct_hex(raw[i + 1], raw[i + 2]);
            guard pct >= 0 else { return false; }
            dec_b = pct as u8;
            step = 3;
        } else {
            guard dec_b >= 0x20 && dec_b <= 0x7E && dec_b != '"' else { return false; }
        }
        guard http_internal::sf_step_utf8_dfa(dec_b, state) && out.try_push(dec_b) else { return false; }
        i += step;
    }
    guard state == 0 else { return false; }
    committed = true;
    return true;
}

// ---- Item, List, & Dictionary High-Level Parsers -------------------------

// Parses a standalone parameterized item (RFC 8941 Section 3.3).
//
// Example:
//   input = "123; foo=bar"
//   returns: result with item kind Integer, value 123, ok = true
fn parse_sf_item(input: const u8[:]) -> SfParameterizedItem, bool {
    var result = SfParameterizedItem { .. };
    let trimmed = input.trim_lws();
    if trimmed.len == 0 {
        return result, false;
    }
    var n_pos: i64 = 0;
    if !http_internal::sf_parse_bare_item(trimmed, 0, result.item, n_pos) {
        return result, false;
    }

    var params_next: i64 = 0;
    if !http_internal::sf_parse_parameters(trimmed, n_pos, result.params, params_next) {
        return result, false;
    }
    let end_p = http_internal::sf_skip_ws(trimmed, params_next);
    if end_p != trimmed.len {
        return result, false;
    }
    return result, true;
}

// Returns true when `item.params` contains a boolean-true flag parameter named `key`.
fn sf_item_has_flag_param(item: const SfItem&, key: const u8[:]) -> bool {
    for &p in item.params {
        if p.key[..] == key && p.kind == SfType.Boolean && p.bool_val {
            return true;
        }
    }
    return false;
}

// Helper: parses inner list contents (item1 item2 ...) per RFC 8941 §4.2.1.2
fn sf_parse_inner_list(src: const u8[:], pos: i64, entry: SfDictEntry&, out_next: i64&) -> bool {
    entry.is_inner_list = true;
    return http_internal::sf_parse_inner_list_items(src, pos, entry.inner_items, out_next);
}

// Advances `pos` past OWS and an optional comma separator in an SF list/dictionary.
// Returns false on a non-comma byte or a trailing comma, leaving `pos` unchanged.
//
// Example:
//   src = ", b=2", pos = 0
//   returns: true, pos = 2
inline fn sf_advance_member_comma(src: const u8[:], pos: i64&) -> bool {
    let next_p = http_internal::sf_skip_ws(src, pos);
    if next_p >= src.len {
        pos = next_p;
        return true;
    }
    guard next_p >= 0 && src[next_p] == ',' else { return false; }
    let after_comma = http_internal::sf_skip_ws(src, goose_core::add_sat_i64(next_p, 1));
    guard after_comma < src.len else { return false; }
    pos = after_comma;
    return true;
}

// Parses an RFC 8941 Dictionary (Section 3.2): key=val, key2, key3=(a b);param
//
// Example:
//   input = "a=1, b=2"
//   returns: true, out_entries has 2 dictionary entries
fn parse_sf_dict(input: const u8[:], out_entries: SfDictEntry[..16]&) -> bool {
    let trimmed = input.trim_lws();
    let limit = trimmed.len;
    if limit == 0 {
        out_entries.clear();
        return true;
    }
    var committed = false;
    defer if !committed { out_entries.clear(); };
    var count: i64 = 0;
    var p:     i64 = 0;
    while p < limit {
        let key, k_next, ok_k = http_internal::sf_parse_key(trimmed, p);
        guard ok_k else { return false; }
        let slot_idx = http_internal::find_or_alloc_sf_dict_slot(out_entries, count, key);
        guard slot_idx >= 0 && slot_idx < out_entries.len else { return false; }
        let slot .= out_entries[slot_idx];
        slot.key = key;
        slot.is_inner_list = false;
        http_internal::sf_reset_item(slot.item);
        slot.params.clear();
        var entry_next: i64 = 0;
        guard http_internal::sf_parse_dict_entry_value(trimmed, k_next, slot, entry_next) else {
            return false;
        }
        p = entry_next;
        guard sf_advance_member_comma(trimmed, p) else { return false; }
    }
    out_entries.resize(count);
    committed = true;
    return true;
}

// Parses an RFC 8941 List (Section 3.1): item1, item2, "string", ?1
//
// Example:
//   input = "1, 2, \"three\""
//   returns: true, out_items has 3 elements
fn parse_sf_list(input: const u8[:], out_items: SfParameterizedItem[..16]&) -> bool {
    let trimmed = input.trim_lws();
    let limit = trimmed.len;
    if limit == 0 {
        out_items.clear();
        return true;
    }
    var committed = false;
    defer if !committed { out_items.clear(); };
    var count: i64 = 0;
    var p:     i64 = 0;
    while p < limit {
        let idx = http_internal::alloc_sf_list_slot(out_items, count);
        guard idx >= 0 && idx < out_items.len else { return false; }
        var item_next: i64 = 0;
        guard http_internal::sf_parse_single_list_entry(trimmed, p, out_items[idx], item_next) else {
            return false;
        }
        p = item_next;
        guard sf_advance_member_comma(trimmed, p) else { return false; }
    }
    out_items.resize(count);
    committed = true;
    return true;
}

// ---- Owned Decoded SFV Parsers (SfvItem, SfvList, SfvDict) ---------------

// RFC 8941 Section 3.1.2: Dictionary key parser
// key = ( lcalpha / "*" ) *( lcalpha / DIGIT / "_" / "-" / "." / "*" )
//
// Example:
//   raw = "key_name=123", cursor = 0, out_key = []
//   returns: true, cursor = 8, out_key = "key_name"
fn parse_sfv_key(raw: const u8[:], cursor: i64&, out_key: u8[..64]&) -> bool {
    let key_slice, next_pos, ok = http_internal::sf_parse_key(raw, cursor);
    guard ok && out_key.try_set(key_slice) else { return false; }
    cursor = next_pos;
    return true;
}

// RFC 8941 Section 3.3: Item parser
//
// Example:
//   raw = "123; q=1", out = SfvItem { .. }
//   returns: true, out.bare.int_val = 123
fn parse_sfv_item(raw: const u8[:], out: SfvItem&) -> bool {
    var cursor = http_internal::sf_skip_ws(raw, 0);
    guard cursor < raw.len else { return false; }

    var bare = SfvBareItem { .. };
    guard http_internal::parse_sfv_bare_item(raw, cursor, bare) else { return false; }

    var params: SfvParam[..16] = [];
    guard http_internal::parse_sfv_parameters(raw, cursor, params) else { return false; }

    cursor = http_internal::sf_skip_ws(raw, cursor);
    guard cursor == raw.len else { return false; } // Strict atomicity: no trailing junk!

    out.bare = bare;
    out.params.clear();
    for &p in params { out.params.push(p); }
    return true;
}

// RFC 8941 Section 3.1: List parser (supports items and inner lists)
//
// Example:
//   raw = "a, b, (c d)", out = SfvList { .. }
//   returns: true, out.members has parsed elements
fn parse_sfv_list(raw: const u8[:], out: SfvList&) -> bool {
    out.members.clear();
    out.valid = false;
    defer if !out.valid { out.members.clear(); };

    let limit = raw.len;
    var cursor = http_internal::sf_skip_ws(raw, 0);
    if cursor == limit {
        out.valid = true;
        return true; // Empty list is valid
    }

    while cursor < limit {
        guard cursor >= 0 && cursor < raw.len else { return false; }
        var member = SfvMember { .. };
        if raw[cursor] == '(' {
            guard http_internal::parse_sfv_inner_list(raw, cursor, member) else { return false; }
        } else {
            guard http_internal::parse_sfv_member_item(raw, cursor, member) else { return false; }
        }

        guard out.members.try_push(member) else { return false; }

        var has_more = false;
        guard http_internal::sfv_advance_comma(raw, cursor, has_more) else { return false; }
        if !has_more { break; }
    }

    out.valid = true;
    return true;
}

// RFC 8941 Section 3.2: Dictionary parser
//
// Example:
//   raw = "en=\"English\", de=\"German\"", out = SfvDict { .. }
//   returns: true, out.entries has dictionary entries
fn parse_sfv_dict(raw: const u8[:], out: SfvDict&) -> bool {
    out.entries.clear();
    out.valid = false;
    defer if !out.valid { out.entries.clear(); };

    let limit = raw.len;
    var cursor = http_internal::sf_skip_ws(raw, 0);
    if cursor == limit {
        out.valid = true;
        return true; // Empty dictionary is valid
    }

    while cursor < limit {
        var key: u8[..64] = [];
        guard parse_sfv_key(raw, cursor, key) else { return false; }

        var member = SfvMember { .. };
        guard http_internal::parse_sfv_dict_entry_member(raw, cursor, member) else { return false; }
        guard http_internal::upsert_sfv_dict_entry(out.entries, key, member) else { return false; }

        var has_more = false;
        guard http_internal::sfv_advance_comma(raw, cursor, has_more) else { return false; }
        if !has_more { break; }
    }

    out.valid = true;
    return true;
}

// ---- Zero-Alloc Fast Dictionary Accessors --------------------------------

// Extracts integer value for key from an RFC 8941 dictionary without heap allocations.
fn sf_dict_get_int(dict_str: const u8[:], key: const u8[:], default_val: i64 = 0) -> i64 {
    var entries: SfDictEntry[..16] = [];
    if !parse_sf_dict(dict_str, entries) {
        return default_val;
    }
    for &entry in entries {
        if entry.key == key && !entry.is_inner_list && entry.item.kind == SfType.Integer {
            return entry.item.int_val;
        }
    }
    return default_val;
}

// Extracts boolean value for key from an RFC 8941 dictionary.
// In RFC 8941, bare keys like `flag` in `flag, u=3` default to boolean true `?1`.
fn sf_dict_get_bool(dict_str: const u8[:], key: const u8[:], default_val: bool = false) -> bool {
    var entries: SfDictEntry[..16] = [];
    if !parse_sf_dict(dict_str, entries) {
        return default_val;
    }
    for &entry in entries {
        if entry.key == key {
            if !entry.is_inner_list && entry.item.kind == SfType.Boolean {
                return entry.item.bool_val;
            }
        }
    }
    return default_val;
}

// Extracts token or unescaped string value for key from an RFC 8941 dictionary.
// Rejects strings containing backslash escapes (use `sf_dict_get_string` to unescape).
// Returns a zero-copy slice into `dict_str`, or `""` when missing, wrong type, or escaped.
fn sf_dict_get_token(dict_str: const u8[:], key: const u8[:]) -> const u8[:] {
    var entries: SfDictEntry[..16] = [];
    if !parse_sf_dict(dict_str, entries) {
        return "";
    }
    for &entry in entries {
        guard entry.key == key && !entry.is_inner_list else { continue; }
        if entry.item.kind == SfType.Token {
            return entry.item.str_val;
        }
        if entry.item.kind == SfType.String && !entry.item.str_val.contains_byte('\\') {
            return entry.item.str_val;
        }
    }
    return "";
}

// Extracts and unescapes a token or string value for `key` from an RFC 8941 dictionary into `out`.
//
// Example:
//   dict_str = "k=\"a\\\"b\"", key = "k", out = []
//   returns: true, out = "a\"b"
fn sf_dict_get_string<B>(dict_str: const u8[:], key: const u8[:], out: B&) -> bool {
    out.clear();
    var entries: SfDictEntry[..16] = [];
    guard parse_sf_dict(dict_str, entries) else { return false; }
    for &entry in entries {
        guard entry.key == key && !entry.is_inner_list else { continue; }
        if entry.item.kind == SfType.Token {
            return out.try_set(entry.item.str_val);
        }
        if entry.item.kind == SfType.String {
            return sf_unescape_string(entry.item.str_val, out);
        }
    }
    return false;
}

// Checks if key exists in dictionary.
fn sf_dict_has_key(dict_str: const u8[:], key: const u8[:]) -> bool {
    var entries: SfDictEntry[..16] = [];
    if !parse_sf_dict(dict_str, entries) {
        return false;
    }
    for &entry in entries {
        if entry.key == key {
            return true;
        }
    }
    return false;
}

// ---- Serialization Helpers -----------------------------------------------

// RFC 8941 Section 3.3.1 & 3.3.2: 15-digit Integer / 12-int + 3-frac Decimal bounds.
const SF_MAX_INTEGER:   i64 = 999999999999999;
const SF_MIN_INTEGER:   i64 = -999999999999999;
const SF_MAX_DEC_FLOAT: f64 = 999999999999.9995;
const SF_MIN_DEC_FLOAT: f64 = -999999999999.9995;

// Decimal serialization per RFC 8941 Section 4.1.5
fn serialize_sfv_decimal<B>(scaled_milli: i64, out: B&) -> bool {
    guard scaled_milli >= SF_MIN_INTEGER && scaled_milli <= SF_MAX_INTEGER else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if scaled_milli < 0 {
        guard out.try_push('-' as u8) else { return false; }
    }
    let abs_milli = if scaled_milli < 0 {
        goose_core::sub_sat_i64(0, scaled_milli)
    } else {
        scaled_milli
    };
    var raw_digits: u8[..24] = [];
    abs_milli.format_i64_dec(raw_digits);

    var padded: u8[..28] = [];
    if raw_digits.len == 1 {
        padded.append("000");
    } else if raw_digits.len == 2 {
        padded.append("00");
    } else if raw_digits.len == 3 {
        padded.append("0");
    }
    padded.append(raw_digits[..]);

    guard padded.len >= 4 else { return false; }
    let split_idx = padded.len - 3;
    guard split_idx >= 0 && split_idx <= padded.len else { return false; }
    let int_part = padded[..split_idx];
    let frac_full = padded[split_idx..];
    let frac_t1, _ = frac_full.strip_suffix("0");
    let frac_t2, _ = frac_t1.strip_suffix("0");
    guard out.try_append(int_part) &&
          out.try_push('.' as u8) &&
          out.try_append(frac_t2) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Integer, item: const Item&, out: B&) -> bool {
    guard item.int_val >= SF_MIN_INTEGER && item.int_val <= SF_MAX_INTEGER else { return false; }
    var num_buf: u8[..32] = [];
    item.int_val.format_i64_dec(num_buf);
    return out.try_append(num_buf[..]);
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Decimal, item: const Item&, out: B&) -> bool {
    var milli = item.int_val;
    if item.dec_val != 0.0 || item.int_val == 0 {
        guard item.dec_val >= SF_MIN_DEC_FLOAT && item.dec_val <= SF_MAX_DEC_FLOAT else { return false; }
        let scaled = item.dec_val * 1000.0;
        let rounded = if scaled >= 0.0 { scaled + 0.5 } else { scaled - 0.5 };
        milli = rounded as! i64;
    }
    return serialize_sfv_decimal(milli, out);
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Boolean, item: const Item&, out: B&) -> bool {
    return out.try_append(if item.bool_val { "?1" } else { "?0" });
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Token, item: const Item&, out: B&) -> bool {
    guard http_internal::is_valid_sf_token(item.str_val) else { return false; }
    return out.try_append(item.str_val);
}

// Serializes one SFV String byte at `i` and advances `i`, always escaping quotes and backslashes.
//
// Example:
//   s = "a\"b", i = 1 -> appends "\\\"", advances i to 2, returns true
inline fn serialize_sf_string_step<B>(s: const u8[:], i: i64&, out: B&) -> bool {
    let cur = i;
    guard cur >= 0 && cur < s.len else { return false; }
    let ch = s[cur];
    guard goose_core::is_ascii_printable(ch) else { return false; }
    if ch == '\\' {
        guard out.try_append("\\\\") else { return false; }
        i = cur + 1;
        return true;
    }
    if ch == '"' {
        guard out.try_append("\\\"") else { return false; }
        i = cur + 1;
        return true;
    }
    guard out.try_push(ch) else { return false; }
    i = cur + 1;
    return true;
}

inline fn emit_raw_sf_string_step<B>(src: const u8[:], i: i64&, out: B&) -> bool {
    let cur = i;
    guard cur >= 0 && cur < src.len else { return false; }
    let ch = src[cur];
    if ch == '\\' {
        guard cur < src.len - 1 else { return false; }
        let esc = src[cur + 1];
        guard (esc == '\\' || esc == '"') && out.try_push('\\' as u8) && out.try_push(esc) else {
            return false;
        }
        i = cur + 2;
        return true;
    }
    guard ch != '"' && goose_core::is_ascii_printable(ch) && out.try_push(ch) else { return false; }
    i = cur + 1;
    return true;
}

inline fn sf_serialize_item<Item, B>(kind: SfType.String, item: const Item&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('"' as u8) else { return false; }
    var i: i64 = 0;
    let limit = item.str_val.len;
    while i < limit {
        let ok_step = if item.raw_escaped {
            emit_raw_sf_string_step(item.str_val, i, out)
        } else {
            serialize_sf_string_step(item.str_val, i, out)
        };
        guard ok_step else { return false; }
    }
    guard out.try_push('"' as u8) else { return false; }
    committed = true;
    return true;
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Binary, item: const Item&, out: B&) -> bool {
    guard http_internal::is_valid_sf_base64(item.str_val) else { return false; }
    let saved_len = out.len;
    guard out.try_push(':' as u8) && out.try_append(item.str_val) && out.try_push(':' as u8) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

inline fn sf_serialize_item<Item, B>(kind: SfType.Date, item: const Item&, out: B&) -> bool {
    var num_buf: u8[..32] = [];
    num_buf.push('@' as u8);
    item.int_val.format_i64_dec(num_buf);
    return out.try_append(num_buf[..]);
}

inline fn sf_serialize_item<Item, B>(kind: SfType.DisplayString, item: const Item&, out: B&) -> bool {
    guard http_internal::validate_display_string(item.str_val) else { return false; }
    let saved_len = out.len;
    guard out.try_append("%\"") && out.try_append(item.str_val) && out.try_push('"' as u8) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

fn sf_serialize_item<Item, B>(item: const Item&, out: B&) -> bool {
    return sf_serialize_item(item.kind, item, out);
}

fn sf_serialize_parameters<B>(params: const SfParameter[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &p in params {
        guard http_internal::is_valid_sf_key(p.key) &&
              out.try_push(';' as u8) &&
              out.try_append(p.key) else {
            return false;
        }
        if p.item.kind == SfType.Boolean && p.item.bool_val {
            // omit "= ?1" per RFC 8941 Section 4.1.1.2
            continue;
        }
        guard out.try_push('=' as u8) && sf_serialize_item(p.item, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

inline fn sf_serialize_inner_list_body<B>(items: const SfItem[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('(' as u8) else { return false; }
    for &it, idx in items {
        if idx > 0 {
            guard out.try_push(' ' as u8) else { return false; }
        }
        guard sf_serialize_item(it, out) &&
              http_internal::sf_serialize_item_params(it.params[..], out) else {
            return false;
        }
    }
    guard out.try_push(')' as u8) else { return false; }
    committed = true;
    return true;
}

inline fn sf_serialize_inner_list<B>(items: const SfItem[:], out: B&) -> bool {
    let saved_len = out.len;
    guard out.try_push('=' as u8) && sf_serialize_inner_list_body(items, out) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

fn sf_serialize_dict_entry<B>(entry: const SfDictEntry&, out: B&) -> bool {
    guard http_internal::is_valid_sf_key(entry.key) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append(entry.key) else { return false; }
    if entry.is_inner_list {
        guard sf_serialize_inner_list(entry.inner_items[..], out) else { return false; }
    } else if !(entry.item.kind == SfType.Boolean && entry.item.bool_val) {
        guard out.try_push('=' as u8) && sf_serialize_item(entry.item, out) else { return false; }
    }
    guard sf_serialize_parameters(entry.params[..], out) else { return false; }
    committed = true;
    return true;
}

// Serializes an SFV List of `SfParameterizedItem` members per RFC 8941 Section 4.1.1.
fn sf_serialize_list<B>(items: const SfParameterizedItem[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &m, idx in items {
        if idx > 0 {
            guard out.try_append(", ") else { return false; }
        }
        if m.is_inner_list {
            guard sf_serialize_inner_list_body(m.inner_items[..], out) else { return false; }
        } else {
            guard sf_serialize_item(m.item, out) else { return false; }
        }
        guard sf_serialize_parameters(m.params[..], out) else { return false; }
    }
    committed = true;
    return true;
}

// Serializes an SFV Dictionary of `SfDictEntry` members per RFC 8941 Section 4.1.2.
fn sf_serialize_dict<B>(entries: const SfDictEntry[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &entry, idx in entries {
        if idx > 0 {
            guard out.try_append(", ") else { return false; }
        }
        guard sf_serialize_dict_entry(entry, out) else { return false; }
    }
    committed = true;
    return true;
}

fn sfv_serialize_bare<B>(bare: const SfvBareItem&, out: B&) -> bool {
    if bare.kind == SfvType.Integer {
        let it = SfItem { kind: SfType.Integer, int_val: bare.int_val, .. };
        return sf_serialize_item(it, out);
    }
    if bare.kind == SfvType.Decimal {
        return serialize_sfv_decimal(bare.int_val, out);
    }
    if bare.kind == SfvType.Boolean {
        return out.try_append(if bare.bool_val { "?1" } else { "?0" });
    }
    if bare.kind == SfvType.Token {
        let it = SfItem { kind: SfType.Token, str_val: bare.text[..], .. };
        return sf_serialize_item(it, out);
    }
    if bare.kind == SfvType.String {
        let it = SfItem { kind: SfType.String, str_val: bare.text[..], .. };
        return sf_serialize_item(it, out);
    }
    if bare.kind == SfvType.Date {
        let it = SfItem { kind: SfType.Date, int_val: bare.int_val, .. };
        return sf_serialize_item(it, out);
    }
    if bare.kind == SfvType.DisplayString {
        let it = SfItem { kind: SfType.DisplayString, str_val: bare.text[..], .. };
        return sf_serialize_item(it, out);
    }
    var b64_buf: u8[..2048] = [];
    core::base64_encode(bare.text[..], b64_buf);
    let saved_len = out.len;
    guard out.try_push(':' as u8) && out.try_append(b64_buf[..]) && out.try_push(':' as u8) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

fn sfv_serialize_params<B>(params: const SfvParam[:], out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &p in params {
        guard http_internal::is_valid_sf_key(p.key[..]) &&
              out.try_push(';' as u8) &&
              out.try_append(p.key[..]) else {
            return false;
        }
        if p.value.kind == SfvType.Boolean && p.value.bool_val {
            continue;
        }
        guard out.try_push('=' as u8) && sfv_serialize_bare(p.value, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

// Serializes an owned `SfvItem` (bare item + parameters) per RFC 8941 Section 4.1.3.
fn sfv_serialize_item<B>(item: const SfvItem&, out: B&) -> bool {
    let saved_len = out.len;
    guard sfv_serialize_bare(item.bare, out) && sfv_serialize_params(item.params[..], out) else {
        out.resize(saved_len);
        return false;
    }
    return true;
}

fn sfv_serialize_member<B>(m: const SfvMember&, is_dict: bool, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    if m.is_inner_list {
        if is_dict && !out.try_push('=' as u8) { return false; }
        guard out.try_push('(' as u8) else { return false; }
        for &it, idx in m.inner_list {
            if idx > 0 && !out.try_push(' ' as u8) { return false; }
            guard sfv_serialize_item(it, out) else { return false; }
        }
        guard out.try_push(')' as u8) && sfv_serialize_params(m.inner_params[..], out) else {
            return false;
        }
    } else {
        let is_bare_true = m.item.bare.kind == SfvType.Boolean && m.item.bare.bool_val;
        if is_dict && !is_bare_true {
            guard out.try_push('=' as u8) && sfv_serialize_bare(m.item.bare, out) else { return false; }
        } else if !is_dict {
            guard sfv_serialize_bare(m.item.bare, out) else { return false; }
        }
        guard sfv_serialize_params(m.item.params[..], out) else { return false; }
    }
    committed = true;
    return true;
}

// Serializes an owned `SfvList` per RFC 8941 Section 4.1.1.
fn sfv_serialize_list<B>(list: const SfvList&, out: B&) -> bool {
    guard list.valid else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &m, idx in list.members {
        if idx > 0 && !out.try_append(", ") { return false; }
        guard sfv_serialize_member(m, false, out) else { return false; }
    }
    committed = true;
    return true;
}

// Serializes an owned `SfvDict` per RFC 8941 Section 4.1.2.
fn sfv_serialize_dict<B>(dict: const SfvDict&, out: B&) -> bool {
    guard dict.valid else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    for &e, idx in dict.entries {
        if idx > 0 && !out.try_append(", ") { return false; }
        guard http_internal::is_valid_sf_key(e.key[..]) &&
              out.try_append(e.key[..]) &&
              sfv_serialize_member(e.member, true, out) else {
            return false;
        }
    }
    committed = true;
    return true;
}

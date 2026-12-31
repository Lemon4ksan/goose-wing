// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/sfv_sig_internal.goose).
// === SFV Parser Internal Helpers (http/sfv_sig_internal.goose) ===
//
//   Low-level SFV lexical parsers for http/sfv.goose and signatures
//   (namespace wing_http_internal): bare items, keys, params, UTF-8 DFA
//
// Usage:
//   let pos = http_internal::sf_skip_ws(raw, 0);
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.ufcs_base;
import core.crypto.base64;
import http.sfv;

namespace core = wing_core;
namespace http = wing_http;

// ---- http/sfv.goose internal helpers ----

// Combined RFC 8941/9651 byte-class LUT (bit0: key, bit1: token, bit2: base64, bit3: plain string).
const SF_CHAR_CLS: const u8[256] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x08, 0x0A, 0x00, 0x0A, 0x0A, 0x0A, 0x0A, 0x0A, 0x08, 0x08, 0x0B, 0x0E, 0x08, 0x0B, 0x0B, 0x0E,
    0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0A, 0x08, 0x08, 0x08, 0x08, 0x08,
    0x08, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E,
    0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x0E, 0x08, 0x00, 0x08, 0x0A, 0x0B,
    0x0A, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F,
    0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x0F, 0x08, 0x0A, 0x08, 0x0A, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

inline fn sf_reset_bare<Item>(it: Item&) {
    it.kind = http::SfType.Boolean;
    it.int_val = 0;
    it.dec_val = 0.0;
    it.str_val = "";
    it.bool_val = true;
    it.raw_escaped = false;
}

inline fn sf_reset_item(it: http::SfItem&) {
    sf_reset_bare(it);
    it.params.clear();
}

inline fn sf_skip_ws(src: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 else { return pos; }
    var p = pos;
    let n = src.len;
    while p < n && goose_core::is_lws(src[p]) { p += 1; }
    return p;
}

inline fn sf_skip_sp(src: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 else { return pos; }
    var p = pos;
    let n = src.len;
    while p < n && src[p] == ' ' { p += 1; }
    return p;
}

// Parses an RFC 8941 Boolean: ?0 or ?1.
fn sf_parse_boolean<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    guard pos >= 0 && src.len >= 2 && pos <= src.len - 2 && src[pos] == '?' else { return false; }
    let b = src[pos + 1];
    guard b == '0' || b == '1' else { return false; }
    out_item.kind = http::SfType.Boolean;
    out_item.bool_val = b == '1';
    out_next = pos + 2;
    return true;
}

abortfree fn sf_check_escape(src: const u8[:], p: i64) -> bool {
    guard p >= 0 && src.len >= 2 && p <= src.len - 2 else { return false; }
    let ch = src[p + 1];
    return ch == '\\' || ch == '"';
}

inline fn sf_skip_plain_str(src: const u8[:], p: i64&, n: i64) {
    var i = p;
    while i >= 0 && i < n && (SF_CHAR_CLS[src[i]] & 0x08) != 0 { i += 1; }
    p = i;
}

// Parses an RFC 8941 String: "..." with escaping (\", \\).
fn sf_parse_string<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    let n = src.len;
    guard pos >= 0 && pos < n && src[pos] == '"' else { return false; }
    var p = pos + 1;
    while p < n {
        sf_skip_plain_str(src, p, n);
        guard p >= pos + 1 && p < n else { return false; }
        let ch = src[p];
        if ch == '"' {
            out_item.kind = http::SfType.String;
            out_item.str_val = src[pos + 1..p];
            out_item.raw_escaped = true;
            out_next = p + 1;
            return true;
        }
        guard ch == '\\' && sf_check_escape(src, p) else { return false; }
        p += 2;
    }
    return false;
}

inline fn is_valid_sf_key(key: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    let first = key[0];
    guard (first >= 'a' && first <= 'z') || first == '*' else { return false; }
    for b in key {
        guard (SF_CHAR_CLS[b] & 0x01) != 0 else { return false; }
    }
    return true;
}

inline fn is_valid_sf_token(tok: const u8[:]) -> bool {
    guard tok.len > 0 && (goose_core::is_ascii_alpha(tok[0]) || tok[0] == '*') else { return false; }
    for b in tok {
        guard (SF_CHAR_CLS[b] & 0x02) != 0 else { return false; }
    }
    return true;
}

inline fn is_valid_sf_base64(b64: const u8[:]) -> bool {
    guard (b64.len & 3) == 0 else { return false; }
    var eq_count:   i64 = 0;
    var data_count: i64 = 0;
    for ch in b64 {
        if ch == '=' {
            eq_count += 1;
        } else {
            guard eq_count == 0 && (SF_CHAR_CLS[ch] & 0x04) != 0 else { return false; }
            data_count += 1;
        }
    }
    return eq_count <= 2 && (eq_count == 0 || data_count > 0);
}

// Parses an RFC 8941 Byte Sequence: :base64:
fn sf_parse_binary<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    let n = src.len;
    guard pos >= 0 && pos < n && src[pos] == ':' else { return false; }
    var p = pos + 1;
    while p < n && (SF_CHAR_CLS[src[p]] & 0x04) != 0 { p += 1; }
    let data_count = p - (pos + 1);
    var eq_count: i64 = 0;
    while p < n && src[p] == '=' {
        eq_count += 1;
        p += 1;
    }
    guard p < n && src[p] == ':' else { return false; }
    guard ((p - (pos + 1)) & 3) == 0 && eq_count <= 2 && (eq_count == 0 || data_count > 0) else {
        return false;
    }
    out_item.kind = http::SfType.Binary;
    out_item.str_val = src[pos + 1..p];
    out_next = p + 1;
    return true;
}

// Decodes the Base64 payload of an RFC 8941/9651 Binary (`SfType.Binary`) item into `out`.
// RFC 8941 Section 4.2.7 permits non-zero padding bits in trailing `=` / `==` groups.
//
// Example:
//   item = SfItem { kind: SfType.Binary, str_val: "aGVsbG8=" }, out = []
//   returns: true, out = "hello"
fn sf_decode_byte_sequence<B>(item: const http::SfItem&, out: B&) -> bool {
    out.clear();
    let encoded = item.str_val;
    let total = encoded.len;
    guard item.kind == http::SfType.Binary && (total & 3) == 0 else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };

    var buf:  i64 = 0;
    var bits: i64 = 0;
    for idx in total {
        let ch = encoded[idx];
        if ch == '=' {
            guard bits == 4 || bits == 2 else { return false; }
            let expected_pad: i64 = if bits == 4 { 2 } else { 1 };
            guard total - idx == expected_pad else { return false; }
            for p in idx..total {
                guard encoded[p] == '=' else { return false; }
            }
            committed = true;
            return true;
        }
        let v = core::base64_val(ch);
        guard v >= 0 else { return false; }
        buf = ((buf & 0xFF) << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            guard out.try_push(((buf >> bits) & 0xFF) as u8) else { return false; }
        }
    }
    committed = true;
    return true;
}

// Parses an RFC 8941 Token: starts with alpha or *, followed by tchar, :, /
fn sf_parse_token<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    let n = src.len;
    guard pos >= 0 && pos < n && (goose_core::is_ascii_alpha(src[pos]) || src[pos] == '*') else { return false; }
    var p = pos + 1;
    while p < n && (SF_CHAR_CLS[src[p]] & 0x02) != 0 {
        p += 1;
    }
    out_item.kind = http::SfType.Token;
    out_item.str_val = src[pos..p];
    out_next = p;
    return true;
}

// Scans an integer digit sequence into an accumulator.
fn sf_scan_digits(
    src:        const u8[:],
    pos:        i64,
    max_digits: i32,
    out_accum:  i64&,
    out_count:  i32&,
    out_next:   i64&,
) -> bool {
    guard pos >= 0 else { return false; }
    var p = pos;
    let n = src.len;
    var accum: i64 = 0;
    var count: i32 = 0;
    while p < n && goose_core::is_ascii_digit(src[p]) {
        count += 1;
        guard count <= max_digits else { return false; }
        accum = accum * 10 + (src[p] - '0');
        p += 1;
    }
    out_accum = accum;
    out_count = count;
    out_next = p;
    return count > 0;
}

// Parses fractional component of decimal.
fn sf_parse_fraction<Item>(
    src:       const u8[:],
    dot_pos:   i64,
    int_accum: i64,
    is_neg:    bool,
    out_item:  Item&,
    out_next:  i64&,
) -> bool {
    guard dot_pos >= 0 else { return false; }
    var frac_accum: i64 = 0;
    var frac_count: i32 = 0;
    var frac_end:   i64 = 0;
    guard sf_scan_digits(src, goose_core::add_sat_i64(dot_pos, 1), 3, frac_accum, frac_count, frac_end) else {
        return false;
    }
    var factor: f64 = 1.0;
    var scaled_frac = frac_accum;
    if frac_count == 1 {
        factor = 0.1;
        scaled_frac = goose_core::mul_sat_i64(frac_accum, 100);
    } else if frac_count == 2 {
        factor = 0.01;
        scaled_frac = goose_core::mul_sat_i64(frac_accum, 10);
    } else if frac_count == 3 {
        factor = 0.001;
    }

    let frac_f = frac_accum * factor;
    var total_f = int_accum + frac_f;
    let abs_milli = goose_core::add_sat_i64(goose_core::mul_sat_i64(int_accum, 1000), scaled_frac);
    if is_neg {
        total_f = -total_f;
    }
    out_item.kind = http::SfType.Decimal;
    out_item.int_val = if is_neg { goose_core::sub_sat_i64(0, abs_milli) } else { abs_milli };
    out_item.dec_val = total_f;
    out_next = frac_end;
    return true;
}

// Parses an RFC 8941 Integer or Decimal.
fn sf_parse_number<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    guard pos >= 0 && pos < src.len else { return false; }
    var p = pos;
    var is_neg = false;
    if src[p] == '-' {
        is_neg = true;
        p += 1;
        guard p < src.len && goose_core::is_ascii_digit(src[p]) else { return false; }
    }

    var int_accum:  i64 = 0;
    var int_digits: i32 = 0;
    var int_end:    i64 = 0;
    guard sf_scan_digits(src, p, 15, int_accum, int_digits, int_end) else { return false; }
    p = int_end;

    if p >= 0 && p < src.len && src[p] == '.' {
        guard int_digits <= 12 else { return false; }
        return sf_parse_fraction(src, p, int_accum, is_neg, out_item, out_next);
    }

    out_item.kind = http::SfType.Integer;
    out_item.int_val = if is_neg { -int_accum } else { int_accum };
    out_next = p;
    return true;
}

// Parses an RFC 9651 Date: @<integer>
fn sf_parse_date<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    guard pos >= 0 && pos < src.len && src[pos] == '@' else { return false; }
    guard sf_parse_number(src, pos + 1, out_item, out_next) && out_item.kind == http::SfType.Integer else {
        return false;
    }
    out_item.kind = http::SfType.Date;
    return true;
}

abortfree fn sf_decode_pct_hex(hi: u8, lo: u8) -> i32 {
    let v1 = http::SF_LC_HEX_LUT[hi];
    let v2 = http::SF_LC_HEX_LUT[lo];
    if v1 == 255 || v2 == 255 { return -1; }
    return ((v1 << 4) | v2);
}

fn sf_step_utf8_dfa(b: u8, state: i64&) -> bool {
    let idx = state + http::UTF8_DFA_CLASS[b];
    guard idx >= 0 && idx < 108 else { return false; }
    state = http::UTF8_DFA_TRANS[idx];
    return state != 12;
}

fn validate_display_string(raw_str: const u8[:]) -> bool {
    let total = raw_str.len;
    guard total >= 0 && total <= 0x7FFFFFF0 else { return false; }
    let pct_limit = total - 3;
    var state: i64 = 0;
    var i:     i64 = 0;
    while i < total {
        let b = raw_str[i];
        if b == '%' {
            guard i <= pct_limit else { return false; }
            let dec = sf_decode_pct_hex(raw_str[i + 1], raw_str[i + 2]);
            guard dec >= 0 && sf_step_utf8_dfa(dec as u8, state) else { return false; }
            i += 3;
        } else {
            guard b >= 0x20 && b <= 0x7E && b != '"' && sf_step_utf8_dfa(b, state) else { return false; }
            i += 1;
        }
    }
    return state == 0;
}

// Parses an RFC 9651 Section 3.3.4 Display String: %"..."
fn sf_parse_display_string<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    let n = src.len;
    guard pos >= 0 && n >= 2 && pos <= n - 2 && src[pos] == '%' && src[pos + 1] == '"' else {
        return false;
    }
    let start_idx = pos + 2;
    for p in start_idx..n {
        if src[p] == '"' {
            let raw_str = src[start_idx..p];
            guard validate_display_string(raw_str) else { return false; }
            out_item.kind = http::SfType.DisplayString;
            out_item.str_val = raw_str;
            out_next = p + 1;
            return true;
        }
    }
    return false;
}

// Parses any bare RFC 8941 & RFC 9651 item.
fn sf_parse_bare_item<Item>(src: const u8[:], pos: i64, out_item: Item&, out_next: i64&) -> bool {
    guard pos >= 0 && pos < src.len else { return false; }
    let ch = src[pos];
    if ch == '"' { return sf_parse_string(src, pos, out_item, out_next); }
    if ch == '-' || goose_core::is_ascii_digit(ch) { return sf_parse_number(src, pos, out_item, out_next); }
    if goose_core::is_ascii_alpha(ch) || ch == '*' { return sf_parse_token(src, pos, out_item, out_next); }
    if ch == '?' { return sf_parse_boolean(src, pos, out_item, out_next); }
    if ch == ':' { return sf_parse_binary(src, pos, out_item, out_next); }
    if ch == '@' { return sf_parse_date(src, pos, out_item, out_next); }
    if ch == '%' { return sf_parse_display_string(src, pos, out_item, out_next); }
    return false;
}

// Parses an RFC 8941 Key: lcalpha, digit, _, -, ., *
//
// Example:
//   src = "foo_bar=1", pos = 0
//   returns: "foo_bar", next_pos = 7, ok = true
fn sf_parse_key(src: const u8[:], pos: i64) -> const u8[:], i64, bool {
    let n = src.len;
    guard pos >= 0 && pos < n else { return "", pos, false; }
    let first = src[pos];
    guard (first >= 'a' && first <= 'z') || first == '*' else { return "", pos, false; }
    var p = pos + 1;
    while p < n && (SF_CHAR_CLS[src[p]] & 0x01) != 0 { p += 1; }
    if p < n && src[p] >= 'A' && src[p] <= 'Z' { return "", pos, false; }
    return src[pos..p], p, true;
}

fn find_or_alloc_sf_param_slot(out_params: http::SfParameter[..8]&, key: const u8[:]) -> i64 {
    for i in out_params.len {
        guard i >= 0 && i < out_params.len else { break; }
        if out_params[i].key == key { return i; }
    }
    guard out_params.try_push(http::SfParameter { .. }) else { return -1; }
    return out_params.len - 1;
}

// Parses parameters: ;key=val;flag;key2=val2 (RFC 8941 Section 3.1.2: *( ";" *SP parameter )).
fn sf_parse_parameters(src: const u8[:], pos: i64, out_params: http::SfParameter[..8]&, out_next: i64&) -> bool {
    guard pos >= 0 else { return false; }
    var p = pos;
    let n = src.len;
    if p >= n || src[p] != ';' {
        out_next = p;
        return true;
    }
    while p >= 0 && p < n && src[p] == ';' {
        p = sf_skip_sp(src, p + 1); // skip ';' and *SP
        guard p >= 0 else { return false; }
        let key, k_next, ok_k = sf_parse_key(src, p);
        guard ok_k && k_next >= 0 else { return false; }
        p = k_next;

        let idx = find_or_alloc_sf_param_slot(out_params, key);
        guard idx >= 0 && idx < out_params.len else { return false; }
        let slot .= out_params[idx];
        slot.key = key;
        sf_reset_bare(slot.item);
        if p < n && src[p] == '=' {
            var v_next: i64 = 0;
            guard sf_parse_bare_item(src, p + 1, slot.item, v_next) && v_next >= 0 else { return false; }
            p = v_next;
        }
    }
    out_next = p;
    return true;
}

fn find_or_alloc_item_param_slot(dst: http::SfItemParam[..4]&, key: const u8[:]) -> i64 {
    var idx: i64 = 0;
    for &p in dst {
        if p.key[..] == key { return idx; }
        idx += 1;
    }
    guard dst.try_push(http::SfItemParam { .. }) else { return -1; }
    return dst.len - 1;
}

inline fn store_item_param_val(
    dst: http::SfItemParam[..4]&,
    key: const u8[:],
    val: const http::SfBareValue&,
) -> bool {
    let idx = find_or_alloc_item_param_slot(dst, key);
    guard idx >= 0 && idx < dst.len else { return false; }
    let slot .= dst[idx];
    guard slot.key.try_set(key) else { return false; }
    slot.kind = val.kind;
    slot.int_val = val.int_val;
    slot.dec_val = val.dec_val;
    slot.bool_val = val.bool_val;
    if val.kind == http::SfType.String {
        return http::sf_unescape_string(val.str_val, slot.str_val);
    }
    return slot.str_val.try_set(val.str_val);
}

// Parses inner-item parameters directly into `dst: SfItemParam[..4]` without temporary copies.
fn sf_parse_item_params_direct(
    src:      const u8[:],
    pos:      i64,
    dst:      http::SfItemParam[..4]&,
    out_next: i64&,
) -> bool {
    var p = pos;
    let n = src.len;
    if p < 0 || p >= n || src[p] != ';' {
        out_next = p;
        return true;
    }
    while p >= 0 && p < n && src[p] == ';' {
        p = sf_skip_sp(src, p + 1);
        guard p >= 0 else { return false; }
        let key, k_next, ok_k = sf_parse_key(src, p);
        guard ok_k && k_next >= 0 else { return false; }
        p = k_next;

        var val = http::SfBareValue { kind: http::SfType.Boolean, bool_val: true, .. };
        if p < n && src[p] == '=' {
            var v_next: i64 = 0;
            guard sf_parse_bare_item(src, p + 1, val, v_next) && v_next >= 0 else { return false; }
            p = v_next;
        }
        guard store_item_param_val(dst, key, val) else { return false; }
    }
    out_next = p;
    return true;
}

inline fn alloc_sf_inner_slot(inner_items: http::SfItem[..16]&, count: i64&) -> i64 {
    let idx = count;
    guard idx >= 0 && idx < inner_items.cap else { return -1; }
    if idx >= inner_items.len {
        guard inner_items.try_push(http::SfItem { .. }) else { return -1; }
    }
    guard idx < inner_items.len else { return -1; }
    sf_reset_item(inner_items[idx]);
    count = idx + 1;
    return idx;
}

inline fn alloc_sf_list_slot(out_items: http::SfParameterizedItem[..16]&, count: i64&) -> i64 {
    let idx = count;
    guard idx >= 0 && idx < out_items.cap else { return -1; }
    if idx >= out_items.len {
        guard out_items.try_push(http::SfParameterizedItem { .. }) else { return -1; }
    }
    guard idx < out_items.len else { return -1; }
    let slot .= out_items[idx];
    slot.is_inner_list = false;
    sf_reset_item(slot.item);
    slot.params.clear();
    count = idx + 1;
    return idx;
}

// Helper: parses inner list contents (item1 item2 ...) per RFC 8941 §4.2.1.2.
// Defense(sfv-inner-decimal-b64): Enforces SP delimiters and parses item params in inner lists,
// serializes Decimal items, and validates Base64 length and padding.
fn sf_parse_inner_list_items(
    src:         const u8[:],
    pos:         i64,
    inner_items: http::SfItem[..16]&,
    out_next:    i64&,
) -> bool {
    let n = src.len;
    guard pos >= 0 && pos < n && src[pos] == '(' else { return false; }
    var p = pos + 1; // skip '('
    var count: i64 = 0;
    while p < n {
        p = sf_skip_sp(src, p);
        guard p >= 0 else { return false; }
        if p < n && src[p] == ')' {
            inner_items.resize(count);
            out_next = p + 1;
            return true;
        }
        let idx = alloc_sf_inner_slot(inner_items, count);
        guard idx >= 0 && idx < inner_items.len else { return false; }
        let dst .= inner_items[idx];
        var in_next: i64 = 0;
        guard sf_parse_bare_item(src, p, dst, in_next) &&
              sf_parse_item_params_direct(src, in_next, dst.params, p) else {
            return false;
        }
        guard p >= 0 && p < n && (src[p] == ' ' || src[p] == ')') else { return false; }
    }
    return false;
}

// Parses a single dictionary entry value and its parameters.
fn sf_parse_dict_entry_value(src: const u8[:], pos: i64, entry: http::SfDictEntry&, out_next: i64&) -> bool {
    guard pos >= 0 else { return false; }
    var p = pos;
    if p < src.len && src[p] == '=' {
        p += 1; // skip '='
        if p < src.len && src[p] == '(' {
            guard http::sf_parse_inner_list(src, p, entry, p) else { return false; }
            return sf_parse_parameters(src, p, entry.params, out_next);
        }
        guard sf_parse_bare_item(src, p, entry.item, p) else { return false; }
    }
    entry.inner_items.clear();
    return sf_parse_parameters(src, p, entry.params, out_next);
}

// RFC 8941 Section 3.2.2: Locates an existing active dictionary slot or grows in-place.
fn find_or_alloc_sf_dict_slot(out_entries: http::SfDictEntry[..16]&, count: i64&, key: const u8[:]) -> i64 {
    let active = min<i64>(count, out_entries.len);
    for i in active {
        if out_entries[i].key == key {
            return i;
        }
    }
    let idx = count;
    if idx >= out_entries.len {
        guard out_entries.try_push(http::SfDictEntry { .. }) else { return -1; }
    }
    count = idx + 1;
    return idx;
}

// Helper: parses a single list entry (bare item or inner list).
fn sf_parse_single_list_entry(src: const u8[:], pos: i64, p_item: http::SfParameterizedItem&, out_next: i64&) -> bool {
    guard pos >= 0 else { return false; }
    var i_next: i64 = 0;
    if pos < src.len && src[pos] == '(' {
        p_item.is_inner_list = true;
        guard sf_parse_inner_list_items(src, pos, p_item.inner_items, i_next) else { return false; }
    } else {
        p_item.inner_items.clear();
        guard sf_parse_bare_item(src, pos, p_item.item, i_next) else { return false; }
    }
    return sf_parse_parameters(src, i_next, p_item.params, out_next);
}

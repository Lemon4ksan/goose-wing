// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compile-time reflective JSON and query codec via Goose `const for` and receiver-namespace UFCS.
// Supports scalars, `u8[..N]`, `u8[>..]`, `T[>..]`, `core::Opt<T>`, nested structs, and user enums.
// === Reflective JSON & Query Codec (http/json_codec.goose) ===
//
//   value -> to_json / encode_json_struct (const for + UFCS)
//   JSON -> prevalidate_json_document -> from_json / decode_json_struct
//   query -> query_parse / query_bind_field / query_format
//
// Usage:
//   var out: u8[>..] = [];
//   http::to_json(item, out);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import json;

namespace core = wing_core;
namespace http = wing_http;

// ---- JSON field omission and recursive encoder -----------------------------

fn is_omitted_json_field<T>(_v: const T&) -> bool {
    return false;
}

fn wing_core::is_omitted_json_field<T>(v: const core::Opt<T>&) -> bool {
    return !v.present;
}

fn json_encode(v: bool, out: u8[>..]&) { json::format_bool(out, v); }
fn json_encode(v: i8, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: u8, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: i16, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: u16, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: i32, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: u32, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: i64, out: u8[>..]&) { json::format_int(out, v); }
fn json_encode(v: u64, out: u8[>..]&) { v.format_u64_dec(out); }
fn json_encode(v: f64, out: u8[>..]&) { json::format_number(out, v); }
fn json_encode(v: const u8[:], out: u8[>..]&) { goose_core::format_json_string(out, v); }

fn encode_json_field_val<T>(v: const T&, out: u8[>..]&) {
    v.json_encode(out);
}

fn wing_core::json_encode<T>(v: const core::Opt<T>&, out: u8[>..]&) {
    if !v.present {
        out.append("null");
        return;
    }
    http::encode_json_field_val(v.value, out);
}

fn encode_arr_by_tag(xs: const u8[:], out: u8[>..]&) {
    goose_core::format_json_string(out, xs);
}

fn encode_arr_by_tag<E>(xs: const E[:], out: u8[>..]&) {
    out.push('[');
    for &x, i in xs {
        if i > 0 { out.push(','); }
        x.json_encode(out);
    }
    out.push(']');
}

fn json_encode<B>(arr: const B&, out: u8[>..]&) {
    encode_arr_by_tag(arr[..], out);
}

// Serializes struct `obj` as a JSON object into `out`, omitting absent `core::Opt<T>` fields.
fn encode_json_struct<T>(obj: const T&, out: u8[>..]&) {
    out.push('{');
    var first = true;
    const for <Name, Acc> in fields<T> {
        if !obj.Acc.is_omitted_json_field() {
            if !first { out.push(','); }
            first = false;
            goose_core::format_json_key(out, Name);
            obj.Acc.json_encode(out);
        }
    }
    out.push('}');
}

const MAX_JSON_NESTING_DEPTH:    i64 = 64;
const MAX_JSON_NUMBER_TOKEN_LEN: i64 = 128;

inline fn is_json_num_byte(b: u8) -> bool {
    return goose_core::is_ascii_digit(b) || b == '-' || b == '+' || b == '.' || b == 'e' || b == 'E';
}

fn skip_json_ws(text: const u8[:], pos: i64) -> i64 {
    guard pos >= 0 else { return pos; }
    var p = pos;
    let n = text.len;
    while p < n {
        guard p >= 0 && p < text.len else { break; }
        let c = text[p];
        if c != ' ' && c != '\n' && c != '\r' && c != '\t' { break; }
        p += 1;
    }
    return p;
}

fn peek_json_byte(r: json::Reader&) -> u8 {
    let p = skip_json_ws(r.text, r.pos);
    r.pos = p;
    guard p >= 0 && p < r.text.len else { return 0; }
    return r.text[p];
}

inline fn match_json_word(r: json::Reader&, word: const u8[:]) -> bool {
    let pos = r.pos;
    guard pos >= 0 && word.len >= 0 && pos <= r.text.len && r.text.len - pos >= word.len else {
        json::fail(r, "expected a value");
        return false;
    }
    let end = pos + word.len;
    guard end >= pos && end <= r.text.len && r.text[pos..end] == word else {
        json::fail(r, "expected a value");
        return false;
    }
    r.pos = end;
    return true;
}

fn read_json_bool(r: json::Reader&) -> bool {
    let c = peek_json_byte(r);
    if c == 't' {
        return match_json_word(r, "true");
    }
    if c == 'f' {
        let _ = match_json_word(r, "false");
        return false;
    }
    json::fail(r, "expected true or false");
    return false;
}

fn read_json_int(r: json::Reader&) -> i64 {
    let at = skip_json_ws(r.text, r.pos);
    let n = json::scan_number(r.text, at);
    r.pos = at;
    if n.end == at || !n.is_int {
        json::fail(r, "expected an integer");
        return 0;
    }
    r.pos = n.end;
    return n.int;
}

fn read_json_number(r: json::Reader&) -> f64 {
    let at = skip_json_ws(r.text, r.pos);
    let n = json::scan_number(r.text, at);
    r.pos = at;
    if n.end == at {
        json::fail(r, "expected a number");
        return 0.0;
    }
    r.pos = n.end;
    return n.value;
}

// Scans and validates a quoted JSON string starting at opening '"' and advances `pos` past '"'.
// Leaves `pos` unchanged on invalid UTF-8 or escape syntax.
//
// Example:
//   raw = "\"ok\",1", pos = 0
//   returns: true, pos = 4
inline fn scan_and_validate_json_string(raw: const u8[:], pos: i64&) -> bool {
    let cur = pos;
    guard cur >= 0 && cur < raw.len else { return false; }
    let start = cur + 1;
    let end, escaped = json::scan_string(raw, start);
    guard start >= 0 && end >= start && end < raw.len && raw[end] == '"' else { return false; }
    if escaped {
        guard goose_core::validate_json_string_body(raw, start, end) else {
            return false;
        }
    } else {
        // RFC 8259 Section 7: Strings - Unescaped control characters (U+0000..U+001F) are forbidden.
        let body = raw[start..end];
        guard goose_core::is_json_plain_string(body) && goose_core::validate_utf8(body) else {
            return false;
        }
    }
    pos = end + 1;
    return true;
}

// Example:
//   raw = "-12.5e+2,", start = 0
//   returns: 8
fn scan_json_number_end(raw: const u8[:], start: i64) -> i64 {
    var pos = start;
    let n = raw.len;
    while pos >= 0 && pos < n {
        guard pos < raw.len && is_json_num_byte(raw[pos]) else { break; }
        pos += 1;
    }
    return pos;
}

// Validates JSON depth (<= 64), number token length (<= 128), and UTF-8/surrogate string hygiene.
// When `stop_at_root` is true, stops as soon as a compound root value closes at depth 0 so callers
// positioned at `r.pos > 0` inside an outer object/array stay valid.
fn prevalidate_json_document(raw: const u8[:], start: i64 = 0, stop_at_root: bool = false) -> bool {
    var depth: i64 = 0;
    var pos = if start > 0 { skip_json_ws(raw, start) } else { 0 };
    let raw_len = raw.len;
    if stop_at_root {
        guard pos >= 0 && pos < raw_len else { return true; }
        let first = raw[pos];
        if first != '{' && first != '[' && first != '"' && first != '-' && !goose_core::is_ascii_digit(first) {
            return true;
        }
    }
    while pos < raw_len {
        guard pos >= 0 && pos < raw.len else { break; }
        let b = raw[pos];
        if b == '"' {
            guard scan_and_validate_json_string(raw, pos) else { return false; }
            if stop_at_root && depth == 0 { return true; }
            continue;
        }
        if b == '{' || b == '[' {
            depth += 1;
            guard depth <= MAX_JSON_NESTING_DEPTH else { return false; }
            pos += 1;
            continue;
        }
        if b == '}' || b == ']' {
            guard depth > 0 else { return false; }
            depth -= 1;
            pos += 1;
            if stop_at_root && depth == 0 { return true; }
            continue;
        }
        if b == '-' || goose_core::is_ascii_digit(b) {
            let num_start = pos;
            pos = scan_json_number_end(raw, pos);
            guard pos - num_start <= MAX_JSON_NUMBER_TOKEN_LEN else { return false; }
            if stop_at_root && depth == 0 { return true; }
            continue;
        }
        pos += 1;
    }
    return depth == 0;
}

// Prevalidates `r.text` at document start, or the active value when `r.pos > 0`.
// Defense(json-preval-nonzero-pos): Closes depth/number/surrogate bypass for callers starting at r.pos > 0.
fn ensure_json_document_valid(r: json::Reader&) -> bool {
    let ok = if r.pos == 0 {
        prevalidate_json_document(r.text)
    } else {
        prevalidate_json_document(r.text, r.pos, true)
    };
    guard ok else {
        json::fail(r, "invalid or deeply nested json");
        return false;
    }
    return true;
}

fn check_json_number_token_len(r: json::Reader&) -> bool {
    let at = skip_json_ws(r.text, r.pos);
    r.pos = at;
    guard at >= 0 && at <= r.text.len else { return true; }
    let pos = scan_json_number_end(r.text, at);
    guard pos - at <= MAX_JSON_NUMBER_TOKEN_LEN else {
        json::fail(r, "number token exceeds limit");
        return false;
    }
    return true;
}

fn skip_json_value_strict(r: json::Reader&) {
    let c = peek_json_byte(r);
    if c == '"' {
        var pos = r.pos;
        guard scan_and_validate_json_string(r.text, pos) else {
            json::fail(r, "invalid json string");
            return;
        }
        r.pos = pos;
        return;
    }
    if c == '-' || goose_core::is_ascii_digit(c) {
        guard check_json_number_token_len(r) else { return; }
        let fv = read_json_number(r);
        if r.error.len == 0 && fv - fv != 0.0 {
            json::fail(r, "non-finite float");
        }
        return;
    }
    if c == '{' || c == '[' {
        let start_pos = r.pos;
        json::skip_value(r);
        let end_pos = r.pos;
        guard r.error.len == 0 else { return; }
        guard start_pos >= 0 && end_pos > start_pos && end_pos <= r.text.len &&
              prevalidate_json_document(r.text[start_pos..end_pos]) else {
            json::fail(r, "invalid skipped container");
            return;
        }
        return;
    }
    if c == 't' { let _ = match_json_word(r, "true"); return; }
    if c == 'f' { let _ = match_json_word(r, "false"); return; }
    if c == 'n' { let _ = match_json_word(r, "null"); return; }
    json::fail(r, "expected a value");
}

fn json_obj_begin(r: json::Reader&) -> bool, bool {
    if peek_json_byte(r) != '{' {
        json::fail(r, "expected '{'");
        return false, false;
    }
    r.pos = goose_core::add_sat_i64(r.pos, 1);
    if peek_json_byte(r) == '}' {
        r.pos = goose_core::add_sat_i64(r.pos, 1);
        return false, true;
    }
    return true, true;
}

fn json_obj_next_or_end(r: json::Reader&) -> bool, bool {
    if r.error.len > 0 { return false, false; }
    let c = peek_json_byte(r);
    if c == ',' {
        r.pos = goose_core::add_sat_i64(r.pos, 1);
        return true, true;
    }
    if c == '}' {
        r.pos = goose_core::add_sat_i64(r.pos, 1);
        return false, true;
    }
    json::fail(r, "expected ',' or '}'");
    return false, false;
}

inline fn validate_next_json_string_token(r: json::Reader&) -> bool {
    var pos = skip_json_ws(r.text, r.pos);
    r.pos = pos;
    guard pos >= 0 && pos < r.text.len && r.text[pos] == '"' &&
          scan_and_validate_json_string(r.text, pos) else {
        json::fail(r, "invalid json string");
        return false;
    }
    return true;
}

fn json_obj_read_key(r: json::Reader&, key_out: u8[>..]&) -> bool {
    guard validate_next_json_string_token(r) && goose_core::read_json_string_growable(r, key_out) else {
        return false;
    }
    if peek_json_byte(r) != ':' {
        json::fail(r, "expected ':'");
        return false;
    }
    r.pos = goose_core::add_sat_i64(r.pos, 1);
    return true;
}

struct JsonKeySlot {
    hash:      u64 = 0,
    key_off:   i64 = 0,
    key_len:   i64 = 0,
    field_idx: i64 = -1,
    val_start: i64 = 0,
    val_end:   i64 = 0,
    next:      i64 = -1,
}

root struct JsonKeyTable {
    buckets: i64[>..]         = [],
    slots:   JsonKeySlot[>..] = [],
    blob:    u8[>..]          = [],
    seed0:   u64              = 0,
    seed1:   u64              = 0,
    seeded:  bool             = false,
}

struct JsonSipState {
    v0: u64 = 0,
    v1: u64 = 0,
    v2: u64 = 0,
    v3: u64 = 0,
}

inline fn json_sip_round(st: JsonSipState&) {
    st.v0 += st.v1;
    st.v1 = goose_core::rotl64(st.v1, 13);
    st.v1 ^= st.v0;
    st.v0 = goose_core::rotl64(st.v0, 32);
    st.v2 += st.v3;
    st.v3 = goose_core::rotl64(st.v3, 16);
    st.v3 ^= st.v2;
    st.v0 += st.v3;
    st.v3 = goose_core::rotl64(st.v3, 21);
    st.v3 ^= st.v0;
    st.v2 += st.v1;
    st.v1 = goose_core::rotl64(st.v1, 17);
    st.v1 ^= st.v2;
    st.v2 = goose_core::rotl64(st.v2, 32);
}

inline fn ensure_json_key_table_seed(tbl: JsonKeyTable&) {
    if tbl.seeded { return; }
    let r0, ok0 = core::csprng_u64();
    let r1, ok1 = core::csprng_u64();
    let fb = clock_ns() as! u64;
    tbl.seed0 = if ok0 { r0 } else { fb };
    tbl.seed1 = if ok1 { r1 } else { goose_core::rotl64(fb, 29) };
    tbl.seeded = true;
}

fn hash_json_key_keyed(tbl: JsonKeyTable&, key: const u8[:]) -> u64 {
    ensure_json_key_table_seed(tbl);
    var st = JsonSipState {
        v0: tbl.seed0 ^ 0x736f6d6570736575,
        v1: tbl.seed1 ^ 0x646f72616e646f6d,
        v2: tbl.seed0 ^ 0x6c7967656e657261,
        v3: tbl.seed1 ^ 0x7465646279746573,
    };

    var rem = key;
    while rem.len >= 8 {
        let m = goose_core::read_le_u64(rem, 0);
        st.v3 ^= m;
        json_sip_round(st);
        json_sip_round(st);
        st.v0 ^= m;
        rem = rem[8..];
    }
    let tail_hi: u64 = ((key.len & 0xFF) as u64) << 56;
    var tail_lo: i64 = 0;
    for j in rem.len {
        tail_lo |= (rem[j] as i64) << (j * 8);
    }
    let b_last = tail_hi | (tail_lo as u64);
    st.v3 ^= b_last;
    json_sip_round(st);
    json_sip_round(st);
    st.v0 ^= b_last;
    st.v2 ^= 0xFF;
    json_sip_round(st);
    json_sip_round(st);
    json_sip_round(st);
    json_sip_round(st);
    return st.v0 ^ st.v1 ^ st.v2 ^ st.v3;
}

fn rehash_json_key_table(tbl: JsonKeyTable&, new_cap: i64) {
    guard new_cap > 0 && (new_cap & (new_cap - 1)) == 0 else { return; }
    tbl.buckets.clear();
    for _ in new_cap {
        tbl.buckets.push(-1);
    }
    let mask = (new_cap - 1) as u64;
    for &s, idx in tbl.slots {
        let b = (s.hash & mask) as i64;
        guard b >= 0 && b < tbl.buckets.len else { continue; }
        s.next = tbl.buckets[b];
        tbl.buckets[b] = idx;
    }
}

inline fn ensure_json_key_table_buckets(tbl: JsonKeyTable&) {
    if tbl.buckets.len == 0 {
        rehash_json_key_table(tbl, 32);
        return;
    }
    if tbl.slots.len >= tbl.buckets.len && tbl.buckets.len < 1048576 {
        rehash_json_key_table(tbl, tbl.buckets.len * 2);
    }
}

fn record_unique_json_key(tbl: JsonKeyTable&, key: const u8[:]) -> bool {
    ensure_json_key_table_buckets(tbl);
    let h = hash_json_key_keyed(tbl, key);
    let b = (h & ((tbl.buckets.len - 1) as u64)) as i64;
    guard b >= 0 && b < tbl.buckets.len else { return false; }
    var cur = tbl.buckets[b];
    var steps: i64 = 0;
    let slots_len = tbl.slots.len;
    while cur >= 0 && cur < slots_len {
        guard cur < tbl.slots.len else { break; }
        let s .= tbl.slots[cur];
        let k_off = s.key_off;
        let k_end = k_off + s.key_len;
        if s.hash == h && s.key_len == key.len && k_off >= 0 && k_end >= k_off && k_end <= tbl.blob.len {
            if tbl.blob[k_off..k_end] == key {
                return false;
            }
        }
        cur = s.next;
        steps += 1;
        guard steps < 256 else { return false; }
    }
    let k_off = tbl.blob.len;
    tbl.blob.append(key);
    let slot_idx = tbl.slots.len;
    tbl.slots.push(JsonKeySlot {
        hash:    h,
        key_off: k_off,
        key_len: key.len,
        next:    tbl.buckets[b],
        ..
    });
    tbl.buckets[b] = slot_idx;
    return true;
}

// ---- Recursive JSON decoder with slice-tag dispatch ------------------------

struct ByteBufTag {}
struct ElemArrTag<E> {}

fn arr_tag(_s: u8[:]) -> ByteBufTag { return ByteBufTag {}; }
fn arr_tag<E>(_s: E[:]) -> ElemArrTag<E> { return ElemArrTag<E> {}; }

fn read_checked_json_int(r: json::Reader&, lo: i64, hi: i64) -> i64, bool {
    let c = peek_json_byte(r);
    guard (c >= '0' && c <= '9') || c == '-' else {
        json::fail(r, "expected integer");
        return 0, false;
    }
    let v = read_json_int(r);
    guard r.error.len == 0 else { return 0, false; }
    guard v >= lo && v <= hi else {
        json::fail(r, "integer out of range");
        return 0, false;
    }
    return v, true;
}

fn json_decode(dst: bool&, r: json::Reader&) {
    let c = peek_json_byte(r);
    guard c == 't' || c == 'f' else {
        json::fail(r, "expected boolean");
        return;
    }
    dst = read_json_bool(r);
}

fn json_decode(dst: i64&, r: json::Reader&) {
    let c = peek_json_byte(r);
    guard (c >= '0' && c <= '9') || c == '-' else {
        json::fail(r, "expected integer");
        return;
    }
    dst = read_json_int(r);
}

fn json_decode(dst: u64&, r: json::Reader&) {
    let at = skip_json_ws(r.text, r.pos);
    r.pos = at;
    guard at >= 0 && at < r.text.len else {
        json::fail(r, "expected unsigned integer");
        return;
    }
    guard r.text[at] != '-' else {
        json::fail(r, "negative unsigned integer");
        return;
    }
    guard goose_core::is_ascii_digit(r.text[at]) else {
        json::fail(r, "expected unsigned integer");
        return;
    }
    var end = at;
    let txt_len = r.text.len;
    while end < txt_len {
        guard end >= 0 && end < r.text.len else { break; }
        if !goose_core::is_ascii_digit(r.text[end]) { break; }
        end += 1;
    }
    guard !(end - at > 1 && r.text[at] == '0') else {
        json::fail(r, "leading zero in integer");
        return;
    }
    if end >= 0 && end < r.text.len {
        let next = r.text[end];
        guard next != '.' && next != 'e' && next != 'E' else {
            json::fail(r, "expected unsigned integer");
            return;
        }
    }
    guard at >= 0 && end >= at && end <= r.text.len else {
        json::fail(r, "u64 out of range");
        return;
    }
    let val, ok = r.text[at..end].parse_u64_dec();
    guard ok else {
        json::fail(r, "u64 out of range");
        return;
    }
    r.pos = end;
    dst = val;
}

fn json_decode(dst: i32&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, -2147483648, 2147483647);
    if ok { dst = v as i32; }
}

fn json_decode(dst: u32&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, 0, 4294967295);
    if ok { dst = v as u32; }
}

fn json_decode(dst: i16&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, -32768, 32767);
    if ok { dst = v as i16; }
}

fn json_decode(dst: u16&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, 0, 65535);
    if ok { dst = v as u16; }
}

fn json_decode(dst: i8&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, -128, 127);
    if ok { dst = v as i8; }
}

fn json_decode(dst: u8&, r: json::Reader&) {
    let v, ok = read_checked_json_int(r, 0, 255);
    if ok { dst = v as u8; }
}

fn json_decode(dst: f64&, r: json::Reader&) {
    let c = peek_json_byte(r);
    guard (c >= '0' && c <= '9') || c == '-' else {
        json::fail(r, "expected number");
        return;
    }
    guard check_json_number_token_len(r) else { return; }
    let v = read_json_number(r);
    guard r.error.len == 0 else { return; }
    guard v - v == 0.0 else {
        json::fail(r, "non-finite float");
        return;
    }
    dst = v;
}

// Decodes a JSON value from `r` into `dst` via receiver-namespace UFCS.
//
// Example:
//   r positioned at `"admin"`, dst: DemoRole& -> dst = DemoRole.Admin
fn decode_json_field_val<T>(dst: T&, r: json::Reader&) {
    dst.json_decode(r);
}

fn wing_core::json_decode<T>(dst: core::Opt<T>&, r: json::Reader&) {
    if http::peek_json_byte(r) == 'n' {
        let _ = http::match_json_word(r, "null");
        dst.present = false;
        dst.value = default<T>();
        return;
    }
    var parsed = default<T>();
    http::decode_json_field_val(parsed, r);
    if r.error.len == 0 {
        dst.value = copy(parsed);
        dst.present = true;
    }
}

// Decodes a JSON string into growable byte buffer `dst`.
//
// Example:
//   r positioned at `"wing"` -> dst = "wing"
fn decode_tagged(_t: ByteBufTag, dst: u8[>..]&, r: json::Reader&) {
    guard validate_next_json_string_token(r) else { return; }
    let _ = goose_core::read_json_string_growable(r, dst);
}

// Decodes a JSON string into bounded byte buffer `dst`, failing `r` on capacity overflow.
//
// Example:
//   r positioned at `"ok"`, dst = u8[..8] -> dst = "ok"
fn decode_tagged<B>(_t: ByteBufTag, dst: B&, r: json::Reader&) {
    guard validate_next_json_string_token(r) else { return; }
    if !goose_core::read_json_string_into(r, dst) && r.error.len == 0 {
        json::fail(r, "string exceeds capacity");
    }
}

// Decodes a JSON array into growable array `dst`.
//
// Example:
//   r positioned at `[1,2]` -> dst = [1, 2]
fn decode_tagged<E>(_t: ElemArrTag<E>, dst: E[>..]&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    dst.clear();
    json::each_element(r) {
        var el = default<E>();
        el.json_decode(r);
        if r.error.len == 0 {
            dst.push(el);
        }
    };
}

// Decodes a JSON array into fixed-capacity bounded array `dst`, failing `r` on overflow.
//
// Example:
//   r positioned at `[{"v":"5"}]`, dst = Item[..8] -> dst.len = 1
fn decode_bounded_array<B, E>(dst: B&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    dst.clear();
    json::each_element(r) {
        if dst.len >= dst.cap {
            json::fail(r, "array exceeds capacity");
            return;
        }
        var el = default<E>();
        el.json_decode(r);
        if r.error.len == 0 {
            dst.push(el);
        }
    };
}

fn json_decode<B>(arr: B&, r: json::Reader&) {
    decode_tagged(arr_tag(arr[..]), arr, r);
}

// Serializes any JSON-encodable value `val` (struct, array, or scalar) into `out`.
fn to_json<T>(val: const T&, out: u8[>..]&) {
    out.clear();
    val.json_encode(out);
}

// Decodes a JSON document `raw` into `out`, rolling back `out` on syntax or schema error.
//
// Example:
//   raw = "[{\"slot\":1}]", out: NestedTag[>..]& -> returns true, out.len = 1
fn from_json<T>(raw: const u8[:], out: T&) -> bool {
    guard raw.len > 0 && prevalidate_json_document(raw) else { return false; }
    let saved = copy(out);
    var committed = false;
    defer if !committed { out = copy(saved); };
    var r = json::reader(raw);
    out.json_decode(r);
    guard json::finish(r) else { return false; }
    committed = true;
    return true;
}

// Decodes a JSON object from `r` into struct `out` via `const for` reflection.
// Unescapes `\uXXXX` member keys, rejects duplicate keys, and skips unknown values strictly.
//
// Example:
//   r positioned at `{"id":7}` -> out.id = 7
fn decode_json_struct<T>(out: T&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    var has_more, ok_b = json_obj_begin(r);
    guard ok_b && has_more else { return; }
    var key_buf: u8[>..] = [];
    var seen = JsonKeyTable { .. };
    loop {
        key_buf.clear();
        guard json_obj_read_key(r, key_buf) else { return; }
        guard record_unique_json_key(seen, key_buf[..]) else {
            json::fail(r, "duplicate object key");
            return;
        }
        var matched = false;
        const for <Name, Acc> in fields<T> {
            if !matched && key_buf[..] == Name {
                out.Acc.json_decode(r);
                matched = true;
            }
        }
        if !matched {
            skip_json_value_strict(r);
        }
        let more, ok_n = json_obj_next_or_end(r);
        guard ok_n && more else { return; }
    }
}

// ---- Reflective query/param/header scalar parsers & formatters -------------

fn is_omitted_query_field<T>(_v: const T&) -> bool {
    return false;
}

fn wing_core::is_omitted_query_field<T>(v: const core::Opt<T>&) -> bool {
    return !v.present;
}

fn is_omitted_query_field_val<T>(v: const T&) -> bool {
    return v.is_omitted_query_field();
}

fn query_parse(dst: i64&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_i64_dec();
    guard ok else { return false; }
    dst = val;
    return true;
}

fn query_parse(dst: u64&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_u64_dec();
    guard ok else { return false; }
    dst = val;
    return true;
}

fn query_parse(dst: i32&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_i32_dec();
    guard ok else { return false; }
    dst = val;
    return true;
}

fn query_parse(dst: u32&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_u32_dec();
    guard ok else { return false; }
    dst = val;
    return true;
}

fn query_parse(dst: i16&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_i32_dec();
    guard ok && val >= -32768 && val <= 32767 else { return false; }
    dst = val as i16;
    return true;
}

fn query_parse(dst: u16&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_u32_dec();
    guard ok && val <= 65535 else { return false; }
    dst = val as u16;
    return true;
}

fn query_parse(dst: i8&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_i32_dec();
    guard ok && val >= -128 && val <= 127 else { return false; }
    dst = val as i8;
    return true;
}

fn query_parse(dst: u8&, raw: const u8[:]) -> bool {
    let val, ok = raw.parse_u32_dec();
    guard ok && val <= 255 else { return false; }
    dst = val as u8;
    return true;
}

fn query_parse(dst: bool&, raw: const u8[:]) -> bool {
    if raw.eq_ascii_fold("true") || raw == "1" {
        dst = true;
        return true;
    }
    if raw.eq_ascii_fold("false") || raw == "0" {
        dst = false;
        return true;
    }
    return false;
}

fn query_parse<B>(dst: B&, raw: const u8[:]) -> bool {
    return dst.try_set(raw);
}

// Parses scalar/enum/string query value `raw` into `dst` via receiver-namespace UFCS.
//
// Example:
//   raw = "42", dst: u8& -> returns true, dst = 42
fn parse_query_field_val<T>(dst: T&, raw: const u8[:]) -> bool {
    return dst.query_parse(raw);
}

fn query_bind_field<T>(dst: T&, raw_q: const u8[:], name: const u8[:]) -> bool {
    var val_buf: u8[..512] = [];
    return raw_q.get_query_param_fast(name, val_buf) == url::QueryParamMatch.Value &&
        dst.query_parse(val_buf[..]);
}

fn wing_core::query_bind_field<T>(dst: core::Opt<T>&, raw_q: const u8[:], name: const u8[:]) -> bool {
    if !raw_q.has_query_param_fast(name) {
        dst.present = false;
        dst.value = default<T>();
        return true;
    }
    var val_buf: u8[..512] = [];
    let matched = raw_q.get_query_param_fast(name, val_buf);
    guard matched == url::QueryParamMatch.Value else { return false; }
    var parsed = default<T>();
    guard http::parse_query_field_val(parsed, val_buf[..]) else { return false; }
    dst.value = copy(parsed);
    dst.present = true;
    return true;
}

fn query_format<B>(val: i64, out: B&) -> bool {
    var tmp: u8[..32] = [];
    val.format_i64_dec(tmp);
    return out.try_append(tmp[..]);
}

fn query_format<B>(val: u64, out: B&) -> bool {
    var tmp: u8[..32] = [];
    val.format_u64_dec(tmp);
    return out.try_append(tmp[..]);
}

fn query_format<B>(val: i32, out: B&) -> bool {
    return query_format(val as i64, out);
}

fn query_format<B>(val: u32, out: B&) -> bool {
    var tmp: u8[..32] = [];
    val.format_u32_dec(tmp);
    return out.try_append(tmp[..]);
}

fn query_format<B>(val: i16, out: B&) -> bool {
    return query_format(val as i64, out);
}

fn query_format<B>(val: u16, out: B&) -> bool {
    return query_format(val as u32, out);
}

fn query_format<B>(val: i8, out: B&) -> bool {
    return query_format(val as i64, out);
}

fn query_format<B>(val: u8, out: B&) -> bool {
    return query_format(val as u32, out);
}

fn query_format<B>(val: bool, out: B&) -> bool {
    return out.try_append(if val { "true" } else { "false" });
}

fn query_format<B>(val: const u8[:], out: B&) -> bool {
    return out.try_append(val);
}

// Formats scalar/enum/string query value `val` into `out` via receiver-namespace UFCS.
//
// Example:
//   val = 5, out = [] -> returns true, out = "5"
fn format_query_field_val<T, B>(val: const T&, out: B&) -> bool {
    return val.query_format(out);
}

fn wing_core::query_format<T, B>(v: const core::Opt<T>&, out: B&) -> bool {
    guard v.present else { return true; }
    return http::format_query_field_val(v.value, out);
}

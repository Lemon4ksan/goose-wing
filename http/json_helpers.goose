// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Ergonomic application-layer JSON helpers: DOM path extraction, lenient reflective decoding,
// and an auto-comma streaming JsonWriter.
// === Application JSON Helpers (http/json_helpers.goose) ===
//
//   DOM paths -> json_path / json_{str_or,str_into,i64_or,bool_or}
//   lenient decode -> from_json_lenient
//   streaming write -> json_writer -> begin_obj / field_* / end_obj
//
// Usage:
//   var w = http::json_writer(out);
//   w.begin_obj(); w.field_str("ok", "true"); w.end_obj();
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import core;
import json;
import .json_codec;

namespace core = wing_core;
namespace http = wing_http;

// ---- UTF-8 safe truncation and DOM path extraction -------------------------

// Truncates `s` to at most `max_bytes` without splitting a multi-byte UTF-8 sequence.
//
// Example:
//   s = "Привет" (12 bytes), max_bytes = 5 -> returns "Пр" (4 bytes)
fn truncate_utf8_safe(s: const u8[:], max_bytes: i64) -> const u8[:] {
    guard max_bytes > 0 else { return ""; }
    guard s.len > max_bytes else { return s; }
    var cut = max_bytes;
    while cut > 0 && (s[cut] & 0xC0) == 0x80 {
        cut -= 1;
    }
    return s[..cut];
}

// Navigates dot-separated object keys from `root` (e.g. `"data.returnUrl"`).
//
// Example:
//   root = {"data":{"id":7}}, path = "data.id" -> Node(Int 7)
fn json_path(root: json::Node?, path: const u8[:]) -> json::Node? {
    var cur = root;
    guard path.len > 0 else { return cur; }
    var tok = goose_core::make_byte_tokenizer(path, '.');
    loop {
        let seg, has = goose_core::token_next(tok);
        if !has { break; }
        guard seg.len > 0 else { return null; }
        let node = cur;
        guard node else { return null; }
        cur .= json::member(node, seg);
    }
    return cur;
}

// Returns the string slice of `n`, or `fallback` if `n` is absent or not a string.
fn json_str_or(n: json::Node?, fallback: const u8[:] = "") -> const u8[:] {
    let s, ok = json::as_string(n);
    return if ok { s } else { fallback };
}

// Copies a JSON string (or integer formatted as decimal) from `n` into growable `dst`.
// Clears `dst` and returns `true` when `n` is missing or `null`.
fn json_str_into(n: json::Node?, dst: u8[>..]&) -> bool {
    dst.clear();
    guard n else { return true; }
    return match n.val {
        Null => true,
        Str sv => block { dst.append(sv.s); true },
        Int iv => block { format(dst, iv.v); true },
        _ => false,
    };
}

// Copies a JSON string (or integer formatted as decimal) from `n` into bounded `dst`,
// truncating safely on UTF-8 codepoint boundaries if longer than `dst.cap`.
//
// Example:
//   n = Str("abcdef"), dst: u8[..4] -> dst = "abcd", returns true
fn json_str_into<B>(n: json::Node?, dst: B&) -> bool {
    dst.clear();
    guard n else { return true; }
    return match n.val {
        Null => true,
        Str sv => dst.try_set(truncate_utf8_safe(sv.s, dst.cap)),
        Int iv => block {
            var tmp: u8[..32] = [];
            iv.v.format_i64_dec(tmp);
            dst.try_set(truncate_utf8_safe(tmp[..], dst.cap))
        },
        _ => false,
    };
}

// Extracts an `i64` from an integer or number node, returning `fallback` otherwise.
fn json_i64_or(n: json::Node?, fallback: i64 = 0) -> i64 {
    let iv, ok_i = json::as_i64(n);
    if ok_i { return iv; }
    let fv, ok_f = json::as_f64(n);
    if ok_f && fv >= -9223372036854774784.0 && fv <= 9223372036854774784.0 {
        return fv as! i64;
    }
    return fallback;
}

// Extracts a `bool` from a boolean or integer (`!= 0`) node, returning `fallback` otherwise.
fn json_bool_or(n: json::Node?, fallback: bool = false) -> bool {
    let bv, ok_b = json::as_bool(n);
    if ok_b { return bv; }
    let iv, ok_i = json::as_i64(n);
    if ok_i { return iv != 0; }
    return fallback;
}

// ---- Lenient reflective JSON decoder ---------------------------------------

// Compares a JSON wire key against a Goose struct field name ignoring ASCII case and `'_'`.
//
// Example:
//   wire_key = "TypeWork", field_name = "type_work" -> true
fn eq_json_key_loose(wire_key: const u8[:], field_name: const u8[:]) -> bool {
    var wi: i64 = 0;
    var fi: i64 = 0;
    let wk_len = wire_key.len;
    let fn_len = field_name.len;
    loop {
        while wi < wk_len && wire_key[wi] == '_' { wi += 1; }
        while fi < fn_len && field_name[fi] == '_' { fi += 1; }
        if wi >= wk_len || fi >= fn_len {
            return wi >= wk_len && fi >= fn_len;
        }
        guard wi < wire_key.len && fi < field_name.len else { return false; }
        let wb = goose_core::ascii_to_lower(wire_key[wi]);
        let fb = goose_core::ascii_to_lower(field_name[fi]);
        guard wb == fb else { return false; }
        wi += 1;
        fi += 1;
    }
    return false;
}

inline fn is_json_num_start(c: u8) -> bool {
    return c == '-' || (c >= '0' && c <= '9');
}

fn read_lenient_i64(r: json::Reader&) -> i64, bool {
    let at = skip_json_ws(r.text, r.pos);
    r.pos = at;
    guard at >= 0 && at < r.text.len else {
        skip_json_value_strict(r);
        return 0, false;
    }
    let first_b = r.text[at];
    guard is_json_num_start(first_b) else {
        skip_json_value_strict(r);
        return 0, false;
    }
    guard check_json_number_token_len(r) else { return 0, false; }
    var scan = if first_b == '-' { at + 1 } else { at };
    let text_len = r.text.len;
    while scan < text_len {
        guard scan >= 0 && scan < r.text.len else { break; }
        if !goose_core::is_ascii_digit(r.text[scan]) { break; }
        scan += 1;
    }
    let is_flt = scan >= 0 && scan < r.text.len &&
        (r.text[scan] == '.' || r.text[scan] == 'e' || r.text[scan] == 'E');
    if !is_flt {
        let iv = read_json_int(r);
        return iv, r.error.len == 0;
    }
    let fv = read_json_number(r);
    guard r.error.len == 0 else { return 0, false; }
    guard fv - fv == 0.0 && fv >= -9223372036854774784.0 && fv <= 9223372036854774784.0 else {
        json::fail(r, "non-finite or out-of-range float");
        return 0, false;
    }
    return fv as! i64, true;
}

fn json_decode_lenient(dst: bool&, r: json::Reader&) {
    let c = peek_json_byte(r);
    if c == 't' || c == 'f' {
        dst = read_json_bool(r);
        return;
    }
    if is_json_num_start(c) {
        let v, ok = read_lenient_i64(r);
        if ok { dst = v != 0; }
        return;
    }
    json::skip(r);
}

fn json_decode_lenient(dst: i64&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = v; }
}

fn json_decode_lenient(dst: u64&, r: json::Reader&) {
    let at = skip_json_ws(r.text, r.pos);
    r.pos = at;
    guard at >= 0 && at < r.text.len else {
        skip_json_value_strict(r);
        return;
    }
    let first_b = r.text[at];
    if first_b == '-' {
        let _, ok = read_lenient_i64(r);
        if ok { dst = 0; }
        return;
    }
    guard goose_core::is_ascii_digit(first_b) else {
        skip_json_value_strict(r);
        return;
    }
    guard check_json_number_token_len(r) else { return; }
    var scan = at;
    guard at >= 0 && at <= r.text.len else { return; }
    for b in r.text[at..] {
        guard goose_core::is_ascii_digit(b) else { break; }
        scan += 1;
    }
    let is_flt = scan >= 0 && scan < r.text.len &&
        (r.text[scan] == '.' || r.text[scan] == 'e' || r.text[scan] == 'E');
    if !is_flt {
        json_decode(dst, r);
        return;
    }
    let fv = read_json_number(r);
    guard r.error.len == 0 else { return; }
    guard fv - fv == 0.0 else {
        json::fail(r, "non-finite float");
        return;
    }
    if fv <= 0.0 {
        dst = 0;
    } else if fv >= 18446744073709549568.0 {
        dst = 18446744073709551615;
    } else {
        dst = fv as! u64;
    }
}

fn json_decode_lenient(dst: i32&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, -2147483648, 2147483647) as i32; }
}

fn json_decode_lenient(dst: u32&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, 0, 4294967295) as u32; }
}

fn json_decode_lenient(dst: i16&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, -32768, 32767) as i16; }
}

fn json_decode_lenient(dst: u16&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, 0, 65535) as u16; }
}

fn json_decode_lenient(dst: i8&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, -128, 127) as i8; }
}

fn json_decode_lenient(dst: u8&, r: json::Reader&) {
    let v, ok = read_lenient_i64(r);
    if ok { dst = goose_core::clamp_i64(v, 0, 255) as u8; }
}

fn json_decode_lenient(dst: f64&, r: json::Reader&) {
    if is_json_num_start(peek_json_byte(r)) {
        guard check_json_number_token_len(r) else { return; }
        let v = read_json_number(r);
        guard r.error.len == 0 else { return; }
        guard v - v == 0.0 else {
            json::fail(r, "non-finite float");
            return;
        }
        dst = v;
        return;
    }
    skip_json_value_strict(r);
}

// Dispatches lenient JSON decoding via UFCS for any struct field type `T`.
//
// Example:
//   r at `42`, dst: i64 -> dst = 42
fn decode_lenient_field_val<T>(dst: T&, r: json::Reader&) {
    dst.json_decode_lenient(r);
}

fn wing_core::json_decode_lenient<T>(dst: core::Opt<T>&, r: json::Reader&) {
    if http::peek_json_byte(r) == 'n' {
        let _ = http::match_json_word(r, "null");
        dst.present = false;
        dst.value = default<T>();
        return;
    }
    var parsed = default<T>();
    http::decode_lenient_field_val(parsed, r);
    if r.error.len == 0 {
        dst.value = copy(parsed);
        dst.present = true;
    }
}

// Decodes a JSON string or integer scalar leniently into dynamic byte buffer `dst`.
//
// Example:
//   r at `1234` -> dst = "1234"
fn decode_lenient_tagged(_t: ByteBufTag, dst: u8[>..]&, r: json::Reader&) {
    dst.clear();
    let c = peek_json_byte(r);
    if c == '"' {
        guard validate_next_json_string_token(r) else { return; }
        let _ = goose_core::read_json_string_growable(r, dst);
        return;
    }
    if is_json_num_start(c) {
        let v, ok = read_lenient_i64(r);
        if ok { format(dst, v); }
        return;
    }
    skip_json_value_strict(r);
}

// Decodes a JSON string or integer into bounded `u8[..N]` `dst`, truncating cleanly on UTF-8 boundaries.
//
// Example:
//   r at `"Привет"`, dst: u8[..4] -> dst = "Пр"
fn decode_lenient_tagged<B>(_t: ByteBufTag, dst: B&, r: json::Reader&) {
    dst.clear();
    let c = peek_json_byte(r);
    if c == '"' {
        guard validate_next_json_string_token(r) else { return; }
        var scratch: u8[>..] = [];
        if goose_core::read_json_string_growable(r, scratch) {
            let _ = dst.try_set(truncate_utf8_safe(scratch[..], dst.cap));
        }
        return;
    }
    if is_json_num_start(c) {
        let v, ok = read_lenient_i64(r);
        if ok {
            var tmp: u8[..32] = [];
            v.format_i64_dec(tmp);
            let _ = dst.try_set(truncate_utf8_safe(tmp[..], dst.cap));
        }
        return;
    }
    skip_json_value_strict(r);
}

// Decodes a JSON array leniently into resizable `E[>..]` `dst`.
//
// Example:
//   r at `["a","b"]`, dst: u8[..16][>..] -> dst.len = 2
fn decode_lenient_tagged<E>(_t: ElemArrTag<E>, dst: E[>..]&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    dst.clear();
    guard peek_json_byte(r) == '[' else {
        skip_json_value_strict(r);
        return;
    }
    json::each_element(r) {
        var el = default<E>();
        el.json_decode_lenient(r);
        if r.error.len == 0 {
            dst.push(el);
        }
    };
}

// Decodes a JSON array leniently into bounded `dst`, skipping excess elements past `dst.cap`.
//
// Example:
//   r at `[{"v":"1"},{"v":"2"}]`, dst: Item[..1] -> dst.len = 1
fn decode_bounded_array_lenient<B, E>(dst: B&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    dst.clear();
    guard peek_json_byte(r) == '[' else {
        skip_json_value_strict(r);
        return;
    }
    json::each_element(r) {
        if dst.len < dst.cap {
            var el = default<E>();
            el.json_decode_lenient(r);
            if r.error.len == 0 {
                dst.push(el);
            }
        } else {
            skip_json_value_strict(r);
        }
    };
}

fn json_decode_lenient<B>(arr: B&, r: json::Reader&) {
    decode_lenient_tagged(arr_tag(arr[..]), arr, r);
}

inline fn lenient_slot_matches(
    tbl:       const JsonKeyTable&,
    s:         const JsonKeySlot&,
    field_idx: i64,
    hash:      u64,
    key:       const u8[:],
) -> bool {
    if field_idx >= 0 {
        return s.field_idx == field_idx;
    }
    let k_off = s.key_off;
    let k_len = s.key_len;
    guard s.field_idx < 0 && s.hash == hash && k_len == key.len else { return false; }
    let end_off = k_off + k_len;
    guard k_off >= 0 && end_off >= k_off && end_off <= tbl.blob.len else { return false; }
    return tbl.blob[k_off..end_off] == key;
}

const MAX_LENIENT_JSON_PROBE_STEPS: i64 = 256;
const MAX_LENIENT_JSON_KEYS:        i64 = 1048576;

inline fn lenient_member_hash(tbl: JsonKeyTable&, field_idx: i64, key: const u8[:]) -> u64 {
    if field_idx >= 0 {
        ensure_json_key_table_seed(tbl);
        return core::hash_combine_u64(tbl.seed0 ^ 0x9E3779B97F4A7C15, field_idx as u64);
    }
    return hash_json_key_keyed(tbl, key);
}

fn slice_trimmed_json_span(text: const u8[:], start: i64, end: i64) -> const u8[:], bool {
    guard start >= 0 && end >= start && end <= text.len else { return "", false; }
    return goose_core::trim_ascii_space(text[start..end]), true;
}

fn check_lenient_member_conflict(
    text:      const u8[:],
    tbl:       JsonKeyTable&,
    field_idx: i64,
    key:       const u8[:],
    val_start: i64,
    val_end:   i64,
) -> bool {
    let cur_val, ok_cur = slice_trimmed_json_span(text, val_start, val_end);
    guard ok_cur else { return false; }
    ensure_json_key_table_buckets(tbl);
    guard tbl.buckets.len > 0 && tbl.slots.len < MAX_LENIENT_JSON_KEYS else { return false; }
    let h = lenient_member_hash(tbl, field_idx, key);
    let b = (h & ((tbl.buckets.len - 1) as u64)) as i64;
    guard b >= 0 && b < tbl.buckets.len else { return false; }
    var cur = tbl.buckets[b];
    var steps: i64 = 0;
    let slots_len = tbl.slots.len;
    while cur >= 0 && cur < slots_len {
        guard cur < tbl.slots.len else { break; }
        let s .= tbl.slots[cur];
        if lenient_slot_matches(tbl, s, field_idx, h, key) {
            let prev_val, ok_prev = slice_trimmed_json_span(text, s.val_start, s.val_end);
            return ok_prev && prev_val == cur_val;
        }
        cur = s.next;
        steps += 1;
        guard steps < MAX_LENIENT_JSON_PROBE_STEPS else { return false; }
    }
    let k_off = tbl.blob.len;
    if field_idx < 0 {
        tbl.blob.append(key);
    }
    let slot_idx = tbl.slots.len;
    tbl.slots.push(JsonKeySlot {
        hash:      h,
        key_off:   k_off,
        key_len:   if field_idx < 0 { key.len } else { 0 },
        field_idx: field_idx,
        val_start: val_start,
        val_end:   val_end,
        next:      tbl.buckets[b],
    });
    tbl.buckets[b] = slot_idx;
    return true;
}

// Matches `key` loosely against fields of `out`, decoding the value or skipping strictly.
//
// Example:
//   key = "Discipline", r at `"Math"` -> decodes out.discipline, returns field index >= 0
inline fn decode_lenient_struct_member<T>(out: T&, key: const u8[:], r: json::Reader&) -> i64 {
    var matched_idx:  i64 = -1;
    var field_cursor: i64 = 0;
    const for <Name, Acc> in fields<T> {
        if matched_idx < 0 && eq_json_key_loose(key, Name) {
            out.Acc.json_decode_lenient(r);
            matched_idx = field_cursor;
        }
        field_cursor += 1;
    }
    if matched_idx < 0 {
        skip_json_value_strict(r);
    }
    return matched_idx;
}

// Decodes a JSON object leniently into `out` via `const for` reflection.
// Matches keys case- and underscore-insensitively, unescapes keys, and rejects conflicting duplicates.
//
// Example:
//   r at `{"Discipline":"Math","Items":null}` -> out.discipline = "Math", out.items = []
fn decode_json_struct_lenient<T>(out: T&, r: json::Reader&) {
    guard ensure_json_document_valid(r) else { return; }
    guard peek_json_byte(r) == '{' else {
        skip_json_value_strict(r);
        return;
    }
    var has_more, ok_b = json_obj_begin(r);
    guard ok_b && has_more else { return; }
    var key_buf: u8[>..] = [];
    var seen = JsonKeyTable { .. };
    loop {
        key_buf.clear();
        guard json_obj_read_key(r, key_buf) else { return; }
        let val_start = skip_json_ws(r.text, r.pos);
        let matched_idx = decode_lenient_struct_member(out, key_buf[..], r);
        guard r.error.len == 0 else { return; }
        let val_end = r.pos;
        guard check_lenient_member_conflict(
            r.text, seen, matched_idx, key_buf[..], val_start, val_end,
        ) else {
            json::fail(r, "conflicting duplicate key");
            return;
        }
        let more, ok_n = json_obj_next_or_end(r);
        guard ok_n && more else { return; }
    }
}

// Leniently decodes a JSON document `raw` into `out`, rolling back `out` on syntax error.
//
// Example:
//   raw = "[{\"TypeWork\":null,\"Semester\":5}]" -> out.len = 1, returns true
fn from_json_lenient<T>(raw: const u8[:], out: T&) -> bool {
    guard raw.len > 0 && prevalidate_json_document(raw) else { return false; }
    let saved = copy(out);
    var committed = false;
    defer if !committed { out = copy(saved); };
    var r = json::reader(raw);
    out.json_decode_lenient(r);
    guard json::finish(r) else { return false; }
    committed = true;
    return true;
}

// ---- Auto-comma streaming JsonWriter ---------------------------------------

const JSON_WRITER_MAX_DEPTH: i64 = 64;

struct JsonWriter {
    out:        u8[>..]&,
    depth:      i64      = 0,
    need_comma: bool[64] = [false; 64],
}

fn json_writer(out: u8[>..]&) -> JsonWriter {
    out.clear();
    return JsonWriter { out: out, .. };
}

inline fn jw_comma(w: JsonWriter&) {
    guard w.depth > 0 && w.depth <= JSON_WRITER_MAX_DEPTH else { return; }
    let idx = goose_core::sub_sat_i64(w.depth, 1);
    guard idx >= 0 && idx < JSON_WRITER_MAX_DEPTH else { return; }
    if w.need_comma[idx] {
        w.out.push(',');
    } else {
        w.need_comma[idx] = true;
    }
}

inline fn jw_push_depth(w: JsonWriter&) {
    let d = w.depth;
    if d >= 0 && d < w.need_comma.len {
        w.need_comma[d] = false;
    }
    w.depth = goose_core::add_sat_i64(w.depth, 1);
}

fn begin_obj(w: JsonWriter&) {
    jw_comma(w);
    w.out.push('{');
    jw_push_depth(w);
}

fn end_obj(w: JsonWriter&) {
    if w.depth > 0 { w.depth = goose_core::sub_sat_i64(w.depth, 1); }
    w.out.push('}');
}

fn begin_arr(w: JsonWriter&) {
    jw_comma(w);
    w.out.push('[');
    jw_push_depth(w);
}

fn end_arr(w: JsonWriter&) {
    if w.depth > 0 { w.depth = goose_core::sub_sat_i64(w.depth, 1); }
    w.out.push(']');
}

fn key_obj(w: JsonWriter&, key: const u8[:]) {
    jw_comma(w);
    goose_core::format_json_key(w.out, key);
    w.out.push('{');
    jw_push_depth(w);
}

fn key_arr(w: JsonWriter&, key: const u8[:]) {
    jw_comma(w);
    goose_core::format_json_key(w.out, key);
    w.out.push('[');
    jw_push_depth(w);
}

fn field_str(w: JsonWriter&, key: const u8[:], val: const u8[:]) {
    jw_comma(w);
    goose_core::format_json_key(w.out, key);
    goose_core::format_json_string(w.out, val);
}

fn field_str_ne(w: JsonWriter&, key: const u8[:], val: const u8[:]) {
    if val.len > 0 { field_str(w, key, val); }
}

fn field_i64(w: JsonWriter&, key: const u8[:], val: i64) {
    jw_comma(w);
    goose_core::format_json_key(w.out, key);
    json::format_int(w.out, val);
}

fn field_i64_pos(w: JsonWriter&, key: const u8[:], val: i64) {
    if val > 0 { field_i64(w, key, val); }
}

fn field_bool(w: JsonWriter&, key: const u8[:], val: bool) {
    jw_comma(w);
    goose_core::format_json_key(w.out, key);
    json::format_bool(w.out, val);
}

fn field_bool_true(w: JsonWriter&, key: const u8[:], val: bool) {
    if val { field_bool(w, key, true); }
}

fn raw_value(w: JsonWriter&, raw_json: const u8[:]) {
    jw_comma(w);
    w.out.append(raw_json);
}

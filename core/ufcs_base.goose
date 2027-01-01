// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Global-free, crypto-free, URL-free UFCS method bridges for built-in slice and buffer types.
// Excludes `core.io` (`append_u*_be`), `core.url` (`*_query_param_fast`), and `core.crypto`
// (`is_valid_base64*`); those remain in `core/ufcs.goose`, which imports this module.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";

namespace core = wing_core;

// Fixed-capacity writer over a caller-owned `u8[:]` slice.
struct SliceSink {
    buf: u8[:] = [],
    len: i64   = 0,
    cap: i64   = 0,
}

// Wraps a caller-owned byte slice as a bounded writer starting at offset 0.
fn new_slice_sink(buf: u8[:]) -> core::SliceSink {
    let n = if buf.len > 0 { buf.len } else { 0 };
    return core::SliceSink { buf: buf, len: 0, cap: n };
}

fn push(s: core::SliceSink&, val: u8) {
    let _ = s.try_push(val);
}

fn append(s: core::SliceSink&, data: const u8[:]) {
    let _ = s.try_append(data);
}

checkfree fn resize(s: core::SliceSink&, n: i64) {
    guard n >= 0 && n <= s.cap && n <= s.buf.len else { return; }
    s.len = n;
}

checkfree fn clear(s: core::SliceSink&) {
    s.len = 0;
}

checkfree fn ::try_push(s: core::SliceSink&, item: u8) -> bool {
    let n = s.len;
    guard n >= 0 && n < s.cap && n < s.buf.len else { return false; }
    let dst = s.buf[n..n + 1];
    var one: u8[1] = [item];
    dst.copy_from(one[..]);
    s.len = n + 1;
    return true;
}

checkfree fn ::try_append(s: core::SliceSink&, data: const u8[:]) -> bool {
    let n = s.len;
    let m = data.len;
    guard n >= 0 && n <= s.buf.len && m >= 0 && m <= s.cap - n && n + m <= s.buf.len else { return false; }
    let tail = s.buf[n..];
    guard m <= tail.len else { return false; }
    let src = data[..m];
    let dst = tail[..m];
    var i: i64 = 0;
    while i >= 0 && i < m {
        guard i < dst.len && i < src.len else { break; }
        dst[i] = src[i];
        i += 1;
    }
    if i != m { return false; }
    s.len = n + m;
    return true;
}

checkfree fn ::try_set(s: core::SliceSink&, data: const u8[:]) -> bool {
    let m = data.len;
    guard m >= 0 && m <= s.cap && m <= s.buf.len else { return false; }
    let src = data[..m];
    let dst = s.buf[..m];
    var i: i64 = 0;
    while i >= 0 && i < m {
        guard i < dst.len && i < src.len else { break; }
        dst[i] = src[i];
        i += 1;
    }
    if i != m { return false; }
    s.len = m;
    return true;
}

// ---- bytes & stringview ufcs bridges (const u8[:]) -------------------------

fn ::eq_ascii_fold(a: const u8[:], b: const u8[:]) -> bool { return goose_core::eq_ascii_fold(a, b); }
fn ::starts_with_fold(s: const u8[:], prefix: const u8[:]) -> bool { return goose_core::starts_with_fold(s, prefix); }
fn ::ends_with_fold(s: const u8[:], suffix: const u8[:]) -> bool { return goose_core::ends_with_fold(s, suffix); }
fn ::contains_fold(haystack: const u8[:], needle: const u8[:]) -> bool {
    return goose_core::contains_fold(haystack, needle);
}
fn ::index_of_fold(haystack: const u8[:], needle: const u8[:]) -> i64 {
    return goose_core::index_of_fold(haystack, needle);
}

fn ::trim_lws(s: const u8[:]) -> const u8[:] { return goose_core::trim_lws(s); }
fn ::trim_lws_start(s: const u8[:]) -> const u8[:] { return goose_core::trim_lws_start(s); }
fn ::trim_lws_end(s: const u8[:]) -> const u8[:] { return goose_core::trim_lws_end(s); }
fn ::trim_ascii_space(s: const u8[:]) -> const u8[:] { return goose_core::trim_ascii_space(s); }
fn ::trim_byte(s: const u8[:], b: u8) -> const u8[:] { return goose_core::trim_byte(s, b); }
fn ::trim_start_byte(s: const u8[:], b: u8) -> const u8[:] { return goose_core::trim_start_byte(s, b); }
fn ::trim_end_byte(s: const u8[:], b: u8) -> const u8[:] { return goose_core::trim_end_byte(s, b); }
fn ::trim_bytes(s: const u8[:], set: const u8[:]) -> const u8[:] { return goose_core::trim_bytes(s, set); }
fn ::trim_start_bytes(s: const u8[:], set: const u8[:]) -> const u8[:] { return goose_core::trim_start_bytes(s, set); }
fn ::trim_end_bytes(s: const u8[:], set: const u8[:]) -> const u8[:] { return goose_core::trim_end_bytes(s, set); }

fn ::contains_byte(s: const u8[:], b: u8) -> bool { return goose_core::contains_byte(s, b); }
fn ::index_of_byte(s: const u8[:], b: u8) -> i64 { return goose_core::index_of_byte(s, b); }
fn ::last_index_of_byte(s: const u8[:], b: u8) -> i64 { return goose_core::last_index_of_byte(s, b); }
fn ::count_byte(s: const u8[:], b: u8) -> i64 { return goose_core::count_byte(s, b); }

fn ::partition_byte(s: const u8[:], sep: u8) -> const u8[:], const u8[:], const u8[:] {
    return goose_core::partition_byte(s, sep);
}
// Splits `s` at the first `delim` byte; returns `(s, "", false)` if absent.
// Example: split_once_byte("key=val", '=') -> ("key", "val", true)
fn ::split_once_byte(s: const u8[:], delim: u8) -> const u8[:], const u8[:], bool {
    return goose_core::split_once_byte(s, delim);
}
// Splits `s` at the last `delim` byte; returns `(s, "", false)` if absent.
// Example: rsplit_once_byte("a/b/c", '/') -> ("a/b", "c", true)
fn ::rsplit_once_byte(s: const u8[:], delim: u8) -> const u8[:], const u8[:], bool {
    return goose_core::rsplit_once_byte(s, delim);
}
fn ::find_unquoted_byte(s: const u8[:], delim: u8) -> i64 {
    return goose_core::find_unquoted_byte(s, delim);
}
// Splits `s` at the first `delim` outside double quotes; honors `\"` and `\\`.
// Example: split_once_unquoted_byte("a=\"x;y\";b=1", ';') -> ("a=\"x;y\"", "b=1", true)
fn ::split_once_unquoted_byte(s: const u8[:], delim: u8) -> const u8[:], const u8[:], bool {
    return goose_core::split_once_unquoted_byte(s, delim);
}
// Removes `prefix` from `s` if matched; otherwise returns `(s, false)`.
// Example: strip_prefix("https://a.test", "https://") -> ("a.test", true)
fn ::strip_prefix(s: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    return goose_core::strip_prefix(s, prefix);
}
// Removes `suffix` from `s` if matched; otherwise returns `(s, false)`.
// Example: strip_suffix("a.test.", ".") -> ("a.test", true)
fn ::strip_suffix(s: const u8[:], suffix: const u8[:]) -> const u8[:], bool {
    return goose_core::strip_suffix(s, suffix);
}
// Removes ASCII case-folded `prefix` from `s`; returns `(s, false)` if absent.
// Example: strip_prefix_fold("Bearer tok", "bearer ") -> ("tok", true)
fn ::strip_prefix_fold(s: const u8[:], prefix: const u8[:]) -> const u8[:], bool {
    return goose_core::strip_prefix_fold(s, prefix);
}
// Removes ASCII case-folded `suffix` from `s`; returns `(s, false)` if absent.
// Example: strip_suffix_fold("Example.COM", ".com") -> ("Example", true)
fn ::strip_suffix_fold(s: const u8[:], suffix: const u8[:]) -> const u8[:], bool {
    return goose_core::strip_suffix_fold(s, suffix);
}

// Parses unsigned 64-bit decimal ASCII; rejects empty, non-digit, and overflow.
// Example: parse_u64_dec("12345") -> (12345, true)
fn ::parse_u64_dec(s: const u8[:]) -> u64, bool { return goose_core::parse_u64_dec(s); }
// Parses signed 64-bit decimal ASCII with optional '+' or '-' sign.
// Example: parse_i64_dec("-42") -> (-42, true)
fn ::parse_i64_dec(s: const u8[:]) -> i64, bool { return goose_core::parse_i64_dec(s); }
// Parses unsigned 32-bit decimal ASCII; rejects values above u32 max.
// Example: parse_u32_dec("1024") -> (1024, true)
fn ::parse_u32_dec(s: const u8[:]) -> u32, bool { return goose_core::parse_u32_dec(s); }
// Parses signed 32-bit decimal ASCII within [i32 min, i32 max].
// Example: parse_i32_dec("-100") -> (-100, true)
fn ::parse_i32_dec(s: const u8[:]) -> i32, bool { return goose_core::parse_i32_dec(s); }
// Parses unsigned 64-bit hex ASCII with optional "0x" or "0X" prefix.
// Example: parse_u64_hex("0x1A2B") -> (0x1A2B, true)
fn ::parse_u64_hex(s: const u8[:]) -> u64, bool { return goose_core::parse_u64_hex(s); }
// Parses unsigned 32-bit hex ASCII with optional "0x" or "0X" prefix.
// Example: parse_u32_hex("FF") -> (255, true)
fn ::parse_u32_hex(s: const u8[:]) -> u32, bool { return goose_core::parse_u32_hex(s); }
// Parses unsigned 8-bit hex ASCII (1 or 2 digits, optional "0x"/"0X" prefix).
// Example: parse_u8_hex("2A") -> (42, true)
fn ::parse_u8_hex(s: const u8[:]) -> u8, bool { return goose_core::parse_u8_hex(s); }

fn ::to_lower_ascii<B>(src: const u8[:], out: B&) { goose_core::to_lower_ascii(src, out); }
fn ::format_u64_dec<B>(val: u64, out: B&) { goose_core::format_u64_dec(val, out); }
fn ::format_i64_dec<B>(val: i64, out: B&) { goose_core::format_i64_dec(val, out); }
fn ::format_u32_dec<B>(val: u32, out: B&) { goose_core::format_u32_dec(val, out); }
fn ::format_u64_hex<B>(val: u64, out: B&, uppercase: bool = false) { goose_core::format_u64_hex(val, out, uppercase); }
fn ::format_u32_hex<B>(val: u32, out: B&, uppercase: bool = false) { goose_core::format_u32_hex(val, out, uppercase); }
fn ::format_u8_hex<B>(val: u8, out: B&, uppercase: bool = false) { goose_core::format_u8_hex(val, out, uppercase); }

// ---- utf-8 validation bridge (const u8[:]) ---------------------------------

fn ::validate_utf8(data: const u8[:]) -> bool { return goose_core::validate_utf8(data); }

// ---- safe fixed-capacity buffer operations ---------------------------------

checkfree fn ::try_push<A, T>(arr: A&, item: T) -> bool {
    guard arr.len >= 0 && arr.len < arr.cap else { return false; }
    arr.push(item);
    return true;
}

fn ::try_push(arr: u8[>..]&, item: u8) -> bool {
    arr.push(item);
    return true;
}

fn ::try_push(arr: u8[>..]&, item: i64) -> bool {
    guard item >= 0 && item <= 255 else { return false; }
    arr.push(item as u8);
    return true;
}

checkfree fn ::try_append<A, S>(arr: A&, slice: S) -> bool {
    guard arr.len >= 0 && arr.len <= arr.cap && slice.len >= 0 && slice.len <= arr.cap - arr.len else {
        return false;
    }
    arr.append(slice);
    return true;
}

fn ::try_append(arr: u8[>..]&, slice: const u8[:]) -> bool {
    arr.append(slice);
    return true;
}

checkfree fn ::try_set<A, S>(arr: A&, slice: S) -> bool {
    guard slice.len >= 0 && slice.len <= arr.cap else { return false; }
    arr.clear();
    arr.append(slice);
    return true;
}

fn ::try_set(arr: u8[>..]&, slice: const u8[:]) -> bool {
    arr.clear();
    arr.append(slice);
    return true;
}

fn ::compact_wire_buffer<B>(arr: B&, consumed: i64) { goose_core::compact_wire_buffer(arr, consumed); }

// Invokes `F(xs[i..i + width], i)` over each contiguous sliding window of length `width` in `xs`.
checkfree inline fn each_window<T, F>(xs: const T[:], width: i64) {
    guard width > 0 && width <= xs.len else { return; }
    for i in (xs.len - width) + 1 {
        let end = i + width;
        guard i >= 0 && end >= i && end <= xs.len else { break; }
        F(xs[i..end], i);
    }
}

// Invokes `F(xs[i], xs[i + 1])` for each adjacent pair in `xs`.
checkfree inline fn each_pair<T, F>(xs: const T[:]) {
    guard xs.len >= 2 else { return; }
    for i in xs.len - 1 {
        guard i >= 0 && i + 1 < xs.len else { break; }
        F(xs[i], xs[i + 1]);
    }
}

// ---- big-endian wire append helpers (generic buffer <B>) -------------------

// Appends a 16-bit integer in Big-Endian wire order into any appendable buffer.
fn append_u16_be<B>(out: B&, v: u16) {
    let b: u8[2] = [(v >> 8) as u8, (v & 0xFF) as u8];
    out.append(b[..]);
}

// Appends a 24-bit integer in Big-Endian wire order into any appendable buffer.
fn append_u24_be<B>(out: B&, v: u32) {
    let b: u8[3] = [((v >> 16) & 0xFF) as u8, ((v >> 8) & 0xFF) as u8, (v & 0xFF) as u8];
    out.append(b[..]);
}

// Appends a 32-bit integer in Big-Endian wire order into any appendable buffer.
fn append_u32_be<B>(out: B&, v: u32) {
    let b: u8[4] = [
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ];
    out.append(b[..]);
}

// Appends a 64-bit integer in Big-Endian wire order into any appendable buffer.
fn append_u64_be<B>(out: B&, v: u64) {
    let b: u8[8] = [
        ((v >> 56) & 0xFF) as u8,
        ((v >> 48) & 0xFF) as u8,
        ((v >> 40) & 0xFF) as u8,
        ((v >> 32) & 0xFF) as u8,
        ((v >> 24) & 0xFF) as u8,
        ((v >> 16) & 0xFF) as u8,
        ((v >> 8) & 0xFF) as u8,
        (v & 0xFF) as u8,
    ];
    out.append(b[..]);
}

fn ::append_u16_be<B>(out: B&, v: u16) { core::append_u16_be(out, v); }
fn ::append_u24_be<B>(out: B&, v: u32) { core::append_u24_be(out, v); }
fn ::append_u32_be<B>(out: B&, v: u32) { core::append_u32_be(out, v); }
fn ::append_u64_be<B>(out: B&, v: u64) { core::append_u64_be(out, v); }

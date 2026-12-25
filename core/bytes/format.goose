// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-allocation decimal and hexadecimal integer formatting into appendable buffers.
namespace wing_core;

import std;

const DIGITS_LUT: const u8[200] = [
    '0', '0', '0', '1', '0', '2', '0', '3', '0', '4', '0', '5', '0', '6', '0', '7', '0', '8', '0', '9',
    '1', '0', '1', '1', '1', '2', '1', '3', '1', '4', '1', '5', '1', '6', '1', '7', '1', '8', '1', '9',
    '2', '0', '2', '1', '2', '2', '2', '3', '2', '4', '2', '5', '2', '6', '2', '7', '2', '8', '2', '9',
    '3', '0', '3', '1', '3', '2', '3', '3', '3', '4', '3', '5', '3', '6', '3', '7', '3', '8', '3', '9',
    '4', '0', '4', '1', '4', '2', '4', '3', '4', '4', '4', '5', '4', '6', '4', '7', '4', '8', '4', '9',
    '5', '0', '5', '1', '5', '2', '5', '3', '5', '4', '5', '5', '5', '6', '5', '7', '5', '8', '5', '9',
    '6', '0', '6', '1', '6', '2', '6', '3', '6', '4', '6', '5', '6', '6', '6', '7', '6', '8', '6', '9',
    '7', '0', '7', '1', '7', '2', '7', '3', '7', '4', '7', '5', '7', '6', '7', '7', '7', '8', '7', '9',
    '8', '0', '8', '1', '8', '2', '8', '3', '8', '4', '8', '5', '8', '6', '8', '7', '8', '8', '8', '9',
    '9', '0', '9', '1', '9', '2', '9', '3', '9', '4', '9', '5', '9', '6', '9', '7', '9', '8', '9', '9',
];

checkfree inline fn write_digit_pair_back(digits: u8[24]&, pos: i64&, r: i64) -> bool {
    let p = pos - 2;
    let p1 = p + 1;
    let l0 = r * 2;
    let l1 = l0 + 1;
    guard p >= 0 && p < 23 && p1 > 0 && p1 < 24 && r >= 0 && r < 100 &&
          l0 >= 0 && l0 < 199 && l1 > 0 && l1 < 200 else {
        return false;
    }
    digits[p] = DIGITS_LUT[l0];
    digits[p1] = DIGITS_LUT[l1];
    pos = p;
    return true;
}

checkfree inline fn u64_dec_digits_back(val: u64, digits: u8[24]&) -> i64 {
    var pos: i64 = 24;
    var v = val;
    while v >= 100 && pos >= 2 {
        let q = v / 100;
        let r = (v - q * 100) as i64;
        v = q;
        guard write_digit_pair_back(digits, pos, r) else { break; }
    }
    if v < 10 {
        guard pos >= 1 && pos <= 24 else { return 24; }
        pos -= 1;
        digits[pos] = '0' + (v as u8);
        return pos;
    }
    guard write_digit_pair_back(digits, pos, v as i64) else { return 24; }
    return pos;
}

// Formats an unsigned 64-bit integer in decimal notation into appendable buffer out.
// Accelerates integer formatting via 2-digit lookup table without dynamic allocations.
fn format_u64_dec<B>(val: u64, out: B&) {
    guard val > 0 else {
        out.push('0');
        return;
    }
    var digits: u8[24] = [0; 24];
    let start = u64_dec_digits_back(val, digits);
    guard start >= 0 && start < 24 else { return; }
    out.append(digits[start..24]);
}

// Formats a signed 64-bit integer in decimal notation into appendable buffer out.
fn format_i64_dec<B>(val: i64, out: B&) {
    if val < 0 {
        out.push('-');
        if val == -9223372036854775807 - 1 {
            out.append("9223372036854775808");
            return;
        }
        format_u64_dec((-val) as! u64, out);
        return;
    }
    format_u64_dec(val as! u64, out);
}

// Formats an unsigned 32-bit integer in decimal notation into appendable buffer out.
fn format_u32_dec<B>(val: u32, out: B&) {
    format_u64_dec(val as! u64, out);
}

const HEX_DIGITS_CASE: const u8[16][2] = [
    ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'],
    ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F'],
];

checkfree inline fn u64_hex_digits_back(val: u64, digits: u8[16]&, uppercase: bool) -> i64 {
    let hex_chars = HEX_DIGITS_CASE[if uppercase { 1 } else { 0 }];
    var pos: i64 = 16;
    var v = val;
    while v > 0 && pos > 0 {
        pos -= 1;
        digits[pos] = hex_chars[(v & 0x0F) as! i64];
        v = v >> 4;
    }
    return pos;
}

// Formats an unsigned 64-bit integer in hexadecimal notation into appendable buffer out.
// If uppercase is true, uses '0'..'9','A'..'F'; otherwise '0'..'9','a'..'f'.
fn format_u64_hex<B>(val: u64, out: B&, uppercase: bool = false) {
    guard val > 0 else {
        out.push('0');
        return;
    }
    var digits: u8[16] = [0; 16];
    let start = u64_hex_digits_back(val, digits, uppercase);
    guard start >= 0 && start < 16 else { return; }
    out.append(digits[start..16]);
}

// Formats an unsigned 32-bit integer in hexadecimal notation into appendable buffer out.
fn format_u32_hex<B>(val: u32, out: B&, uppercase: bool = false) {
    format_u64_hex(val as! u64, out, uppercase);
}

// Formats an unsigned byte as exactly two hexadecimal characters into appendable buffer out.
fn format_u8_hex<B>(val: u8, out: B&, uppercase: bool = false) {
    let hex_chars = HEX_DIGITS_CASE[if uppercase { 1 } else { 0 }];
    let hi = ((val >> 4) & 0x0F) as! i64;
    let lo = (val & 0x0F) as! i64;
    guard hi >= 0 && hi < 16 && lo >= 0 && lo < 16 else { return; }
    let pair: u8[2] = [hex_chars[hi], hex_chars[lo]];
    out.append(pair[..]);
}

// Formats an unsigned 64-bit integer with leading zero padding to fixed width.
fn format_u64_hex_fixed<B>(val: u64, width: i64, out: B&, uppercase: bool = false) {
    guard width > 0 else { return; }
    var digits: u8[16] = [0; 16];
    let start = u64_hex_digits_back(val, digits, uppercase);
    let count = 16 - start;
    let pad_count = max(0, width - count);
    for _ in pad_count {
        out.push('0');
    }
    let take = min(count, width);
    let from = 16 - take;
    guard from >= 0 && from <= 16 else { return; }
    out.append(digits[from..16]);
}

// Fast integer-to-ASCII serialization into a pre-allocated slice without heap allocations.
// Returns number of bytes written, or 0 if `dst` is too small.
checkfree fn fast_u64toa(val: u64, dst: u8[:]) -> i64 {
    guard dst.len >= 1 else { return 0; }
    if val == 0 {
        dst[0] = '0';
        return 1;
    }
    var digits: u8[24] = [0; 24];
    let start = u64_dec_digits_back(val, digits);
    let count = 24 - start;
    guard start >= 0 && start <= 24 && count > 0 && count <= dst.len else { return 0; }
    dst[..count].copy_from(digits[start..24]);
    return count;
}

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

checkfree inline fn push_digit_pair(digits: u8[24]&, count: i64&, r: i64) -> bool {
    let c0 = count;
    let c1 = c0 + 1;
    let l0 = r * 2;
    let l1 = l0 + 1;
    guard c0 >= 0 && c0 < 23 && c1 > 0 && c1 < 24 && r >= 0 && r < 100 &&
          l0 >= 0 && l0 < 199 && l1 > 0 && l1 < 200 else {
        return false;
    }
    digits[c0] = DIGITS_LUT[l1];
    digits[c1] = DIGITS_LUT[l0];
    count = c0 + 2;
    return true;
}

// Formats an unsigned 64-bit integer in decimal notation into appendable buffer out.
// Accelerates integer formatting via 2-digit lookup table without dynamic allocations.
fn format_u64_dec<B>(val: u64, out: B&) {
    guard val > 0 else {
        out.push('0');
        return;
    }
    var digits: u8[24] = [0; 24];
    var count = 0;
    var v = val;
    while v >= 100 && count <= 20 {
        let q = v / 100;
        let r = (v - q * 100) as i64;
        v = q;
        guard push_digit_pair(digits, count, r) else { break; }
    }
    if v < 10 {
        guard count >= 0 && count < 24 else { return; }
        digits[count] = ('0' + (v as u8));
        count += 1;
    } else {
        guard push_digit_pair(digits, count, v as i64) else { return; }
    }
    var left = 0;
    var right = min(count - 1, 23);
    while left >= 0 && left < right {
        let tmp = digits[left];
        digits[left] = digits[right];
        digits[right] = tmp;
        left++;
        right--;
    }
    let n = count;
    guard n >= 0 && n <= 24 else { return; }
    out.append(digits[..n]);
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

// Formats an unsigned 64-bit integer in hexadecimal notation into appendable buffer out.
// If uppercase is true, uses '0'..'9','A'..'F'; otherwise '0'..'9','a'..'f'.
fn format_u64_hex<B>(val: u64, out: B&, uppercase: bool = false) {
    guard val > 0 else {
        out.push('0');
        return;
    }
    let hex_chars: const u8[16] = if uppercase {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F']
    } else {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']
    };
    var digits: u8[16] = [0; 16];
    var count = 0;
    var v = val;
    while v > 0 && count < 16 {
        let hex_idx = (v & 0x0F) as! i64;
        guard hex_idx >= 0 && hex_idx < 16 else { break; }
        digits[count] = hex_chars[hex_idx];
        v = v >> 4;
        count++;
    }
    guard count >= 0 && count <= 16 else { return; }
    var j = count - 1;
    while j >= 0 && j < 16 {
        out.push(digits[j]);
        j -= 1;
    }
}

// Formats an unsigned 32-bit integer in hexadecimal notation into appendable buffer out.
fn format_u32_hex<B>(val: u32, out: B&, uppercase: bool = false) {
    format_u64_hex(val as! u64, out, uppercase);
}

// Formats an unsigned byte as exactly two hexadecimal characters into appendable buffer out.
fn format_u8_hex<B>(val: u8, out: B&, uppercase: bool = false) {
    let hex_chars: const u8[16] = if uppercase {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F']
    } else {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']
    };
    let hi = ((val >> 4) & 0x0F) as! i64;
    let lo = (val & 0x0F) as! i64;
    guard hi >= 0 && hi < 16 && lo >= 0 && lo < 16 else { return; }
    out.push(hex_chars[hi]);
    out.push(hex_chars[lo]);
}

// Formats an unsigned 64-bit integer with leading zero padding to fixed width.
fn format_u64_hex_fixed<B>(val: u64, width: i64, out: B&, uppercase: bool = false) {
    guard width > 0 else { return; }
    let hex_chars: const u8[16] = if uppercase {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F']
    } else {
        ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f']
    };
    var digits: u8[16] = [0; 16];
    var count = 0;
    var v = val;
    while v > 0 && count < 16 {
        let hex_idx = (v & 0x0F) as! i64;
        guard hex_idx >= 0 && hex_idx < 16 else { break; }
        digits[count] = hex_chars[hex_idx];
        v = v >> 4;
        count++;
    }
    let pad_count = max(0, width - count);
    for _ in pad_count {
        out.push('0');
    }
    let take = min(count, width);
    guard take >= 0 && take <= 16 else { return; }
    var j = take - 1;
    while j >= 0 && j < 16 {
        out.push(digits[j]);
        j -= 1;
    }
}

// Fast integer-to-ASCII serialization into a pre-allocated slice without heap allocations.
// Returns number of bytes written, or 0 if `dst` is too small.
fn fast_u64toa(val: u64, dst: u8[:]) -> i64 {
    guard dst.len >= 1 else { return 0; }
    if val == 0 {
        dst[0] = '0';
        return 1;
    }
    var digits: u8[24] = [0; 24];
    var count:  i64    = 0;
    var v = val;
    while v >= 100 && count <= 20 {
        let q = v / 100;
        let r = (v - q * 100) as i64;
        v = q;
        guard push_digit_pair(digits, count, r) else { break; }
    }
    if v < 10 {
        guard count >= 0 && count < 24 else { return 0; }
        digits[count] = '0' + (v as u8);
        count += 1;
    } else {
        guard push_digit_pair(digits, count, v as i64) else { return 0; }
    }
    guard count > 0 && count <= 24 && count <= dst.len else { return 0; }
    var j = count - 1;
    var k: i64 = 0;
    while j >= 0 && j < 24 && k >= 0 && k < dst.len {
        dst[k] = digits[j];
        j -= 1;
        k += 1;
    }
    return count;
}

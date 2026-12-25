// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Zero-heap, zero-copy sub-slicing whitespace and byte trimming operations.
namespace wing_core;

import std;

// Checks whether byte is Linear White Space (SP 0x20 or HTAB 0x09) per RFC 9110 Section 5.6.3.
fn is_lws(b: u8) -> bool {
    return b == ' ' || b == '\t';
}

// Checks whether byte is standard ASCII whitespace (SP, TAB, LF, CR, VT, FF).
fn is_ascii_space(b: u8) -> bool {
    return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == 0x0B || b == 0x0C;
}

// Trims RFC 9110 Linear White Space (spaces and tabs) from start of val.
checkfree fn trim_lws_start(val: const u8[:]) -> const u8[:] {
    for b, i in val {
        if !is_lws(b) { return val[i..]; }
    }
    return "";
}

// Trims RFC 9110 Linear White Space (spaces and tabs) from end of val.
checkfree fn trim_lws_end(val: const u8[:]) -> const u8[:] {
    var end_pos: i64 = val.len;
    while end_pos > 0 && is_lws(val[end_pos - 1]) {
        end_pos--;
    }
    return val[..end_pos];
}

// Trims RFC 9110 Linear White Space (spaces and tabs) from both ends of val.
checkfree fn trim_lws(val: const u8[:]) -> const u8[:] {
    return trim_lws_end(trim_lws_start(val));
}

// Trims ASCII whitespace from start of val.
checkfree fn trim_ascii_space_start(val: const u8[:]) -> const u8[:] {
    for b, i in val {
        if !is_ascii_space(b) { return val[i..]; }
    }
    return "";
}

// Trims ASCII whitespace from end of val.
checkfree fn trim_ascii_space_end(val: const u8[:]) -> const u8[:] {
    var end_pos: i64 = val.len;
    while end_pos > 0 && is_ascii_space(val[end_pos - 1]) {
        end_pos--;
    }
    return val[..end_pos];
}

// Trims ASCII whitespace from both ends of val.
checkfree fn trim_ascii_space(val: const u8[:]) -> const u8[:] {
    return trim_ascii_space_end(trim_ascii_space_start(val));
}

// Trims matching byte b from start of val.
checkfree fn trim_start_byte(val: const u8[:], b: u8) -> const u8[:] {
    for c, i in val {
        if c != b { return val[i..]; }
    }
    return "";
}

// Trims matching byte b from end of val.
checkfree fn trim_end_byte(val: const u8[:], b: u8) -> const u8[:] {
    var end_pos: i64 = val.len;
    while end_pos > 0 && val[end_pos - 1] == b {
        end_pos--;
    }
    return val[..end_pos];
}

// Trims matching byte b from both ends of val.
checkfree fn trim_byte(val: const u8[:], b: u8) -> const u8[:] {
    return trim_end_byte(trim_start_byte(val, b), b);
}

// Trims any byte contained in cutset from start of val.
checkfree fn trim_start_bytes(val: const u8[:], cutset: const u8[:]) -> const u8[:] {
    let at = find_not_byteset(val, cutset);
    guard at >= 0 && at <= val.len else { return ""; }
    return val[at..];
}

// Trims any byte contained in cutset from end of val.
checkfree fn trim_end_bytes(val: const u8[:], cutset: const u8[:]) -> const u8[:] {
    let at = rfind_not_byteset(val, cutset);
    guard at >= 0 && at < val.len else { return ""; }
    return val[..at + 1];
}

// Exact 64-bit SWAR non-membership mask (0x80 at each byte NOT in {sp0..sp3}, zero borrow).
checkfree inline fn swar_not_in4_mask(w: u64, sp0: u64, sp1: u64, sp2: u64, sp3: u64) -> u64 {
    let x0 = w ^ sp0;
    let n0 = ((x0 & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x0;
    let x1 = w ^ sp1;
    let n1 = ((x1 & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x1;
    let x2 = w ^ sp2;
    let n2 = ((x2 & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x2;
    let x3 = w ^ sp3;
    let n3 = ((x3 & 0x7F7F7F7F7F7F7F7F) + 0x7F7F7F7F7F7F7F7F) | x3;
    return n0 & n1 & n2 & n3 & 0x8080808080808080;
}

checkfree inline fn trim_left_small4(
    val: const u8[:],
    c0:  u8,
    c1:  u8,
    c2:  u8,
    c3:  u8,
    sp0: u64,
    sp1: u64,
    sp2: u64,
    sp3: u64,
) -> i64 {
    let n = val.len;
    var start: i64 = 0;
    while start + 8 <= n {
        let nm = swar_not_in4_mask(read_le_u64(val, start), sp0, sp1, sp2, sp3);
        if nm != 0 {
            return start + (ctz(nm) >> 3);
        }
        start += 8;
    }
    while start >= 0 && start < n {
        let b = val[start];
        if b != c0 && b != c1 && b != c2 && b != c3 { break; }
        start += 1;
    }
    return start;
}

checkfree inline fn trim_right_small4(
    val:   const u8[:],
    start: i64,
    c0:    u8,
    c1:    u8,
    c2:    u8,
    c3:    u8,
    sp0:   u64,
    sp1:   u64,
    sp2:   u64,
    sp3:   u64,
) -> i64 {
    var end_pos = val.len;
    while end_pos >= start + 8 {
        let nm = swar_not_in4_mask(read_le_u64(val, end_pos - 8), sp0, sp1, sp2, sp3);
        if nm != 0 {
            return end_pos - (clz(nm) >> 3);
        }
        end_pos -= 8;
    }
    while end_pos > start && end_pos > 0 && end_pos <= val.len {
        let b = val[end_pos - 1];
        if b != c0 && b != c1 && b != c2 && b != c3 { break; }
        end_pos -= 1;
    }
    return end_pos;
}

// Trims any byte contained in cutset (len 1..4) from both ends using 64-bit SWAR.
checkfree inline fn trim_bytes_small(val: const u8[:], cutset: const u8[:]) -> const u8[:] {
    let n = val.len;
    guard cutset.len > 0 else { return val; }
    let c0 = cutset[0];
    let c1 = if cutset.len > 1 { cutset[1] } else { c0 };
    let c2 = if cutset.len > 2 { cutset[2] } else { c0 };
    let c3 = if cutset.len > 3 { cutset[3] } else { c0 };
    let sp0 = 0x0101010101010101 * (c0 as u64);
    let sp1 = 0x0101010101010101 * (c1 as u64);
    let sp2 = 0x0101010101010101 * (c2 as u64);
    let sp3 = 0x0101010101010101 * (c3 as u64);
    let start = trim_left_small4(val, c0, c1, c2, c3, sp0, sp1, sp2, sp3);
    guard start >= 0 && start < n else { return ""; }
    let end_pos = trim_right_small4(val, start, c0, c1, c2, c3, sp0, sp1, sp2, sp3);
    guard start <= end_pos && end_pos <= n else { return ""; }
    return val[start..end_pos];
}

// Trims any byte contained in cutset from both ends of val.
checkfree fn trim_bytes(val: const u8[:], cutset: const u8[:]) -> const u8[:] {
    let n = val.len;
    guard n > 0 else { return ""; }
    guard cutset.len > 0 else { return val; }
    if cutset.len <= 4 {
        return trim_bytes_small(val, cutset);
    }
    var bits: u64[4] = [0; 4];
    for c in cutset {
        bits[(c >> 6) as i64] |= (1 as u64) << (c & 63);
    }
    var start: i64 = 0;
    while start < n {
        let b = val[start];
        if (bits[(b >> 6) as i64] & ((1 as u64) << (b & 63))) == 0 { break; }
        start += 1;
    }
    guard start < n else { return ""; }
    var end_pos = n;
    while end_pos > start {
        let b = val[end_pos - 1];
        if (bits[(b >> 6) as i64] & ((1 as u64) << (b & 63))) == 0 { break; }
        end_pos -= 1;
    }
    guard start <= end_pos else { return ""; }
    return val[start..end_pos];
}

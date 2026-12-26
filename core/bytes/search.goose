// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Byte scanning, index lookups, and predicate search primitives.
namespace wing_core;

import std;

// Equal check for 1..32 byte slices using branchless unaligned 64/32/16-bit XOR.
// Defense(short-eq-gap): Falls back to full slice equality for n > 32 so middle bytes beyond the
// 32-byte head/tail windows are never skipped.
checkfree inline fn equal_short(s: const u8[:], needle: const u8[:]) -> bool {
    guard s.len == needle.len else { return false; }
    let n = needle.len;
    guard n >= 1 else { return true; }
    if n > 32 {
        return s == needle;
    }
    if n >= 16 {
        return ((read_le_u64(s, 0) ^ read_le_u64(needle, 0)) |
            (read_le_u64(s, 8) ^ read_le_u64(needle, 8)) |
            (read_le_u64(s, n - 16) ^ read_le_u64(needle, n - 16)) |
            (read_le_u64(s, n - 8) ^ read_le_u64(needle, n - 8))) == 0;
    }
    if n >= 8 {
        return ((read_le_u64(s, 0) ^ read_le_u64(needle, 0)) |
            (read_le_u64(s, n - 8) ^ read_le_u64(needle, n - 8))) == 0;
    }
    if n >= 4 {
        return ((read_le_u32(s, 0) ^ read_le_u32(needle, 0)) |
            (read_le_u32(s, n - 4) ^ read_le_u32(needle, n - 4))) == 0;
    }
    if n >= 2 {
        return ((read_le_u16(s, 0) ^ read_le_u16(needle, 0)) |
            (read_le_u16(s, n - 2) ^ read_le_u16(needle, n - 2))) == 0;
    }
    return s[0] == needle[0];
}

// Checks whether s begins with prefix.
fn starts_with(s: const u8[:], prefix: const u8[:]) -> bool {
    guard s.len >= prefix.len else { return false; }
    if prefix.len <= 32 {
        return equal_short(s[..prefix.len], prefix);
    }
    return s[..prefix.len] == prefix;
}

// Checks whether s ends with suffix.
checkfree fn ends_with(s: const u8[:], suffix: const u8[:]) -> bool {
    guard s.len >= suffix.len else { return false; }
    let start = s.len - suffix.len;
    guard start >= 0 && start <= s.len else { return false; }
    if suffix.len <= 32 {
        return equal_short(s[start..], suffix);
    }
    return s[start..] == suffix;
}

extern fn native_memchr(s: const u8[:], b: u8) -> i64 = "wing_memchr";

// Checks whether s contains byte b using inline SWAR for short slices or vectorized memchr.
inline fn contains_byte(s: const u8[:], b: u8) -> bool {
    return index_of_byte(s, b) >= 0;
}

// Returns the 0-based index of the first occurrence of byte b in s, or -1 if not found.
inline fn index_of_byte(s: const u8[:], b: u8) -> i64 {
    let n = s.len;
    guard n > 0 else { return -1; }
    if n < 32 {
        var i: i64 = 0;
        while i + 8 <= n {
            let hit = swar_eq_mask(read_le_u64(s, i), b);
            if hit != 0 {
                return i + (ctz(hit) >> 3);
            }
            i += 8;
        }
        guard i >= 0 && i <= n else { return -1; }
        for c, k in s[i..] {
            if c == b { return i + k; }
        }
        return -1;
    }
    return native_memchr(s, b);
}

// Returns the 0-based index of the last occurrence of byte b in s, or -1 if not found.
fn last_index_of_byte(s: const u8[:], b: u8) -> i64 {
    guard s.len > 0 else { return -1; }
    var i = s.len;
    while i >= 8 {
        let chunk_start = i - 8;
        let hit = swar_eq_mask(read_le_u64(s, chunk_start), b);
        if hit != 0 {
            return chunk_start + (7 - (clz(hit) >> 3));
        }
        i = chunk_start;
    }
    while i > 0 {
        i -= 1;
        if s[i] == b { return i; }
    }
    return -1;
}

// Counts the number of non-overlapping occurrences of byte b in s using 64-bit SWAR popcount.
fn count_byte(s: const u8[:], b: u8) -> i64 {
    let n = s.len;
    guard n > 0 else { return 0; }
    var cnt: i64 = 0;
    var i:   i64 = 0;
    while i + 8 <= n {
        cnt += popcount(swar_eq_mask(read_le_u64(s, i), b));
        i += 8;
    }
    guard i >= 0 && i <= n else { return cnt; }
    for c in s[i..] {
        if c == b { cnt += 1; }
    }
    return cnt;
}

// Zero-initialized 256-byte membership table constant.
const EMPTY_MEMBERS: u8[256] = [0; 256];

// 64-bit SWAR fast path for small byte sets (1..4 bytes), avoiding the 256-byte table setup.
checkfree inline fn byteset_find_small4(s: const u8[:], set: const u8[:], invert: bool) -> i64 {
    let n = s.len;
    let slen = set.len;
    guard n > 0 && slen >= 1 && slen <= 4 else { return -1; }
    let b0 = set[0];
    let b1 = if slen > 1 { set[1] } else { b0 };
    let b2 = if slen > 2 { set[2] } else { b0 };
    let b3 = if slen > 3 { set[3] } else { b0 };
    let sp0 = 0x0101010101010101 * (b0 as u64);
    let sp1 = 0x0101010101010101 * (b1 as u64);
    let sp2 = 0x0101010101010101 * (b2 as u64);
    let sp3 = 0x0101010101010101 * (b3 as u64);
    let xor_mask: u64 = if invert { 0 } else { 0x8080808080808080 };
    var i: i64 = 0;
    while i + 8 <= n {
        let hit = swar_not_in4_mask(read_le_u64(s, i), sp0, sp1, sp2, sp3) ^ xor_mask;
        if hit != 0 {
            return i + (ctz(hit) >> 3);
        }
        i += 8;
    }
    while i >= 0 && i < n {
        let c = s[i];
        let in_set = c == b0 || c == b1 || c == b2 || c == b3;
        if in_set != invert { return i; }
        i += 1;
    }
    return -1;
}

// 64-bit SWAR reverse fast path for small byte sets (1..4 bytes).
checkfree inline fn byteset_rfind_small4(s: const u8[:], set: const u8[:], invert: bool) -> i64 {
    let slen = set.len;
    guard s.len > 0 && slen >= 1 && slen <= 4 else { return -1; }
    let b0 = set[0];
    let b1 = if slen > 1 { set[1] } else { b0 };
    let b2 = if slen > 2 { set[2] } else { b0 };
    let b3 = if slen > 3 { set[3] } else { b0 };
    let sp0 = 0x0101010101010101 * (b0 as u64);
    let sp1 = 0x0101010101010101 * (b1 as u64);
    let sp2 = 0x0101010101010101 * (b2 as u64);
    let sp3 = 0x0101010101010101 * (b3 as u64);
    let xor_mask: u64 = if invert { 0 } else { 0x8080808080808080 };
    var i = s.len;
    while i >= 8 {
        let chunk_start = i - 8;
        let hit = swar_not_in4_mask(read_le_u64(s, chunk_start), sp0, sp1, sp2, sp3) ^ xor_mask;
        if hit != 0 {
            return chunk_start + (7 - (clz(hit) >> 3));
        }
        i = chunk_start;
    }
    while i > 0 {
        i -= 1;
        let c = s[i];
        let in_set = c == b0 || c == b1 || c == b2 || c == b3;
        if in_set != invert { return i; }
    }
    return -1;
}

// Scans s forward for matching or non-matching bytes from set.
fn byteset_find(s: const u8[:], set: const u8[:], invert: bool) -> i64 {
    guard s.len > 0 else { return -1; }
    guard set.len > 0 else {
        return if invert { 0 } else { -1 };
    }
    if set.len == 1 && !invert {
        return index_of_byte(s, set[0]);
    }
    if set.len <= 4 {
        return byteset_find_small4(s, set, invert);
    }
    var members = EMPTY_MEMBERS;
    for b in set { members[b] = 1; }
    let excluded: u8 = if invert { 1 } else { 0 };
    var rest = s;
    while rest.len >= 4 {
        let base = s.len - rest.len;
        if members[rest[0]] != excluded { return base; }
        if members[rest[1]] != excluded { return base + 1; }
        if members[rest[2]] != excluded { return base + 2; }
        if members[rest[3]] != excluded { return base + 3; }
        rest = rest[4..];
    }
    for b, i in rest {
        if members[b] != excluded { return s.len - rest.len + i; }
    }
    return -1;
}

// Scans s backwards for matching or non-matching bytes from set.
fn byteset_rfind(s: const u8[:], set: const u8[:], invert: bool) -> i64 {
    guard s.len > 0 else { return -1; }
    guard set.len > 0 else {
        return if invert { s.len - 1 } else { -1 };
    }
    if set.len == 1 && !invert {
        return last_index_of_byte(s, set[0]);
    }
    if set.len <= 4 {
        return byteset_rfind_small4(s, set, invert);
    }
    var members = EMPTY_MEMBERS;
    for b in set { members[b] = 1; }
    let excluded: u8 = if invert { 1 } else { 0 };
    var end = s.len;
    while end >= 4 {
        if members[s[end - 1]] != excluded { return end - 1; }
        if members[s[end - 2]] != excluded { return end - 2; }
        if members[s[end - 3]] != excluded { return end - 3; }
        if members[s[end - 4]] != excluded { return end - 4; }
        end -= 4;
    }
    while end > 0 {
        end -= 1;
        if members[s[end]] != excluded { return end; }
    }
    return -1;
}

// Returns the 0-based index of the first byte matching any byte in set, or -1.
fn find_byteset(s: const u8[:], set: const u8[:]) -> i64 {
    return byteset_find(s, set, false);
}

// Returns the 0-based index of the first byte NOT matching any byte in set, or -1.
fn find_not_byteset(s: const u8[:], set: const u8[:]) -> i64 {
    return byteset_find(s, set, true);
}

// Returns the 0-based index of the last byte matching any byte in set, or -1.
fn rfind_byteset(s: const u8[:], set: const u8[:]) -> i64 {
    return byteset_rfind(s, set, false);
}

// Returns the 0-based index of the last byte NOT matching any byte in set, or -1.
fn rfind_not_byteset(s: const u8[:], set: const u8[:]) -> i64 {
    return byteset_rfind(s, set, true);
}

// 64-bit SWAR candidate byte-match filter (Mycroft zero-byte; safe when paired with exact verify).
checkfree inline fn swar_cand_mask(w: u64, spread: u64) -> u64 {
    let x = w ^ spread;
    return (x - 0x0101010101010101) & (~x) & 0x8080808080808080;
}

// Verifies SWAR candidate bitmask hits against exact needle equality.
checkfree inline fn verify_pair_hits(
    s:      const u8[:],
    base:   i64,
    mask:   u64,
    needle: const u8[:],
) -> i64 {
    let nlen = needle.len;
    var hit = mask;
    while hit != 0 {
        let cand = base + (ctz(hit) >> 3);
        let end = cand + nlen;
        if cand >= 0 && end >= cand && end <= s.len && equal_short(s[cand..end], needle) {
            return cand;
        }
        hit &= hit - 1;
    }
    return -1;
}

inline fn verify_pair_quad(
    s:      const u8[:],
    i:      i64,
    off2:   i64,
    m0:     u64,
    m1:     u64,
    m2:     u64,
    m3:     u64,
    sp2:    u64,
    needle: const u8[:],
) -> i64 {
    if m0 != 0 {
        let r0 = verify_pair_hits(s, i, m0 & swar_cand_mask(read_le_u64(s, i + off2), sp2), needle);
        if r0 >= 0 { return r0; }
    }
    if m1 != 0 {
        let r1 = verify_pair_hits(s, i + 8, m1 & swar_cand_mask(read_le_u64(s, i + 8 + off2), sp2), needle);
        if r1 >= 0 { return r1; }
    }
    if m2 != 0 {
        let r2 = verify_pair_hits(s, i + 16, m2 & swar_cand_mask(read_le_u64(s, i + 16 + off2), sp2), needle);
        if r2 >= 0 { return r2; }
    }
    if m3 != 0 {
        let r3 = verify_pair_hits(s, i + 24, m3 & swar_cand_mask(read_le_u64(s, i + 24 + off2), sp2), needle);
        if r3 >= 0 { return r3; }
    }
    return -1;
}

// 64-bit SWAR packed-pair forward substring search (32-byte unrolled primary filter + pair verify).
inline fn find_pair_swar(
    s:      const u8[:],
    b1:     u8,
    off1:   i64,
    b2:     u8,
    off2:   i64,
    needle: const u8[:],
) -> i64 {
    let nlen = needle.len;
    guard nlen > 0 else { return 0; }
    guard s.len >= nlen && off1 >= 0 && off1 < nlen && off2 >= 0 && off2 < nlen else { return -1; }
    let limit = s.len - nlen + 1;
    let sp1 = 0x0101010101010101 * (b1 as u64);
    let sp2 = 0x0101010101010101 * (b2 as u64);
    var i: i64 = 0;
    while i + 32 <= limit {
        let p = i + off1;
        let m0 = swar_cand_mask(read_le_u64(s, p), sp1);
        let m1 = swar_cand_mask(read_le_u64(s, p + 8), sp1);
        let m2 = swar_cand_mask(read_le_u64(s, p + 16), sp1);
        let m3 = swar_cand_mask(read_le_u64(s, p + 24), sp1);
        if (m0 | m1 | m2 | m3) != 0 {
            let hit = verify_pair_quad(s, i, off2, m0, m1, m2, m3, sp2, needle);
            if hit >= 0 { return hit; }
        }
        i += 32;
    }
    while i + 8 <= limit {
        let m = swar_cand_mask(read_le_u64(s, i + off1), sp1);
        if m != 0 {
            let r = verify_pair_hits(s, i, m & swar_cand_mask(read_le_u64(s, i + off2), sp2), needle);
            if r >= 0 { return r; }
        }
        i += 8;
    }
    guard i >= 0 else { return -1; }
    for pos in i..limit {
        let p1 = pos + off1;
        let p2 = pos + off2;
        let end = pos + nlen;
        if p1 >= 0 && p1 < s.len && p2 >= 0 && p2 < s.len && pos >= 0 && end >= pos && end <= s.len {
            if s[p1] == b1 && s[p2] == b2 && equal_short(s[pos..end], needle) {
                return pos;
            }
        }
    }
    return -1;
}

// 64-bit SWAR packed-pair reverse substring search.
inline fn rfind_pair_swar(
    s:      const u8[:],
    b1:     u8,
    off1:   i64,
    b2:     u8,
    off2:   i64,
    needle: const u8[:],
) -> i64 {
    let nlen = needle.len;
    guard nlen > 0 else { return s.len; }
    guard s.len >= nlen && off1 >= 0 && off1 < nlen && off2 >= 0 && off2 < nlen else { return -1; }
    let sp1 = 0x0101010101010101 * (b1 as u64);
    let sp2 = 0x0101010101010101 * (b2 as u64);
    var i = s.len - nlen + 1;
    while i >= 8 {
        let chunk_start = i - 8;
        let m1 = swar_cand_mask(read_le_u64(s, chunk_start + off1), sp1);
        let m2 = swar_cand_mask(read_le_u64(s, chunk_start + off2), sp2);
        var hit = m1 & m2;
        while hit != 0 {
            let bit = 7 - (clz(hit) >> 3);
            let cand = chunk_start + bit;
            let end = cand + nlen;
            if cand >= 0 && end >= cand && end <= s.len && equal_short(s[cand..end], needle) {
                return cand;
            }
            hit ^= (1 as u64) << (((bit * 8) + 7) as u64);
        }
        i = chunk_start;
    }
    while i > 0 {
        i -= 1;
        let p1 = i + off1;
        let p2 = i + off2;
        let end = i + nlen;
        guard i >= 0 && p1 >= 0 && p1 < s.len && p2 >= 0 && p2 < s.len && end >= i && end <= s.len else {
            break;
        }
        if s[p1] == b1 && s[p2] == b2 && equal_short(s[i..end], needle) {
            return i;
        }
    }
    return -1;
}

// memchr background-frequency ranks (smaller = rarer).
const BYTE_RANK: u8[256] = [
    55, 52, 51, 50, 49, 48, 47, 46, 45, 103, 242, 66, 67, 229, 44, 43,
    42, 41, 40, 39, 38, 37, 36, 35, 34, 33, 56, 32, 31, 30, 29, 28,
    255, 148, 164, 149, 136, 160, 155, 173, 221, 222, 134, 122, 232, 202, 215, 224,
    208, 220, 204, 187, 183, 179, 177, 168, 178, 200, 226, 195, 154, 184, 174, 126,
    120, 191, 157, 194, 170, 189, 162, 161, 150, 193, 142, 137, 171, 176, 185, 167,
    186, 112, 175, 192, 188, 156, 140, 143, 123, 133, 128, 147, 138, 146, 114, 223,
    151, 249, 216, 238, 236, 253, 227, 218, 230, 247, 135, 180, 241, 233, 246, 244,
    231, 139, 245, 243, 251, 235, 201, 196, 240, 214, 152, 182, 205, 181, 127, 27,
    212, 211, 210, 213, 228, 197, 169, 159, 131, 172, 105, 80, 98, 96, 97, 81,
    207, 145, 116, 115, 144, 130, 153, 121, 107, 132, 109, 110, 124, 111, 82, 108,
    118, 141, 113, 129, 119, 125, 165, 117, 92, 106, 83, 72, 99, 93, 65, 79,
    166, 237, 163, 199, 190, 225, 209, 203, 198, 217, 219, 206, 234, 248, 158, 239,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
    255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255,
];

// Selects the two rarest bytes in needle based on background byte frequency.
fn rare_pair(needle: const u8[:]) -> i64, i64 {
    guard needle.len >= 2 else { return 0, 0; }
    var a: i64 = 0;
    var b: i64 = 1;
    if BYTE_RANK[needle[b]] < BYTE_RANK[needle[a]] { a = 1; b = 0; }
    let limit = min(needle.len, 255);
    for i in 2..limit {
        if BYTE_RANK[needle[i]] < BYTE_RANK[needle[a]] {
            b = a;
            a = i;
        } else if needle[i] != needle[a] && BYTE_RANK[needle[i]] < BYTE_RANK[needle[b]] {
            b = i;
        }
    }
    return a, b;
}

// Two-Way substring search state with critical factorization.
struct TwoWay {
    critical: i64,
    period:   i64,
    memory:   i64,
    bytes:    u64,
}

fn two_way_suffix(s: const u8[:], maximal: bool) -> i64, i64 {
    let n = s.len;
    var best:      i64 = 0;
    var period:    i64 = 1;
    var candidate: i64 = 1;
    var offset:    i64 = 0;
    while candidate + offset < n {
        let bi = best + offset;
        let ci = candidate + offset;
        guard bi >= 0 && bi < s.len && ci >= 0 && ci < s.len else { break; }
        let x = s[bi];
        let y = s[ci];
        if x == y {
            if offset + 1 == period {
                candidate += period;
                offset = 0;
            } else {
                offset += 1;
            }
        } else if (maximal && y > x) || (!maximal && y < x) {
            best = candidate;
            candidate += 1;
            period = 1;
            offset = 0;
        } else {
            candidate += offset + 1;
            offset = 0;
            period = candidate - best;
        }
    }
    return best, period;
}

inline fn make_two_way(s: const u8[:]) -> TwoWay {
    let a, ap = two_way_suffix(s, false);
    let b, bp = two_way_suffix(s, true);
    let critical = max(a, b);
    var period = if a > b { ap } else { bp };
    var small = critical * 2 < s.len;
    let per_end = period + critical;
    if small && critical >= 0 && critical <= s.len && period >= 0 && per_end >= period && per_end <= s.len {
        small = s[..critical] == s[period..per_end];
    } else {
        small = false;
    }
    if !small {
        let diff = s.len - critical;
        period = max(critical, diff);
    }
    var bits = 0 as u64;
    let rest = if small && period >= 0 && period <= s.len { s[..period] } else { s };
    for byte in rest {
        bits |= (1 as u64) << (byte & 63);
    }
    return TwoWay {
        critical: critical,
        period:   period,
        memory:   if small { s.len - period } else { 0 },
        bytes:    bits,
    };
}

inline fn two_way_match_right(needle: const u8[:], window: const u8[:], start_i: i64) -> i64 {
    var i = max(start_i, 0);
    let wlen = min(needle.len, window.len);
    for k in i..wlen {
        guard k < needle.len && k < window.len && needle[k] == window[k] else { break; }
        i = k + 1;
    }
    return i;
}

fn find_two_way_scan(haystack: const u8[:], needle: const u8[:], two: const TwoWay&, periodic: bool) -> i64 {
    let nlen = needle.len;
    guard nlen > 0 else { return 0; }
    guard nlen <= haystack.len else { return -1; }
    let last = haystack.len - nlen;
    var pos:    i64 = 0;
    var memory: i64 = 0;
    while pos >= 0 && pos <= last {
        let end = pos + nlen;
        let tail_idx = end - 1;
        guard end > pos && end <= haystack.len && tail_idx >= 0 && tail_idx < haystack.len else {
            break;
        }
        if two.bytes & ((1 as u64) << (haystack[tail_idx] & 63)) == 0 {
            pos += nlen;
            memory = 0;
            continue;
        }
        var i = if periodic { max(two.critical, memory) } else { two.critical };
        guard i >= 0 else { return -1; }
        let pi = pos + i;
        if i < nlen && pi >= 0 && pi < haystack.len && needle[i] != haystack[pi] {
            pos += i - two.critical + 1;
            memory = 0;
            continue;
        }
        let window = haystack[pos..end];
        if i < nlen {
            i = two_way_match_right(needle, window, i + 1);
        }
        if i < nlen {
            pos += i - two.critical + 1;
            memory = 0;
        } else {
            var j = min(two.critical, min(nlen, window.len));
            let stop = if periodic { memory } else { 0 };
            while j > stop && j > 0 && j <= needle.len && j <= window.len && needle[j - 1] == window[j - 1] {
                j -= 1;
            }
            if j <= stop { return pos; }
            pos += two.period;
            memory = two.memory;
        }
    }
    return -1;
}

fn find_two_way(haystack: const u8[:], needle: const u8[:]) -> i64 {
    guard needle.len > 0 else { return 0; }
    guard needle.len <= haystack.len else { return -1; }
    let two = make_two_way(needle);
    return if two.memory > 0 {
        find_two_way_scan(haystack, needle, two, true)
    } else {
        find_two_way_scan(haystack, needle, two, false)
    };
}

// Advances reverse suffix critical factorization by one comparison step.
//
// Example:
//   s = "abacaba", maximal = false, best = 6, period = 1, candidate = 5, offset = 0
//   returns: ok = true, best = 6, period = 2, candidate = 4, offset = 0
inline fn reverse_suffix_step(
    s:         const u8[:],
    maximal:   bool,
    best:      i64&,
    period:    i64&,
    candidate: i64&,
    offset:    i64&,
) -> bool {
    guard offset <= candidate else { return false; }
    let idx_x = sub_sat_i64(best, offset);
    let idx_y = sub_sat_i64(candidate, offset);
    guard idx_x >= 0 && idx_x < s.len && idx_y >= 0 && idx_y < s.len else { return false; }
    let x = s[idx_x];
    let y = s[idx_y];
    if x == y {
        if add_sat_i64(offset, 1) == period {
            guard candidate >= period else { return false; }
            candidate = sub_sat_i64(candidate, period);
            offset = 0;
        } else {
            offset = add_sat_i64(offset, 1);
        }
        return true;
    }
    if (maximal && y > x) || (!maximal && y < x) {
        best = candidate;
        if candidate < 1 {
            period = 1;
            return false;
        }
        candidate = sub_sat_i64(candidate, 1);
        period = 1;
        offset = 0;
        return true;
    }
    let adv = add_sat_i64(offset, 1);
    if candidate < adv {
        period = add_sat_i64(sub_sat_i64(best, candidate), adv);
        return false;
    }
    candidate = sub_sat_i64(candidate, adv);
    offset = 0;
    period = sub_sat_i64(best, candidate);
    return true;
}

fn reverse_suffix(s: const u8[:], maximal: bool) -> i64, i64 {
    let slen = s.len;
    var best = sub_sat_i64(slen, 1);
    var period: i64 = 1;
    var candidate = sub_sat_i64(slen, 2);
    var offset: i64 = 0;
    while candidate >= 0 && candidate < slen {
        let cont = reverse_suffix_step(s, maximal, best, period, candidate, offset);
        if !cont { break; }
    }
    let crit = sub_sat_i64(sub_sat_i64(slen, 1), best);
    return crit, period;
}

inline fn make_reverse_two_way(s: const u8[:]) -> TwoWay {
    let a, ap = reverse_suffix(s, false);
    let b, bp = reverse_suffix(s, true);
    let crit_rev = max(a, b);
    var period = if a > b { ap } else { bp };
    let slen = s.len;
    let rem_crit = sub_sat_i64(slen, crit_rev);
    var small = crit_rev < rem_crit;
    if small {
        let s1 = rem_crit;
        let s2 = sub_sat_i64(rem_crit, period);
        let e2 = sub_sat_i64(slen, period);
        if s1 >= 0 && s1 <= slen && s2 >= 0 && e2 <= slen && s2 <= e2 {
            small = s[s1..] == s[s2..e2];
        } else {
            small = false;
        }
    }
    if !small {
        period = max(crit_rev, rem_crit);
    }
    var bits = 0 as u64;
    let rp = max<i64>(0, min(period, slen));
    let rest = if small { s[..rp] } else { s };
    for byte in rest {
        bits |= (1 as u64) << (byte & 63);
    }
    let mem_val = sub_sat_i64(slen, period);
    return TwoWay {
        critical: rem_crit,
        period:   period,
        memory:   if small { mem_val } else { 0 },
        bytes:    bits,
    };
}

inline fn rfind_match_left(window: const u8[:], needle: const u8[:], start_i: i64) -> i64 {
    var i = min(start_i, min(needle.len, window.len));
    while i > 0 && i <= needle.len && i <= window.len && needle[i - 1] == window[i - 1] {
        i -= 1;
    }
    return i;
}

inline fn rfind_match_right(window: const u8[:], needle: const u8[:], start_j: i64, stop: i64) -> i64 {
    let limit = min(stop, min(needle.len, window.len));
    var j = max<i64>(start_j, 0);
    while j >= 0 && j < limit {
        guard j < needle.len && j < window.len && needle[j] == window[j] else { break; }
        j += 1;
    }
    return j;
}

inline fn rfind_two_way_step(
    haystack: const u8[:],
    needle:   const u8[:],
    two:      const TwoWay&,
    periodic: bool,
    base:     i64&,
    memory:   i64&,
) -> bool {
    let nlen = needle.len;
    let b0 = base;
    let end = b0 + nlen;
    guard nlen > 0 && b0 >= 0 && end > b0 && end <= haystack.len else {
        base = -1;
        return false;
    }
    let ucrit = two.critical;
    let window = haystack[b0..end];
    guard window.len > 0 else {
        base = -1;
        return false;
    }
    if (two.bytes & ((1 as u64) << (window[0] & 63))) == 0 {
        base -= nlen;
        memory = nlen;
        return false;
    }
    let start_i = if periodic { min(ucrit, memory) } else { ucrit };
    let i = rfind_match_left(window, needle, start_i);
    if i > 0 {
        base -= (ucrit - i) + 1;
        memory = nlen;
        return false;
    }
    let stop = if periodic { memory } else { nlen };
    let j = rfind_match_right(window, needle, ucrit, stop);
    if j >= stop { return true; }
    base -= two.period;
    memory = nlen - two.memory;
    return false;
}

fn rfind_two_way_scan(haystack: const u8[:], needle: const u8[:], two: const TwoWay&, periodic: bool) -> i64 {
    let nlen = needle.len;
    let hlen = haystack.len;
    var memory = nlen;
    var base = sub_sat_i64(hlen, nlen);
    while base >= 0 && base < hlen {
        let matched = rfind_two_way_step(haystack, needle, two, periodic, base, memory);
        if matched { return base; }
    }
    return -1;
}

// Searches for needle in haystack in reverse using Crochemore-Perrin Two-Way factorization.
//
// Example:
//   haystack = "aaabbbccc---long_boundary_needle_33_bytes---xx---long_boundary_needle_33_bytes---zz"
//   needle = "---long_boundary_needle_33_bytes---"
//   returns: 46
fn rfind_two_way(haystack: const u8[:], needle: const u8[:]) -> i64 {
    let two = make_reverse_two_way(needle);
    return if two.memory > 0 {
        rfind_two_way_scan(haystack, needle, two, true)
    } else {
        rfind_two_way_scan(haystack, needle, two, false)
    };
}

// O(1) 3-probe pair picker for short haystacks: picks the rarest primary byte from {0, mid, last}.
checkfree fn fast_pair_offsets(needle: const u8[:]) -> i64, i64 {
    let last = needle.len - 1;
    let mid = needle.len >> 1;
    let r0 = BYTE_RANK[needle[0]];
    let rm = BYTE_RANK[needle[mid]];
    let rl = BYTE_RANK[needle[last]];
    if r0 <= rm && r0 <= rl {
        return 0, if rl <= rm { last } else { mid };
    }
    if rl <= rm {
        return last, if r0 <= rm { 0 } else { mid };
    }
    return mid, if r0 <= rl { 0 } else { last };
}

// Searches for needle in haystack using 64-bit SWAR packed-pair (<= 32 bytes) or Two-Way (> 32 bytes).
// Returns the 0-based byte index of the first match, or -1 if not found.
fn find(haystack: const u8[:], needle: const u8[:]) -> i64 {
    guard needle.len <= haystack.len else { return -1; }
    guard needle.len > 0 else { return 0; }
    if needle.len == 1 {
        return index_of_byte(haystack, needle[0]);
    }
    if needle.len <= 32 {
        var a: i64 = 0;
        var b: i64 = needle.len - 1;
        if haystack.len >= 512 {
            a, b = rare_pair(needle);
        } else {
            a, b = fast_pair_offsets(needle);
        }
        guard a >= 0 && a < needle.len && b >= 0 && b < needle.len else { return -1; }
        return find_pair_swar(haystack, needle[a], a, needle[b], b, needle);
    }
    return find_two_way(haystack, needle);
}

// Searches for needle in haystack in reverse.
// Returns the 0-based byte index of the last match, or -1 if not found.
fn rfind(haystack: const u8[:], needle: const u8[:]) -> i64 {
    guard needle.len <= haystack.len else { return -1; }
    guard needle.len > 0 else { return haystack.len; }
    if needle.len == 1 {
        return last_index_of_byte(haystack, needle[0]);
    }
    if needle.len <= 32 {
        let a, b = rare_pair(needle);
        guard a >= 0 && a < needle.len && b >= 0 && b < needle.len else { return -1; }
        return rfind_pair_swar(haystack, needle[a], a, needle[b], b, needle);
    }
    return rfind_two_way(haystack, needle);
}

// Checks whether haystack contains needle as a contiguous subslice.
fn contains(haystack: const u8[:], needle: const u8[:]) -> bool {
    return find(haystack, needle) >= 0;
}

// Scans slice 8 bytes at a time in 1 CPU cycle using SWAR hasLess(word, 32) (uWebSockets HttpParser.h).
// Returns the index of the first control character (< 32, e.g. \r, \n, \t, \0), or s.len if none found.
checkfree inline fn swar_find_ctl(s: const u8[:]) -> i64 {
    var rest = s;
    while rest.len >= 8 {
        let w = read_le_u64(rest, 0);
        let m = (w - 0x2020202020202020) & (~w) & 0x8080808080808080;
        if m != 0 {
            return (s.len - rest.len) + (ctz(m) >> 3);
        }
        rest = rest[8..];
    }
    for b, k in rest {
        if b < 32 { return (s.len - rest.len) + k; }
    }
    return s.len;
}

// High-speed CRLFCRLF (\r\n\r\n) HTTP header delimiter scanner using AVX2 memchr/SWAR + 32-bit match.
// Returns the index of the first '\r' in \r\n\r\n, or -1 if not found.
inline fn fast_find_crlfcrlf(s: const u8[:]) -> i64 {
    let n = s.len;
    guard n >= 4 else { return -1; }
    let limit = n - 4;
    var i: i64 = 0;
    while i >= 0 && i <= limit {
        let end = limit + 1;
        guard end >= i && end <= s.len else { return -1; }
        let rel = index_of_byte(s[i..end], '\r');
        if rel < 0 { return -1; }
        let pos = i + rel;
        if read_le_u32(s, pos) == 0x0A0D0A0D {
            return pos;
        }
        i = pos + 1;
    }
    return -1;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 3492 Bootstring/Punycode encoder and RFC 1035 / RFC 5891 IDNA DNS label validation.
namespace wing_core;

import std;
import core.url.nfc;

const PUNYCODE_BASE:         u32 = 36;
const PUNYCODE_TMIN:         u32 = 1;
const PUNYCODE_TMAX:         u32 = 26;
const PUNYCODE_SKEW:         u32 = 38;
const PUNYCODE_DAMP:         u32 = 700;
const PUNYCODE_INITIAL_BIAS: u32 = 72;
const PUNYCODE_INITIAL_N:    u32 = 128;
const PUNYCODE_DIGITS: u8[36] = [
    'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm',
    'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9',
];

fn punycode_adapt(delta_in: u32, numpoints: u32, firsttime: bool) -> u32 {
    let d0 = if firsttime { delta_in / PUNYCODE_DAMP } else { delta_in >> 1 };
    var delta = d0 + (d0 / max(numpoints, 1));
    var k: u32 = 0;
    while delta > 455 {
        delta /= 35;
        k += PUNYCODE_BASE;
    }
    return k + ((36 * delta) / (delta + PUNYCODE_SKEW));
}

fn punycode_emit_delta(q_in: u32, bias: u32, out_ace: u8[..63]&) -> bool {
    var q = q_in;
    var k = PUNYCODE_BASE;
    loop {
        let t = if k <= bias {
            PUNYCODE_TMIN
        } else if k >= bias + PUNYCODE_TMAX {
            PUNYCODE_TMAX
        } else {
            k - bias
        };
        if q < t { break; }
        let base_minus_t = PUNYCODE_BASE - t;
        let q_minus_t = q - t;
        let digit = min(t + (q_minus_t % base_minus_t), 35);
        guard out_ace.try_push(PUNYCODE_DIGITS[digit]) else { return false; }
        q = q_minus_t / base_minus_t;
        k += PUNYCODE_BASE;
    }
    return out_ace.try_push(PUNYCODE_DIGITS[min(q, 35)]);
}

inline fn has_valid_punycode_hyphens(cps: const u32[:], check_ext: bool) -> bool {
    let hyphen: u32 = '-';
    guard cps.len > 0 && cps[0] != hyphen && cps[cps.len - 1] != hyphen else { return false; }
    if check_ext && cps.len >= 4 {
        if cps[2] == hyphen && cps[3] == hyphen { return false; }
    }
    return true;
}

struct Uts46FoldRange {
    lo:    u32,
    hi:    u32,
    step:  u32,
    delta: i32,
}

const UTS46_FOLD_RANGES: Uts46FoldRange[22] = [
    Uts46FoldRange { lo: 'A', hi: 'Z', step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x00C0, hi: 0x00D6, step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x00D8, hi: 0x00DE, step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x0100, hi: 0x012E, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x0132, hi: 0x0136, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x0139, hi: 0x0147, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x014A, hi: 0x0176, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x0179, hi: 0x017D, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x0391, hi: 0x03A1, step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x03A3, hi: 0x03AB, step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x0400, hi: 0x040F, step: 1, delta: 80 },
    Uts46FoldRange { lo: 0x0410, hi: 0x042F, step: 1, delta: 32 },
    Uts46FoldRange { lo: 0x0460, hi: 0x0480, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x048A, hi: 0x04BE, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x04C0, hi: 0x04C0, step: 1, delta: 15 },
    Uts46FoldRange { lo: 0x04C1, hi: 0x04CD, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x04D0, hi: 0x04FE, step: 2, delta: 1 },
    Uts46FoldRange { lo: 0x0531, hi: 0x0556, step: 1, delta: 48 },
    Uts46FoldRange { lo: 0xFF0D, hi: 0xFF0D, step: 1, delta: -65248 },
    Uts46FoldRange { lo: 0xFF10, hi: 0xFF19, step: 1, delta: -65248 },
    Uts46FoldRange { lo: 0xFF21, hi: 0xFF3A, step: 1, delta: -65216 },
    Uts46FoldRange { lo: 0xFF41, hi: 0xFF5A, step: 1, delta: -65248 },
];

fn uts46_fold_non_ascii(cp: u32) -> u32 {
    let exact: u32 = match cp {
        0x1E9E => 0x00DF,
        0x0178 => 0x00FF,
        0x2126 => 0x03C9,
        0x212A => 'k',
        0x212B => 0x00E5,
        _ => 0,
    };
    if exact != 0 { return exact; }
    for &r in UTS46_FOLD_RANGES {
        if cp >= r.lo && cp <= r.hi && (r.step == 1 || ((cp - r.lo) & 1) == 0) {
            return ((cp as i64) + r.delta) as u32;
        }
    }
    return cp;
}

// Applies UTS #46 case-folding and fullwidth ASCII normalization to a Unicode scalar.
//
// Example:
//   cp = 0x00DC ('Ü') -> returns 0x00FC ('ü')
inline fn uts46_fold_codepoint(cp: u32) -> u32 {
    if cp < 0x80 {
        return if cp >= 'A' && cp <= 'Z' { cp + 32 } else { cp };
    }
    return uts46_fold_non_ascii(cp);
}

inline fn uts46_is_label_separator(cp: u32) -> bool {
    return cp == '.' || cp == 0x3002 || cp == 0xFF0E || cp == 0xFF61;
}

inline fn append_utf8_scalar<B>(cp: u32, out: B&) -> bool {
    if cp < 0x80 {
        return out.try_push(cp as u8);
    }
    if cp < 0x800 {
        return out.try_push((0xC0 | (cp >> 6)) as u8) &&
            out.try_push((0x80 | (cp & 0x3F)) as u8);
    }
    if cp < 0x10000 {
        return out.try_push((0xE0 | (cp >> 12)) as u8) &&
            out.try_push((0x80 | ((cp >> 6) & 0x3F)) as u8) &&
            out.try_push((0x80 | (cp & 0x3F)) as u8);
    }
    return out.try_push((0xF0 | (cp >> 18)) as u8) &&
        out.try_push((0x80 | ((cp >> 12) & 0x3F)) as u8) &&
        out.try_push((0x80 | ((cp >> 6) & 0x3F)) as u8) &&
        out.try_push((0x80 | (cp & 0x3F)) as u8);
}

fn punycode_extract_codepoints(utf8_label: const u8[:], cps: u32[..63]&, has_non_ascii: bool&) -> bool {
    var rem = utf8_label;
    while rem.len > 0 {
        let cp, sz, ok = decode_utf8(rem);
        guard ok && sz > 0 && sz <= rem.len else { return false; }
        var norm_cp = uts46_fold_codepoint(cp as u32);
        if norm_cp < 0x80 {
            let b = norm_cp as u8;
            guard is_ascii_alphanumeric(b) || b == '-' else { return false; }
        } else {
            guard is_valid_decoded_non_ascii_scalar(norm_cp) else { return false; }
            has_non_ascii = true;
        }
        guard cps.try_push(norm_cp) else { return false; }
        rem = rem[sz..];
    }
    return has_valid_punycode_hyphens(cps[..], has_non_ascii);
}

fn punycode_copy_basic_codepoints(cps: const u32[:], out_ace: u8[..63]&) -> u32, bool {
    var basic_count: u32 = 0;
    for c in cps {
        if c < 0x80 {
            guard out_ace.try_push(c as u8) else { return 0, false; }
            basic_count += 1;
        }
    }
    if basic_count > 0 {
        guard out_ace.try_push('-') else { return 0, false; }
    }
    return basic_count, true;
}

fn punycode_find_next_min_cp(cps: const u32[:], n: u32) -> u32 {
    var m: u32 = 0xFFFFFFFF;
    for c in cps {
        if c >= n && c < m { m = c; }
    }
    return m;
}

fn punycode_step_non_basic(
    cps:         const u32[:],
    n:           u32,
    basic_count: u32,
    delta:       u32&,
    bias:        u32&,
    h:           u32&,
    out_ace:     u8[..63]&,
) -> bool {
    for c in cps {
        if c < n {
            guard delta < 0xFFFFFFFF else { return false; }
            delta += 1;
        } else if c == n {
            guard punycode_emit_delta(delta, bias, out_ace) else { return false; }
            let next_h = h + 1;
            bias = punycode_adapt(delta, next_h, h == basic_count);
            delta = 0;
            h = next_h;
        }
    }
    return true;
}

fn punycode_encode_non_ascii_cps(cps: const u32[:], out_ace: u8[..63]&) -> bool {
    out_ace.clear();
    guard out_ace.try_append("xn--") else { return false; }
    let basic_count, ok_basic = punycode_copy_basic_codepoints(cps, out_ace);
    guard ok_basic else { return false; }

    var n = PUNYCODE_INITIAL_N;
    var delta: u32 = 0;
    var bias = PUNYCODE_INITIAL_BIAS;
    var h = basic_count;
    let total_cp = cps.len as u32;
    while h < total_cp {
        let m = punycode_find_next_min_cp(cps, n);
        guard m >= n && (m - n) <= (0xFFFFFFFF - delta) / (h + 1) else { return false; }
        delta += (m - n) * (h + 1);
        n = m;
        guard punycode_step_non_basic(cps, n, basic_count, delta, bias, h, out_ace) else { return false; }
        guard delta < 0xFFFFFFFF else { return false; }
        delta += 1;
        n += 1;
    }
    return true;
}

// Fast path for pure-ASCII DNS labels: returns 1 if encoded ok, 0 if non-ASCII seen, -1 if invalid.
fn try_encode_ascii_label(utf8_label: const u8[:], out_ace: u8[..63]&) -> i32 {
    let n = utf8_label.len;
    guard n > 0 else { return -1; }
    for b in utf8_label {
        if b >= 0x80 {
            out_ace.clear();
            return 0;
        }
        let low = if b >= 'A' && b <= 'Z' { b | 0x20 } else { b };
        guard n <= 63 && (is_ascii_alphanumeric(low) || low == '-') else {
            out_ace.clear();
            return -1;
        }
        out_ace.push(low);
    }
    guard out_ace.len > 0 && out_ace[0] != '-' && out_ace[out_ace.len - 1] != '-' else {
        out_ace.clear();
        return -1;
    }
    return 1;
}

// Encodes a single UTF-8 domain label into an ASCII/ACE Punycode label (`xn--...`, RFC 3492).
//
// Example:
//   utf8_label = "\xE4\xB8\xAD\xE5\x9B\xBD", out_ace = []
//   returns: true, out_ace = "xn--fiqs8s"
fn punycode_encode_label(utf8_label: const u8[:], out_ace: u8[..63]&) -> bool {
    out_ace.clear();
    let ascii_rc = try_encode_ascii_label(utf8_label, out_ace);
    if ascii_rc < 0 { return false; }
    if ascii_rc > 0 {
        if out_ace.len >= 4 && out_ace[2] == '-' && out_ace[3] == '-' {
            guard out_ace[0] == 'x' && out_ace[1] == 'n' && is_valid_punycode_ace_body(out_ace[4..]) else {
                out_ace.clear();
                return false;
            }
        }
        return true;
    }
    guard validate_utf8(utf8_label) else { return false; }
    var cps: u32[..63] = [];
    var has_non_ascii = false;
    guard punycode_extract_codepoints(utf8_label, cps, has_non_ascii) else { return false; }
    if !has_non_ascii {
        for c in cps {
            guard out_ace.try_push(c as u8) else {
                out_ace.clear();
                return false;
            }
        }
        guard validate_punycode_label(out_ace[..]) else {
            out_ace.clear();
            return false;
        }
        return true;
    }
    guard punycode_encode_non_ascii_cps(cps[..], out_ace) else {
        out_ace.clear();
        return false;
    }
    return true;
}

inline fn maybe_ip_address_literal(host: const u8[:]) -> bool {
    guard host.len > 0 else { return false; }
    let b0 = host[0];
    return (b0 >= '0' && b0 <= '9') || b0 == '[' || contains_byte(host, ':');
}

// Normalizes a UTF-8 or ASCII domain into lowercase Punycode/ACE (`xn--...`) labels (RFC 3492).
//
// Example:
//   utf8_domain = "Example.\xE4\xB8\xAD\xE5\x9B\xBD", out_ace = []
//   returns: true, out_ace = "example.xn--fiqs8s"
fn punycode_encode_domain(utf8_domain: const u8[:], out_ace: u8[..256]&) -> bool {
    var committed = false;
    defer if !committed { out_ace.clear(); };
    out_ace.clear();
    let total = utf8_domain.len;
    guard total > 0 && total <= 253 else { return false; }
    guard utf8_domain[0] != '.' && utf8_domain[total - 1] != '.' else { return false; }
    guard !maybe_ip_address_literal(utf8_domain) || !is_ip_address_literal(utf8_domain) else {
        return false;
    }
    var rem = utf8_domain;
    while rem.len > 0 {
        let label, tail, _ = rem.split_once_byte('.');
        guard label.len > 0 else { return false; }
        var label_ace: u8[..63] = [];
        guard punycode_encode_label(label, label_ace) else { return false; }
        if out_ace.len > 0 {
            guard out_ace.try_push('.') else { return false; }
        }
        guard out_ace.try_append(label_ace[..]) else { return false; }
        rem = tail;
    }
    guard out_ace.len <= 253 else { return false; }
    committed = true;
    return true;
}

// Normalizes UTS #46 label separators (U+3002, U+FF0E, U+FF61 -> '.') and case-folds scalars,
// then converts to Punycode/ACE (`xn--...`) via `punycode_encode_domain`.
//
// Example:
//   utf8_domain = "Bücher\xE3\x80\x82example", out_ace = []
//   returns: true, out_ace = "xn--bcher-kva.example"
fn uts46_to_ascii_domain(utf8_domain: const u8[:], out_ace: u8[..256]&) -> bool {
    var committed = false;
    defer if !committed { out_ace.clear(); };
    out_ace.clear();
    guard utf8_domain.len > 0 && validate_utf8(utf8_domain) else { return false; }

    var mapped_cps: u32[..256] = [];
    var rem = utf8_domain;
    while rem.len > 0 {
        let cp, sz, ok = decode_utf8(rem);
        guard ok && sz > 0 && sz <= rem.len else { return false; }
        let raw_cp = cp as u32;
        if uts46_is_label_separator(raw_cp) {
            guard mapped_cps.try_push('.' as u32) else { return false; }
        } else {
            let matched_multi, ok_multi = try_append_uts46_multi_map(raw_cp, mapped_cps);
            guard ok_multi else { return false; }
            if !matched_multi {
                guard mapped_cps.try_push(uts46_fold_codepoint(raw_cp)) else { return false; }
            }
        }
        rem = rem[sz..];
    }
    var nfc_cps: u32[..256] = [];
    guard nfc_normalize_scalars(mapped_cps[..], nfc_cps) else { return false; }
    var norm_utf8: u8[..512] = [];
    for cp in nfc_cps {
        guard append_utf8_scalar(cp, norm_utf8) else { return false; }
    }
    let ok_enc = punycode_encode_domain(norm_utf8[..], out_ace);
    committed = ok_enc;
    return ok_enc;
}

fn punycode_base36_digit(b: u8) -> i32 {
    if b >= 'a' && b <= 'z' { return (b - 'a'); }
    if b >= 'A' && b <= 'Z' { return (b - 'A'); }
    if b >= '0' && b <= '9' { return (b - '0' + 26); }
    return -1;
}

fn is_valid_punycode_basic_prefix(prefix: const u8[:]) -> bool {
    for b in prefix {
        let is_low = (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-';
        guard is_low else { return false; }
    }
    return true;
}

// Decodes one variable-length Bootstring integer delta from `ace_body[pos..]` (RFC 3492 Section 6.2).
// Leaves `pos` unchanged if decoding fails.
//
// Example:
//   ace_body = "kva", pos = 0, i = 0, bias = 72
//   returns: ok = true, pos = 3, i = 745
fn punycode_decode_delta(
    ace_body: const u8[:],
    pos:      i64&,
    i:        u32&,
    bias:     u32,
) -> bool {
    let saved_pos = pos;
    let saved_i = i;
    var committed = false;
    defer if !committed { pos = saved_pos; i = saved_i; };

    var w: u32 = 1;
    var k = PUNYCODE_BASE;
    let body_len = ace_body.len;
    var p = pos;
    loop {
        guard p >= 0 && p < body_len else { return false; }
        let d_raw = punycode_base36_digit(ace_body[p]);
        guard d_raw >= 0 else { return false; }
        let d = d_raw as u32;
        p += 1;

        guard d <= (0xFFFFFFFF - i) / w else { return false; }
        i += d * w;

        let t = if k <= bias {
            PUNYCODE_TMIN
        } else if k >= bias + PUNYCODE_TMAX {
            PUNYCODE_TMAX
        } else {
            k - bias
        };
        if d < t { break; }

        let base_minus_t = PUNYCODE_BASE - t;
        guard w <= 0xFFFFFFFF / base_minus_t else { return false; }
        w *= base_minus_t;
        k += PUNYCODE_BASE;
    }
    pos = p;
    committed = true;
    return true;
}

inline fn is_valid_decoded_non_ascii_scalar(cp: u32) -> bool {
    guard cp > 0x9F && cp <= 0x10FFFF && (cp < 0xD800 || cp > 0xDFFF) else { return false; }
    guard (cp & 0xFFFE) != 0xFFFE && !(cp >= 0xFDD0 && cp <= 0xFDEF) else { return false; }
    guard cp != 0x00AD && cp != 0xFFFD && cp != 0xFEFF else { return false; }
    guard cp != 0x3002 && cp != 0xFF0E && cp != 0xFF61 else { return false; }
    // Defense(uts46-fullwidth-delims): Reject unmapped fullwidth ASCII (U+FF01..U+FF5E) so delimiters
    // ('＠', '／', '＼', '：', '？', '＃', '％', '［', '］') cannot encode into xn-- labels. Valid
    // fullwidth LDH chars (-, 0-9, A-Z, a-z, .) fold/map to ASCII before reaching this check.
    guard !(cp >= 0xFF01 && cp <= 0xFF5E) else { return false; }
    return !(cp == 0x200B || (cp >= 0x200E && cp <= 0x200F) ||
        (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2060 && cp <= 0x206F));
}

inline fn insert_punycode_cp(u_cps: u32[..63]&, idx: i64, cp: u32) -> bool {
    guard idx >= 0 && idx <= u_cps.len && u_cps.len < 63 else { return false; }
    guard u_cps.try_push(0) else { return false; }
    var k = u_cps.len - 1;
    while k > idx {
        u_cps[k] = u_cps[k - 1];
        k -= 1;
    }
    guard idx < u_cps.len else { return false; }
    u_cps[idx] = cp;
    return true;
}

fn push_punycode_basic_cps(prefix: const u8[:], u_cps: u32[..63]&) -> bool {
    guard is_valid_punycode_basic_prefix(prefix) else { return false; }
    for b in prefix {
        guard u_cps.try_push(b as u32) else { return false; }
    }
    return true;
}

// Decodes the next Punycode delta and inserts the resulting non-ASCII code point into `u_cps`.
//
// Example:
//   ace_body = "bcher-kva", pos = 6, i = 0, n = 128, bias = 72, out_len = 5
//   returns: true (advances `pos` and updates `i`, `n`, `bias`, `out_len`)
inline fn punycode_decode_next_cp(
    ace_body: const u8[:],
    pos:      i64&,
    i:        u32&,
    n:        u32&,
    bias:     u32&,
    out_len:  u32&,
    u_cps:    u32[..63]&,
) -> bool {
    let oldi = i;
    guard punycode_decode_delta(ace_body, pos, i, bias) else { return false; }
    let next_len = out_len + 1;
    guard next_len <= 63 else { return false; }
    bias = punycode_adapt(i - oldi, next_len, oldi == 0);
    let q_n = i / next_len;
    guard n <= 0x10FFFF && q_n <= 0x10FFFF - n else { return false; }
    n += q_n;
    guard is_valid_decoded_non_ascii_scalar(n) else { return false; }
    let ins_idx = i % next_len;
    guard insert_punycode_cp(u_cps, ins_idx, n) else { return false; }
    i = ins_idx + 1;
    out_len = next_len;
    return true;
}

// Defense(punycode-canonical-uts46): Reject non-canonical xn-- labels whose decoded scalars
// differ after UTS #46 mapping (label separators rejected, multi-maps + folding applied) and NFC.
fn is_canonical_uts46_nfc_cps(u_cps: const u32[:]) -> bool {
    var mapped: u32[..256] = [];
    for cp in u_cps {
        guard !uts46_is_label_separator(cp) else { return false; }
        let matched_multi, ok_multi = try_append_uts46_multi_map(cp, mapped);
        guard ok_multi else { return false; }
        if !matched_multi {
            guard mapped.try_push(uts46_fold_codepoint(cp)) else { return false; }
        }
    }
    var nfc: u32[..256] = [];
    guard nfc_normalize_scalars(mapped[..], nfc) && nfc.len == u_cps.len else { return false; }
    for i in nfc.len {
        guard i < u_cps.len && nfc[i] == u_cps[i] else { return false; }
    }
    return true;
}

// Validates that `ace_body` (after `xn--`) is a canonical RFC 3492 Bootstring encoding
// whose decoded U-label contains at least one valid non-ASCII scalar, no uppercase ASCII,
// no controls or disallowed format chars, valid hyphen placement, and matches roundtrip encoding.
//
// Example:
//   ace_body = "bcher-kva"
//   returns: true
fn is_valid_punycode_ace_body(ace_body: const u8[:]) -> bool {
    let body_len = ace_body.len;
    guard body_len > 0 else { return false; }
    let delim = last_index_of_byte(ace_body, '-');
    // RFC 3492 Section 3.1: Delimiter '-' MUST NOT appear at index 0 with empty basic-char prefix.
    guard delim != 0 else { return false; }
    let basic_len = max(0, delim) as u32;
    var u_cps: u32[..63] = [];
    if delim > 0 && delim < body_len {
        guard push_punycode_basic_cps(ace_body[..delim], u_cps) else { return false; }
    }
    var pos = max(0, delim + 1);
    guard pos < body_len else { return false; }

    var out_len = basic_len;
    var n = PUNYCODE_INITIAL_N;
    var i: u32 = 0;
    var bias = PUNYCODE_INITIAL_BIAS;

    while pos < body_len {
        guard punycode_decode_next_cp(ace_body, pos, i, n, bias, out_len, u_cps) else {
            return false;
        }
    }
    guard out_len > basic_len && has_valid_punycode_hyphens(u_cps[..], true) else { return false; }
    guard is_canonical_uts46_nfc_cps(u_cps[..]) else { return false; }
    var re_ace: u8[..63] = [];
    guard punycode_encode_non_ascii_cps(u_cps[..], re_ace) else { return false; }
    return re_ace.len == 4 + body_len && re_ace[4..].eq_ascii_fold(ace_body);
}

// CVE-2026-39821 defense: Validates an ACE / Punycode label starting with "xn--"
// and enforces RFC 952 / RFC 1123 STD3 LDH + CheckHyphens rules on all labels.
// Defense(idna-punycode-strict): Rejects pure-ASCII xn-- labels ending in '-' and invalid IDNA
// domain label bounds.
fn validate_punycode_label(label: const u8[:]) -> bool {
    guard label.len > 0 && label.len <= 63 else { return false; }
    guard label[0] != '-' && label[label.len - 1] != '-' else { return false; }
    for b in label {
        guard is_ascii_alphanumeric(b) || b == '-' else { return false; }
    }
    if label.len < 4 { return true; }
    guard label[2] == '-' && label[3] == '-' else { return true; }
    let ace_body, is_xn = strip_prefix_fold(label, "xn--");
    guard is_xn else { return false; }
    return is_valid_punycode_ace_body(ace_body);
}

// CVE-2026-97044 defense: Validates FQDN wire bounds for internationalized domain names.
// Enforces that every label is <= 63 bytes, all Punycode labels are valid non-ASCII encodings,
// and total encoded domain length does not exceed 253 bytes.
fn validate_idna_domain_bounds(domain: const u8[:]) -> bool {
    let total = domain.len;
    guard total > 0 && total <= 253 && domain[total - 1] != '.' else { return false; }
    var rem = domain;
    while rem.len > 0 {
        let label, tail, _ = rem.split_once_byte('.');
        guard label.len > 0 && validate_punycode_label(label) else { return false; }
        rem = tail;
    }
    return true;
}

// Go #78760 / CVE-2026-39821 & CVE-2026-97044: Reject invalid ACE/Punycode labels and
// enforce STD3 LDH + CheckHyphens + RFC 1035 DNS label (<= 63B) and total domain (<= 253B) limits.
fn validate_host_punycode_labels(host_str: const u8[:]) -> bool {
    if host_str.len == 0 { return true; }
    let trimmed, _ = strip_suffix(host_str, ".");
    return validate_idna_domain_bounds(trimmed);
}

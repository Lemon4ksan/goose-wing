// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Base64 and Base64URL encoding & decoding (RFC 4648).
// Zero-heap allocation when writing into preallocated or bounded buffers.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.math;
import core.ufcs_base;
import core.crypto.ct;

namespace core = wing_core;

// ---- base64url codec (rfc 4648 section 5, unpadded) ------------------------

// Constant-time Base64/Base64URL sextet encoder (RFC 4648, zero LUT cache side-channel).
checkfree inline fn base64_encode_common_sextet(v: u32, ch62: u32, ch63: u32) -> u8 {
    let x = v & 63;
    let m_up = 0 - ((x - 26) >> 31);
    let m_lo = 0 - (((25 - x) & (x - 52)) >> 31);
    let m_num = 0 - (((51 - x) & (x - 62)) >> 31);
    let m_62 = 0 - (~((x - 62) | (62 - x)) >> 31);
    let m_63 = 0 - (~((x - 63) | (63 - x)) >> 31);
    let res = (m_up & (x + 65)) |
              (m_lo & (x + 71)) |
              (m_num & (x - 4)) |
              (m_62 & ch62) |
              (m_63 & ch63);
    return (res & 0xFF) as u8;
}

// Constant-time Base64/Base64URL character decoder (RFC 4648, zero LUT cache side-channel).
checkfree inline fn base64_decode_sextet(ch: u8, ch62: u32, ch63: u32) -> i32 {
    let c: u32 = ch;
    let m_up = 0 - (~((c - 65) | (90 - c)) >> 31);
    let m_lo = 0 - (~((c - 97) | (122 - c)) >> 31);
    let m_num = 0 - (~((c - 48) | (57 - c)) >> 31);
    let m_62 = 0 - (~((c - ch62) | (ch62 - c)) >> 31);
    let m_63 = 0 - (~((c - ch63) | (ch63 - c)) >> 31);
    let valid = m_up | m_lo | m_num | m_62 | m_63;
    let res = (m_up & (c - 65)) |
              (m_lo & (c - 71)) |
              (m_num & (c + 4)) |
              (m_62 & 62) |
              (m_63 & 63);
    return if valid != 0 { res as i32 } else { -1 };
}

inline fn base64_encode_tail<B>(
    tail:   const u8[:],
    ch62:   u32,
    ch63:   u32,
    padded: bool,
    out:    B&,
) -> bool {
    if tail.len == 1 {
        let n = (tail[0] as u32) << 16;
        let chunk: u8[4] = [
            base64_encode_common_sextet(n >> 18, ch62, ch63),
            base64_encode_common_sextet(n >> 12, ch62, ch63),
            '=',
            '=',
        ];
        if padded { return out.try_append(chunk[..]); }
        return out.try_append(chunk[..2]);
    }
    if tail.len == 2 {
        let n = ((tail[0] as u32) << 16) | ((tail[1] as u32) << 8);
        let chunk: u8[4] = [
            base64_encode_common_sextet(n >> 18, ch62, ch63),
            base64_encode_common_sextet(n >> 12, ch62, ch63),
            base64_encode_common_sextet(n >> 6, ch62, ch63),
            '=',
        ];
        if padded { return out.try_append(chunk[..]); }
        return out.try_append(chunk[..3]);
    }
    return true;
}

// Constant-time unit-stride Base64/Base64URL sextet block encoder (96 B -> 128 B, zero LUT).
checkfree simd fn base64_encode_96_simd(
    src: const u8[:],
    sx:  u8[128]&,
    dst: u8[128]&,
    d62: u8,
    d63: u8,
) {
    guard src.len >= 96 else { return; }
    var i: i64 = 0;
    var o: i64 = 0;
    for _ in 32 {
        guard i >= 0 && i <= src.len - 3 && o >= 0 && o <= sx.len - 4 else { break; }
        let b0 = src[i];
        let b1 = src[i + 1];
        let b2 = src[i + 2];
        sx[o] = b0 >> 2;
        sx[o + 1] = ((b0 & 0x03) << 4) | (b1 >> 4);
        sx[o + 2] = ((b1 & 0x0F) << 2) | (b2 >> 6);
        sx[o + 3] = b2 & 0x3F;
        i += 3;
        o += 4;
    }
    for k in 128 {
        let x = sx[k];
        let ge26: u8 = 0 - ((25 - x) >> 7);
        let ge52: u8 = 0 - ((51 - x) >> 7);
        let eq62: u8 = 0 - (~((x - 62) | (62 - x)) >> 7);
        let eq63: u8 = 0 - (~((x - 63) | (63 - x)) >> 7);
        dst[k] = x + 65 + (ge26 & 6) - (ge52 & 75) + (eq62 & d62) + (eq63 & d63);
    }
}

fn base64_encode_simd_chunks<B>(
    data:   const u8[:],
    groups: i64,
    d62:    u8,
    d63:    u8,
    out:    B&,
) -> i64, bool {
    var sx:  u8[128] = [0; 128];
    var dst: u8[128] = [0; 128];
    defer secure_zeroize_slice(sx[..]);
    defer secure_zeroize_slice(dst[..]);
    var g: i64 = 0;
    while g + 32 <= groups {
        let off = g * 3;
        guard off >= 0 && off <= data.len - 96 else { break; }
        base64_encode_96_simd(data[off..off + 96], sx, dst, d62, d63);
        guard out.try_append(dst[..]) else { return g, false; }
        g += 32;
    }
    return g, true;
}

fn base64_encode_tail_groups<B>(
    data:       const u8[:],
    start_g:    i64,
    rem_groups: i64,
    ch62:       u32,
    ch63:       u32,
    out:        B&,
) -> bool {
    var small:    u8[32] = [0; 32];
    var max_used: i64    = 0;
    defer if max_used > 0 && max_used <= small.len {
        secure_zeroize_slice(small[..max_used]);
    };
    var done: i64 = 0;
    while done < rem_groups {
        let take = min(8, rem_groups - done);
        let batch_bytes = take * 4;
        guard batch_bytes >= 0 && batch_bytes <= small.len else { return false; }
        if batch_bytes > max_used { max_used = batch_bytes; }
        for r in take {
            let n = goose_core::read_be_u24(data, (start_g + done + r) * 3);
            let o = r * 4;
            guard o >= 0 && o <= small.len - 4 else { return false; }
            small[o] = base64_encode_common_sextet(n >> 18, ch62, ch63);
            small[o + 1] = base64_encode_common_sextet(n >> 12, ch62, ch63);
            small[o + 2] = base64_encode_common_sextet(n >> 6, ch62, ch63);
            small[o + 3] = base64_encode_common_sextet(n, ch62, ch63);
        }
        guard out.try_append(small[..batch_bytes]) else { return false; }
        done += take;
    }
    return true;
}

fn base64_encode_common<B>(data: const u8[:], ch62: u32, ch63: u32, padded: bool, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed {
        // Defense(b64-rollback-zeroize): Clear partial encoded bytes in slack capacity on overflow.
        secure_zeroize_buf_tail(out, saved_len);
        out.resize(saved_len);
    };
    let groups = data.len / 3;
    var g: i64 = 0;
    if groups >= 32 {
        let next_g, ok_simd = base64_encode_simd_chunks(
            data,
            groups,
            (ch62 as u8) - 58,
            (ch63 as u8) - 59,
            out,
        );
        guard ok_simd else { return false; }
        g = next_g;
    }
    let rem_groups = groups - g;
    if rem_groups > 0 {
        guard base64_encode_tail_groups(data, g, rem_groups, ch62, ch63, out) else { return false; }
    }
    let tail_off = groups * 3;
    guard tail_off >= 0 && tail_off <= data.len else { return false; }
    guard base64_encode_tail(data[tail_off..], ch62, ch63, padded, out) else { return false; }
    committed = true;
    return true;
}

// Validates Base64 padding syntax and returns the non-padding prefix length (RFC 4648 Section 3.5).
//
// Example:
//   encoded = "YQ==", padded_only = true
//   returns: data_len = 2, ok = true
fn base64_unpadded_len(encoded: const u8[:], padded_only: bool) -> i64, bool {
    guard encoded.len > 0 else { return 0, true; }
    let last = encoded[encoded.len - 1];
    if padded_only || last == '=' {
        guard encoded.len >= 4 && (encoded.len & 3) == 0 else { return 0, false; }
        if last != '=' { return encoded.len, true; }
        let pad_len = if encoded[encoded.len - 2] == '=' { 2 } else { 1 };
        return encoded.len - pad_len, true;
    }
    guard (encoded.len & 3) != 1 else { return 0, false; }
    return encoded.len, true;
}

inline fn b64_fail<B>(out: B&, saved_len: i64) -> bool {
    secure_zeroize_buf_tail(out, saved_len);
    out.resize(saved_len);
    return false;
}

inline fn base64_decode_tail<B>(tail: const u8[:], ch62: u32, ch63: u32, out: B&) -> bool {
    var buf:     u8[2] = [0; 2];
    var n_bytes: i64   = 0;
    defer secure_zeroize_slice(buf[..]);
    if tail.len == 2 {
        let v0 = base64_decode_sextet(tail[0], ch62, ch63);
        let v1 = base64_decode_sextet(tail[1], ch62, ch63);
        guard (v0 | v1) >= 0 && (v1 & 0x0F) == 0 else { return false; }
        buf[0] = (((v0 << 2) | (v1 >> 4)) & 0xFF) as u8;
        n_bytes = 1;
    } else if tail.len == 3 {
        let v0 = base64_decode_sextet(tail[0], ch62, ch63);
        let v1 = base64_decode_sextet(tail[1], ch62, ch63);
        let v2 = base64_decode_sextet(tail[2], ch62, ch63);
        guard (v0 | v1 | v2) >= 0 && (v2 & 0x03) == 0 else { return false; }
        let n = (v0 << 12) | (v1 << 6) | v2;
        buf[0] = ((n >> 10) & 0xFF) as u8;
        buf[1] = ((n >> 2) & 0xFF) as u8;
        n_bytes = 2;
    }
    guard n_bytes >= 0 && n_bytes <= 2 else { return false; }
    if n_bytes > 0 {
        out.append(buf[..n_bytes]);
    }
    return true;
}

// Constant-time unit-stride Base64/Base64URL block decoder (128 B -> 96 B, zero LUT).
checkfree simd fn base64_decode_128_simd(
    src:   const u8[:],
    sv:    u8[128]&,
    bad_v: u8[128]&,
    dst:   u8[96]&,
    ch62:  u8,
    ch63:  u8,
) -> u8 {
    guard src.len >= 128 else { return 0xFF; }
    for k in 128 {
        let c = src[k];
        let d_up = c - 65;
        let m_up: u8 = 0 - (((d_up - 26) & (~d_up)) >> 7);
        let d_lo = c - 97;
        let m_lo: u8 = 0 - (((d_lo - 26) & (~d_lo)) >> 7);
        let d_num = c - 48;
        let m_num: u8 = 0 - (((d_num - 10) & (~d_num)) >> 7);
        let m_62:  u8 = 0 - (~((c - ch62) | (ch62 - c)) >> 7);
        let m_63:  u8 = 0 - (~((c - ch63) | (ch63 - c)) >> 7);
        bad_v[k] = ~(m_up | m_lo | m_num | m_62 | m_63);
        sv[k] = (m_up & d_up) | (m_lo & (c - 71)) | (m_num & (c + 4)) | (m_62 & 62) | (m_63 & 63);
    }
    var bad_or: u8 = 0;
    for k in 128 { bad_or |= bad_v[k]; }
    var i: i64 = 0;
    var o: i64 = 0;
    for _ in 32 {
        guard i >= 0 && i <= sv.len - 4 && o >= 0 && o <= dst.len - 3 else { break; }
        let v0 = sv[i];
        let v1 = sv[i + 1];
        let v2 = sv[i + 2];
        let v3 = sv[i + 3];
        dst[o] = (v0 << 2) | (v1 >> 4);
        dst[o + 1] = ((v1 & 0x0F) << 4) | (v2 >> 2);
        dst[o + 2] = ((v2 & 0x03) << 6) | v3;
        i += 4;
        o += 3;
    }
    return bad_or;
}

fn base64_decode_simd_chunks<B>(
    encoded:  const u8[:],
    data_len: i64,
    groups:   i64,
    c62:      u8,
    c63:      u8,
    out:      B&,
) -> i64, bool {
    // Defense(b64-decode-zeroize): Wipe SIMD decode scratch on every exit path.
    var sv:    u8[128] = [0; 128];
    var bad_v: u8[128] = [0; 128];
    var dst:   u8[96]  = [0; 96];
    defer secure_zeroize_slice(sv[..]);
    defer secure_zeroize_slice(bad_v[..]);
    defer secure_zeroize_slice(dst[..]);
    var g:       i64 = 0;
    var bad_acc: u8  = 0;
    while g + 32 <= groups {
        let off = g * 4;
        guard off >= 0 && off <= data_len - 128 else { break; }
        bad_acc |= base64_decode_128_simd(encoded[off..off + 128], sv, bad_v, dst, c62, c63);
        guard bad_acc == 0 else { return g, false; }
        out.append(dst[..]);
        g += 32;
    }
    return g, true;
}

fn base64_decode_tail_groups<B>(
    encoded:    const u8[:],
    data_len:   i64,
    start_g:    i64,
    rem_groups: i64,
    ch62:       u32,
    ch63:       u32,
    out:        B&,
) -> bool {
    var small:    u8[24] = [0; 24];
    var max_used: i64    = 0;
    defer if max_used > 0 && max_used <= small.len {
        secure_zeroize_slice(small[..max_used]);
    };
    var done: i64 = 0;
    while done < rem_groups {
        let take = min(8, rem_groups - done);
        let batch_bytes = take * 3;
        guard batch_bytes >= 0 && batch_bytes <= small.len else { return false; }
        if batch_bytes > max_used { max_used = batch_bytes; }
        for r in take {
            let off = (start_g + done + r) * 4;
            let end = off + 4;
            guard off >= 0 && end >= off && end <= data_len else { break; }
            let blk = encoded[off..end];
            guard blk.len == 4 else { break; }
            let v0 = base64_decode_sextet(blk[0], ch62, ch63);
            let v1 = base64_decode_sextet(blk[1], ch62, ch63);
            let v2 = base64_decode_sextet(blk[2], ch62, ch63);
            let v3 = base64_decode_sextet(blk[3], ch62, ch63);
            guard (v0 | v1 | v2 | v3) >= 0 else { return false; }
            let n = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
            let o = r * 3;
            guard o >= 0 && o <= small.len - 3 else { return false; }
            small[o] = ((n >> 16) & 0xFF) as u8;
            small[o + 1] = ((n >> 8) & 0xFF) as u8;
            small[o + 2] = (n & 0xFF) as u8;
        }
        out.append(small[..batch_bytes]);
        done += take;
    }
    return true;
}

fn base64_decode_common<B>(
    encoded:     const u8[:],
    ch62:        u32,
    ch63:        u32,
    padded_only: bool,
    out:         B&,
) -> bool {
    guard encoded.len > 0 else { return true; }
    let saved_len = out.len;
    let data_len, ok_len = base64_unpadded_len(encoded, padded_only);
    guard ok_len && data_len >= 0 && data_len <= encoded.len else { return b64_fail(out, saved_len); }
    let rem = data_len & 3;
    let groups = data_len / 4;
    let dec_len = groups * 3 + (if rem == 2 { 1 } else if rem == 3 { 2 } else { 0 });
    guard crypto_buf_has_room(out, dec_len) else { return b64_fail(out, saved_len); }
    var g: i64 = 0;
    if groups >= 32 {
        let next_g, ok_simd = base64_decode_simd_chunks(
            encoded,
            data_len,
            groups,
            ch62 as u8,
            ch63 as u8,
            out,
        );
        guard ok_simd else { return b64_fail(out, saved_len); }
        g = next_g;
    }
    let rem_groups = groups - g;
    if rem_groups > 0 {
        guard base64_decode_tail_groups(encoded, data_len, g, rem_groups, ch62, ch63, out) else {
            return b64_fail(out, saved_len);
        }
    }
    let tail_off = groups * 4;
    guard tail_off >= 0 && tail_off <= data_len else { return b64_fail(out, saved_len); }
    guard base64_decode_tail(encoded[tail_off..data_len], ch62, ch63, out) else {
        return b64_fail(out, saved_len);
    }
    return true;
}

fn is_valid_base64_padded_common(src: const u8[:], ch62: u32, ch63: u32) -> bool {
    guard src.len > 0 else { return true; }
    guard src.len >= 4 && (src.len & 3) == 0 else { return false; }
    for b in src[..src.len - 2] {
        guard base64_decode_sextet(b, ch62, ch63) >= 0 else { return false; }
    }
    let c1_val = base64_decode_sextet(src[src.len - 3], ch62, ch63);
    let c2 = src[src.len - 2];
    let c3 = src[src.len - 1];
    if c2 == '=' {
        return c3 == '=' && c1_val >= 0 && (c1_val & 0x0F) == 0;
    }
    let c2_val = base64_decode_sextet(c2, ch62, ch63);
    guard c2_val >= 0 else { return false; }
    if c3 == '=' {
        return (c2_val & 0x03) == 0;
    }
    return base64_decode_sextet(c3, ch62, ch63) >= 0;
}

// Constant-time Base64URL character decoder (RFC 4648 Section 5, zero LUT cache side-channel).
checkfree inline fn base64url_val(ch: u8) -> i32 {
    return base64_decode_sextet(ch, 45, 95);
}

fn base64url_encode<B>(data: const u8[:], out: B&) {
    let _ = base64_encode_common(data, 45, 95, false, out);
}

fn try_base64url_encode<B>(data: const u8[:], out: B&) -> bool {
    return base64_encode_common(data, 45, 95, false, out);
}

// Defense(b64-canonical): Rejects non-zero padding bits, len%4==1, malformed padding, and
// trailing bytes to prevent malleable encodings (RFC 4648 Section 3.5).
fn base64url_decode<B>(encoded: const u8[:], out: B&) -> bool {
    return base64_decode_common(encoded, 45, 95, false, out);
}

inline fn is_valid_padded_base64url(src: const u8[:]) -> bool {
    return is_valid_base64_padded_common(src, 45, 95);
}

// Validates Base64URL text (RFC 4648 Section 5, padded or unpadded) and canonical zero pad bits
// (RFC 4648 Section 3.5) in a single pass with zero destination buffer allocation.
fn is_valid_base64url(src: const u8[:]) -> bool {
    guard src.len > 0 else { return true; }
    if src[src.len - 1] == '=' {
        return is_valid_padded_base64url(src);
    }
    let rem = src.len & 3;
    guard rem != 1 else { return false; }
    for b in src {
        guard base64url_val(b) >= 0 else { return false; }
    }
    let last_val = base64url_val(src[src.len - 1]);
    if rem == 2 { return (last_val & 0x0F) == 0; }
    if rem == 3 { return (last_val & 0x03) == 0; }
    return true;
}

// ---- standard base64 codec (rfc 4648 section 4, padded) ---------------------

// Constant-time Standard Base64 character decoder (RFC 4648 Section 4, zero LUT cache side-channel).
checkfree inline fn base64_val(ch: u8) -> i32 {
    return base64_decode_sextet(ch, 43, 47);
}

fn base64_encode<B>(data: const u8[:], out: B&) {
    let _ = base64_encode_common(data, 43, 47, true, out);
}

fn try_base64_encode<B>(data: const u8[:], out: B&) -> bool {
    return base64_encode_common(data, 43, 47, true, out);
}

fn base64_decode<B>(encoded: const u8[:], out: B&) -> bool {
    return base64_decode_common(encoded, 43, 47, true, out);
}

// Validates standard padded Base64 text (RFC 4648 Section 4) and canonical zero pad bits
// (RFC 4648 Section 3.5) in a single pass with zero destination buffer allocation.
fn is_valid_base64(src: const u8[:]) -> bool {
    return is_valid_base64_padded_common(src, 43, 47);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// The Goose Gzip compression container: RFC 1952 Specification.
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs;
import core.compress.checksum;
import core.compress.deflate;

const GZIP_ID1:        u8 = 0x1F;
const GZIP_ID2:        u8 = 0x8B;
const GZIP_CM_DEFLATE: u8 = 8;

const GZIP_FLG_FHCRC:    u8 = 0x02;
const GZIP_FLG_FEXTRA:   u8 = 0x04;
const GZIP_FLG_FNAME:    u8 = 0x08;
const GZIP_FLG_FCOMMENT: u8 = 0x10;

inline fn append_gzip_cstring<B>(out: B&, s: const u8[:]) -> bool {
    guard s.len > 0 else { return true; }
    return out.try_append(s) && out.try_push(0 as u8);
}

fn write_gzip_header<B>(
    out:           B&,
    level:         i32,
    filename:      const u8[:],
    comment:       const u8[:],
    include_fhcrc: bool,
) -> bool {
    let out_start = out.len;
    var flg: u8 = 0;
    if filename.len > 0 { flg |= GZIP_FLG_FNAME; }
    if comment.len > 0 { flg |= GZIP_FLG_FCOMMENT; }
    if include_fhcrc { flg |= GZIP_FLG_FHCRC; }

    let xfl: u8     = if level >= 6 { 2 } else { 4 };
    let hdr: u8[10] = [GZIP_ID1, GZIP_ID2, GZIP_CM_DEFLATE, flg, 0, 0, 0, 0, xfl, 3];
    guard out.try_append(hdr[..]) && append_gzip_cstring(out, filename) && append_gzip_cstring(out, comment) else {
        return false;
    }
    if include_fhcrc {
        guard out_start >= 0 && out_start <= out.len else { return false; }
        let h_crc = (crc32(out[out_start..]) & 0xFFFF) as u16;
        guard comp_try_write_le_u16(out, h_crc) else { return false; }
    }
    return true;
}

// Compresses src into out using RFC 1952 Gzip format with full metadata (filename, comment, FHCRC).
fn gzip_compress_with_header<B>(
    src:           const u8[:],
    out:           B&,
    level:         i32         = 6,
    filename:      const u8[:] = "",
    comment:       const u8[:] = "",
    include_fhcrc: bool        = false,
) -> bool {
    let out_start = out.len;
    var committed = false;
    defer if !committed { out.resize(out_start); };

    guard write_gzip_header(out, level, filename, comment, include_fhcrc) else { return false; }
    guard deflate(src, out, level) else { return false; }
    let crc = crc32(src);
    let src_len32 = ((src.len as u64) & 0xFFFFFFFF) as u32;
    let trailer: u8[8] = [
        (crc & 0xFF) as u8,
        ((crc >> 8) & 0xFF) as u8,
        ((crc >> 16) & 0xFF) as u8,
        ((crc >> 24) & 0xFF) as u8,
        (src_len32 & 0xFF) as u8,
        ((src_len32 >> 8) & 0xFF) as u8,
        ((src_len32 >> 16) & 0xFF) as u8,
        ((src_len32 >> 24) & 0xFF) as u8,
    ];
    guard out.try_append(trailer[..]) else { return false; }

    committed = true;
    return true;
}

// Compresses src into out using standard RFC 1952 Gzip format.
fn gzip_compress<B>(src: const u8[:], out: B&, level: i32 = 6) -> bool {
    return gzip_compress_with_header(src, out, level, "", "", false);
}

// Advances offset past a null-terminated header string in src.
//
// Example:
//   src = "name.txt\x00data", offset = 0
//   returns: 9, true
fn skip_gzip_cstring(src: const u8[:], offset: i64) -> i64, bool {
    guard offset >= 0 && offset < src.len else { return offset, false; }
    let rel = src[offset..].index_of_byte(0);
    guard rel >= 0 else { return src.len, false; }
    return offset + rel + 1, true;
}

fn verify_gzip_fhcrc(src: const u8[:], start: i64, offset: i64) -> CompressError {
    guard start >= 0 && offset >= start && offset <= src.len - 2 else {
        return CompressError.InputBufferTruncated;
    }
    let expected_crc16: u32 = src[offset] | ((src[offset + 1] as! u32) << 8);
    let actual_crc16 = crc32(src[start..offset]) & 0xFFFF;
    guard expected_crc16 == actual_crc16 else { return CompressError.ChecksumMismatch; }
    return CompressError.None;
}

fn skip_gzip_fextra(src: const u8[:], start: i64, offset: i64&) -> bool {
    let p = offset;
    guard p >= 0 && p >= start && p <= src.len - 2 else { return false; }
    let xlen: i64 = src[p] | ((src[p + 1] as! i64) << 8);
    guard xlen >= 0 && xlen <= src.len - 2 - p else { return false; }
    offset = p + 2 + xlen;
    return true;
}

// Validates the RFC 1952 Gzip header and returns the payload start offset.
// Supports FEXTRA, FNAME, FCOMMENT, and FHCRC (validating the 16-bit header CRC32).
//
// Example:
//   src = [0x1F, 0x8B, 0x08, 0x00, ...], start = 0
//   returns: 10, CompressError.None
fn parse_gzip_header_offset(src: const u8[:], start: i64) -> i64, CompressError {
    guard start >= 0 && src.len >= 10 && start <= src.len - 10 else {
        return start, CompressError.InputBufferTruncated;
    }
    guard src[start] == GZIP_ID1 && src[start + 1] == GZIP_ID2 && src[start + 2] == GZIP_CM_DEFLATE else {
        return start, CompressError.InvalidHeader;
    }

    let flg = src[start + 3];
    // RFC 1952 §2.3.1: reserved FLG bits 5, 6, 7 must be zero
    guard (flg & 0xE0) == 0 else { return start, CompressError.InvalidHeader; }

    var offset: i64 = start + 10;

    if (flg & GZIP_FLG_FEXTRA) != 0 {
        guard skip_gzip_fextra(src, start, offset) else {
            return start, CompressError.InputBufferTruncated;
        }
    }
    let cstr_flags: u8[2] = [GZIP_FLG_FNAME, GZIP_FLG_FCOMMENT];
    for flag in cstr_flags {
        if (flg & flag) != 0 {
            let next_off, ok = skip_gzip_cstring(src, offset);
            guard ok && next_off >= offset && next_off <= src.len else {
                return start, CompressError.InputBufferTruncated;
            }
            offset = next_off;
        }
    }
    if (flg & GZIP_FLG_FHCRC) != 0 {
        let crc_err = verify_gzip_fhcrc(src, start, offset);
        guard crc_err == CompressError.None else { return start, crc_err; }
        offset += 2;
    }
    return offset, CompressError.None;
}

fn decompress_gzip_member<B>(
    src:               const u8[:],
    member_start:      i64,
    overall_out_start: i64,
    max_output_bytes:  i64,
    out:               B&,
) -> i64, CompressError {
    let payload_offset, hdr_err = parse_gzip_header_offset(src, member_start);
    guard hdr_err == CompressError.None else { return 0, hdr_err; }

    let member_quota = if max_output_bytes >= 0 {
        let total_produced = out.len - overall_out_start;
        if total_produced > max_output_bytes { return 0, CompressError.OutputBufferOverflow; }
        max_output_bytes - total_produced
    } else { -1 };

    let total = src.len;
    guard payload_offset >= 0 && payload_offset <= total else {
        return 0, CompressError.InputBufferTruncated;
    }
    let member_out_start = out.len;
    let err, consumed = inflate_ex(src[payload_offset..], out, "", member_quota);
    guard err == CompressError.None else { return 0, err; }

    guard consumed >= 0 && consumed <= total - payload_offset else {
        return 0, CompressError.InputBufferTruncated;
    }
    let trailer_offset = payload_offset + consumed;
    guard trailer_offset <= total - 8 else { return 0, CompressError.InputBufferTruncated; }
    guard member_out_start >= 0 && member_out_start <= out.len else {
        return 0, CompressError.OutputBufferOverflow;
    }

    let decomp_slice = out[member_out_start..];
    guard crc32(decomp_slice) == goose_core::read_le_u32(src, trailer_offset) else {
        return 0, CompressError.ChecksumMismatch;
    }
    let actual_isize = ((decomp_slice.len as u64) & 0xFFFFFFFF) as u32;
    guard actual_isize == goose_core::read_le_u32(src, trailer_offset + 4) else {
        return 0, CompressError.SizeMismatch;
    }
    return trailer_offset + 8, CompressError.None;
}

// Internal implementation of Gzip decompression with output quota guard (< 0 = unlimited).
fn gzip_decompress_with_limit_impl<B>(src: const u8[:], out: B&, max_output_bytes: i64 = -1) -> CompressError {
    guard src.len > 0 else { return CompressError.InputBufferTruncated; }
    var offset: i64 = 0;
    let overall_out_start = out.len;
    var committed = false;
    defer if !committed { out.resize(overall_out_start); };

    let total = src.len;
    while offset < total {
        let next_off, err = decompress_gzip_member(src, offset, overall_out_start, max_output_bytes, out);
        guard err == CompressError.None else { return err; }
        offset = next_off;
    }

    committed = true;
    return CompressError.None;
}

// Decompresses RFC 1952 Gzip stream from src into out with output quota guard.
// Fully supports concatenated Gzip members (RFC 1952 multi-member streams) and FHCRC.
fn gzip_decompress_with_limit<B>(src: const u8[:], out: B&, max_output_bytes: i64) -> bool, CompressError {
    guard max_output_bytes >= 0 else { return false, CompressError.OutputBufferOverflow; }
    let err = gzip_decompress_with_limit_impl(src, out, max_output_bytes);
    return err == CompressError.None, err;
}

// Decompresses RFC 1952 Gzip stream from src into out.
// Validates headers, flags (including FHCRC), concatenated members, CRC-32, and ISIZE.
// Defense(compress-header-strict): Rejects reserved gzip FLG bits 0xE0, zlib CINFO>7, and
// trailing garbage.
fn gzip_decompress<B>(src: const u8[:], out: B&) -> bool, CompressError {
    let err = gzip_decompress_with_limit_impl(src, out, -1);
    return err == CompressError.None, err;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// The Goose Streaming Compression engine: ZStream, Flush Modes, and Auto-Detection.
//
// ============================================================================
//  ZStreamCompressor:   chunk -> header (Zlib/Gzip) -> codec -> flush/trailer
//  ZStreamDecompressor: chunk -> in_buf (<= in_cap) -> parse_stream_header
//    -> codec step (Zstd | Brotli | Deflate) -> validate_zstream_trailer
//    -> optional multi-member Gzip resume (<= 1024 consecutive empty members)
//  Auto-detect magic:   Zstd 0xFD2FB528 | Gzip 1F 8B | Zlib (cm=8, %31==0)
// ============================================================================
namespace wing_core;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs;
import core.compress.checksum;
import core.compress.deflate;
import core.compress.gzip;
import core.compress.zlib;
import core.compress.zstd;
import core.compress.brotli;

// ---- flush modes & container formats ---------------------------------------

// Controls how much buffered state `ZStreamCompressor` emits during a `zstream_write` call.
// Codec support differs: Brotli accepts only `NoFlush` and `Finish` (other modes return false),
// and Zstd treats every mode other than `NoFlush` as a frame-emission trigger.
enum FlushMode {
    // Buffers or encodes incrementally without emitting a flush marker or finishing the stream.
    NoFlush,
    // DEFLATE: treated identically to `SyncFlush` (emits 00 00 FF FF sync marker).
    // Zstd: emits pending bytes as a frame. Brotli: rejected (returns false).
    PartialFlush,
    // DEFLATE: byte-aligns and emits the 4-byte sync flush marker (00 00 FF FF).
    // Zstd: emits pending bytes as a frame. Brotli: rejected (returns false).
    SyncFlush,
    // Emits a sync marker (DEFLATE) or pending frame (Zstd) and resets history/dictionary state
    // (`window_len = 0` and clears `dict`). Brotli: rejected (returns false).
    FullFlush,
    // Emits final block/frame and container trailer, then marks `is_finished = true`.
    // Subsequent writes fail until a new compressor is constructed.
    Finish,
}

// Identifies the compression framing container for `ZStreamCompressor` and `ZStreamDecompressor`.
// Default varies by type: `new_zstream_compressor` defaults to `Raw` (and maps `Auto` to `Zstd`),
// while `new_zstream_decompressor` defaults to `Auto`.
enum ContainerFormat {
    // Unframed DEFLATE bitstream (RFC 1951) with no header or trailer checksum.
    // Also returned by `detect_container_format` as the fallback when no magic matches.
    Raw,
    // Zlib wrapper (RFC 1950) with 2-byte CMF/FLG header, optional FDICT, and Adler-32 trailer.
    Zlib,
    // Gzip wrapper (RFC 1952) with 10+ byte header, CRC32/ISIZE trailer, and multi-member support.
    Gzip,
    // Zstandard frame format (magic 0xFD2FB528 LE). Default compressor choice for `Auto`.
    Zstd,
    // Brotli compressed format. Never returned by `detect_container_format` because Brotli has
    // no fixed magic prefix; callers must specify `Brotli` explicitly when decompressing.
    Brotli,
    // Sentinel asking the API to select a format automatically: compressor resolves to `Zstd`,
    // decompressor sniffs magic bytes in `in_buf` once enough bytes arrive.
    Auto,
}

// Defense(decompression-bomb): Caps buffered compressed bytes in `ZStreamDecompressor.in_buf`
// when callers feed incomplete frames without reaching a terminal trailer or error.
// Invariant(brotli-stream-cap): Caps buffered Brotli source bytes so level-0 output fits the
// 16 MiB reader cap; removing this lets writes succeed and fail only on `FlushMode.Finish`.
const ZSTREAM_MAX_IN_BUF_BYTES:        i64 = 16777216;
const ZSTREAM_MAX_PENDING_BYTES:       i64 = 4194304;
const ZSTREAM_MAX_BROTLI_SOURCE_BYTES: i64 = 15728640;

// Auto-detects Zstd, Gzip, or Zlib from leading magic bytes; falls back to `ContainerFormat.Raw`.
// Never returns `Brotli` (no fixed magic bytes) or `Auto`. Requires >= 6 bytes to recognize Zlib.
fn detect_container_format(src: const u8[:]) -> ContainerFormat {
    if src.len >= 4 {
        let magic = goose_core::read_le_u32(src, 0);
        if magic == 0xFD2FB528 {
            return ContainerFormat.Zstd;
        }
    }
    if src.len >= 2 && src[0] == 0x1F && src[1] == 0x8B {
        return ContainerFormat.Gzip;
    }
    if src.len >= 6 {
        let cmf = src[0] as u32;
        let flg = src[1] as u32;
        let cm = cmf & 0x0F;
        let cinfo = (cmf >> 4) & 0x0F;
        if cm == 8 && cinfo <= 7 && (((cmf * 256 + flg) % 31) == 0) {
            return ContainerFormat.Zlib;
        }
    }
    return ContainerFormat.Raw;
}

// ---- zstream compressor ----------------------------------------------------

struct ZStreamCompressor {
    format:         ContainerFormat = ContainerFormat.Raw,
    level:          i32             = 6,
    w:              BitWriter       = BitWriter { bit_buf: 0, bit_count: 0 },
    window:         u8[32768]       = [0; 32768],
    window_len:     i32             = 0,
    dict:           const u8[:]     = "",
    total_in:       u64             = 0,
    total_out:      u64             = 0,
    adler:          u32             = 1,
    crc:            u32             = 0,
    header_written: bool            = false,
    is_finished:    bool            = false,
    pending:        u8[>..]         = [],
}

// Creates a streaming compressor. Unlike `new_zstream_decompressor` (which defaults to `Auto`),
// this defaults to `Raw` and rewrites `ContainerFormat.Auto` to `ContainerFormat.Zstd`.
fn new_zstream_compressor(format: ContainerFormat = ContainerFormat.Raw, level: i32 = 6) -> ZStreamCompressor {
    let eff_fmt = if format == ContainerFormat.Auto { ContainerFormat.Zstd } else { format };
    return ZStreamCompressor { format: eff_fmt, level: level, .. };
}

fn write_container_header<B>(s: ZStreamCompressor&, out: B&) -> bool {
    if s.header_written { return true; }
    if s.format == ContainerFormat.Zlib {
        let cmf: u8 = 0x78;
        var flg: u32 = if s.level >= 6 { 0x80 } else { 0x00 };
        if s.dict.len > 0 {
            flg |= 0x20; // FDICT
        }
        let rem = ((cmf as u32) * 256 + flg) % 31;
        if rem != 0 { flg += 31 - rem; }
        guard out.try_push(cmf) && out.try_push((flg & 0xFF) as u8) else {
            return false;
        }
        if s.dict.len > 0 {
            guard comp_try_write_be_u32(out, adler32(s.dict)) else { return false; }
        }
    } else if s.format == ContainerFormat.Gzip {
        let hdr: u8[10] = [0x1F, 0x8B, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xFF];
        guard out.try_append(hdr[..]) else { return false; }
    }
    s.header_written = true;
    return true;
}

fn update_stream_checksums(s: ZStreamCompressor&, chunk: const u8[:]) {
    if chunk.len == 0 { return; }
    if s.format == ContainerFormat.Zlib {
        s.adler = adler32_update(s.adler, chunk);
    } else if s.format == ContainerFormat.Gzip {
        s.crc = crc32_update(s.crc, chunk);
    }
    s.total_in += chunk.len as u64;
}

fn slide_window_32k(window: u8[32768]&, window_len: i32&, chunk: const u8[:]) {
    if chunk.len >= 32768 {
        let start = chunk.len - 32768;
        guard start >= 0 else { return; }
        window[..].copy_from(chunk[start..]);
        window_len = 32768;
        return;
    }
    guard chunk.len > 0 else { return; }
    guard window_len >= 0 && window_len <= 32768 else {
        window_len = 0;
        return;
    }
    let wlen = window_len as i64;
    let to_keep = min(wlen, 32768 - chunk.len);
    let shift = wlen - to_keep;
    let shift_end = shift + to_keep;
    guard to_keep >= 0 && to_keep <= 32768 && shift >= 0 && shift <= shift_end && shift_end <= 32768 else {
        return;
    }
    if shift > 0 {
        let dst = window[..to_keep];
        let src = window[shift..shift_end];
        let n = min(dst.len, src.len);
        for i in n {
            dst[i] = src[i];
        }
    }
    let end_keep = to_keep + chunk.len;
    guard end_keep >= to_keep && end_keep <= 32768 else { return; }
    window[to_keep..end_keep].copy_from(chunk);
    window_len = (to_keep + chunk.len) as i32;
}

fn emit_sync_flush_marker<B>(s: ZStreamCompressor&, out: B&) -> bool {
    write_bits(s.w, 0, 3, out);
    flush_bits(s.w, out);
    guard !s.w.overflow else { return false; }
    let marker: u8[4] = [0x00, 0x00, 0xFF, 0xFF];
    return out.try_append(marker[..]);
}

fn emit_stream_trailer<B>(s: ZStreamCompressor&, out: B&) -> bool {
    flush_bits(s.w, out);
    guard !s.w.overflow else { return false; }
    if s.format == ContainerFormat.Zlib {
        guard comp_try_write_be_u32(out, s.adler) else { return false; }
    } else if s.format == ContainerFormat.Gzip {
        let sz = (s.total_in & 0xFFFFFFFF) as u32;
        guard comp_try_write_le_u32(out, s.crc) && comp_try_write_le_u32(out, sz) else {
            return false;
        }
    }
    s.is_finished = true;
    return true;
}

fn flush_zstream_output<B>(s: ZStreamCompressor&, out: B&, flush: FlushMode) -> bool {
    if flush == FlushMode.PartialFlush || flush == FlushMode.SyncFlush {
        return emit_sync_flush_marker(s, out);
    }
    if flush == FlushMode.FullFlush {
        guard emit_sync_flush_marker(s, out) else { return false; }
        s.window_len = 0;
        s.dict = "";
        return true;
    }
    if flush == FlushMode.Finish {
        return emit_stream_trailer(s, out);
    }
    return true;
}

fn emit_zstd_pending_frame<B>(s: ZStreamCompressor&, out: B&) -> bool {
    let ok = if s.dict.len > 0 {
        zstd_compress_with_dict(s.pending[..], s.dict, out, s.level, true)
    } else {
        zstd_compress_level(s.pending[..], out, s.level, true)
    };
    guard ok else { return false; }
    s.pending.clear();
    return true;
}

fn zstream_write_zstd<B>(s: ZStreamCompressor&, chunk: const u8[:], out: B&, flush: FlushMode) -> bool {
    let out_before = out.len;
    let pend_before = s.pending.len;
    let saved_in = s.total_in;
    let saved_out = s.total_out;
    let saved_hdr = s.header_written;
    let saved_fin = s.is_finished;
    let saved_dict = s.dict;
    var committed = false;
    // Invariant(rollback): Restores `out`, `pending`, counters, flags, and `dict` if appending
    // or frame emission fails so callers do not keep a partially written Zstd stream.
    defer if !committed {
        out.resize(out_before);
        s.pending.resize(pend_before);
        s.total_in = saved_in;
        s.total_out = saved_out;
        s.header_written = saved_hdr;
        s.is_finished = saved_fin;
        s.dict = saved_dict;
    };

    s.header_written = true;
    guard chunk.len >= 0 && s.pending.try_append(chunk) else { return false; }
    s.total_in += chunk.len as u64;

    let need_emit = flush != FlushMode.NoFlush || s.pending.len >= ZSTREAM_MAX_PENDING_BYTES;
    if need_emit && (s.pending.len > 0 || (flush == FlushMode.Finish && s.total_out == 0)) {
        guard emit_zstd_pending_frame(s, out) else { return false; }
    }
    if flush == FlushMode.FullFlush { s.dict = ""; }
    if flush == FlushMode.Finish { s.is_finished = true; }
    s.total_out += (out.len - out_before) as u64;
    committed = true;
    return true;
}

fn zstream_write_brotli<B>(s: ZStreamCompressor&, chunk: const u8[:], out: B&, flush: FlushMode) -> bool {
    guard flush == FlushMode.NoFlush || flush == FlushMode.Finish else { return false; }
    let out_before = out.len;
    let pend_before = s.pending.len;
    let saved_in = s.total_in;
    let saved_out = s.total_out;
    let saved_hdr = s.header_written;
    let saved_fin = s.is_finished;
    var committed = false;
    // Invariant(rollback): Restores `out`, `pending`, counters, and flags if appending or
    // `brotli_compress` fails so callers do not keep a partially written Brotli stream.
    defer if !committed {
        out.resize(out_before);
        s.pending.resize(pend_before);
        s.total_in = saved_in;
        s.total_out = saved_out;
        s.header_written = saved_hdr;
        s.is_finished = saved_fin;
    };

    s.header_written = true;
    guard chunk.len >= 0 &&
        goose_core::add_sat_i64(s.pending.len, chunk.len) <= ZSTREAM_MAX_BROTLI_SOURCE_BYTES &&
        s.pending.try_append(chunk) else { return false; }
    s.total_in += chunk.len as u64;
    if flush == FlushMode.Finish {
        guard brotli_compress(s.pending[..], out, s.level) else { return false; }
        s.pending.clear();
        s.is_finished = true;
    }
    s.total_out += (out.len - out_before) as u64;
    committed = true;
    return true;
}

// Defense(zstream-dict-seed): Seeds the 32 KiB sliding window from s.dict once when window_len ==
// 0 (excluding Gzip) so preset dictionaries survive across sync-flush blocks.
fn zstream_write_deflate<B>(s: ZStreamCompressor&, chunk: const u8[:], out: B&, flush: FlushMode) -> bool {
    let out_before = out.len;
    let saved_w = s.w;
    let saved_wlen = s.window_len;
    let saved_dict = s.dict;
    let saved_in = s.total_in;
    let saved_out = s.total_out;
    let saved_adler = s.adler;
    let saved_crc = s.crc;
    let saved_hdr = s.header_written;
    let saved_fin = s.is_finished;
    var committed = false;
    // Invariant(rollback): Restores `out`, `BitWriter`, window, checksums, and flags if any
    // write/flush fails so callers do not keep a partially framed DEFLATE stream.
    defer if !committed {
        out.resize(out_before);
        s.w = saved_w;
        s.window_len = saved_wlen;
        s.dict = saved_dict;
        s.total_in = saved_in;
        s.total_out = saved_out;
        s.adler = saved_adler;
        s.crc = saved_crc;
        s.header_written = saved_hdr;
        s.is_finished = saved_fin;
    };

    guard write_container_header(s, out) else { return false; }
    update_stream_checksums(s, chunk);

    let is_final = (flush == FlushMode.Finish);
    if chunk.len > 0 || (is_final && !s.is_finished) {
        if s.window_len == 0 && s.dict.len > 0 && s.format != ContainerFormat.Gzip {
            slide_window_32k(s.window, s.window_len, s.dict);
        }
        let wlen = s.window_len as i64;
        guard wlen >= 0 && wlen <= 32768 else { return false; }
        guard deflate_block(chunk, out, s.w, s.level, is_final, s.window[..wlen]) else { return false; }
    }

    guard flush_zstream_output(s, out, flush) else { return false; }
    if chunk.len > 0 && flush != FlushMode.FullFlush && flush != FlushMode.Finish {
        slide_window_32k(s.window, s.window_len, chunk);
    }
    s.total_out += (out.len - out_before) as u64;
    committed = true;
    return true;
}

// Compresses `chunk` into `out` according to `s.format` and `flush`.
// Returns false if `s.is_finished` is already true, if `flush` is unsupported for Brotli, or on
// output/buffer failure (rolling back compressor state and `out` to their pre-call lengths).
fn zstream_write<B>(s: ZStreamCompressor&, chunk: const u8[:], out: B&, flush: FlushMode = FlushMode.NoFlush) -> bool {
    guard !s.is_finished else { return false; }
    if s.format == ContainerFormat.Zstd || s.format == ContainerFormat.Auto {
        return zstream_write_zstd(s, chunk, out, flush);
    }
    if s.format == ContainerFormat.Brotli {
        return zstream_write_brotli(s, chunk, out, flush);
    }
    return zstream_write_deflate(s, chunk, out, flush);
}

fn zstream_finish<B>(s: ZStreamCompressor&, out: B&) -> bool {
    let empty: u8[0] = [];
    return zstream_write(s, empty[..], out, FlushMode.Finish);
}

// ---- zstream decompressor --------------------------------------------------

struct ZStreamDecompressor {
    format:           ContainerFormat = ContainerFormat.Auto,
    dict:             const u8[:]     = "",
    window:           u8[32768]       = [0; 32768],
    window_len:       i32             = 0,
    total_in:         u64             = 0,
    total_out:        u64             = 0,
    adler:            u32             = 1,
    crc:              u32             = 0,
    member_start_out: u64             = 0,
    allow_dict:       bool            = true,
    max_window_dist:  i64             = 32768,
    header_parsed:    bool            = false,
    deflate_finished: bool            = false,
    is_finished:      bool            = false,
    max_in_buf_bytes: i64             = ZSTREAM_MAX_IN_BUF_BYTES,
    in_buf:           u8[>..]         = [],
}

fn new_zstream_decompressor(
    format: ContainerFormat = ContainerFormat.Auto,
    dict:   const u8[:]     = "",
) -> ZStreamDecompressor {
    return ZStreamDecompressor { format: format, dict: dict, .. };
}

// Discards consumed bytes from front of internal input buffer.
fn drain_in_buf(in_buf: u8[>..]&, consumed: i64) {
    guard consumed > 0 else { return; }
    if consumed >= in_buf.len {
        in_buf.clear();
        return;
    }
    let remaining = in_buf.len - consumed;
    let end = consumed + remaining;
    guard remaining >= 0 && remaining <= in_buf.len && consumed <= end && end <= in_buf.len else {
        in_buf.clear();
        return;
    }
    let dst = in_buf[..remaining];
    let src = in_buf[consumed..end];
    let n = min(dst.len, src.len);
    for i in n {
        dst[i] = src[i];
    }
    in_buf.resize(remaining);
}

// Resolves `ContainerFormat.Auto` once enough magic/header bytes have arrived.
// Defense(auto-short-raw): Delays past 2 bytes only for Zstd/Gzip/Zlib magic prefixes so valid
// <10-byte raw DEFLATE streams are not stalled waiting for extra header bytes.
fn try_resolve_auto_stream_format(d: ZStreamDecompressor&) -> bool {
    guard d.in_buf.len >= 2 else { return false; }
    let b0 = d.in_buf[0];
    let b1 = d.in_buf[1];
    if b0 == 0x28 && d.in_buf.len < 4 {
        return false;
    }
    if b0 == 0x1F && b1 == 0x8B && d.in_buf.len < 10 {
        return false;
    }
    let cmf = b0 as u32;
    let flg = b1 as u32;
    let hdr_word = goose_core::add_sat_u32(goose_core::mul_sat_u32(cmf, 256), flg);
    let _, rem = goose_core::div_rem_u64(hdr_word, 31);
    if (b0 & 0x0F) == 8 && (b0 & 0xF0) <= 0x70 && rem == 0 && d.in_buf.len < 6 {
        return false;
    }
    let detected = detect_container_format(d.in_buf[..]);
    guard detected != ContainerFormat.Auto else { return false; }
    d.format = detected;
    return true;
}

// Parses a Zlib container header (RFC 1950) from `d.in_buf` and validates optional FDICT.
//
// Example:
//   d.in_buf = [0x78, 0x9C, ...]
//   returns: CompressError.None
fn parse_zlib_stream_header(d: ZStreamDecompressor&) -> CompressError {
    if d.in_buf.len < 2 {
        return CompressError.None;
    }
    let cmf: u32 = d.in_buf[0];
    let flg: u32 = d.in_buf[1];
    let hdr_word = goose_core::add_sat_u32(goose_core::mul_sat_u32(cmf, 256), flg);
    // Defense(zlib-header): Validates RFC 1950 CMF/FLG mod-31 check, CM=8, and CINFO<=7 before
    // shifting `256 << cinfo`; skipping this allows invalid `max_window_dist` values over 32 KiB.
    guard hdr_word % 31 == 0 && (cmf & 0x0F) == 8 && (cmf >> 4) <= 7 else {
        return CompressError.InvalidHeader;
    }
    let has_fdict = ((flg >> 5) & 1) != 0;
    var hdr_len: i64 = 2;
    if has_fdict {
        if d.in_buf.len < 6 { return CompressError.None; }
        guard d.dict.len > 0 else { return CompressError.NeedDictionary; }
        guard adler32(d.dict) == goose_core::read_be_u32(d.in_buf[..], 2) else {
            return CompressError.DictionaryMismatch;
        }
        hdr_len = 6;
    }
    d.allow_dict = has_fdict;
    d.max_window_dist = goose_core::shl_sat_u64(256, cmf >> 4) as i64;
    d.header_parsed = true;
    drain_in_buf(d.in_buf, hdr_len);
    return CompressError.None;
}

// Parses container header for streaming decompression.
//
// Example:
//   d.format = ContainerFormat.Auto, d.in_buf = [0x1F, 0x8B, ...]
//   returns: CompressError.None
fn parse_stream_header(d: ZStreamDecompressor&) -> CompressError {
    if d.format == ContainerFormat.Auto && !try_resolve_auto_stream_format(d) {
        return CompressError.None;
    }
    if d.format == ContainerFormat.Zstd || d.format == ContainerFormat.Brotli {
        d.header_parsed = true;
        return CompressError.None;
    } else if d.format == ContainerFormat.Gzip {
        let offset, err = parse_gzip_header_offset(d.in_buf[..], 0);
        if err == CompressError.InputBufferTruncated { return CompressError.None; }
        guard err == CompressError.None else { return err; }
        d.allow_dict = false;
        d.max_window_dist = 32768;
        d.header_parsed = true;
        drain_in_buf(d.in_buf, offset);
        return CompressError.None;
    } else if d.format == ContainerFormat.Zlib {
        return parse_zlib_stream_header(d);
    } else {
        d.allow_dict = true;
        d.max_window_dist = 32768;
        d.header_parsed = true;
        return CompressError.None;
    }
}

// Defense(decompression-bomb): Intersects remaining `max_output_bytes` quota with caller fixed
// buffer headroom before decoding so neither counter overflow nor silent truncation can occur.
fn calc_stream_step_limit(total_out: u64, max_output_bytes: i64, rem_cap: i64) -> i64, bool {
    var limit: i64 = -1;
    if max_output_bytes >= 0 {
        let max_u64 = max_output_bytes as u64;
        guard total_out <= max_u64 else { return 0, false; }
        limit = (max_u64 - total_out) as i64;
    }
    if rem_cap >= 0 {
        limit = if limit >= 0 { min(limit, rem_cap) } else { rem_cap };
    }
    return limit, true;
}

// Incrementally decompresses complete Zstd frames in `d.in_buf` and compacts consumed frames.
fn zstream_decompress_zstd_step<B>(
    d:                ZStreamDecompressor&,
    out:              B&,
    max_output_bytes: i64,
) -> CompressError {
    var temp_out: u8[>..] = [];
    let z_limit, ok_lim = calc_stream_step_limit(d.total_out, max_output_bytes, comp_remaining_cap(out));
    guard ok_lim else { return CompressError.OutputBufferOverflow; }
    let consumed, err = zstd_decompress_frames_incremental(d.in_buf[..], temp_out, z_limit, d.dict);
    if err == CompressError.InputBufferTruncated {
        return CompressError.None;
    }
    guard err == CompressError.None else { return err; }
    guard out.try_append(temp_out[..]) else { return CompressError.OutputBufferOverflow; }

    let emptied = consumed >= d.in_buf.len;
    d.total_out = goose_core::add_sat_u64(d.total_out, temp_out.len as u64);
    if emptied {
        d.deflate_finished = true;
        d.is_finished = true;
    }
    drain_in_buf(d.in_buf, consumed);
    return CompressError.None;
}

// Decompresses a bounded one-shot Brotli stream in `d.in_buf` without replaying incomplete input across writes.
fn zstream_decompress_brotli_step<B>(
    d:                ZStreamDecompressor&,
    out:              B&,
    max_output_bytes: i64,
) -> CompressError {
    var temp_out: u8[>..] = [];
    let b_limit, ok_lim = calc_stream_step_limit(d.total_out, max_output_bytes, comp_remaining_cap(out));
    guard ok_lim else { return CompressError.OutputBufferOverflow; }
    let err = brotli_decompress_with_limit_impl(d.in_buf[..], temp_out, b_limit, d.dict);
    if err != CompressError.None {
        d.in_buf.clear();
        return err;
    }
    guard out.try_append(temp_out[..]) else {
        d.in_buf.clear();
        return CompressError.OutputBufferOverflow;
    }

    d.total_out = goose_core::add_sat_u64(d.total_out, temp_out.len as u64);
    d.deflate_finished = true;
    d.is_finished = true;
    let total_in_len = d.in_buf.len;
    drain_in_buf(d.in_buf, total_in_len);
    return CompressError.None;
}

// Validates Zlib or Gzip stream trailers and advances multi-member Gzip state.
fn validate_zstream_trailer(d: ZStreamDecompressor&, resume_next_member: bool&) -> CompressError {
    resume_next_member = false;
    if d.format == ContainerFormat.Zlib {
        if d.in_buf.len < 4 {
            return CompressError.None;
        }
        guard d.in_buf.len == 4 else { return CompressError.CorruptedBitstream; }
        let expected_adler = goose_core::read_be_u32(d.in_buf[..], 0);
        guard d.adler == expected_adler else { return CompressError.ChecksumMismatch; }
        d.is_finished = true;
        drain_in_buf(d.in_buf, 4);
        return CompressError.None;
    }
    if d.format == ContainerFormat.Gzip {
        if d.in_buf.len < 8 {
            return CompressError.None;
        }
        let expected_crc = goose_core::read_le_u32(d.in_buf[..], 0);
        let expected_isize = goose_core::read_le_u32(d.in_buf[..], 4);
        guard d.crc == expected_crc else { return CompressError.ChecksumMismatch; }
        // Invariant(gzip-trailer): Compares ISIZE against bytes emitted since `member_start_out`
        // mod 2^32 so concatenated multi-member Gzip streams do not fail on prior member output.
        let actual_isize = (goose_core::sub_sat_u64(d.total_out, d.member_start_out) & 0xFFFFFFFF) as u32;
        guard actual_isize == expected_isize else { return CompressError.SizeMismatch; }
        if d.in_buf.len <= 8 {
            d.is_finished = true;
            drain_in_buf(d.in_buf, 8);
            return CompressError.None;
        }
        d.header_parsed = false;
        d.deflate_finished = false;
        d.crc = 0;
        d.window_len = 0;
        d.member_start_out = d.total_out;
        resume_next_member = true;
        drain_in_buf(d.in_buf, 8);
        return CompressError.None;
    }
    d.is_finished = true;
    return CompressError.None;
}

// Defense(empty-gzip-flood): Bounds chained zero-output Gzip members inside one input buffer so
// crafted streams of empty headers/trailers cannot spin the decompression loop indefinitely.
const MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS: i64 = 1024;

// Defense(zstream-dict-seed): Seeds d.window from d.dict when d.allow_dict is true and window_len
// == 0 so Raw and FDICT Zlib streams resolve dictionary back-references.
fn zstream_decompress_deflate_step<B>(
    d:                ZStreamDecompressor&,
    out:              B&,
    max_output_bytes: i64,
) -> CompressError, bool {
    if d.allow_dict && d.window_len == 0 && d.dict.len > 0 {
        slide_window_32k(d.window, d.window_len, d.dict);
    }
    var temp_out: u8[>..] = [];
    let stream_limit, ok_lim = calc_stream_step_limit(
        d.total_out, max_output_bytes, comp_remaining_cap(out),
    );
    guard ok_lim else { return CompressError.OutputBufferOverflow, false; }
    let wlen = d.window_len as i64;
    guard wlen >= 0 && wlen <= 32768 else {
        return CompressError.CorruptedBitstream, false;
    }
    let err, consumed = inflate_ex(
        d.in_buf[..], temp_out, d.window[..wlen], stream_limit, d.max_window_dist,
    );
    guard err == CompressError.None || err == CompressError.InputBufferTruncated else {
        return err, false;
    }
    if consumed > 0 {
        guard out.try_append(temp_out[..]) else {
            return CompressError.OutputBufferOverflow, false;
        }
        d.total_out = goose_core::add_sat_u64(d.total_out, temp_out.len as u64);
        if d.format == ContainerFormat.Zlib {
            d.adler = adler32_update(d.adler, temp_out[..]);
        } else if d.format == ContainerFormat.Gzip {
            d.crc = crc32_update(d.crc, temp_out[..]);
        }
        slide_window_32k(d.window, d.window_len, temp_out[..]);
    }
    if err == CompressError.InputBufferTruncated {
        if consumed > 0 { drain_in_buf(d.in_buf, consumed); }
        return CompressError.None, true;
    }
    d.deflate_finished = true;
    if consumed > 0 { drain_in_buf(d.in_buf, consumed); }
    return CompressError.None, false;
}

fn zstream_resume_finished(d: ZStreamDecompressor&) -> CompressError {
    guard d.format == ContainerFormat.Gzip || d.format == ContainerFormat.Zstd else {
        return CompressError.CorruptedBitstream;
    }
    d.is_finished = false;
    d.deflate_finished = false;
    d.member_start_out = d.total_out;
    if d.format == ContainerFormat.Gzip {
        d.header_parsed = false;
        d.crc = 0;
        d.window_len = 0;
    }
    return CompressError.None;
}

fn zstream_step_single_member<B>(
    d:                ZStreamDecompressor&,
    out:              B&,
    max_output_bytes: i64,
    resume_next:      bool&,
    is_empty_member:  bool&,
) -> CompressError {
    resume_next = false;
    is_empty_member = false;
    if !d.header_parsed {
        let hdr_err = parse_stream_header(d);
        guard hdr_err == CompressError.None && d.header_parsed else { return hdr_err; }
    }
    if d.format == ContainerFormat.Zstd {
        return zstream_decompress_zstd_step(d, out, max_output_bytes);
    } else if d.format == ContainerFormat.Brotli {
        return zstream_decompress_brotli_step(d, out, max_output_bytes);
    } else {
        if !d.deflate_finished {
            let step_err, truncated = zstream_decompress_deflate_step(d, out, max_output_bytes);
            guard step_err == CompressError.None && !truncated else { return step_err; }
        }
        is_empty_member = d.total_out <= d.member_start_out;
        if d.deflate_finished && !d.is_finished {
            return validate_zstream_trailer(d, resume_next);
        }
        return CompressError.None;
    }
}

fn zstream_step_decompress_loop<B>(
    d:                ZStreamDecompressor&,
    out:              B&,
    max_output_bytes: i64,
) -> CompressError {
    var empty_members: i64 = 0;
    loop {
        var resume_next = false;
        var is_empty_member = false;
        let err = zstream_step_single_member(
            d, out, max_output_bytes, resume_next, is_empty_member,
        );
        guard err == CompressError.None && resume_next else { return err; }
        empty_members = if is_empty_member { empty_members + 1 } else { 0 };
        guard empty_members <= MAX_CONSECUTIVE_EMPTY_GZIP_MEMBERS else {
            return CompressError.CorruptedBitstream;
        }
    }
    return CompressError.None;
}

// Resumable streaming decompression feeding arbitrary byte chunks (from 1 byte to multi-KB TCP slices).
// Buffers incoming data, rolls back partial blocks on truncation, and enforces output quota guard.
// Pass `max_output_bytes = -1` to disable the explicit quota; fixed `out` capacity still applies.
// After `is_finished` is true, non-empty writes resume only for Gzip and Zstd (others error).
fn zstream_decompress_write_limit<B>(
    d:                ZStreamDecompressor&,
    chunk:            const u8[:],
    out:              B&,
    max_output_bytes: i64 = -1,
) -> CompressError {
    if d.is_finished {
        if chunk.len == 0 { return CompressError.None; }
        let res_err = zstream_resume_finished(d);
        guard res_err == CompressError.None else { return res_err; }
    }
    let in_cap = if d.max_in_buf_bytes > 0 { d.max_in_buf_bytes } else { ZSTREAM_MAX_IN_BUF_BYTES };
    guard chunk.len >= 0 && goose_core::add_sat_i64(d.in_buf.len, chunk.len) <= in_cap else {
        return CompressError.CorruptedBitstream;
    }
    d.in_buf.append(chunk);
    d.total_in += chunk.len as u64;
    return zstream_step_decompress_loop(d, out, max_output_bytes);
}

fn zstream_decompress_write<B>(d: ZStreamDecompressor&, chunk: const u8[:], out: B&) -> CompressError {
    return zstream_decompress_write_limit(d, chunk, out, -1);
}

// ---- native methods & ufcs -------------------------------------------------

fn write<B>(s: ZStreamCompressor&, chunk: const u8[:], out: B&, flush: FlushMode = FlushMode.NoFlush) -> bool {
    return zstream_write(s, chunk, out, flush);
}

fn finish<B>(s: ZStreamCompressor&, out: B&) -> bool {
    return zstream_finish(s, out);
}

fn write<B>(d: ZStreamDecompressor&, chunk: const u8[:], out: B&) -> CompressError {
    return zstream_decompress_write(d, chunk, out);
}

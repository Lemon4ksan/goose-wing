// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9112 chunked transfer coding & smuggling defense engine.
// === Chunked Transfer Coding (http/headers/chunked.goose, RFC 9112) ===
//
//   wire bytes -> parse_chunk_size_hex -> parse_chunk_extensions
//     -> decode_chunked_body{,_with_trailers} -> body + trailers
//   payload -> encode_chunk / encode_chunk_end / encode_chunked_payload
//
// Usage:
//   var body: u8[>..] = [];
//   let consumed, err = http::decode_chunked_body(wire, body);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core.ufcs_base;
import rfc.http;
import http.headers;
import http.headers.wire_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// RFC 9112 Section 7.1: Chunked Transfer Coding & Smuggling Defense Diagnostics.
// Package-local error enum returned by the buffered chunked decoder (`decode_chunked_body*`)
// and line/extension/trailer parsers; it differs from the streaming `ChunkFsmStatus` enum in
// `http/headers/chunked_fsm.goose`, which reports coarse progress states instead of causes.
// `None` indicates success; all other variants reject the message or signal truncation.
enum ChunkedDecodeError {
    // Decoding or validation succeeded with no error.
    None,
    // Input slice was empty (`raw.len == 0`) when at least a terminating chunk was expected.
    EmptyInput,
    // Chunk size line had no hex digits, an invalid character, or bad syntax before `;`.
    InvalidChunkSizeHex,
    // Chunk size line ended with LF without a preceding CR (RFC 9112 Section 7.1).
    BareLfInChunkSize,
    // Chunk payload terminator had a bare LF instead of CRLF; reject to stop framing desync.
    BareLfInChunkData,
    // Trailer field line ended with a bare LF instead of CRLF (RFC 9112 Section 7.1.2).
    BareLfInTrailer,
    // Chunk extension syntax was invalid or exceeded the 1024-byte extension line cap.
    InvalidChunkExtension,
    // Hex chunk size exceeded 16 significant digits or overflowed 64 bits.
    ChunkSizeOverflow,
    // Decoded chunked body exceeded `MAX_CHUNKED_BODY_BYTES` (10 MiB).
    BodyTooLarge,
    // Input ended before the terminating `0\r\n...\r\n` sequence or chunk payload completed.
    UnexpectedEof,
    // Bytes immediately following chunk payload were not CRLF (and not a bare LF).
    MalformedChunkEnding,
    // Trailer failed name/value syntax, exceeded 16 fields or 4096 B, or named a forbidden field.
    DisallowedTrailer,
    // Framing overhead reached >= 100 KiB and > 75% of wire bytes (micro-chunk DoS guard).
    ExcessiveFramingOverhead,
}

const CHUNK_OVERHEAD_MIN_BYTES: i64 = 102400;
const MAX_CHUNKED_BODY_BYTES:   i64 = 10 * 1024 * 1024; // 10 MiB hard decoded chunked payload cap

// Defense(chunk-overhead-ratio): Aborts chunked streams once framing overhead hits >=100 KiB and
// >75% of wire bytes to block micro-chunk/extension CPU DoS.
inline fn is_chunk_overhead_excessive(total_read: i64, total_overhead: i64) -> bool {
    return total_overhead >= CHUNK_OVERHEAD_MIN_BYTES &&
           goose_core::sub_sat_i64(total_read, total_overhead) < (total_read >> 2);
}

// RFC 9110 Section 5.6.4: Quoted Strings - Valid qdtext/quoted-pair byte (HTAB, SP..~ or obs-text).
checkfree inline fn is_valid_quoted_string_byte(b: u8) -> bool {
    return b == '\t' || (b >= 0x20 && b != 0x7F);
}

// Parses a quoted string value in a chunk extension.
// Advances cursor past the closing quote.
//
// Example:
//   s = "\";foo=\\\"bar\\\"\"", cursor = 5
//   returns: true, cursor advances past quote
checkfree fn parse_chunk_ext_quoted_val(s: const u8[:], cursor: i64&) -> bool {
    var pos = cursor;
    let total = s.len;
    guard pos >= 0 && pos < total else { return false; }
    guard s[pos] == '"' else { return false; }
    pos++; // skip opening quote
    while pos < total {
        let qc = s[pos];
        if qc == '\\' {
            let tail = s[pos..];
            guard tail.len >= 2 && is_valid_quoted_string_byte(tail[1]) else { return false; }
            pos += 2;
            continue;
        }
        if qc == '"' {
            pos++;
            cursor = pos;
            return true;
        }
        guard is_valid_quoted_string_byte(qc) else { return false; }
        pos++;
    }
    return false;
}

// Parses all chunk extensions following the chunk size hex.
// Leaves `cursor` unchanged on error.
//
// Example:
//   s = ";ext1;ext2=val", cursor = 0
//   returns: ChunkedDecodeError.None
checkfree fn parse_chunk_extensions(s: const u8[:], cursor: i64&) -> ChunkedDecodeError {
    let saved_cursor = cursor;
    var committed = false;
    defer if !committed { cursor = saved_cursor; };

    http_internal::skip_bws(s, cursor);
    let total = s.len;
    let pos = cursor;
    guard pos >= 0 && pos < total && s[pos] == ';' else {
        return ChunkedDecodeError.InvalidChunkSizeHex;
    }
    while cursor < total {
        let err = http_internal::parse_chunk_ext_param(s, cursor);
        guard err == ChunkedDecodeError.None else { return err; }
    }
    committed = true;
    return ChunkedDecodeError.None;
}

struct ChunkSizeOut {
    value: u64 = 0,
}

// Parses hex chunk size line, validating extensions and bounds.
//
// Example:
//   chunk_size_line = "1a;ext=1"
//   returns: 26, ChunkedDecodeError.None
checkfree fn parse_chunk_size_hex(chunk_size_line: const u8[:]) -> u64, ChunkedDecodeError {
    let char_err = http_internal::validate_chunk_size_line_chars(chunk_size_line);
    guard char_err == ChunkedDecodeError.None else { return 0, char_err; }

    var cursor: i64 = 0;
    let hex_len = http_internal::scan_hex_digits(chunk_size_line, cursor);
    guard hex_len > 0 else {
        return 0, ChunkedDecodeError.InvalidChunkSizeHex;
    }

    let sig_start = http_internal::find_significant_hex_start(chunk_size_line, hex_len);
    if hex_len - sig_start > 16 {
        return 0, ChunkedDecodeError.ChunkSizeOverflow;
    }

    var parsed = ChunkSizeOut { .. };
    let hex_err = http_internal::parse_hex_chunk_value(chunk_size_line, sig_start, hex_len, parsed.value);
    guard hex_err == ChunkedDecodeError.None else { return 0, hex_err; }

    if cursor < chunk_size_line.len {
        let ext_err = parse_chunk_extensions(chunk_size_line, cursor);
        guard ext_err == ChunkedDecodeError.None else { return 0, ext_err; }
    }

    return parsed.value, ChunkedDecodeError.None;
}

// Parses a single trailer field line into out_trailers.
//
// Example:
//   tr_line = "ETag: \"xyzzy\""
//   returns: ChunkedDecodeError.None, trailer appended
fn parse_single_trailer_field(tr_line: const u8[:], out_trailers: HeaderMap&) -> ChunkedDecodeError {
    let col_idx = tr_line.index_of_byte(':');
    guard col_idx > 0 && col_idx < tr_line.len else {
        return ChunkedDecodeError.DisallowedTrailer;
    }

    let hname = tr_line[..col_idx];
    guard is_valid_header_name(hname) && !rfc::is_disallowed_trailer_field(hname) else {
        return ChunkedDecodeError.DisallowedTrailer;
    }

    let val_slice = tr_line[(col_idx + 1)..];
    let trimmed_val = val_slice.trim_lws();
    guard is_valid_header_value(trimmed_val) && out_trailers.entries.len < 16 else {
        return ChunkedDecodeError.DisallowedTrailer;
    }

    guard hname.len <= 64 && trimmed_val.len <= 2048 else {
        return ChunkedDecodeError.DisallowedTrailer;
    }
    guard out_trailers.append_header(hname, trimmed_val) else {
        return ChunkedDecodeError.DisallowedTrailer;
    }
    return ChunkedDecodeError.None;
}

// RFC 9112 Section 7.1.2: Parse chunked trailers and populate out_trailers list.
// Leaves `cursor` unchanged and clears `out_trailers` on error.
//
// Example:
//   raw = "ETag: 123\r\n\r\n", cursor = 0
//   returns: ChunkedDecodeError.None, out_trailers populated
// Defense(chunk-size-trailer-strict): Rejects space-before-colon in trailers and 64-bit chunk
// size overflow with ChunkSizeOverflow (RFC 9112 Section 7.1).
fn parse_chunked_trailers_with_out(
    raw:          const u8[:],
    cursor:       i64&,
    out_trailers: HeaderMap&,
) -> ChunkedDecodeError {
    let saved_cursor = cursor;
    var committed = false;
    reset_for_keep_alive(out_trailers);
    defer if !committed {
        cursor = saved_cursor;
        reset_for_keep_alive(out_trailers);
        out_trailers.valid = false;
    };

    var trailer_count:       i32 = 0;
    var total_trailer_bytes: i64 = 0;
    let total = raw.len;

    while cursor >= 0 && cursor < total {
        let c = cursor;
        guard c >= 0 && c < raw.len else { break; }
        let rel_nl = raw[c..].index_of_byte('\n');
        guard rel_nl >= 0 && rel_nl < raw.len - c else { return ChunkedDecodeError.UnexpectedEof; }
        let tr_end = c + rel_nl;

        // RFC 9112 Section 7.1.2: Reject bare LF in trailer lines (prevent framing desync)
        let line_end = tr_end - 1;
        guard line_end >= c && line_end >= 0 && line_end < raw.len else {
            return ChunkedDecodeError.BareLfInTrailer;
        }
        guard raw[line_end] == '\r' else {
            return ChunkedDecodeError.BareLfInTrailer;
        }
        guard c >= 0 && c <= line_end && line_end <= raw.len else {
            return ChunkedDecodeError.BareLfInTrailer;
        }
        let tr_line = raw[c..line_end];
        cursor = tr_end + 1;

        if tr_line.len == 0 {
            committed = true;
            return ChunkedDecodeError.None;
        }

        trailer_count++;
        total_trailer_bytes += tr_line.len;
        guard trailer_count <= 16 && total_trailer_bytes <= 4096 else {
            return ChunkedDecodeError.DisallowedTrailer;
        }

        let field_err = parse_single_trailer_field(tr_line, out_trailers);
        guard field_err == ChunkedDecodeError.None else { return field_err; }
    }
    return ChunkedDecodeError.UnexpectedEof;
}

// Parses chunked trailers discarding output fields.
// Call `parse_chunked_trailers_with_out` instead when the caller needs decoded trailer entries.
//
// Example:
//   raw = "\r\n", cursor = 0
//   returns: ChunkedDecodeError.None, cursor = 2
fn parse_chunked_trailers(raw: const u8[:], cursor: i64&) -> ChunkedDecodeError {
    var dummy = HeaderMap { .. };
    return parse_chunked_trailers_with_out(raw, cursor, dummy);
}

// Reads one chunk-size CRLF line starting at `cursor` (RFC 9112 Section 7.1).
// Leaves `cursor` unchanged on error.
//
// Example:
//   raw = "4\r\nWiki\r\n", cursor = 0
//   returns: 4, ChunkedDecodeError.None, cursor = 3
checkfree fn read_chunk_size_line(raw: const u8[:], cursor: i64&) -> u64, ChunkedDecodeError {
    let pos = cursor;
    guard pos >= 0 && pos <= raw.len else { return 0, ChunkedDecodeError.UnexpectedEof; }
    let tail = raw[pos..];
    var rel_nl: i64 = -1;
    for i in tail.len {
        if tail[i] == '\n' {
            rel_nl = i;
            break;
        }
    }
    guard rel_nl >= 0 else { return 0, ChunkedDecodeError.UnexpectedEof; }
    if rel_nl == 0 || tail[rel_nl - 1] != '\r' {
        return 0, ChunkedDecodeError.BareLfInChunkSize;
    }

    let chunk_size_line = tail[..rel_nl - 1];
    let chunk_size, size_err = parse_chunk_size_hex(chunk_size_line);
    guard size_err == ChunkedDecodeError.None else { return 0, size_err; }

    cursor = pos + rel_nl + 1;
    return chunk_size, ChunkedDecodeError.None;
}

// Decodes a chunked transfer-encoded payload into out_body and extracts trailers (RFC 9112 Section 7.1).
// Returns (status_error, total_bytes_consumed_from_raw).
//
// Example:
//   raw = "4\r\nWiki\r\n0\r\n\r\n"
//   returns: ChunkedDecodeError.None, consumed = 14, out_body = "Wiki"
fn decode_chunked_body_with_trailers(
    raw:          const u8[:],
    out_body:     u8[>..]&,
    out_trailers: HeaderMap&,
) -> ChunkedDecodeError, i64 {
    guard raw.len > 0 else { return ChunkedDecodeError.EmptyInput, 0; }
    out_body.clear();
    out_trailers.clear();
    var committed = false;
    defer if !committed {
        out_body.clear();
        out_trailers.clear();
    };

    var cursor:         i64 = 0;
    var total_overhead: i64 = 0;
    let total = raw.len;
    while cursor < total {
        let header_start = cursor;
        let chunk_size, line_err = read_chunk_size_line(raw, cursor);
        guard line_err == ChunkedDecodeError.None else { return line_err, 0; }
        total_overhead += cursor - header_start;

        if chunk_size == 0 {
            let tr_start = cursor;
            let tr_err = parse_chunked_trailers_with_out(raw, cursor, out_trailers);
            guard tr_err == ChunkedDecodeError.None else { return tr_err, 0; }
            total_overhead += cursor - tr_start;
            guard !is_chunk_overhead_excessive(cursor, total_overhead) else {
                return ChunkedDecodeError.ExcessiveFramingOverhead, 0;
            }
            committed = true;
            return ChunkedDecodeError.None, cursor;
        }

        let data_err = http_internal::consume_chunk_data(raw, cursor, chunk_size, out_body);
        guard data_err == ChunkedDecodeError.None else { return data_err, 0; }
        total_overhead += 2;
        if is_chunk_overhead_excessive(cursor, total_overhead) {
            return ChunkedDecodeError.ExcessiveFramingOverhead, 0;
        }
    }

    return ChunkedDecodeError.UnexpectedEof, 0;
}

// Decodes a chunked transfer-encoded payload into out_body (RFC 9112 Section 7.1).
// Chunk size lines and data chunks must end with CRLF; bare LF returns an error.
// Call `decode_chunked_body_with_trailers` when the caller needs decoded trailers or the
// consumed byte count from `raw`.
//
// Example:
//   raw = "4\r\nWiki\r\n0\r\n\r\n"
//   returns: ChunkedDecodeError.None, out_body = "Wiki"
// Defense(chunk-ext-cap): Rejects chunk extension lines over 1024 bytes with
// InvalidChunkExtension (RFC 9112 Section 7.1.1).
fn decode_chunked_body(raw: const u8[:], out_body: u8[>..]&) -> ChunkedDecodeError {
    var dummy = HeaderMap { .. };
    let err, _ = decode_chunked_body_with_trailers(raw, out_body, dummy);
    return err;
}

// ---- RFC 9112 Chunked Transfer Framing -------------------------------------

inline fn has_chunk_buf_space<B>(buf: const B&, needed: i64) -> bool {
    return needed >= 0 && goose_core::sub_sat_i64(buf.cap, buf.len) >= needed;
}

inline fn has_chunk_buf_space(_buf: const u8[>..]&, needed: i64) -> bool {
    return needed >= 0;
}

inline fn count_chunk_hex_digits(len_val: i64) -> i64 {
    if len_val <= 0 { return 1; }
    return ((63 - clz(len_val as u64)) >> 2) + 1;
}

fn measure_chunked_payload_wire_len(
    body:       const u8[:],
    trailers:   const HeaderMap&,
    chunk_size: i64,
) -> i64 {
    let step = if chunk_size > 0 { chunk_size } else { 4096 };
    var total: i64 = 5;
    let full_chunks = div_euclid(body.len, step);
    let rem = body.len % step;
    if full_chunks > 0 {
        let full_frame_len = goose_core::add_sat_i64(count_chunk_hex_digits(step), goose_core::add_sat_i64(step, 4));
        total = goose_core::add_sat_i64(
            total,
            goose_core::mul_sat_u64(full_chunks as u64, full_frame_len as u64) as i64,
        );
    }
    if rem > 0 {
        let chunk_sz = goose_core::add_sat_i64(count_chunk_hex_digits(rem), goose_core::add_sat_i64(rem, 4));
        total = goose_core::add_sat_i64(total, chunk_sz);
    }
    for &e in trailers.entries {
        let tname = entry_name(trailers, e);
        let tval = entry_value(trailers, e);
        if is_valid_header_name(tname) && is_valid_header_value(tval) &&
            !rfc::is_disallowed_trailer_field(tname) {
            total += tname.len + tval.len + 4;
        }
    }
    return total;
}

// Encodes a single chunk frame: `<hex-size>\r\n<data>\r\n`.
fn encode_chunk<B>(data: const u8[:], out: B&) -> bool {
    guard data.len > 0 else { return true; }
    let chunk_len = data.len as! u64;
    var hex_buf: u8[..24] = [];
    chunk_len.format_u64_hex(hex_buf);
    let needed = goose_core::add_sat_i64(data.len, goose_core::add_sat_i64(hex_buf.len, 4));
    guard has_chunk_buf_space(out, needed) else { return false; }
    return out.try_append(hex_buf[..]) && out.try_append("\r\n") &&
        out.try_append(data) && out.try_append("\r\n");
}

// Encodes the terminal 0-size chunk: `0\r\n\r\n` (or with trailers).
fn encode_chunk_end<B>(out: B&) -> bool {
    return out.try_append("0\r\n\r\n");
}

// Encodes trailer header: `<name>: <value>\r\n` (RFC 9112 Section 7.1.2).
fn encode_chunk_trailer<B>(name: const u8[:], val: const u8[:], out: B&) -> bool {
    guard is_valid_header_name(name) && is_valid_header_value(val) &&
        !rfc::is_disallowed_trailer_field(name) else {
        return false;
    }
    let needed = goose_core::add_sat_i64(name.len, goose_core::add_sat_i64(val.len, 4));
    guard has_chunk_buf_space(out, needed) else { return false; }
    return out.try_append(name) && out.try_append(": ") &&
        out.try_append(val) && out.try_append("\r\n");
}

// Encodes an entire body buffer as RFC 9112 chunked transfer frames with optional trailers.
fn encode_chunked_payload<B>(
    body:       const u8[:],
    trailers:   const HeaderMap&,
    chunk_size: i64,
    out:        B&,
) -> bool {
    let total_needed = measure_chunked_payload_wire_len(body, trailers, chunk_size);
    guard has_chunk_buf_space(out, total_needed) else { return false; }
    let step = if chunk_size > 0 { chunk_size } else { 4096 };
    var offset: i64 = 0;
    loop {
        guard offset >= 0 && offset < body.len else { break; }
        let take = min(body.len - offset, step);
        let end_off = offset + take;
        guard end_off >= offset && end_off <= body.len else { return false; }
        guard encode_chunk(body[offset..end_off], out) else { return false; }
        offset = end_off;
    }

    if trailers.entries.len == 0 {
        return encode_chunk_end(out);
    }
    guard out.try_append("0\r\n") else { return false; }
    for &e in trailers.entries {
        let tname = entry_name(trailers, e);
        let tval = entry_value(trailers, e);
        if is_valid_header_name(tname) && is_valid_header_value(tval) &&
            !rfc::is_disallowed_trailer_field(tname) {
            guard encode_chunk_trailer(tname, tval, out) else { return false; }
        }
    }
    return out.try_append("\r\n");
}

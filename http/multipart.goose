// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Multipart form-data parsing (RFC 7578, RFC 2046) and HTTP range request
// handling (RFC 9110 Section 14, Section 13.1.5).
namespace wing_http;

import std;
import core;
import rfc.http;
import .request;
import http.internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

var g_multipart_boundary_counter: i64 = 0;

// ---- multipart errors & options --------------------------------------------

enum MultipartError {
    None,
    EmptyInput,
    InvalidBoundaryLength,      // outside 1..70 characters (RFC 2046 Section 5.1.1)
    InvalidBoundaryCharacters,
    MissingBoundaryDelimiter,
    PrematureEOF,
    ExceededMaxParts,
    ExceededMaxMemory,
    ExceededMaxPayload,
    InvalidPartHeaders,
}

fn is_ok(err: MultipartError) -> bool {
    return err == MultipartError.None;
}

struct MultipartOptions {
    max_parts:                i32 = 64,
    max_memory_bytes:         i64 = 12582912, // 12 MB in-memory field buffering quota (ovr framework style)
    max_payload_bytes:        i64 = 67108864, // 64 MB maximum overall payload
    max_header_bytes:         i64 = 8192,     // 8 KB per-part header block
    max_preamble_bytes:       i64 = 4096,
    max_epilogue_bytes:       i64 = 4096,
    max_headers_per_part:     i64 = 32,
    max_total_part_headers:   i64 = 1024,
    max_non_file_field_bytes: i64 = 65536,
}

// ---- multipart part and message model --------------------------------------

struct MultipartPart {
    name:         u8[..64]    = [],
    filename:     u8[..256]   = [],
    content_type: u8[..128]   = [],
    headers:      HeaderMap   = HeaderMap { .. },
    data:         const u8[:] = "",
}

struct MultipartMessage {
    valid: bool               = true,
    parts: MultipartPart[>..] = [],
}

// ---- boyer-moore-horspool search -------------------------------------------

// Computes the Boyer-Moore-Horspool shift table for needle. Shift values
// are u16 so jump offsets up to 65535 bytes do not overflow to zero.
fn build_bmh_shift_table(needle: const u8[:], table: u16[256]&) {
    let needle_len = needle.len;
    let default_shift = min(needle_len, 65535) as u16;

    for i in 256 {
        table[i] = default_shift;
    }

    guard needle_len > 1 else { return; }
    for i in 0..needle_len - 1 {
        let b = needle[i] as i64;
        let shift = (needle_len - 1 - i) as u16;
        table[b] = shift;
    }
}

// The index of needle in haystack starting from start_pos, or -1.
fn bmh_find(haystack: const u8[:], needle: const u8[:], table: const u16[256]&, start_pos: i64 = 0) -> i64 {
    let n_len = needle.len;
    let h_len = haystack.len;
    guard start_pos >= 0 && n_len > 0 && h_len >= n_len && start_pos <= h_len - n_len else {
        return -1;
    }

    var i = start_pos + (n_len - 1);
    while i < h_len {
        guard i >= 0 && i < haystack.len else { break; }
        var k: i64 = 0;
        while k < n_len {
            let h_idx = i - k;
            let n_idx = n_len - 1 - k;
            guard h_idx >= 0 && h_idx < haystack.len else { break; }
            guard n_idx >= 0 && n_idx < needle.len else { break; }
            if haystack[h_idx] != needle[n_idx] { break; }
            k++;
        }
        if k == n_len {
            return i - n_len + 1;
        }
        let last_b = haystack[i];
        let shift: i64 = table[last_b];
        // Shift at least one byte on mismatch.
        i += max(shift, 1);
    }
    return -1;
}

// Whether boundary contains only characters allowed by RFC 2046 Section 5.1.1.
// Handles both raw boundaries and boundaries enclosed in quotes (RFC 7578 Section 4.4).
fn validate_boundary_string(boundary: const u8[:]) -> bool {
    guard boundary.len >= 1 else { return false; }
    if boundary[0] == '"' {
        var unquoted: u8[..74] = [];
        guard strict_unquote(boundary, unquoted, 74) else { return false; }
        return http_internal::validate_raw_boundary_chars(unquoted[..]);
    }
    return http_internal::validate_raw_boundary_chars(boundary);
}

// ---- multipart parsing & serialization -------------------------------------

inline fn has_crlf_or_nul(s: const u8[:]) -> bool {
    for b in s {
        if b == '\r' || b == '\n' || b == 0 {
            return true;
        }
    }
    return false;
}

inline fn append_quoted_param_value<B>(val: const u8[:], out: B&) -> bool {
    for b in val {
        if b == '"' || b == '\\' {
            guard out.try_push('\\') else { return false; }
        }
        guard out.try_push(b) else { return false; }
    }
    return true;
}

// Go #75557 & RFC 7578 Section 4.2: Formats a Content-Disposition header value with
// strict CRLF/NUL injection protection and transactional rollback on capacity overflow.
//
// Example:
//   name = "doc", filename = "a\"b.pdf", out = []
//   returns: true, out = "form-data; name=\"doc\"; filename=\"a\\\"b.pdf\""
fn format_content_disposition<B>(name: const u8[:], filename: const u8[:], out: B&) -> bool {
    guard name.len > 0 && !has_crlf_or_nul(name) && !has_crlf_or_nul(filename) else {
        return false;
    }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    guard out.try_append("form-data; name=\"") else { return false; }
    guard append_quoted_param_value(name, out) else { return false; }
    guard out.try_push('"') else { return false; }

    if filename.len > 0 {
        guard out.try_append("; filename=\"") else { return false; }
        guard append_quoted_param_value(filename, out) else { return false; }
        guard out.try_push('"') else { return false; }
    }
    committed = true;
    return true;
}

// Stateful RFC 7578 multipart/form-data serializer for client uploads.
struct MultipartWriter {
    boundary:   u8[..70] = [],
    finished:   bool     = false,
    part_count: i64      = 0,
    body:       u8[>..]  = [],
}

fn generate_multipart_boundary() -> u8[..70], bool {
    var seed: u8[48] = [0; 48];
    defer core::secure_zeroize_48(seed);
    if core::sim_rng_is_active() {
        guard core::sim_rng_fill(seed[0..32]) else { return [], false; }
        core::write_le_u64_at(seed[..], 32, core::sim_now_ns() as u64);
    } else {
        guard core::csprng_fill(seed[0..32]) else { return [], false; }
        g_multipart_boundary_counter = core::add_sat_i64(g_multipart_boundary_counter, 1);
        core::write_le_u64_at(seed[..], 32, core::sim_now_ns() as u64);
        core::write_le_u64_at(seed[..], 40, g_multipart_boundary_counter as u64);
    }
    let digest = core::sha256(seed[..]);

    var out: u8[..70] = "----GooseWing";
    for i in 16 {
        core::format_u8_hex(digest[i], out, false);
    }
    return out, true;
}

// Creates an RFC 7578 multipart/form-data writer.
// When `boundary` is empty, generates an unpredictable 45-byte RFC 2046 boundary.
// Returns `(writer, false)` if a caller-supplied boundary violates RFC 2046 Section 5.1.1.
//
// Example:
//   boundary = "test-boundary" -> writer.boundary = "test-boundary", ok = true
//   boundary = "bad\r\n" -> ok = false
fn new_multipart_writer(boundary: const u8[:] = "") -> MultipartWriter, bool {
    if boundary.len == 0 {
        let gen, ok_gen = generate_multipart_boundary();
        guard ok_gen else { return MultipartWriter { .. }, false; }
        return MultipartWriter { boundary: gen, .. }, true;
    }
    guard boundary.len <= rfc::MULTIPART_MAX_BOUNDARY_LEN &&
        http_internal::validate_raw_boundary_chars(boundary) else {
        return MultipartWriter { .. }, false;
    }
    var b: u8[..70] = [];
    guard b.try_set(boundary) else { return MultipartWriter { .. }, false; }
    return MultipartWriter { boundary: b, .. }, true;
}

// Formats the RFC 7578 Content-Type header value for `w`, quoting the boundary when
// it contains non-token characters (RFC 2046 Section 5.1.1).
//
// Example:
//   w.boundary = "abc123" -> "multipart/form-data; boundary=abc123"
fn multipart_content_type(w: const MultipartWriter&) -> u8[..128] {
    var out: u8[..128] = [];
    guard w.boundary.len > 0 else { return out; }
    var needs_quote = false;
    for b in w.boundary {
        if !core::is_tchar(b) {
            needs_quote = true;
            break;
        }
    }
    let _ = out.try_append("multipart/form-data; boundary=");
    if needs_quote {
        let _ = out.try_push('"');
        let _ = out.try_append(w.boundary[..]);
        let _ = out.try_push('"');
    } else {
        let _ = out.try_append(w.boundary[..]);
    }
    return out;
}

// Appends a text form field part to `w` (RFC 7578 Section 4.2).
// Rejects boundary collisions in `value`, CRLF/NUL in `content_type`, invalid field names, or finished writers.
// Rolls back `w.body` on failure.
//
// Example:
//   write_field(w, "chat_id", "42") -> true
fn write_field(
    w:            MultipartWriter&,
    name:         const u8[:],
    value:        const u8[:],
    content_type: const u8[:] = "",
) -> bool {
    guard !w.finished && w.boundary.len > 0 else { return false; }
    guard !core::contains(value, w.boundary[..]) else { return false; }
    guard content_type.len == 0 || !has_crlf_or_nul(content_type) else { return false; }
    let saved_len = w.body.len;
    var committed = false;
    defer if !committed { w.body.resize(saved_len); };

    w.body.append("--");
    w.body.append(w.boundary[..]);
    w.body.append("\r\nContent-Disposition: ");
    guard format_content_disposition(name, "", w.body) else { return false; }
    if content_type.len > 0 {
        w.body.append("\r\nContent-Type: ");
        w.body.append(content_type);
    }
    w.body.append("\r\n\r\n");
    w.body.append(value);
    w.body.append("\r\n");
    w.part_count = core::add_sat_i64(w.part_count, 1);
    committed = true;
    return true;
}

// Appends a binary or file upload part to `w` (RFC 7578 Section 4.2, Section 4.4).
// Empty `content_type` defaults to `application/octet-stream`.
// Rejects CR, LF, or NUL in `field_name`, `filename`, or `content_type`, and boundary collisions in `data`.
//
// Example:
//   write_file(w, "document", "report.pdf", "application/pdf", pdf_bytes) -> true
fn write_file(
    w:            MultipartWriter&,
    field_name:   const u8[:],
    filename:     const u8[:],
    content_type: const u8[:],
    data:         const u8[:],
) -> bool {
    guard !w.finished && w.boundary.len > 0 && filename.len > 0 else { return false; }
    guard !core::contains(data, w.boundary[..]) else { return false; }
    let eff_ct = if content_type.len > 0 { content_type } else { "application/octet-stream" };
    guard !has_crlf_or_nul(eff_ct) else { return false; }

    let saved_len = w.body.len;
    var committed = false;
    defer if !committed { w.body.resize(saved_len); };

    w.body.append("--");
    w.body.append(w.boundary[..]);
    w.body.append("\r\nContent-Disposition: ");
    guard format_content_disposition(field_name, filename, w.body) else { return false; }
    w.body.append("\r\nContent-Type: ");
    w.body.append(eff_ct);
    w.body.append("\r\n\r\n");
    w.body.append(data);
    w.body.append("\r\n");
    w.part_count = core::add_sat_i64(w.part_count, 1);
    committed = true;
    return true;
}

// Appends the closing RFC 2046 boundary delimiter (`--<boundary>--\r\n`) to `w`.
// Idempotent when called on an already-finished writer.
fn finish(w: MultipartWriter&) -> bool {
    guard w.boundary.len > 0 else { return false; }
    if w.finished { return true; }
    w.body.append("--");
    w.body.append(w.boundary[..]);
    w.body.append("--\r\n");
    w.finished = true;
    return true;
}

// Finalizes `w` and attaches its body and `Content-Type` header to `req`.
fn multipart(req: Request&, w: MultipartWriter&) -> bool {
    guard finish(w) else { return false; }
    let ct = multipart_content_type(w);
    guard ct.len > 0 else { return false; }
    set_header(req, "Content-Type", ct[..]);
    req.body.clear();
    req.body.append(w.body[..]);
    req.rewind_buf.clear();
    req.rewindable = req.rewind_buf.try_set(req.body[..]);
    req.body_consumed = false;
    return true;
}

// Delimiters are matched using a 16-bit Boyer-Moore-Horspool shift table,
// requiring CRLF, LF, or '--' immediately after the boundary to avoid prefix
// collisions. Total memory and part counts are bounded by options.
//
// Example:
//   body = "--boundary\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nval\r\n--boundary--\r\n"
//   boundary = "boundary"
//   returns: msg with 1 part, err = MultipartError.None
fn parse_multipart(
    body:     const u8[:],
    boundary: const u8[:],
    options:  MultipartOptions = MultipartOptions { .. },
) -> MultipartMessage, MultipartError {
    var msg = MultipartMessage { .. };
    guard body.len > 0 else { return msg, MultipartError.EmptyInput; }

    var eff_boundary: u8[..74] = [];
    if boundary.len > 0 && boundary[0] == '"' {
        guard strict_unquote(boundary, eff_boundary, 74) else {
            msg.valid = false;
            return msg, MultipartError.InvalidBoundaryCharacters;
        }
    } else {
        guard boundary.len <= 70 else {
            msg.valid = false;
            return msg, MultipartError.InvalidBoundaryLength;
        }
        eff_boundary.append(boundary);
    }

    guard eff_boundary.len >= 1 && eff_boundary.len <= 70 else {
        msg.valid = false;
        return msg, MultipartError.InvalidBoundaryLength;
    }
    guard http_internal::validate_raw_boundary_chars(eff_boundary[..]) else {
        msg.valid = false;
        return msg, MultipartError.InvalidBoundaryCharacters;
    }
    guard body.len <= options.max_payload_bytes else {
        msg.valid = false;
        return msg, MultipartError.ExceededMaxPayload;
    }

    var init_delim: u8[..74] = "--";
    init_delim.append(eff_boundary[..]);

    var part_delim: u8[..76] = "\n--";
    part_delim.append(eff_boundary[..]);

    var shift_table: u16[256] = [0; 256];
    build_bmh_shift_table(part_delim[..], shift_table);

    var cursor = http_internal::find_initial_boundary(body, init_delim[..], options.max_preamble_bytes);
    guard cursor >= 0 else {
        msg.valid = false;
        return msg, MultipartError.MissingBoundaryDelimiter;
    }
    cursor += init_delim.len;

    var total_memory_used:  i64 = 0;
    var total_part_headers: i64 = 0;
    var has_closing_delimiter = false;
    let body_len = body.len;

    while cursor < body_len {
        guard cursor >= 0 && cursor < body.len else { break; }
        if http_internal::is_closing_boundary_at(body, cursor) {
            let epilogue_len = http_internal::epilogue_bytes_after_closing(body, cursor);
            guard epilogue_len <= options.max_epilogue_bytes else {
                msg.valid = false;
                return msg, MultipartError.ExceededMaxPayload;
            }
            has_closing_delimiter = true;
            break; // Valid closing boundary reached
        }

        let rem = body[cursor..];
        let after_pad = rem.trim_lws_start();
        cursor += rem.len - after_pad.len;

        let p_err = http_internal::parse_multipart_part(
            body, cursor, part_delim[..], shift_table, options, total_memory_used, total_part_headers, msg,
        );
        guard p_err == MultipartError.None else {
            msg.valid = false;
            return msg, p_err;
        }
    }

    guard has_closing_delimiter else {
        msg.valid = false;
        return msg, MultipartError.PrematureEOF;
    }

    msg.valid = true;
    return msg, MultipartError.None;
}

// ---- range requests and coalescing -----------------------------------------

enum RangeError {
    None,
    EmptyRange,
    InvalidUnit,                // Only 'bytes' is supported
    MalformedRange,
    Unsatisfiable,              // 416 Range Not Satisfiable
    ExceededMaxRanges,          // > 16 ranges
    TooManyEmptyElements,       // Ceiling on empty commas
}

fn is_ok(err: RangeError) -> bool {
    return err == RangeError.None;
}

enum RangeForm {
    Explicit,                   // bytes=0-999
    OpenPrefix,                 // bytes=5000-
    Suffix,                     // bytes=-500
}

struct RangeSpec {
    form:    RangeForm = RangeForm.Explicit,
    start:   i64       = 0,
    end_pos: i64       = 0,
    has_end: bool      = true,
}

struct NormalizedRange {
    start:   i64 = 0,
    end_pos: i64 = 0,
}

struct RangeSet {
    ranges:          NormalizedRange[..32] = [],
    is_satisfiable:  bool                  = true,
    coalesced:       bool                  = false,
    resource_length: i64                   = 0,
}

// Parses a decimal integer from a slice, returning the value and success status.
//
// Example:
//   s = "12345"
//   returns: val = 12345, ok = true
fn parse_i64_slice(s: const u8[:]) -> i64, bool {
    guard s.len > 0 else { return 0, false; }
    for b in s {
        guard b >= '0' && b <= '9' else { return 0, false; }
    }
    let val, ok = s.parse_u64_dec();
    guard ok && val <= 9223372036854775807 else { return 0, false; }
    return val as! i64, true;
}

// Parses an HTTP Range header into normalized intervals (RFC 9110 Section 14.1.2).
// When with_coalesce is true, overlapping and adjacent ranges are merged.
//
// Example:
//   header_val = "bytes=0-499, 1000-1499", resource_len = 2000
//   returns: RangeSet with parsed ranges, RangeError.None
fn parse_range_header(
    header_val:    const u8[:],
    resource_len:  i64,
    with_coalesce: bool = true,
    max_ranges:    i32  = 16,
) -> RangeSet, RangeError {
    var rs = RangeSet { resource_length: resource_len, is_satisfiable: true, coalesced: false, .. };
    let trimmed = header_val.trim_lws();
    guard trimmed.len > 0 else { return rs, RangeError.EmptyRange; }
    // RFC 9110 Section 14.1.2 & Go #81508 / #81858 Range header DoS defense: Limit maximum size of parsed Range header
    guard trimmed.len <= 1024 else { return rs, RangeError.ExceededMaxRanges; }

    guard trimmed.len >= 6 && trimmed[..6].eq_ascii_fold("bytes=") else {
        return rs, RangeError.InvalidUnit;
    }

    let spec_list = trimmed[6..];
    var specs:      RangeSpec[..32]       = [];
    var raw_ranges: NormalizedRange[..32] = [];

    let parse_err = http_internal::parse_range_spec_list(spec_list, max_ranges, specs);
    guard is_ok(parse_err) else { return rs, parse_err; }
    guard specs.len > 0 else { return rs, RangeError.EmptyRange; }

    for spec in specs {
        var norm = NormalizedRange { .. };
        var has_norm = false;
        http_internal::normalize_range_spec(spec, resource_len, norm, has_norm);
        if has_norm {
            raw_ranges.push(norm);
        }
    }

    if raw_ranges.len == 0 {
        rs.is_satisfiable = false;
        return rs, RangeError.Unsatisfiable;
    }

    if with_coalesce && raw_ranges.len > 1 {
        guard http_internal::coalesce_normalized_ranges(raw_ranges, rs.ranges) else {
            return rs, RangeError.ExceededMaxRanges;
        }
        rs.coalesced = true;
    } else {
        for r in raw_ranges {
            guard rs.ranges.try_push(r) else { return rs, RangeError.ExceededMaxRanges; }
        }
        rs.coalesced = false;
    }

    return rs, RangeError.None;
}

// Appends a formatted Content-Range header value (RFC 9110 Section 14.4).
// Leaves `out` unchanged if capacity is exceeded.
fn format_content_range<B>(start: i64, end_pos: i64, total_len: i64, out: B&) {
    var tmp: u8[..96] = [];
    tmp.append("bytes ");
    if start >= 0 && end_pos >= start {
        start.format_i64_dec(tmp);
        tmp.push('-');
        end_pos.format_i64_dec(tmp);
    } else {
        tmp.push('*');
    }
    tmp.push('/');
    if total_len >= 0 {
        total_len.format_i64_dec(tmp);
    } else {
        tmp.push('*');
    }
    guard out.try_append(tmp[..]) else { return; }
}

// Evaluates an If-Range condition against an ETag or modification time.
// Weak ETags are rejected; date comparisons truncate to whole seconds (RFC 9110 Section 13.1.5).
fn evaluate_if_range(
    if_range_header: const u8[:],
    etag:            const u8[:],
    mod_unix_sec:    i64,
) -> bool {
    let trimmed = if_range_header.trim_lws();
    guard trimmed.len > 0 else { return false; }

    // RFC 9110 Section 13.1.5: Weak ETags are strictly forbidden in If-Range
    guard !trimmed.starts_with_fold("w/") else { return false; }
    guard !etag.starts_with_fold("w/") else { return false; }

    // If strong ETag (starts with '"' and ends with '"')
    if trimmed[0] == '"' && trimmed[trimmed.len - 1] == '"' {
        return trimmed == etag;
    }

    // Otherwise, parse as HTTP-date (IMF-fixdate, RFC 850, or asctime)
    guard mod_unix_sec > 0 else { return false; }
    let parsed_date, date_ok = core::parse_http_date(trimmed);
    guard date_ok else { return false; }

    // Compare timestamps in whole seconds (RFC 9110 Section 13.1.5).
    return mod_unix_sec == core::unix(parsed_date);
}

// Validates a Content-Range header for a byte-range PATCH payload (draft-wright-http-range-patch).
// Syntax: bytes <first-byte-pos>-<last-byte-pos>/(<complete-length> | "*")
fn validate_byterange_patch(content_range_val: const u8[:], body_len: i64) -> i64, i64, bool {
    guard body_len >= 0 else { return 0, 0, false; }
    let trimmed = content_range_val.trim_lws();
    guard trimmed.len >= 6 && trimmed[..6].eq_ascii_fold("bytes ") else {
        return 0, 0, false;
    }

    let rem = trimmed[6..];
    // RFC 9110 Section 14.4: Single SP after range-unit; interior LWS and unsatisfied '*' are rejected
    guard rem.len > 0 && !core::is_lws(rem[0]) && rem[0] != '*' else { return 0, 0, false; }

    let range_part, total_part, has_slash = rem.split_once_byte('/');
    guard has_slash && range_part.len > 0 && range_part != "*" && total_part.len > 0 else {
        return 0, 0, false;
    }

    let start_raw, end_raw, has_dash = range_part.split_once_byte('-');
    guard has_dash && start_raw.len > 0 && end_raw.len > 0 else { return 0, 0, false; }

    let start_val, s_ok = parse_i64_slice(start_raw);
    let end_val, e_ok = parse_i64_slice(end_raw);
    guard s_ok && e_ok && start_val >= 0 && end_val >= start_val else {
        return 0, 0, false;
    }

    if total_part != "*" {
        let total_val, t_ok = parse_i64_slice(total_part);
        guard t_ok && total_val > end_val else { return 0, 0, false; }
    }

    guard end_val - start_val < 9223372036854775807 else { return 0, 0, false; }
    let expected_len = end_val - start_val + 1;
    guard body_len == expected_len else { return 0, 0, false; }

    return start_val, end_val, true;
}

inline fn serve_full_200_response<OpenFn: fn(i64, i64, u8[>..]&)>(
    resource_len: i64,
    content_type: const u8[:],
    out_status:   i32&,
    out_headers:  HeaderMap&,
    out_body:     u8[>..]&,
) {
    out_body.clear();
    out_status = 200;
    insert_header(out_headers, "content-type", content_type);
    var len_str: u8[..32] = [];
    format(len_str, resource_len);
    insert_header(out_headers, "content-length", len_str[..]);
    OpenFn(0, resource_len, out_body);
}

// Handles an RFC 9110 range request, writing status, headers, and body slices.
// Serves an HTTP GET range request, writing status code, headers, and payload (RFC 9110 Section 14).
fn serve_range_request<OpenFn: fn(i64, i64, u8[>..]&)>(
    req_range_header: const u8[:],
    if_range_header:  const u8[:],
    etag:             const u8[:],
    mod_unix_sec:     i64,
    resource_len:     i64,
    content_type:     const u8[:],
    out_status:       i32&,
    out_headers:      HeaderMap&,
    out_body:         u8[>..]&,
) {
    reset_for_keep_alive(out_headers);
    out_body.clear();
    insert_header(out_headers, "accept-ranges", "bytes");

    if req_range_header.trim_lws().len == 0 {
        serve_full_200_response(resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
            OpenFn(off, len, out);
        };
        return;
    }

    // Check If-Range if present
    if if_range_header.len > 0 {
        let is_match = evaluate_if_range(if_range_header, etag, mod_unix_sec);
        if !is_match {
            serve_full_200_response(resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
                OpenFn(off, len, out);
            };
            return;
        }
    }

    // Parse and coalesce ranges
    let rs, r_err = parse_range_header(req_range_header, resource_len, true, 16);
    let ignore_to_200 = r_err == RangeError.InvalidUnit || r_err == RangeError.ExceededMaxRanges ||
        r_err == RangeError.EmptyRange || r_err == RangeError.MalformedRange ||
        r_err == RangeError.TooManyEmptyElements;
    if ignore_to_200 {
        // RFC 9110 Section 14.2: Ignore syntactically invalid or unrecognized Range headers and serve 200 OK
        serve_full_200_response(resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
            OpenFn(off, len, out);
        };
        return;
    }
    if !rs.is_satisfiable || !is_ok(r_err) {
        out_status = 416;
        var cr_val: u8[..96] = [];
        format_content_range(-1, -1, resource_len, cr_val);
        insert_header(out_headers, "content-range", cr_val[..]);
        insert_header(out_headers, "content-length", "0");
        return;
    }

    serve_range_set(rs, resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
        OpenFn(off, len, out);
    };
}

// Handles a pre-parsed RangeSet, validating 64-bit integer overflow and writing status, headers, and body slices.
fn serve_range_set<OpenFn: fn(i64, i64, u8[>..]&)>(
    rs:           const RangeSet&,
    resource_len: i64,
    content_type: const u8[:],
    out_status:   i32&,
    out_headers:  HeaderMap&,
    out_body:     u8[>..]&,
) {
    out_body.clear();
    if !rs.is_satisfiable || rs.ranges.len == 0 ||
        !http_internal::validate_range_set_bounds(rs.ranges, resource_len) {
        out_status = 416;
        var cr_val: u8[..96] = [];
        format_content_range(-1, -1, resource_len, cr_val);
        insert_header(out_headers, "content-range", cr_val[..]);
        insert_header(out_headers, "content-length", "0");
        return;
    }

    if rs.ranges.len == 1 {
        // Single-part 206 Partial Content (optimization)
        out_status = 206;
        let r = rs.ranges[0];
        var cr_val: u8[..96] = [];
        format_content_range(r.start, r.end_pos, resource_len, cr_val);
        insert_header(out_headers, "content-range", cr_val[..]);
        insert_header(out_headers, "content-type", content_type);

        let part_len = r.end_pos - r.start + 1;
        var len_str: u8[..32] = [];
        format(len_str, part_len);
        insert_header(out_headers, "content-length", len_str[..]);

        OpenFn(r.start, part_len, out_body);
    } else {
        // Multipart 206 Partial Content: multipart/byteranges; boundary=...
        let boundary = "goose-byterange-boundary-42";
        let ok_mp = http_internal::serve_multipart_ranges(
            rs.ranges, resource_len, content_type, boundary, out_body,
        ) { off, len, out =>
            OpenFn(off, len, out);
        };
        guard ok_mp else {
            out_status = 400;
            out_headers.reset_for_keep_alive();
            out_body.clear();
            return;
        }
        if (out_body.len as i64) >= resource_len {
            serve_full_200_response(resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
                OpenFn(off, len, out);
            };
            return;
        }

        out_status = 206;
        var ct_val: u8[..128] = [];
        ct_val.append("multipart/byteranges; boundary=");
        ct_val.append(boundary);
        insert_header(out_headers, "content-type", ct_val[..]);

        var len_str: u8[..32] = [];
        format(len_str, out_body.len as i64);
        insert_header(out_headers, "content-length", len_str[..]);
    }
}

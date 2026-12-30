// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Multipart form-data parsing (RFC 7578, RFC 2046) and HTTP range request
// handling (RFC 9110 Section 14, Section 13.1.5).
// === Multipart Form-Data & Byte Ranges (http/multipart.goose, RFC 7578/9110) ===
//
//   upload -> new_multipart_writer -> write_{field,file} -> finish
//   parse -> parse_multipart / {init,feed,finish}_multipart_stream
//   ranges -> parse_range_header / evaluate_if_range / serve_range_request
//
// Usage:
//   let msg, err = http::parse_multipart(body, boundary);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import .request;
import http.internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

var g_multipart_boundary_counter: i64 = 0;

// ---- multipart errors & options --------------------------------------------

// Package-local error enum returned by buffered (`parse_multipart`) and streaming
// (`init_multipart_stream_parser`, `feed_multipart_stream`, `finish_multipart_stream`)
// multipart/form-data parsers (RFC 7578, RFC 2046). `None` indicates success.
enum MultipartError {
    // Operation succeeded with no error.
    None,
    // Body slice was empty when parsing a buffered multipart message.
    EmptyInput,
    // Unquoted boundary length was outside 1..70 characters (RFC 2046 Section 5.1.1).
    InvalidBoundaryLength,      // outside 1..70 characters (RFC 2046 Section 5.1.1)
    // Boundary failed quoting rules or contained disallowed boundary characters.
    InvalidBoundaryCharacters,
    // Initial `--<boundary>` delimiter was not found within `max_preamble_bytes`.
    MissingBoundaryDelimiter,
    // Input ended before the closing `--<boundary>--` delimiter or valid EOL arrived.
    PrematureEOF,
    // Part count exceeded `MultipartOptions.max_parts`.
    ExceededMaxParts,
    // Buffered memory or non-file part size exceeded `max_memory_bytes` / `max_non_file_field_bytes`.
    ExceededMaxMemory,
    // Total payload or epilogue exceeded `max_payload_bytes` / `max_epilogue_bytes`.
    ExceededMaxPayload,
    // Part headers failed HTTP syntax checks, exceeded caps, or used `Content-Transfer-Encoding`.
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
// Defense(disposition-crlf): Rejects CR, LF, and NUL bytes in name and filename before quoting to
// stop header injection.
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
    boundary:      u8[..70] = [],
    auto_boundary: bool     = false,
    finished:      bool     = false,
    part_count:    i64      = 0,
    body:          u8[>..]  = [],
}

fn generate_multipart_boundary() -> u8[..70], bool {
    var seed: u8[48] = [0; 48];
    defer core::secure_zeroize_48(seed);
    if core::sim_rng_is_active() {
        guard core::sim_rng_fill(seed[0..32]) else { return [], false; }
        goose_core::write_le_u64_at(seed[..], 32, core::sim_now_ns() as u64);
    } else {
        guard core::csprng_fill(seed[0..32]) else { return [], false; }
        g_multipart_boundary_counter = goose_core::add_sat_i64(g_multipart_boundary_counter, 1);
        goose_core::write_le_u64_at(seed[..], 32, core::sim_now_ns() as u64);
        goose_core::write_le_u64_at(seed[..], 40, g_multipart_boundary_counter as u64);
    }
    let digest = core::sha256(seed[..]);

    var out: u8[..70] = "----GooseWing";
    for i in 16 {
        goose_core::format_u8_hex(digest[i], out, false);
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
        return MultipartWriter { boundary: gen, auto_boundary: true, .. }, true;
    }
    guard boundary.len <= rfc::MULTIPART_MAX_BOUNDARY_LEN &&
        http_internal::validate_raw_boundary_chars(boundary) else {
        return MultipartWriter { .. }, false;
    }
    var b: u8[..70] = [];
    guard b.try_set(boundary) else { return MultipartWriter { .. }, false; }
    return MultipartWriter { boundary: b, auto_boundary: false, .. }, true;
}

inline fn ensure_noncolliding_boundary(w: MultipartWriter&, payload: const u8[:]) -> bool {
    if !goose_core::contains(payload, w.boundary[..]) { return true; }
    guard w.part_count == 0 && w.auto_boundary else { return false; }
    for _ in 4 {
        let gen, ok_gen = generate_multipart_boundary();
        guard ok_gen else { return false; }
        if !goose_core::contains(payload, gen[..]) {
            w.boundary = gen;
            return true;
        }
    }
    return false;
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
        if !goose_core::is_tchar(b) {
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
    guard ensure_noncolliding_boundary(w, value) else { return false; }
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
    w.part_count = goose_core::add_sat_i64(w.part_count, 1);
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
    guard ensure_noncolliding_boundary(w, data) else { return false; }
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
    w.part_count = goose_core::add_sat_i64(w.part_count, 1);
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
    req.rewindable = req.rewind_buf.try_set(req.body[..]);
    req.body_consumed = false;
    return true;
}

// ---- streaming multipart writer & parser -----------------------------------

// Streaming RFC 7578 multipart/form-data writer emitting directly into caller sinks.
struct MultipartStreamWriter {
    boundary:     u8[..70] = [],
    in_part:      bool     = false,
    finished:     bool     = false,
    part_count:   i64      = 0,
    overlap_tail: u8[..80] = [],
}

// Initializes a streaming multipart writer with a CSPRNG boundary when `boundary` is empty.
fn new_multipart_stream_writer(boundary: const u8[:] = "") -> MultipartStreamWriter, bool {
    if boundary.len == 0 {
        let gen, ok_gen = generate_multipart_boundary();
        guard ok_gen else { return MultipartStreamWriter { .. }, false; }
        return MultipartStreamWriter { boundary: gen, .. }, true;
    }
    guard boundary.len <= rfc::MULTIPART_MAX_BOUNDARY_LEN &&
          http_internal::validate_raw_boundary_chars(boundary) else {
        return MultipartStreamWriter { .. }, false;
    }
    var b: u8[..70] = [];
    guard b.try_set(boundary) else { return MultipartStreamWriter { .. }, false; }
    return MultipartStreamWriter { boundary: b, .. }, true;
}

// Emits a part boundary and headers into `out` and enters streaming part body mode.
fn stream_part_begin<B>(
    sw:           MultipartStreamWriter&,
    name:         const u8[:],
    filename:     const u8[:],
    content_type: const u8[:],
    out:          B&,
) -> bool {
    guard !sw.finished && !sw.in_part && sw.boundary.len > 0 else { return false; }
    guard content_type.len == 0 || !has_crlf_or_nul(content_type) else { return false; }
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_append("--") && out.try_append(sw.boundary[..]) &&
          out.try_append("\r\nContent-Disposition: ") &&
          format_content_disposition(name, filename, out) else {
        return false;
    }
    if content_type.len > 0 {
        guard out.try_append("\r\nContent-Type: ") && out.try_append(content_type) else { return false; }
    }
    guard out.try_append("\r\n\r\n") else { return false; }
    sw.in_part = true;
    sw.overlap_tail.clear();
    committed = true;
    return true;
}

// Streams a part body chunk into `out`, checking boundary collisions across chunk edges.
fn stream_part_chunk<B>(sw: MultipartStreamWriter&, chunk: const u8[:], out: B&) -> bool {
    guard !sw.finished && sw.in_part else { return false; }
    if chunk.len == 0 { return true; }
    guard !goose_core::contains(chunk, sw.boundary[..]) else { return false; }
    let tail_keep = min(sw.boundary.len + 4, sw.overlap_tail.cap);
    if sw.overlap_tail.len > 0 {
        var bridge: u8[..160] = [];
        let _ = bridge.try_append(sw.overlap_tail[..]);
        let take = min(chunk.len, tail_keep);
        if take > 0 && take <= chunk.len {
            let _ = bridge.try_append(chunk[..take]);
        }
        guard !goose_core::contains(bridge[..], sw.boundary[..]) else { return false; }
    }
    guard out.try_append(chunk) else { return false; }
    let keep = min(chunk.len, tail_keep);
    if chunk.len >= tail_keep {
        let tail_off = chunk.len - keep;
        if tail_off >= 0 && tail_off <= chunk.len {
            let _ = sw.overlap_tail.try_set(chunk[tail_off..]);
        }
    } else {
        var combined: u8[..160] = [];
        let _ = combined.try_append(sw.overlap_tail[..]);
        let _ = combined.try_append(chunk);
        let start = if combined.len > tail_keep { combined.len - tail_keep } else { 0 };
        if start >= 0 && start <= combined.len {
            let _ = sw.overlap_tail.try_set(combined[start..]);
        }
    }
    return true;
}

// Finishes the current streaming part by appending its trailing `\r\n`.
fn stream_part_end<B>(sw: MultipartStreamWriter&, out: B&) -> bool {
    guard !sw.finished && sw.in_part else { return false; }
    guard out.try_append("\r\n") else { return false; }
    sw.in_part = false;
    sw.overlap_tail.clear();
    sw.part_count = goose_core::add_sat_i64(sw.part_count, 1);
    return true;
}

// Emits the closing `--<boundary>--\r\n` delimiter into `out`.
fn stream_multipart_finish<B>(sw: MultipartStreamWriter&, out: B&) -> bool {
    guard !sw.in_part && sw.boundary.len > 0 else { return false; }
    if sw.finished { return true; }
    guard out.try_append("--") && out.try_append(sw.boundary[..]) && out.try_append("--\r\n") else {
        return false;
    }
    sw.finished = true;
    return true;
}

// Internal phase of the pull-based `MultipartStreamParser` state machine (RFC 7578).
// Starts at `Preamble` and progresses through `PartHeaders` <-> `PartBody` until `Done` or
// sticky `Failed` (where `last_error` records the `MultipartError`).
enum MultipartStreamState {
    // Searching for the initial `--<boundary>` delimiter inside `max_preamble_bytes`.
    Preamble,
    // Checking for closing `--` or parsing the next part's header block.
    PartHeaders,
    // Streaming body bytes until the next `\n--<boundary>` delimiter is matched.
    PartBody,
    // Closing delimiter was reached cleanly; no more parts follow.
    Done,
    // Terminal error state; subsequent feed/finish calls return `last_error`.
    Failed,
}

// Event returned by each pull step of `MultipartStreamParser`.
// Unlike `MultipartStreamState` (stored parser phase), this enum tells the caller what to do
// with the output parameters right now.
enum MultipartStreamEvent {
    // Need more input via `feed_multipart_stream` (or `finish_multipart_stream` at EOF).
    NeedMore,
    // A new part's metadata and headers were populated in `out_part`. Expect zero or more
    // `PartData` events before `PartEnd` (with `NeedMore` possible between reads; empty parts
    // transition directly to `PartEnd`).
    PartHeader,
    // `out_data` was cleared and replaced with the current chunk of the part body. Copy each chunk
    // out before the next step if you need to accumulate the full body.
    PartData,
    // The current part ended at its boundary delimiter; continue pulling for the next part or EOF.
    PartEnd,
    // Closing `--<boundary>--` delimiter completed; stop polling.
    Complete,
    // Parse or limit failure; inspect `parser.last_error` for the `MultipartError` cause.
    Error,
}

// Incremental pull-based streaming multipart/form-data parser (RFC 7578).
struct MultipartStreamParser {
    boundary:           u8[..70]             = [],
    init_delim:         u8[..74]             = [],
    part_delim:         u8[..76]             = [],
    shift_table:        u16[256]             = [0; 256],
    options:            MultipartOptions     = MultipartOptions { .. },
    state:              MultipartStreamState = MultipartStreamState.Preamble,
    last_error:         MultipartError       = MultipartError.None,
    total_fed_bytes:    i64                  = 0,
    parts_seen:         i64                  = 0,
    total_part_headers: i64                  = 0,
    cur_part_bytes:     i64                  = 0,
    cur_is_file:        bool                 = false,
    pending_part_end:   bool                 = false,
    eof:                bool                 = false,
    buf:                u8[>..]              = [],
}

// Initializes an incremental `MultipartStreamParser` for `boundary`.
fn init_multipart_stream_parser(
    boundary: const u8[:],
    options:  MultipartOptions = MultipartOptions { .. },
) -> MultipartStreamParser, MultipartError {
    var p = MultipartStreamParser { options: options, .. };
    if boundary.len > 0 && boundary[0] == '"' {
        guard strict_unquote(boundary, p.boundary, 70) else {
            return p, MultipartError.InvalidBoundaryCharacters;
        }
    } else {
        guard boundary.len >= 1 && boundary.len <= 70 else {
            return p, MultipartError.InvalidBoundaryLength;
        }
        let _ = p.boundary.try_set(boundary);
    }
    guard p.boundary.len >= 1 && http_internal::validate_raw_boundary_chars(p.boundary[..]) else {
        return p, MultipartError.InvalidBoundaryCharacters;
    }
    let _ = p.init_delim.try_append("--");
    let _ = p.init_delim.try_append(p.boundary[..]);
    let _ = p.part_delim.try_append("\n--");
    let _ = p.part_delim.try_append(p.boundary[..]);
    build_bmh_shift_table(p.part_delim[..], p.shift_table);
    return p, MultipartError.None;
}

// Feeds a chunk of wire bytes into `p`, enforcing `options.max_payload_bytes`.
fn feed_multipart_stream(p: MultipartStreamParser&, chunk: const u8[:]) -> MultipartError {
    guard p.state != MultipartStreamState.Failed else { return p.last_error; }
    guard !p.eof else {
        p.state = MultipartStreamState.Failed;
        p.last_error = MultipartError.PrematureEOF;
        return p.last_error;
    }
    let next_total = goose_core::add_sat_i64(p.total_fed_bytes, chunk.len);
    guard next_total <= p.options.max_payload_bytes else {
        p.state = MultipartStreamState.Failed;
        p.last_error = MultipartError.ExceededMaxPayload;
        return p.last_error;
    }
    p.total_fed_bytes = next_total;
    p.buf.append(chunk);
    return MultipartError.None;
}

// Signals end-of-input so a bare closing delimiter (`--<boundary>--` without CRLF) completes.
fn finish_multipart_stream(p: MultipartStreamParser&) -> MultipartError {
    guard p.state != MultipartStreamState.Failed else { return p.last_error; }
    p.eof = true;
    return MultipartError.None;
}

inline fn stream_fail(p: MultipartStreamParser&, err: MultipartError) -> MultipartStreamEvent {
    p.state = MultipartStreamState.Failed;
    p.last_error = err;
    return MultipartStreamEvent.Error;
}

inline fn stream_consume_buf(p: MultipartStreamParser&, n: i64) {
    guard n > 0 else { return; }
    if n >= p.buf.len {
        p.buf.clear();
        return;
    }
    let rem = p.buf.len - n;
    for i in rem {
        let src_i = i + n;
        guard i >= 0 && i < p.buf.len && src_i >= 0 && src_i < p.buf.len else {
            p.buf.clear();
            return;
        }
        let byte_val = p.buf[src_i];
        p.buf[i] = byte_val;
    }
    p.buf.resize(rem);
}

fn step_stream_preamble(p: MultipartStreamParser&) -> MultipartStreamEvent {
    let pos = http_internal::find_initial_boundary(p.buf[..], p.init_delim[..], p.options.max_preamble_bytes);
    if pos < 0 {
        if p.buf.len > p.options.max_preamble_bytes + p.init_delim.len {
            return stream_fail(p, MultipartError.MissingBoundaryDelimiter);
        }
        if p.eof {
            return stream_fail(p, MultipartError.PrematureEOF);
        }
        return MultipartStreamEvent.NeedMore;
    }
    stream_consume_buf(p, pos + p.init_delim.len);
    p.state = MultipartStreamState.PartHeaders;
    return MultipartStreamEvent.NeedMore;
}

fn resolve_boundary_eol_skip(buf: const u8[:], max_pad: i64) -> i64, i32 {
    var lws_pad: i64 = 0;
    for b in buf {
        guard goose_core::is_lws(b) else { break; }
        lws_pad += 1;
    }
    guard lws_pad >= 0 && lws_pad <= max_pad else {
        return 0, -1;
    }
    if lws_pad == buf.len || (lws_pad < buf.len && lws_pad + 1 == buf.len && buf[lws_pad] == '\r') {
        return 0, 1;
    }
    if lws_pad < buf.len && lws_pad + 1 < buf.len && buf[lws_pad] == '\r' && buf[lws_pad + 1] == '\n' {
        return lws_pad + 2, 0;
    }
    if lws_pad < buf.len && buf[lws_pad] == '\n' {
        return lws_pad + 1, 0;
    }
    return 0, -1;
}

// Classifies a streaming buffer positioned right after a boundary delimiter:
// 0 = not closing, 1 = incomplete closing boundary (NeedMore), 2 = complete closing, -1 = invalid.
fn resolve_stream_closing_boundary(buf: const u8[:], max_pad: i64) -> i32 {
    guard buf.len >= 2 && buf[0] == '-' && buf[1] == '-' else { return 0; }
    let buf_len = buf.len;
    var pos: i64 = 2;
    while pos < buf_len {
        guard pos < buf.len else { break; }
        guard goose_core::is_lws(buf[pos]) else { break; }
        pos += 1;
    }
    guard pos - 2 <= max_pad else { return -1; }
    if pos == buf_len || (pos + 1 == buf_len && buf[pos] == '\r') {
        return 1;
    }
    if pos < buf_len && buf[pos] == '\n' {
        return 2;
    }
    if pos + 1 < buf_len && buf[pos] == '\r' && buf[pos + 1] == '\n' {
        return 2;
    }
    return -1;
}

fn find_stream_pending_boundary_candidate(
    body:        const u8[:],
    part_delim:  const u8[:],
    shift_table: const u16[256]&,
    max_pad:     i64,
) -> i64 {
    let body_n = body.len;
    var search_pos: i64 = 0;
    while search_pos < body_n {
        let found = bmh_find(body, part_delim[..], shift_table, search_pos);
        if found < 0 { return -1; }
        let post = found + part_delim.len;
        guard post >= 0 && post <= body_n else {
            search_pos = found + 1;
            continue;
        }
        let tail = body[post..];
        let tail_len = tail.len;
        var lws_pad: i64 = 0;
        while lws_pad < tail_len {
            guard lws_pad < tail.len else { break; }
            guard goose_core::is_lws(tail[lws_pad]) else { break; }
            lws_pad += 1;
        }
        let only_lws = lws_pad == tail_len && lws_pad <= max_pad;
        let partial_cr = lws_pad < tail_len
            && lws_pad + 1 == tail_len && lws_pad <= max_pad && tail[lws_pad] == '\r';
        if only_lws || partial_cr { return found; }
        let partial_close = lws_pad == 0 && tail_len >= 1 && tail[0] == '-'
            && (tail_len == 1 || resolve_stream_closing_boundary(tail, max_pad) == 1);
        if partial_close { return found; }
        search_pos = found + 1;
    }
    return -1;
}

fn step_stream_headers(p: MultipartStreamParser&, out_part: MultipartPart&) -> MultipartStreamEvent {
    if p.buf.len < 2 {
        return if p.eof { stream_fail(p, MultipartError.PrematureEOF) } else { MultipartStreamEvent.NeedMore };
    }
    // Defense(stream-close-eol): Unlike buffered parse_multipart, streaming cannot accept bare
    // "--" or "--<LWS>" until EOF is signaled or CRLF/LF arrives, or suffixes get truncated.
    let close_st = resolve_stream_closing_boundary(p.buf[..], p.options.max_header_bytes);
    if close_st > 1 {
        let ep_len = http_internal::epilogue_bytes_after_closing(p.buf[..], 0);
        guard ep_len <= p.options.max_epilogue_bytes else {
            return stream_fail(p, MultipartError.ExceededMaxPayload);
        }
        p.state = MultipartStreamState.Done;
        return MultipartStreamEvent.Complete;
    }
    if close_st == 1 {
        if !p.eof { return MultipartStreamEvent.NeedMore; }
        if p.buf[p.buf.len - 1] == '\r' { return stream_fail(p, MultipartError.PrematureEOF); }
        p.state = MultipartStreamState.Done;
        return MultipartStreamEvent.Complete;
    }
    if close_st < 0 { return stream_fail(p, MultipartError.PrematureEOF); }
    let skip, eol_st = resolve_boundary_eol_skip(p.buf[..], p.options.max_header_bytes);
    if eol_st > 0 {
        return if p.eof { stream_fail(p, MultipartError.PrematureEOF) } else { MultipartStreamEvent.NeedMore };
    }
    if eol_st < 0 { return stream_fail(p, MultipartError.PrematureEOF); }
    guard p.parts_seen < p.options.max_parts else {
        return stream_fail(p, MultipartError.ExceededMaxParts);
    }
    var hdr_delim_len: i64 = 0;
    let hdr_end = http_internal::resolve_part_header_end(
        p.buf[..], skip, p.options.max_header_bytes, hdr_delim_len,
    );
    if hdr_end < 0 {
        if p.buf.len - skip > p.options.max_header_bytes {
            return stream_fail(p, MultipartError.InvalidPartHeaders);
        }
        return if p.eof { stream_fail(p, MultipartError.PrematureEOF) } else { MultipartStreamEvent.NeedMore };
    }
    var part_headers = HeaderMap { .. };
    guard skip >= 0 && skip <= hdr_end && hdr_end <= p.buf.len else {
        return stream_fail(p, MultipartError.InvalidPartHeaders);
    }
    let raw_hdrs = p.buf[skip..hdr_end];
    if raw_hdrs.len > 0 {
        guard is_ok(parse_headers(raw_hdrs, part_headers, false, H1ResponseParseMode.AllowBareLf)) else {
            return stream_fail(p, MultipartError.InvalidPartHeaders);
        }
    }
    guard part_headers.entries.len <= p.options.max_headers_per_part else {
        return stream_fail(p, MultipartError.InvalidPartHeaders);
    }
    p.total_part_headers += part_headers.entries.len;
    guard p.total_part_headers <= p.options.max_total_part_headers &&
          !has_header(part_headers, "content-transfer-encoding") else {
        return stream_fail(p, MultipartError.InvalidPartHeaders);
    }
    out_part = MultipartPart { headers: part_headers, .. };
    guard http_internal::populate_part_metadata(part_headers, out_part) else {
        return stream_fail(p, MultipartError.InvalidPartHeaders);
    }
    p.parts_seen += 1;
    p.cur_part_bytes = 0;
    p.cur_is_file = out_part.filename.len > 0;
    stream_consume_buf(p, hdr_end + hdr_delim_len);
    p.state = MultipartStreamState.PartBody;
    return MultipartStreamEvent.PartHeader;
}

inline fn flush_stream_body_prefix(
    p:         MultipartStreamParser&,
    flush_len: i64,
    out_data:  u8[>..]&,
) -> MultipartStreamEvent {
    guard flush_len > 0 && flush_len <= p.buf.len else {
        return if p.eof { stream_fail(p, MultipartError.PrematureEOF) } else { MultipartStreamEvent.NeedMore };
    }
    p.cur_part_bytes = goose_core::add_sat_i64(p.cur_part_bytes, flush_len);
    if !p.cur_is_file && p.cur_part_bytes > p.options.max_non_file_field_bytes {
        return stream_fail(p, MultipartError.ExceededMaxMemory);
    }
    out_data.append(p.buf[..flush_len]);
    stream_consume_buf(p, flush_len);
    return MultipartStreamEvent.PartData;
}

fn step_stream_body(p: MultipartStreamParser&, out_data: u8[>..]&) -> MultipartStreamEvent {
    out_data.clear();
    // Defense(multipart-stream-eof-close): Require CRLF/LF after `--` while !p.eof so split
    // body bytes resembling a closing boundary are held back until the next chunk arrives.
    let delim_pos = http_internal::find_next_boundary_delim(
        p.buf[..], 0, p.part_delim[..], p.shift_table, p.eof,
    );
    if delim_pos >= 0 && delim_pos <= p.buf.len {
        var data_end = delim_pos;
        if data_end > 0 && data_end <= p.buf.len && p.buf[data_end - 1] == '\r' {
            data_end -= 1;
        }
        p.cur_part_bytes = goose_core::add_sat_i64(p.cur_part_bytes, data_end);
        if !p.cur_is_file && p.cur_part_bytes > p.options.max_non_file_field_bytes {
            return stream_fail(p, MultipartError.ExceededMaxMemory);
        }
        if data_end > 0 && data_end <= p.buf.len {
            out_data.append(p.buf[..data_end]);
        }
        stream_consume_buf(p, delim_pos + p.part_delim.len);
        p.pending_part_end = true;
        p.state = MultipartStreamState.PartHeaders;
        if out_data.len > 0 {
            return MultipartStreamEvent.PartData;
        }
        p.pending_part_end = false;
        return MultipartStreamEvent.PartEnd;
    }
    let cand = find_stream_pending_boundary_candidate(
        p.buf[..], p.part_delim[..], p.shift_table, p.options.max_header_bytes,
    );
    if cand >= 0 && cand <= p.buf.len {
        let hold_at = if cand > 0 && p.buf[cand - 1] == '\r' { cand - 1 } else { cand };
        return flush_stream_body_prefix(p, hold_at, out_data);
    }
    let guard_win = p.part_delim.len + 2;
    if p.buf.len > guard_win {
        return flush_stream_body_prefix(p, p.buf.len - guard_win, out_data);
    }
    if p.eof {
        return stream_fail(p, MultipartError.PrematureEOF);
    }
    return MultipartStreamEvent.NeedMore;
}

// Advances the incremental streaming multipart parser by one event.
fn next_multipart_stream_event(
    p:        MultipartStreamParser&,
    out_part: MultipartPart&,
    out_data: u8[>..]&,
) -> MultipartStreamEvent {
    if p.pending_part_end {
        p.pending_part_end = false;
        return MultipartStreamEvent.PartEnd;
    }
    if p.state == MultipartStreamState.Done {
        return MultipartStreamEvent.Complete;
    }
    if p.state == MultipartStreamState.Failed {
        return MultipartStreamEvent.Error;
    }
    if p.state == MultipartStreamState.Preamble {
        let ev = step_stream_preamble(p);
        if ev != MultipartStreamEvent.NeedMore { return ev; }
        if p.state == MultipartStreamState.Preamble {
            return MultipartStreamEvent.NeedMore;
        }
    }
    if p.state == MultipartStreamState.PartHeaders {
        return step_stream_headers(p, out_part);
    }
    return step_stream_body(p, out_data);
}

// Delimiters are matched using a 16-bit Boyer-Moore-Horspool shift table,
// requiring CRLF, LF, or '--' immediately after the boundary to avoid prefix
// collisions. Total memory and part counts are bounded by options.
//
// Example:
//   body = "--boundary\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\nval\r\n--boundary--\r\n"
//   boundary = "boundary"
//   returns: msg with 1 part, err = MultipartError.None
// Defense(multipart-cte-and-mem): Rejects Content-Transfer-Encoding (RFC 7578 Section 4.7) and
// counts part header bytes toward max_memory_bytes.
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

// Package-local error enum returned by `parse_range_header` (RFC 9110 Section 14.1.2).
// `None` indicates success; callers typically map `Unsatisfiable` to HTTP 416.
enum RangeError {
    // Range header parsed and normalized successfully.
    None,
    // Trimmed header value or range-spec list was empty.
    EmptyRange,
    // Range unit prefix was not case-insensitive `bytes=` (only `bytes` is supported).
    InvalidUnit,                // Only 'bytes' is supported
    // Range syntax or start/end ordering was invalid.
    MalformedRange,
    // No requested interval overlapped `[0, resource_length - 1]` (respond 416).
    Unsatisfiable,              // 416 Range Not Satisfiable
    // Header exceeded 1024 B or had more intervals than `max_ranges` (default 16).
    ExceededMaxRanges,          // > 16 ranges
    // Empty comma-separated elements exceeded the DoS ceiling.
    TooManyEmptyElements,       // Ceiling on empty commas
}

fn is_ok(err: RangeError) -> bool {
    return err == RangeError.None;
}

// Syntactic shape of a single RFC 9110 Section 14.1.2 byte-range-spec before normalization.
// Defaults to `Explicit` in `RangeSpec`.
enum RangeForm {
    // Closed byte interval `first-last` (e.g. `bytes=0-999`).
    Explicit,                   // bytes=0-999
    // Open-ended interval `first-` through EOF (e.g. `bytes=5000-`).
    OpenPrefix,                 // bytes=5000-
    // Suffix-length interval `-suffix-length` from EOF (e.g. `bytes=-500`).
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
// Defense(range-len-cap): Rejects Range headers over 1024 bytes with ExceededMaxRanges to prevent
// multi-range CPU floods.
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
    guard rem.len > 0 && !goose_core::is_lws(rem[0]) && rem[0] != '*' else { return 0, 0, false; }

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

inline fn has_range_boundary_collision(
    all_parts:   const u8[:],
    part_starts: const i64[:],
    part_lens:   const i64[:],
    boundary:    const u8[:],
) -> bool {
    guard part_lens.len >= part_starts.len else { return true; }
    for i in part_starts.len {
        guard i < part_lens.len else { return true; }
        let s = part_starts[i];
        let l = part_lens[i];
        let e = s + l;
        guard s >= 0 && e >= s && e <= all_parts.len else { return true; }
        if goose_core::contains(all_parts[s..e], boundary) {
            return true;
        }
    }
    return false;
}

inline fn build_collision_free_multipart_ranges<OpenFn: fn(i64, i64, u8[>..]&)>(
    rs:           const RangeSet&,
    resource_len: i64,
    content_type: const u8[:],
    out_headers:  HeaderMap&,
    out_body:     u8[>..]&,
) -> bool {
    guard is_valid_header_value(content_type) else { return false; }
    var all_parts:   u8[>..]   = [];
    var part_starts: i64[..32] = [];
    var part_lens:   i64[..32] = [];
    for &r in rs.ranges {
        let s = all_parts.len;
        let len = r.end_pos - r.start + 1;
        OpenFn(r.start, len, all_parts);
        let actual = all_parts.len - s;
        guard part_starts.try_push(s) && part_lens.try_push(actual) else { return false; }
    }
    var boundary: u8[..70] = [];
    var built = false;
    for _ in 4 {
        let gen, ok_gen = generate_multipart_boundary();
        guard ok_gen && is_valid_header_value(gen[..]) else { break; }
        if !has_range_boundary_collision(all_parts[..], part_starts[..], part_lens[..], gen[..]) {
            boundary = gen;
            built = true;
            break;
        }
    }
    guard built else { return false; }
    out_body.clear();
    for &r, i in rs.ranges {
        guard i < part_starts.len && i < part_lens.len else { out_body.clear(); return false; }
        let s = part_starts[i];
        let e = s + part_lens[i];
        guard s >= 0 && e >= s && e <= all_parts.len else { out_body.clear(); return false; }
        http_internal::append_multipart_range_part(
            r, resource_len, content_type, boundary[..], all_parts[s..e], out_body,
        );
    }
    out_body.append("--");
    out_body.append(boundary[..]);
    out_body.append("--\r\n");
    if (out_body.len as i64) >= resource_len {
        out_body.clear();
        return false;
    }
    var ct_val: u8[..128] = [];
    ct_val.append("multipart/byteranges; boundary=");
    ct_val.append(boundary[..]);
    insert_header(out_headers, "content-type", ct_val[..]);

    var len_str: u8[..32] = [];
    format(len_str, out_body.len as i64);
    insert_header(out_headers, "content-length", len_str[..]);
    return true;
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
        return;
    }

    guard is_valid_header_value(content_type) else {
        out_status = 400;
        out_headers.reset_for_keep_alive();
        out_body.clear();
        return;
    }
    let ok = build_collision_free_multipart_ranges(rs, resource_len, content_type, out_headers, out_body) {
        off, len, out =>
        OpenFn(off, len, out);
    };
    if !ok {
        serve_full_200_response(resource_len, content_type, out_status, out_headers, out_body) { off, len, out =>
            OpenFn(off, len, out);
        };
        return;
    }
    out_status = 206;
}

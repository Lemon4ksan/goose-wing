// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// IETF draft-ietf-httpbis-resumable-upload-14 (Resumable Uploads for HTTP).
// Standardizes chunked, interrupted, and resumable data uploads replacing legacy protocols (tus.io).
// Uses RFC 8941 Structured Fields for Upload-Offset and Upload-Complete (?0 / ?1).
namespace wing_http;

import std;
import core;
import .request;
import .response;
import .sfv;

namespace rfc = wing_rfc;

// ---- Resumable Uploads Constants (draft-14) -------------------------------

struct ResumableUploadState {
    upload_url: u8[..512] = [],
    total_size: i64       = 0,
    offset:     i64       = 0,
    complete:   bool      = false,
    chunk_size: i64       = 65536,
}

// Initializes a resumable upload session
fn init_resumable_upload(total_size: i64, chunk_size: i64 = 65536) -> ResumableUploadState {
    return ResumableUploadState {
        total_size: total_size,
        chunk_size: chunk_size,
        offset:     0,
        complete:   false,
        ..
    };
}

// ---- Header Formatting and Parsing Helpers -------------------------------

// Parses an integer from header value (returns 0 and false if invalid or negative).
//
// Example:
//   val = " 1048576 "
//   returns: 1048576, ok = true
fn parse_upload_int(val: const u8[:]) -> i64, bool {
    let parsed, ok = parse_sf_item(val);
    guard ok && parsed.item.kind == SfType.Integer && parsed.item.int_val >= 0 else { return 0, false; }
    return parsed.item.int_val, true;
}

// Parses RFC 8941 Structured Field boolean: ?1 = true, ?0 = false.
//
// Example:
//   val = "?1"
//   returns: true, ok = true
fn parse_upload_boolean(val: const u8[:]) -> bool, bool {
    let parsed, ok = parse_sf_item(val);
    guard ok && parsed.item.kind == SfType.Boolean else { return false, false; }
    return parsed.item.bool_val, true;
}

// ---- Request Formatting (draft-ietf-httpbis-resumable-upload-14) ---------

// Formats a POST request to initiate a resumable upload resource
fn format_upload_creation_request(
    req:         Request&,
    endpoint:    const u8[:],
    first_chunk: const u8[:],
    is_complete: bool,
) -> bool {
    guard req.method.try_set("POST") && req.url.try_set(endpoint) else {
        req.url.clear();
        return false;
    }

    // Upload-Complete: ?0 or ?1
    set_header(req, rfc::HEADER_UPLOAD_COMPLETE, if is_complete { "?1" } else { "?0" });

    if first_chunk.len > 0 {
        set_header(req, "Content-Type", rfc::MIME_PARTIAL_UPLOAD);
        clear_request_body_buffers(req);
        req.body.append(first_chunk);
    }
    return true;
}

struct UploadResponseFields {
    valid:        bool      = false,
    has_loc:      bool      = false,
    found_offset: bool      = false,
    offset:       i64       = 0,
    complete:     bool      = false,
    loc:          u8[..512] = [],
}

// Scans Location, Upload-Offset, and Upload-Complete headers from a resumable upload response.
//
// Example:
//   res headers: Location: "/u/1", Upload-Offset: "1024", Upload-Complete: "?0"
//   returns: UploadResponseFields { valid: true, has_loc: true, found_offset: true, offset: 1024, ... }
fn parse_upload_response_headers(res: const Response&, state: const ResumableUploadState&) -> UploadResponseFields {
    var out = UploadResponseFields { offset: state.offset, complete: state.complete, .. };
    var found_complete = false;
    for &e in res.headers.entries {
        let name = entry_name(res.headers, e);
        let val = entry_value(res.headers, e);
        if name.eq_ascii_fold("location") {
            guard !out.has_loc && val.len > 0 && out.loc.try_set(val) else {
                return UploadResponseFields { .. };
            }
            out.has_loc = true;
        } else if name.eq_ascii_fold(rfc::HEADER_UPLOAD_OFFSET) {
            guard !out.found_offset else { return UploadResponseFields { .. }; }
            let off_val, off_ok = parse_upload_int(val);
            guard off_ok else { return UploadResponseFields { .. }; }
            out.offset = off_val;
            out.found_offset = true;
        } else if name.eq_ascii_fold(rfc::HEADER_UPLOAD_COMPLETE) {
            guard !found_complete else { return UploadResponseFields { .. }; }
            let comp_val, comp_ok = parse_upload_boolean(val);
            guard comp_ok else { return UploadResponseFields { .. }; }
            out.complete = comp_val;
            found_complete = true;
        }
    }
    out.valid = state.total_size <= 0 || out.offset <= state.total_size;
    return out;
}

// Handles response to creation request: extracts Location and Upload-Offset
fn handle_creation_response(res: const Response&, state: ResumableUploadState&) -> bool {
    guard res.status_code == 201 || res.status_code == 200 else { return false; }
    let parsed = parse_upload_response_headers(res, state);
    guard parsed.valid && (parsed.has_loc || parsed.complete) else { return false; }
    if parsed.has_loc {
        guard state.upload_url.try_set(parsed.loc[..]) else { return false; }
    }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    return true;
}

// Formats a PATCH request to append a data chunk to the upload URL
fn format_upload_chunk_request(
    req:         Request&,
    state:       const ResumableUploadState&,
    chunk:       const u8[:],
    is_complete: bool,
) -> bool {
    guard req.method.try_set("PATCH") && req.url.try_set(state.upload_url[..]) else {
        req.url.clear();
        return false;
    }

    set_header(req, "Content-Type", rfc::MIME_PARTIAL_UPLOAD);

    // Upload-Offset: <offset>
    var offset_str: u8[..32] = [];
    state.offset.format_i64_dec(offset_str);
    set_header(req, rfc::HEADER_UPLOAD_OFFSET, offset_str[..]);

    // Upload-Complete: ?0 or ?1
    set_header(req, rfc::HEADER_UPLOAD_COMPLETE, if is_complete { "?1" } else { "?0" });

    clear_request_body_buffers(req);
    req.body.append(chunk);
    return true;
}

// Handles response to PATCH chunk append: updates offset and completion
fn handle_chunk_response(res: const Response&, state: ResumableUploadState&) -> bool {
    guard res.status_code == 204 || res.status_code == 200 || res.status_code == 201 else { return false; }
    let parsed = parse_upload_response_headers(res, state);
    guard parsed.valid && parsed.found_offset && parsed.offset >= state.offset else { return false; }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    return true;
}

// Formats a HEAD request to query the server's current offset after connection interruption
fn format_upload_offset_query(req: Request&, upload_url: const u8[:]) -> bool {
    guard req.method.try_set("HEAD") && req.url.try_set(upload_url) else {
        req.url.clear();
        return false;
    }
    return true;
}

// Handles response to HEAD offset query: restores state.offset
fn handle_offset_query_response(res: const Response&, state: ResumableUploadState&) -> bool {
    guard res.status_code == 204 || res.status_code == 200 else { return false; }
    let parsed = parse_upload_response_headers(res, state);
    guard parsed.valid && parsed.found_offset else { return false; }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    return true;
}

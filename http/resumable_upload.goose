// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// IETF draft-ietf-httpbis-resumable-upload-14 (Resumable Uploads for HTTP).
// Standardizes chunked, interrupted, and resumable data uploads replacing legacy protocols (tus.io).
// Uses RFC 8941 Structured Fields for Upload-Offset and Upload-Complete (?0 / ?1).
// === Resumable Uploads (http/resumable_upload.goose, draft-14) ===
//
//   init_resumable_upload -> format_upload_creation_request
//     -> handle_creation_response -> format_upload_chunk_request
//     -> handle_chunk_response / offset query / cancel request
//
// Usage:
//   let st = http::init_resumable_upload(4096, 1024);
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import .request;
import .response;
import .sfv;

namespace rfc = wing_rfc;

// ---- Resumable Uploads Constants (draft-14) -------------------------------

const HEADER_UPLOAD_LENGTH:               const u8[:] = "Upload-Length";
const STATUS_UPLOAD_RESUMPTION_SUPPORTED: i32         = 104;

struct ResumableUploadState {
    upload_url:      u8[..2048] = [],
    total_size:      i64        = 0,
    offset:          i64        = 0,
    complete:        bool       = false,
    chunk_size:      i64        = 65536,
    conflict:        bool       = false,
    interrupted_104: bool       = false,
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
    req:           Request&,
    endpoint:      const u8[:],
    first_chunk:   const u8[:],
    is_complete:   bool,
    upload_length: i64 = -1,
) -> bool {
    guard req.method.try_set("POST") && req.url.try_set(endpoint) else {
        req.url.clear();
        return false;
    }

    // Upload-Complete: ?0 or ?1
    set_header(req, rfc::HEADER_UPLOAD_COMPLETE, if is_complete { "?1" } else { "?0" });

    if upload_length >= 0 {
        var len_buf: u8[..32] = [];
        upload_length.format_i64_dec(len_buf);
        set_header(req, HEADER_UPLOAD_LENGTH, len_buf[..]);
    }

    if first_chunk.len > 0 {
        set_header(req, "Content-Type", rfc::MIME_PARTIAL_UPLOAD);
        clear_request_body_buffers(req);
        req.body.append(first_chunk);
    }
    return true;
}

struct UploadResponseFields {
    valid:         bool       = false,
    has_loc:       bool       = false,
    found_offset:  bool       = false,
    has_length:    bool       = false,
    offset:        i64        = 0,
    upload_length: i64        = 0,
    complete:      bool       = false,
    loc:           u8[..2048] = [],
}

// Scans Location, Upload-Offset, Upload-Length, and Upload-Complete headers from a response.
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
        } else if name.eq_ascii_fold(HEADER_UPLOAD_LENGTH) {
            guard !out.has_length else { return UploadResponseFields { .. }; }
            let len_val, len_ok = parse_upload_int(val);
            guard len_ok else { return UploadResponseFields { .. }; }
            out.upload_length = len_val;
            out.has_length = true;
        } else if name.eq_ascii_fold(rfc::HEADER_UPLOAD_COMPLETE) {
            guard !found_complete else { return UploadResponseFields { .. }; }
            let comp_val, comp_ok = parse_upload_boolean(val);
            guard comp_ok else { return UploadResponseFields { .. }; }
            out.complete = comp_val;
            found_complete = true;
        }
    }
    let within_total = state.total_size <= 0 || out.offset <= state.total_size;
    let within_hdr_len = !out.has_length || out.offset <= out.upload_length;
    out.valid = within_total && within_hdr_len;
    return out;
}

fn is_http_url_no_creds(u: const url::Url&) -> bool {
    guard u.valid && u.username().len == 0 && u.password().len == 0 else { return false; }
    let orig = url::origin(u);
    let sch = orig.scheme[..];
    return sch.eq_ascii_fold("https") || sch.eq_ascii_fold("http");
}

fn validate_no_base_upload_location(loc: const u8[:], out_url: u8[..2048]&) -> bool {
    if !goose_core::contains(loc, "://") {
        guard loc[0] == '/' && (loc.len < 2 || loc[1] != '/') else { return false; }
        return out_url.try_set(loc);
    }
    let u, err = url::parse(loc);
    guard err == url::ParseError.None && is_http_url_no_creds(u) else { return false; }
    return out_url.try_set(loc);
}

// Defense(upload-location-origin): Resolves relative Location URIs against base_url, rejects
// credentials/CTLs/non-http(s) schemes, forbids https->http downgrade, and enforces same-origin.
fn resolve_and_validate_upload_location(
    loc:      const u8[:],
    base_url: const u8[:],
    out_url:  u8[..2048]&,
) -> bool {
    out_url.clear();
    guard loc.len > 0 && goose_core::swar_find_ctl(loc) == loc.len else { return false; }
    if base_url.len == 0 {
        return validate_no_base_upload_location(loc, out_url);
    }
    let bu, b_err = url::parse(base_url);
    guard b_err == url::ParseError.None && is_http_url_no_creds(bu) else { return false; }
    let tu, t_err = url::parse_with_base(loc, bu);
    guard t_err == url::ParseError.None && is_http_url_no_creds(tu) else { return false; }
    let base_orig = url::origin(bu);
    let t_orig = url::origin(tu);
    let is_downgrade = base_orig.scheme[..].eq_ascii_fold("https") &&
        !t_orig.scheme[..].eq_ascii_fold("https");
    guard !is_downgrade && url::is_same_origin(base_orig, t_orig) else { return false; }
    return out_url.try_set(tu.href[..]);
}

inline fn is_valid_upload_completion(
    parsed:      const UploadResponseFields&,
    state:       const ResumableUploadState&,
    is_creation: bool,
) -> bool {
    guard parsed.complete else { return true; }
    let eff_total = if state.total_size > 0 {
        state.total_size
    } else if parsed.has_length {
        parsed.upload_length
    } else {
        0
    };
    if is_creation && !parsed.found_offset && eff_total > 0 {
        return false;
    }
    return eff_total <= 0 || parsed.offset >= eff_total;
}

// Handles response to creation request: extracts Location, Upload-Offset, 104 interim, or 409 conflict.
fn handle_creation_response(
    res:      const Response&,
    state:    ResumableUploadState&,
    base_url: const u8[:] = "",
) -> bool {
    let eff_base = if base_url.len > 0 { base_url } else { state.upload_url[..] };
    let parsed = parse_upload_response_headers(res, state);
    if res.status_code == STATUS_UPLOAD_RESUMPTION_SUPPORTED {
        guard parsed.valid && parsed.has_loc else { return false; }
        var next_url: u8[..2048] = [];
        guard resolve_and_validate_upload_location(parsed.loc[..], eff_base, next_url) else {
            return false;
        }
        guard state.upload_url.try_set(next_url[..]) else { return false; }
        if parsed.found_offset { state.offset = parsed.offset; }
        if parsed.has_length && state.total_size <= 0 { state.total_size = parsed.upload_length; }
        state.interrupted_104 = true;
        state.conflict = false;
        state.complete = false;
        return true;
    }
    if res.status_code == rfc::STATUS_CONFLICT {
        state.conflict = true;
        if parsed.valid && parsed.found_offset { state.offset = parsed.offset; }
        return false;
    }
    guard res.status_code == 201 || res.status_code == 200 else { return false; }
    guard parsed.valid && (parsed.has_loc || parsed.complete) else { return false; }
    guard is_valid_upload_completion(parsed, state, true) else { return false; }
    if parsed.has_loc {
        var next_url: u8[..2048] = [];
        guard resolve_and_validate_upload_location(parsed.loc[..], eff_base, next_url) else {
            return false;
        }
        guard state.upload_url.try_set(next_url[..]) else { return false; }
    }
    if parsed.has_length && state.total_size <= 0 { state.total_size = parsed.upload_length; }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    state.interrupted_104 = false;
    state.conflict = false;
    return true;
}

// Formats a PATCH request to append a data chunk to the upload URL
fn format_upload_chunk_request(
    req:         Request&,
    state:       const ResumableUploadState&,
    chunk:       const u8[:],
    is_complete: bool,
) -> bool {
    guard state.upload_url.len > 0 && !state.complete else { return false; }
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

// Handles response to PATCH chunk append: updates offset, 104 interim, or 409 conflict sync.
fn handle_chunk_response(res: const Response&, state: ResumableUploadState&) -> bool {
    let parsed = parse_upload_response_headers(res, state);
    if res.status_code == STATUS_UPLOAD_RESUMPTION_SUPPORTED {
        guard parsed.valid else { return false; }
        if parsed.has_loc {
            var next_url: u8[..2048] = [];
            guard resolve_and_validate_upload_location(parsed.loc[..], state.upload_url[..], next_url) else {
                return false;
            }
            guard state.upload_url.try_set(next_url[..]) else { return false; }
        }
        if parsed.found_offset { state.offset = parsed.offset; }
        state.interrupted_104 = true;
        state.conflict = false;
        return true;
    }
    if res.status_code == rfc::STATUS_CONFLICT {
        state.conflict = true;
        if parsed.valid && parsed.found_offset { state.offset = parsed.offset; }
        return false;
    }
    guard res.status_code == 204 || res.status_code == 200 || res.status_code == 201 else { return false; }
    guard parsed.valid && parsed.found_offset && parsed.offset >= state.offset else { return false; }
    guard is_valid_upload_completion(parsed, state, false) else { return false; }
    if parsed.has_length && state.total_size <= 0 { state.total_size = parsed.upload_length; }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    state.interrupted_104 = false;
    state.conflict = false;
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
    guard is_valid_upload_completion(parsed, state, false) else { return false; }
    if parsed.has_length && state.total_size <= 0 { state.total_size = parsed.upload_length; }
    state.offset = parsed.offset;
    state.complete = parsed.complete;
    state.interrupted_104 = false;
    state.conflict = false;
    return true;
}

// Formats a DELETE request to cancel and discard an incomplete resumable upload.
fn format_upload_cancel_request(req: Request&, upload_url: const u8[:]) -> bool {
    guard req.method.try_set(rfc::METHOD_DELETE) && req.url.try_set(upload_url) else {
        req.url.clear();
        return false;
    }
    clear_request_body_buffers(req);
    return true;
}

// Handles response to DELETE upload cancellation (204, 200, 404, or 410).
fn handle_cancel_response(res: const Response&, state: ResumableUploadState&) -> bool {
    guard res.status_code == 204 ||
          res.status_code == 200 ||
          res.status_code == 404 ||
          res.status_code == 410 else {
        return false;
    }
    state.upload_url.clear();
    state.complete = false;
    state.conflict = false;
    state.interrupted_104 = false;
    return true;
}

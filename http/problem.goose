// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RFC 9457: Problem Details for HTTP APIs (obsoleting RFC 7807).
// Standardized machine-readable JSON representation for HTTP error responses.
// === Problem Details & Validation (http/problem.goose, RFC 9457) ===
//
//   ProblemDetails <-> parse_problem_details / serialize_problem_details
//   Response -> {new,write}_problem_response / respond_problem
//   ValidationProblem -> check_field / serialize_validation_problem
//
// Usage:
//   http::respond_problem(res, 404, "Not Found", "Item missing");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import json;
import .response;
import .headers;
import http.message_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// RFC 9457 Section 3: The Problem Details JSON Object.
struct ProblemDetails {
    status:     i32       = 0,
    type_uri:   u8[..256] = [],
    title:      u8[..128] = [],
    detail:     u8[..512] = [],
    instance:   u8[..256] = [],
    redact_5xx: bool      = false,
}

// Formats a ProblemDetails structure into an RFC 9457 JSON byte buffer.
//
// Example:
//   problem = ProblemDetails { status: 404, title: "Resource Not Found" }
//   returns: {"type":"about:blank","status":404,"title":"Resource Not Found"}
fn serialize_problem_details<B>(problem: const ProblemDetails&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let has_valid_status = problem.status >= 100 && problem.status <= 599;
    let eff_status = if has_valid_status { problem.status } else { 500 };
    let redact = problem.redact_5xx && eff_status >= 500;

    guard out.try_append("{\"type\":") else { return false; }
    if problem.type_uri.len > 0 && !http_internal::is_unsafe_uri_scheme(problem.type_uri[..]) {
        guard goose_core::try_format_json_string(out, problem.type_uri[..]) else { return false; }
    } else {
        guard out.try_append("\"about:blank\"") else { return false; }
    }
    if has_valid_status {
        var st_buf: u8[..16] = [];
        problem.status.format_i64_dec(st_buf);
        guard out.try_append(",\"status\":") && out.try_append(st_buf[..]) else { return false; }
    }
    if problem.title.len > 0 {
        guard out.try_append(",\"title\":") && goose_core::try_format_json_string(out, problem.title[..]) else {
            return false;
        }
    }
    if !redact && problem.detail.len > 0 {
        guard out.try_append(",\"detail\":") && goose_core::try_format_json_string(out, problem.detail[..]) else {
            return false;
        }
    }
    if !redact && problem.instance.len > 0 && !http_internal::is_unsafe_uri_scheme(problem.instance[..]) {
        guard out.try_append(",\"instance\":") && goose_core::try_format_json_string(out, problem.instance[..]) else {
            return false;
        }
    }
    guard out.try_push('}') else { return false; }
    committed = true;
    return true;
}

// Parses an RFC 9457 JSON problem details document into a typed ProblemDetails struct.
// Defends against duplicate keys and injection via canonical streaming JSON reader.
//
// Example:
//   raw = "{\"type\":\"https://example.com/probs/out-of-credit\",\"title\":\"Out of Credit\",\"status\":403}"
//   returns: true, out.status = 403, out.title = "Out of Credit"
fn parse_problem_details(json_src: const u8[:], out: ProblemDetails&) -> bool {
    out = ProblemDetails { .. };
    var committed = false;
    defer if !committed { out = ProblemDetails { .. }; };

    guard json_src.len > 0 else { return false; }
    var reader = json::reader(json_src);
    var field_err = false;
    var seen_mask: u32 = 0;

    json::each_member(reader) { key =>
        if !http_internal::parse_problem_core_fields(key, reader, out, field_err, seen_mask) &&
           !http_internal::parse_problem_descriptive_fields(key, reader, out, field_err, seen_mask) {
            json::skip(reader);
        }
    };

    guard !field_err && json::finish(reader) else { return false; }
    if out.type_uri.len == 0 {
        guard out.type_uri.try_set("about:blank") else { return false; }
    }
    committed = true;
    return true;
}

// Creates an RFC 9457 compliant error Response with application/problem+json.
// Allocates and returns a new `Response`; use `write_problem_response` to reuse an existing one,
// or `respond_problem` to construct `ProblemDetails` inline from status/title/detail strings.
fn new_problem_response(problem: const ProblemDetails&) -> Response {
    let eff_status = if problem.status >= 100 && problem.status <= 599 { problem.status } else { 500 };
    var res = Response { status_code: eff_status, .. };
    set_header(res, "Content-Type", rfc::MIME_PROBLEM_JSON);
    set_header(res, "X-Content-Type-Options", "nosniff");
    let _ = serialize_problem_details(problem, res.body);
    return res;
}

// Populates an existing server `Response` in-place with an RFC 9457 `application/problem+json` body.
fn write_problem_response(res: Response&, problem: const ProblemDetails&) {
    res.status_code = if problem.status >= 100 && problem.status <= 599 { problem.status } else { 500 };
    set_header(res, "Content-Type", rfc::MIME_PROBLEM_JSON);
    set_header(res, "X-Content-Type-Options", "nosniff");
    res.body.clear();
    let _ = serialize_problem_details(problem, res.body);
}

// Populates `res` in-place with an RFC 9457 problem response constructed from `status_code`, `title`, and `detail`.
fn respond_problem(
    res:         Response&,
    status_code: i32,
    title:       const u8[:],
    detail:      const u8[:] = "",
    type_uri:    const u8[:] = "",
) {
    let eff_status = if status_code >= 100 && status_code <= 599 { status_code } else { 500 };
    var prob = ProblemDetails { status: eff_status, .. };
    let _ = prob.title.try_set(title);
    let _ = prob.detail.try_set(detail);
    if !http_internal::is_unsafe_uri_scheme(type_uri) {
        let _ = prob.type_uri.try_set(type_uri);
    }
    write_problem_response(res, prob);
}

// ---- RFC 9457 structured field validation problems -------------------------

// Identifies which part of an HTTP message failed validation for RFC 9457 `errors` entries.
// `location_wire_name` maps each variant to its lowercase JSON `"on"` token (note `PathParam`
// serializes as `"path"`). Defaults to `Unknown`.
enum ValidationLocation {
    // Location was not specified or did not match a known message part; serializes as "unknown".
    Unknown,
    // URI query parameter; serializes as "query".
    Query,
    // HTTP request header field; serializes as "header".
    Header,
    // URI path template parameter; serializes as "path".
    PathParam,
    // HTTP `Cookie` parameter; serializes as "cookie".
    Cookie,
    // Request body field (for example JSON member); serializes as "body".
    Body,
    // Outgoing or upstream HTTP response field; serializes as "response".
    Response,
}

// Returns the lowercase wire token for a validation error location.
fn location_wire_name(loc: ValidationLocation) -> const u8[:] {
    if loc == ValidationLocation.Query { return "query"; }
    if loc == ValidationLocation.Header { return "header"; }
    if loc == ValidationLocation.PathParam { return "path"; }
    if loc == ValidationLocation.Cookie { return "cookie"; }
    if loc == ValidationLocation.Body { return "body"; }
    if loc == ValidationLocation.Response { return "response"; }
    return "unknown";
}

struct FieldValidationError {
    on:       ValidationLocation = ValidationLocation.Unknown,
    property: u8[..64]           = [],
    code:     u8[..32]           = [],
    summary:  u8[..160]          = [],
}

struct ValidationProblem {
    problem:     ProblemDetails             = ProblemDetails { status: 422, .. },
    errors:      FieldValidationError[..16] = [],
    abort_early: bool                       = false,
    overflowed:  bool                       = false,
}

// Controls whether `serialize_validation_problem` and `write_validation_problem_response`
// expose per-field validation diagnostics. Independent of `ProblemDetails.redact_5xx`, which
// additionally suppresses `"detail"` and `"instance"` when status is 5xx.
enum ValidationDetailMode {
    // Includes `"detail"` (unless `redact_5xx` triggers on 5xx), `"errors"`, and `"overflowed"`.
    Detailed,
    // Omits `"detail"`, `"errors"`, and `"overflowed"` while keeping type/status/title/instance.
    Redacted,
}

// Evaluates predicate `ok`; when `false`, records a field error in `vp` and returns `false`.
fn check_field(
    vp:       ValidationProblem&,
    ok:       bool,
    on:       ValidationLocation,
    property: const u8[:],
    code:     const u8[:],
    summary:  const u8[:],
) -> bool {
    if ok { return true; }
    let _ = http_internal::record_field_error(vp, on, property, summary, code);
    return false;
}

// Returns `true` when zero field validation errors have been recorded and `vp` has not overflowed.
fn is_valid_problem(vp: const ValidationProblem&) -> bool {
    return vp.errors.len == 0 && !vp.overflowed;
}

// Serializes `vp` as an RFC 9457 JSON document with an `"errors"` extension member in `Detailed` mode,
// or omits `"detail"` and `"errors"` in `Redacted` production mode.
//
// Example:
//   vp = ValidationProblem { .. } (with 1 query error on "page")
//   mode = ValidationDetailMode.Redacted
//   out = {"type":"about:blank","status":422,"title":"Validation Failed"}
inline fn try_append_validation_field_error<B>(
    err:   const FieldValidationError&,
    first: bool,
    out:   B&,
) -> bool {
    if !first {
        guard out.try_push(',') else { return false; }
    }
    guard out.try_append("{\"on\":\"") &&
          out.try_append(location_wire_name(err.on)) &&
          out.try_append("\",\"property\":") &&
          goose_core::try_format_json_string(out, err.property[..]) &&
          out.try_append(",\"code\":") &&
          goose_core::try_format_json_string(out, err.code[..]) &&
          out.try_append(",\"summary\":") &&
          goose_core::try_format_json_string(out, err.summary[..]) &&
          out.try_push('}') else {
        return false;
    }
    return true;
}

fn serialize_validation_problem<B>(
    vp:   const ValidationProblem&,
    out:  B&,
    mode: ValidationDetailMode = ValidationDetailMode.Detailed,
) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };

    let st = if vp.problem.status >= 100 && vp.problem.status <= 599 { vp.problem.status } else { 422 };
    let redact = vp.problem.redact_5xx && st >= 500;
    var st_buf: u8[..16] = [];
    st.format_i64_dec(st_buf);

    guard out.try_append("{\"type\":") else { return false; }
    if vp.problem.type_uri.len > 0 && !http_internal::is_unsafe_uri_scheme(vp.problem.type_uri[..]) {
        guard goose_core::try_format_json_string(out, vp.problem.type_uri[..]) else { return false; }
    } else {
        guard out.try_append("\"about:blank\"") else { return false; }
    }
    guard out.try_append(",\"status\":") && out.try_append(st_buf[..]) && out.try_append(",\"title\":") else {
        return false;
    }
    if vp.problem.title.len > 0 {
        guard goose_core::try_format_json_string(out, vp.problem.title[..]) else { return false; }
    } else {
        guard out.try_append("\"Validation Failed\"") else { return false; }
    }
    if mode == ValidationDetailMode.Detailed && !redact && vp.problem.detail.len > 0 {
        guard out.try_append(",\"detail\":") && goose_core::try_format_json_string(out, vp.problem.detail[..]) else {
            return false;
        }
    }
    let has_safe_inst = vp.problem.instance.len > 0 && !http_internal::is_unsafe_uri_scheme(vp.problem.instance[..]);
    if !redact && has_safe_inst {
        guard out.try_append(",\"instance\":")
            && goose_core::try_format_json_string(out, vp.problem.instance[..]) else {
            return false;
        }
    }
    if mode == ValidationDetailMode.Detailed {
        guard out.try_append(",\"errors\":[") else { return false; }
        for &err, idx in vp.errors {
            guard try_append_validation_field_error(err, idx == 0, out) else { return false; }
        }
        guard out.try_push(']') else { return false; }
        if vp.overflowed {
            guard out.try_append(",\"overflowed\":true") else { return false; }
        }
    }
    guard out.try_push('}') else { return false; }
    committed = true;
    return true;
}

// Populates `res` in-place with an RFC 9457 `application/problem+json` validation error response.
fn write_validation_problem_response(
    res:  Response&,
    vp:   const ValidationProblem&,
    mode: ValidationDetailMode = ValidationDetailMode.Detailed,
) {
    res.status_code = if vp.problem.status >= 100 && vp.problem.status <= 599 { vp.problem.status } else { 422 };
    set_header(res, "Content-Type", rfc::MIME_PROBLEM_JSON);
    set_header(res, "X-Content-Type-Options", "nosniff");
    res.body.clear();
    let _ = serialize_validation_problem(vp, res.body, mode);
}

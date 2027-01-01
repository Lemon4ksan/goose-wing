// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP request representation with headers, query parameters, body rewind,
// and security context metadata (RFC 9110).
// === HTTP Request Model (http/request.goose, RFC 9110) ===
//
//   builders -> new_{request,get,post} / bearer / query / json / basic_auth
//   headers -> header / set_header / try_set_header / remove_header
//   helpers -> path_slice / query_param / rewind_body / reset_request
//
// Usage:
//   let req = http::new_get("https://example.com/items");
//   let host = req.header("Host");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import json;
import http.priority;
import http.incremental;
import http.trace;
import .json_codec;
import .response;
import .secret;
import http.message_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- request & query item models -------------------------------------------

struct SiteForCookies {
    scheme:             u8[..16]  = [],
    registrable_domain: u8[..256] = [],
    schemefully_same:   bool      = true,
    is_null:            bool      = false,
}

struct QueryItem {
    key:   u8[..64]  = [],
    value: u8[..256] = [],
}

struct Request {
    method:               u8[..16]                 = "GET",
    url:                  u8[..2048]               = [],
    timeout:              i64                      = 0,
    headers:              HeaderMap                = HeaderMap { .. },
    presence_mask:        u32                      = 0,
    trailers:             HeaderMap                = HeaderMap { .. },
    query_params:         QueryItem[..16]          = [],
    rewind_buf:           u8[..4096]               = [],
    rewindable:           bool                     = true,
    body_consumed:        bool                     = false,
    cors_mode:            bool                     = false,
    tainted_origin:       bool                     = false,
    is_main_frame:        bool                     = true,
    is_reload:            bool                     = false,
    initiator:            url::Origin              = url::Origin { .. },
    has_initiator:        bool                     = false,
    site_for_cookies:     SiteForCookies           = SiteForCookies { .. },
    has_site_for_cookies: bool                     = false,
    first_party_policy:   rfc::FirstPartyURLPolicy = rfc::FirstPartyURLPolicy.UPDATE_FIRST_PARTY_URL_ON_REDIRECT,
    is_http10:            bool                     = false,
    body_prechunked:      bool                     = false,
    disallow_early_data:  bool                     = false,
    is_secret_body:       bool                     = false,
    is_https:             bool                     = false,
    body:                 u8[>..]                  = [],
}

// ---- request factories -----------------------------------------------------

fn reset_request(req: Request&) {
    clear_request_body_buffers(req);
    let _ = req.method.try_set("GET");
    req.url.clear();
    req.timeout = 0;
    req.headers.reset_for_keep_alive();
    req.presence_mask = 0;
    if req.trailers.entries.len > 0 || req.trailers.raw_buf.len > 0 {
        req.trailers.reset_for_keep_alive();
    }
    req.query_params.clear();
    req.rewindable = true;
    req.body_consumed = false;
    req.cors_mode = false;
    req.tainted_origin = false;
    req.is_main_frame = true;
    req.is_reload = false;
    if req.has_initiator {
        req.initiator = url::Origin { .. };
        req.has_initiator = false;
    }
    if req.has_site_for_cookies {
        req.site_for_cookies = SiteForCookies { .. };
        req.has_site_for_cookies = false;
    }
    req.first_party_policy = rfc::FirstPartyURLPolicy.UPDATE_FIRST_PARTY_URL_ON_REDIRECT;
    req.is_http10 = false;
    req.body_prechunked = false;
    req.disallow_early_data = false;
    req.is_https = false;
}

fn new_request(method: const u8[:], url: const u8[:]) -> Request {
    var req = Request { .. };
    if !req.method.try_set(method) {
        req.method.clear();
    }
    if !req.url.try_set(url) {
        req.url.clear();
    }
    return req;
}

fn new_request<F: fn(Request&)>(method: const u8[:], url: const u8[:]) -> Request {
    var req = new_request(method, url);
    F(&req);
    return req;
}

fn new_get(url: const u8[:]) -> Request {
    return new_request("GET", url);
}

fn new_get<F: fn(Request&)>(url: const u8[:]) -> Request {
    return new_request("GET", url, F);
}

fn new_post(url: const u8[:]) -> Request {
    return new_request("POST", url);
}

fn new_post<F: fn(Request&)>(url: const u8[:]) -> Request {
    return new_request("POST", url, F);
}

// Creates a new HTTP QUERY request (RFC 10008 Section 2).
// Servers MUST fail the request if Content-Type is missing or inconsistent.
fn set_request_body(req: Request&, raw: const u8[:]) {
    clear_request_body_buffers(req);
    req.body.append(raw);
    req.rewindable = req.rewind_buf.try_set(raw);
    req.body_consumed = false;
}

fn new_query(url: const u8[:], body: const u8[:], content_type: const u8[:]) -> Request {
    var req = new_request("QUERY", url);
    set_header(req, "Content-Type", content_type);
    set_request_body(req, body);
    return req;
}

fn new_query<F: fn(Request&)>(url: const u8[:], body: const u8[:], content_type: const u8[:]) -> Request {
    var req = new_query(url, body, content_type);
    F(&req);
    return req;
}

// Returns the value of a request header by name.
fn header(req: const Request&, name: const u8[:]) -> const u8[:] {
    return get_header(req.headers, name);
}

fn has_header(req: const Request&, name: const u8[:]) -> bool {
    return has_header(req.headers, name);
}

// Returns the value of a request trailer by name (case-insensitive lookup)
fn trailer(req: const Request&, name: const u8[:]) -> const u8[:] {
    return get_header(req.trailers, name);
}

fn has_trailer(req: const Request&, name: const u8[:]) -> bool {
    return has_header(req.trailers, name);
}

fn add_trailer(req: Request&, name: const u8[:], value: const u8[:]) {
    var clean_name: u8[..128] = [];
    sanitize_header_bytes(name, clean_name);
    guard clean_name.len > 0 && !rfc::is_disallowed_trailer_field(clean_name[..]) else { return; }
    set_header(req.trailers, clean_name[..], value, false);
}

// ---- ufcs request mutators -------------------------------------------------

// Sets an HTTP header marked sensitive so it is purged on cross-origin redirects.
fn sensitive_header(req: Request&, name: const u8[:], value: const u8[:]) -> bool {
    var clean_name: u8[..128] = [];
    sanitize_header_bytes(name, clean_name);
    guard clean_name.len > 0 else { return false; }
    guard set_or_replace(req.headers, clean_name[..], value, true) else {
        return false;
    }
    http_internal::sync_request_header_presence(req, clean_name[..]);
    return true;
}

// Sets a header on the request. Matches existing headers case-insensitively,
// drops control characters, and marks credential headers sensitive.
fn set_header(req: Request&, name: const u8[:], value: const u8[:]) {
    var clean_name: u8[..128] = [];
    sanitize_header_bytes(name, clean_name);
    guard clean_name.len > 0 else { return; }
    set_header(req.headers, clean_name[..], value, false);
    http_internal::sync_request_header_presence(req, clean_name[..]);
}

// Validates and sets a header on `req`, returning `false` on invalid header bytes or capacity overflow.
fn try_set_header(req: Request&, name: const u8[:], value: const u8[:]) -> bool {
    guard try_set_header(req.headers, name, value, false) else { return false; }
    http_internal::sync_request_header_presence(req, name);
    return true;
}

// Rewinds a rewindable request body from `req.body` (or `req.rewind_buf` fallback) for retry/redirect replay.
fn rewind_body(req: Request&) -> bool {
    guard req.rewindable && !req.is_secret_body else { return false; }
    if req.body.len == 0 && req.rewind_buf.len > 0 {
        req.body.append(req.rewind_buf[..]);
    }
    req.body_consumed = false;
    return true;
}

fn remove_header(req: Request&, name: const u8[:]) -> bool {
    let known_id = identify_known_header(name);
    if known_id != KnownHeaderId.Unknown {
        req.presence_mask &= ~header_id_to_bit(known_id);
    }
    return remove_header(req.headers, name);
}

inline fn clear_request_body_buffers(req: Request&) {
    if req.is_secret_body {
        core::secure_zeroize_slice(req.body[..]);
        core::secure_zeroize_slice(req.rewind_buf[..]);
    }
    req.body.clear();
    req.rewind_buf.clear();
    req.is_secret_body = false;
}

fn bearer(req: Request&, token: const u8[:]) -> bool {
    var stack_val: u8[..4104] = "Bearer ";
    defer core::secure_zeroize_slice(stack_val[..]);
    guard token.len > 0 && token.len <= 4096 && goose_core::swar_find_ctl(token) == token.len &&
          !token.contains_byte(0x7F) && stack_val.try_append(token) else {
        let _ = remove_header(req, "Authorization");
        return false;
    }
    guard sensitive_header(req, "Authorization", stack_val[..]) else {
        let _ = remove_header(req, "Authorization");
        return false;
    }
    return true;
}

// Invariant 13: Strict capacity overflow error propagation.
// Rejects when query parameters capacity is reached or key/value length exceeds bounds.
fn query(req: Request&, key: const u8[:], value: const u8[:]) -> bool {
    var param_item = QueryItem { .. };
    guard param_item.key.try_set(key) && param_item.value.try_set(value) else {
        return false;
    }
    return req.query_params.try_push(param_item);
}

fn timeout_ms(req: Request&, ms: i64) {
    req.timeout = ms;
}

fn set_timeout_ms(req: Request&, ms: i64) {
    req.timeout = ms;
}

fn text(req: Request&, body_str: const u8[:]) {
    set_header(req, "Content-Type", "text/plain; charset=utf-8");
    set_request_body(req, body_str);
}

fn raw_json(req: Request&, json_str: const u8[:]) {
    set_header(req, "Content-Type", "application/json");
    set_request_body(req, json_str);
}

fn json<T>(req: Request&, payload: const T&) {
    set_header(req, "Content-Type", "application/json");
    clear_request_body_buffers(req);
    encode_json_struct(payload, req.body);
    req.rewindable = req.rewind_buf.try_set(req.body[..]);
    req.body_consumed = false;
}

// Attaches RFC 7617 HTTP Basic authentication credentials marked sensitive and wipes stack temporaries.
fn basic_auth(req: Request&, user: const u8[:], pass: const u8[:]) -> bool {
    guard user.len > 0 && !user.contains_byte(':')
        && goose_core::swar_find_ctl(user) == user.len && !user.contains_byte(0x7F) && user.validate_utf8()
        && goose_core::swar_find_ctl(pass) == pass.len && !pass.contains_byte(0x7F) && pass.validate_utf8() else {
        return false;
    }
    var cred: u8[..512] = [];
    defer core::secure_zeroize_slice(cred[..]);
    guard cred.try_append(user) && cred.try_push(':') && cred.try_append(pass) else { return false; }
    var hdr_val: u8[..1024] = "Basic ";
    defer core::secure_zeroize_slice(hdr_val[..]);
    core::base64_encode(cred[..], hdr_val);
    return sensitive_header(req, "Authorization", hdr_val[..]);
}

// Sets `Accept: application/json` on `req`.
fn accept_json(req: Request&) -> bool {
    set_header(req, "Accept", "application/json");
    return has_header(req, "Accept");
}

// Populates `req.body` with raw bytes and `Content-Type`, updating `rewind_buf` if within 4096 bytes.
fn bytes(
    req:          Request&,
    raw:          const u8[:],
    content_type: const u8[:] = "application/octet-stream",
) -> bool {
    guard content_type.len > 0 else { return false; }
    guard try_set_header(req, "Content-Type", content_type) else { return false; }
    set_request_body(req, raw);
    return true;
}

// Serializes `dto` with unredacted `core::Secret` values for explicit credential requests.
// Disables `rewind_buf` caching and flags `req.is_secret_body` so retries, logs, and HAR telemetry wipe copies.
fn json_secret<T>(req: Request&, dto: const T&) -> bool {
    set_header(req, "Content-Type", "application/json");
    core::secure_zeroize_slice(req.body[..]);
    req.body.clear();
    core::secure_zeroize_slice(req.rewind_buf[..]);
    req.rewind_buf.clear();
    encode_json_struct_unredacted(dto, req.body);
    req.is_secret_body = true;
    req.rewindable = false;
    req.body_consumed = false;
    return req.body.len > 0;
}

fn set_stream_body(req: Request&, stream_bytes: const u8[:], rewindable: bool = false) {
    clear_request_body_buffers(req);
    req.body.append(stream_bytes);
    req.rewindable = rewindable && req.rewind_buf.try_set(stream_bytes);
    req.body_consumed = false;
}

fn set_initiator(req: Request&, origin_url: const u8[:]) -> bool {
    let parsed, err = url::parse(origin_url);
    guard err == url::ParseError.None && parsed.valid else {
        req.initiator = url::Origin { .. };
        req.has_initiator = false;
        return false;
    }
    req.initiator = url::origin(parsed);
    req.has_initiator = true;
    return true;
}

// ---- middleware & signers --------------------------------------------------

// Sets RFC 9218 HTTP Priority header ("Priority: u=..., i") and RFC 10036 Incremental header.
// Urgency ranges from 0 (highest) to 7 (lowest), default is 3.
fn set_priority(req: Request&, urgency: i32, incremental: bool = false) {
    let u: u8 = if urgency >= 0 && urgency <= 7 { urgency as u8 } else { rfc::PRIORITY_URGENCY_DEFAULT };
    var p = PriorityParam { urgency: u, incremental: incremental };
    var wire_val: u8[..32] = [];
    guard serialize_priority(p, wire_val) else { return; }
    set_header(req, "priority", wire_val[..]);
    if incremental {
        let _ = append_incremental_header(req.headers, true);
    }
}

fn enrich_tracing(req: Request&, trace_id: const u8[:], tracestate_raw: const u8[:] = "") {
    set_header(req, "X-Trace-Id", trace_id);
    let tp, ok_tp = parse_traceparent(trace_id);
    if ok_tp {
        var tp_wire: u8[..64] = [];
        guard format_traceparent(tp, tp_wire) else { return; }
        set_header(req, "traceparent", tp_wire[..]);
        set_header(req, "X-B3-Sampled", if traceparent_is_sampled(tp) { "1" } else { "0" });
    } else {
        set_header(req, "X-B3-Sampled", "1");
    }
    guard tracestate_raw.len > 0 else { return; }
    let ts, ok_ts = parse_tracestate(tracestate_raw);
    guard ok_ts else { return; }
    var ts_wire: u8[..4096] = [];
    format_tracestate(ts, ts_wire);
    if ts_wire.len > 0 {
        set_header(req, "tracestate", ts_wire[..]);
    }
}

// RFC 2104 Section 2: Definition of HMAC - Computes cryptographic HMAC-SHA256 signature
// over the request body and sets the X-Signature-256 header as a 64-character lowercase hex string.
// If the body is empty, signs an empty slice. Zero heap allocations on hot path.
fn sign_hmac_sha256(req: Request&, secret_key: const u8[:]) {
    let body_bytes: const u8[:] = if req.body.len > 0 { req.body[..] } else { "" };
    let mac = core::hmac_sha256(secret_key, body_bytes);
    var sig_hex: u8[..64] = [];
    for b in mac {
        goose_core::format_u8_hex(b, sig_hex);
    }
    set_header(req, "X-Signature-256", sig_hex[..]);
}

// ---- ergonomic request inspectors & decoders -------------------------------

// Extracts the raw query component (excluding `?` and `#fragment`) from a request URL.
//
// Example:
//   raw_url = "/v1/users?page=2&limit=10#top"
//   returns: "page=2&limit=10"
fn extract_request_query(raw_url: const u8[:]) -> const u8[:] {
    let before_frag, _, _ = raw_url.partition_byte('#');
    let _, query_part, has_q = before_frag.split_once_byte('?');
    if !has_q { return ""; }
    return query_part;
}

// Returns the zero-copy path slice of `req.url`.
fn path_slice(req: const Request&) -> const u8[:] {
    return http_internal::extract_request_path(req.url[..]);
}

// Looks up query parameter `key` in `req.query_params` or the URL query string of `req.url` into `out`.
// Rolls back `out` on missing key or capacity overflow.
// Defense(req-rollback-copy): Snapshots out with copy(out) before mutation to prevent resize
// panic or stale DTO fields on error.
fn query_param<B>(req: const Request&, key: const u8[:], out: B&) -> bool {
    let saved = copy(out);
    var committed = false;
    defer if !committed { out = copy(saved); };
    guard key.len > 0 else { return false; }
    for &item in req.query_params {
        if item.key[..] == key {
            out.clear();
            guard out.try_append(item.value[..]) else { return false; }
            committed = true;
            return true;
        }
    }
    let raw_q = extract_request_query(req.url[..]);
    guard raw_q.len > 0 else { return false; }
    out.clear();
    guard raw_q.get_query_param_fast(key, out) != url::QueryParamMatch.Missing else { return false; }
    committed = true;
    return true;
}

// Returns `true` if `key` is present in `req.query_params` or the URL query string of `req.url`.
fn has_query_param(req: const Request&, key: const u8[:]) -> bool {
    guard key.len > 0 else { return false; }
    for &item in req.query_params {
        if item.key[..] == key { return true; }
    }
    let raw_q = extract_request_query(req.url[..]);
    return raw_q.has_query_param_fast(key);
}

// Extracts the Bearer credential token from the `Authorization` request header (RFC 6750 Section 2.1).
// Defense(dup-auth-header): Rejects duplicate Authorization headers so proxies cannot disagree.
fn bearer_token(req: const Request&) -> const u8[:] {
    var auth_idx:   i64 = -1;
    var auth_count: i64 = 0;
    for &e, i in req.headers.entries {
        if entry_name(req.headers, e).eq_ascii_fold("authorization") {
            auth_count += 1;
            guard auth_count == 1 else { return ""; }
            auth_idx = i;
        }
    }
    guard auth_count == 1 && auth_idx >= 0 && auth_idx < req.headers.entries.len else {
        return "";
    }
    let auth_val = entry_value(req.headers, req.headers.entries[auth_idx]);
    let tok, ok = auth_val.trim_lws().strip_prefix_fold("Bearer ");
    if !ok { return ""; }
    return tok.trim_lws();
}

// Decodes a JSON request body into `out` via `const for` reflection, rolling back `out` on error.
//
// Example:
//   req.body = "{\"id\":42}"
//   returns: err.code = 0, out.id = 42
fn decode_json_body<T>(req: const Request&, out: T&) -> Error {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    guard req.body.len > 0 else {
        return make_error(rfc::STATUS_BAD_REQUEST, "json_decode", "empty request body");
    }
    var reader = json::reader(req.body[..]);
    decode_json_struct(out, reader);
    if !json::finish(reader) {
        let msg = json::message(reader);
        return make_error(rfc::STATUS_UNPROCESSABLE_CONTENT, "json_decode", msg[..]);
    }
    committed = true;
    return Error { .. };
}

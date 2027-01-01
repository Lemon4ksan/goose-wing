// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// HTTP response representation, header inspectors, and JSON decoding (RFC 9110).
// === HTTP Response Model (http/response.goose, RFC 9110) ===
//
//   inspectors -> status / is_success / is_redirect / header / has_header
//   decoding -> decode_body{,_with_dictionary} / json / decode_json
//   builders -> respond_{text,json,html,bytes,no_content,not_found,redirect}
//
// Usage:
//   var res = http::Response { .. };
//   http::respond_text(res, 200, "ok");
// ===
namespace wing_http;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import json;
import .json_codec;
import .request;
import http.compression_dict;
import http.early_hints;
import http.headers;
import http.message_internal;

namespace core = wing_core;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- error model & diagnostics ---------------------------------------------

// Classifies HTTP client/response failures in `Error.kind`.
// `make_error` resolves `stage` via `error_stage_to_kind` when `kind` is left as `None`,
// mapping strings such as `"transport"`, `"tls"`, `"ssrf_guard"`, `"url"`/`"invalid_url"`,
// `"protocol"`, `"timeout"`, `"stream"`, `"mock"`, and `"redirect"` to their variants.
// `ok(err)` treats `Error` as success only when both `code == 0` and `kind == ErrorKind.None`.
enum ErrorKind {
    // No error (when `code == 0`), or `stage` did not match a known category in `make_error`.
    None,
    // Underlying TCP/UDP/QUIC socket or connection failure (`stage = "transport"`).
    Transport,
    // TLS handshake, certificate, or record-layer failure (`stage = "tls"`).
    Tls,
    // Synthetic failure returned by a mock transport (`stage = "mock"`).
    Mock,
    // Outbound target rejected by SSRF policy (`stage = "ssrf_guard"`).
    SsrfGuard,
    // Wire syntax, framing, or HTTP semantic violation (`stage = "protocol"`).
    Protocol,
    // Operation exceeded its deadline (`stage = "timeout"`).
    Timeout,
    // Multiplexed stream reset or stream-level failure (`stage = "stream"`).
    Stream,
    // Request or redirect URL failed parsing (`stage = "url"` or `"invalid_url"`).
    InvalidUrl,
    // Redirect loop, excessive hop count, or disallowed redirect target (`stage = "redirect"`).
    Redirect,
}

struct Error {
    kind:    ErrorKind = ErrorKind.None,
    code:    i32       = 0,
    stage:   u8[..64]  = [],
    message: u8[..256] = [],
}

fn make_error(code: i32, stage: const u8[:], message: const u8[:], kind: ErrorKind = ErrorKind.None) -> Error {
    let resolved_kind = if kind != ErrorKind.None { kind } else { http_internal::error_stage_to_kind(stage) };
    var err = Error { kind: resolved_kind, code: code, .. };
    let stage_len = min(stage.len, err.stage.cap);
    let msg_len = min(message.len, err.message.cap);
    guard stage_len >= 0 && stage_len <= stage.len else { return err; }
    guard msg_len >= 0 && msg_len <= message.len else { return err; }
    err.stage.append(stage[..stage_len]);
    err.message.append(message[..msg_len]);
    return err;
}

fn ok(err: const Error&) -> bool {
    return err.code == 0 && err.kind == ErrorKind.None;
}

// RFC 9110 §15.2 & Go #65035: Validates that consecutive informational 1xx responses
// do not exceed the configured threshold (default: 5) to prevent infinite loops.
fn validate_informational_response_count(count: i32, max_limit: i32 = 5) -> bool {
    guard count >= 0 && count <= max_limit else { return false; }
    return true;
}

// ---- response model & inspectors -------------------------------------------

const RES_PRESENCE_DATE:              u16 = 1 << 0;
const RES_PRESENCE_CONTENT_LENGTH:    u16 = 1 << 1;
const RES_PRESENCE_CONTENT_TYPE:      u16 = 1 << 2;
const RES_PRESENCE_CONNECTION:        u16 = 1 << 3;
const RES_PRESENCE_TRANSFER_ENCODING: u16 = 1 << 4;
const RES_PRESENCE_SERVER:            u16 = 1 << 5;

struct Response {
    status_code:         i32                = 0,
    effective_url:       u8[..2048]         = [],
    headers:             HeaderMap          = HeaderMap { .. },
    trailers:            HeaderMap          = HeaderMap { .. },
    presence_mask:       u16                = 0,
    redirect_count:      i64                = 0,
    url_chain:           u8[..256][..16]    = [],
    final_method:        u8[..16]           = "GET",
    protocol:            u8[..16]           = "HTTP/1.1",
    sent_headers:        HeaderMap          = HeaderMap { .. },
    early_hints:         EarlyHintsResponse = EarlyHintsResponse { .. },
    had_te_cl_conflict:  bool               = false,
    body_limit_exceeded: bool               = false,
    body:                u8[>..]            = [],
}

fn reset_response(res: Response&) {
    res.body.clear();
    res.status_code = rfc::STATUS_OK;
    if res.effective_url.len > 0 { res.effective_url.clear(); }
    res.headers.reset_for_keep_alive();
    if res.trailers.entries.len > 0 || res.trailers.raw_buf.len > 0 {
        res.trailers.reset_for_keep_alive();
    }
    res.presence_mask = 0;
    res.redirect_count = 0;
    if res.url_chain.len > 0 { res.url_chain.clear(); }
    let _ = res.final_method.try_set("GET");
    let _ = res.protocol.try_set("HTTP/1.1");
    if res.sent_headers.entries.len > 0 || res.sent_headers.raw_buf.len > 0 {
        res.sent_headers.reset_for_keep_alive();
    }
    if res.early_hints.is_valid || res.early_hints.links.len > 0 {
        res.early_hints.links.clear();
        res.early_hints.is_valid = false;
    }
    res.had_te_cl_conflict = false;
    res.body_limit_exceeded = false;
}

// Parsed HTTP protocol version derived from `Response.protocol` by `http_version`.
// `parse_http_version` matches exact strings (`"HTTP/1.0"`, `"HTTP/1.1"`/`"h1"`,
// `"HTTP/2"`/`"HTTP/2.0"`/`"h2"`/`"h2c"`, `"HTTP/3"`/`"HTTP/3.0"`/`"h3"`).
// Any unrecognized token returns `Unknown`.
enum HttpVersion {
    // Protocol string did not match a recognized HTTP version or ALPN token.
    Unknown,
    // `"HTTP/1.0"` (note: no `"h10"` alias is accepted).
    Http10,
    // `"HTTP/1.1"` or ALPN token `"h1"`.
    Http11,
    // `"HTTP/2"`, `"HTTP/2.0"`, `"h2"`, or cleartext `"h2c"`.
    Http2,
    // `"HTTP/3"`, `"HTTP/3.0"`, or ALPN token `"h3"`.
    Http3,
}

fn protocol(res: const Response&) -> const u8[:] {
    return res.protocol[..];
}

fn http_version(res: const Response&) -> HttpVersion {
    return http_internal::parse_http_version(protocol(res));
}

fn is_http3(res: const Response&) -> bool {
    return res.http_version() == HttpVersion.Http3;
}

fn is_http1(res: const Response&) -> bool {
    let ver = res.http_version();
    return ver == HttpVersion.Http10 || ver == HttpVersion.Http11;
}

// Returns true if the HTTP response status code is within the 2xx Successful range [200, 299] (RFC 9110 Section 15.3).
fn is_success(res: const Response&) -> bool {
    return res.status_code >= rfc::STATUS_OK && res.status_code < 300;
}

fn status(res: const Response&) -> i32 {
    return res.status_code;
}

// Returns true if the HTTP response status code indicates a redirect (RFC 9110 Section 15.4):
// 301, 302, 303, 307, or 308.
fn is_redirect(res: const Response&) -> bool {
    return rfc::is_redirect_status(res.status_code);
}

fn header(res: const Response&, name: const u8[:]) -> const u8[:] {
    return get_header(res.headers, name);
}

fn has_header(res: const Response&, name: const u8[:]) -> bool {
    return has_header(res.headers, name);
}

fn header_spill(res: const Response&, arena: const OverflowArena&, name: const u8[:]) -> const u8[:] {
    return get_header_spill(res.headers, arena, name);
}

fn has_header_spill(res: const Response&, arena: const OverflowArena&, name: const u8[:]) -> bool {
    return has_header_spill(res.headers, arena, name);
}

// Returns the value of a response trailer by name (case-insensitive lookup)
fn trailer(res: const Response&, name: const u8[:]) -> const u8[:] {
    return get_header(res.trailers, name);
}

fn has_trailer(res: const Response&, name: const u8[:]) -> bool {
    return has_header(res.trailers, name);
}

fn add_trailer(res: Response&, name: const u8[:], value: const u8[:]) {
    guard is_valid_header_name(name) && is_valid_header_value(value) && !rfc::is_disallowed_trailer_field(name) else {
        return;
    }
    set_header(res.trailers, name, value, false);
}

fn update_response_presence(res: Response&, name: const u8[:]) {
    let bit = http_internal::classify_response_presence_bit(name);
    if bit != 0 {
        res.presence_mask = res.presence_mask | bit;
    }
}

fn set_header(res: Response&, name: const u8[:], value: const u8[:]) {
    var clean_name: u8[..128] = [];
    sanitize_header_bytes(name, clean_name);
    guard clean_name.len > 0 else { return; }
    set_header(res.headers, clean_name[..], value, false);
    if has_header(res.headers, clean_name[..]) {
        update_response_presence(res, clean_name[..]);
    }
}

// Validates and sets a header on `res`, returning `false` on invalid header bytes or capacity overflow.
fn try_set_header(res: Response&, name: const u8[:], value: const u8[:]) -> bool {
    guard try_set_header(res.headers, name, value, false) else { return false; }
    update_response_presence(res, name);
    return true;
}

// Defense(presence-mask-sync): Clears res.presence_mask when remove_header succeeds (and setters
// check has_header before setting); removing leaves stale fast-path presence bits.
fn remove_header(res: Response&, name: const u8[:]) -> bool {
    let removed = remove_header(res.headers, name);
    if removed {
        let bit = http_internal::classify_response_presence_bit(name);
        if bit != 0 {
            res.presence_mask = res.presence_mask & (~bit);
        }
    }
    return removed;
}

fn sent_header(res: const Response&, name: const u8[:]) -> const u8[:] {
    return get_header(res.sent_headers, name);
}

fn has_sent_header(res: const Response&, name: const u8[:]) -> bool {
    return has_header(res.sent_headers, name);
}

fn text(res: const Response&) -> const u8[:] {
    return res.body[..];
}

fn clear_decompressed_headers(res: Response&) {
    let _ = remove_header(res.headers, "content-encoding");
    let _ = remove_header(res.headers, "content-length");
    res.presence_mask = res.presence_mask & (~RES_PRESENCE_CONTENT_LENGTH);
}

fn clear_decompressed_headers_spill(res: Response&, arena: OverflowArena&) {
    let _ = remove_header_spill(res.headers, arena, "content-encoding");
    let _ = remove_header_spill(res.headers, arena, "content-length");
    res.presence_mask = res.presence_mask & (~RES_PRESENCE_CONTENT_LENGTH);
}

// Parses a comma-separated Content-Encoding header into up to 4 ordered tokens (RFC 9110 §8.4).
//
// Example:
//   enc_hdr = "deflate, gzip"
//   returns: ok = true, out_tokens = ["deflate", "gzip"]
fn parse_content_encoding_chain(
    enc_hdr:    const u8[:],
    out_tokens: u8[..16][..4]&,
) -> bool {
    out_tokens.clear();
    var committed = false;
    defer if !committed { out_tokens.clear(); };
    var rem = enc_hdr.trim_lws();
    if rem.len == 0 {
        committed = true;
        return true;
    }
    while rem.len > 0 {
        let head, tail, has_comma = rem.split_once_byte(',');
        let tok = head.trim_lws();
        guard http_internal::is_valid_coding_token(tok) else { return false; }
        var item: u8[..16] = [];
        guard item.try_set(tok) && out_tokens.try_push(item) else { return false; }
        if !has_comma { break; }
        rem = tail.trim_lws();
        guard rem.len > 0 else { return false; }
    }
    committed = true;
    return true;
}

fn find_matching_dict_entry(
    dict_cache: const DictionaryCache&,
    dict_hash:  const u8[:],
    eff_url:    const u8[:] = "",
    now_sec:    i64         = 0,
    dest:       const u8[:] = "",
) -> i64 {
    for &entry, idx in dict_cache.entries {
        if core::ct_eq_bytes(entry.sha256_hash[..], dict_hash) &&
            http_internal::dict_entry_matches_response_origin(entry, eff_url, now_sec, dest) {
            return idx;
        }
    }
    return -1;
}

// Automatically decompresses response.body across single or multi-token Content-Encoding chains
// in reverse application order (RFC 9110 §8.4: gzip, x-gzip, deflate, br, zstd, identity),
// enforcing `max_decompressed_bytes` on every stacked layer (default 16 MiB).
// Replaces res.body in-place with decompressed bytes and clears the Content-Encoding header.
// Does not support dictionary encodings (`dcz`/`dcb`); use `decode_body_with_dictionary` or
// `decode_body_with_dictionary_checked` when a `DictionaryCache` is available.
//
// Example:
//   res.headers = [("content-encoding", "gzip")], res.body = <gzip_bytes>
//   returns: true, res.body = <decompressed_bytes>
fn decode_body(res: Response&, max_decompressed_bytes: i64 = 16777216) -> bool {
    guard has_header(res, "content-encoding") else { return true; }
    var enc_buf: u8[..512] = [];
    guard get_combined(res.headers, "content-encoding", enc_buf, 512) else { return false; }
    let enc = enc_buf[..];
    guard enc.len > 0 else { return true; }
    if res.body.len == 0 && rfc::is_empty_body_status(res.status_code) {
        clear_decompressed_headers(res);
        return true;
    }
    var tokens: u8[..16][..4] = [];
    guard parse_content_encoding_chain(enc, tokens) else { return false; }
    let saved_body = copy(res.body);
    var committed = false;
    defer if !committed { res.body = copy(saved_body); };
    var rev_idx = tokens.len;
    while rev_idx > 0 {
        rev_idx--;
        guard rev_idx >= 0 && rev_idx < tokens.len else { break; }
        let tok_buf .= tokens[rev_idx];
        let ok_layer, _ = http_internal::decode_single_standard_encoding(
            tok_buf[..], res, max_decompressed_bytes,
        );
        guard ok_layer else { return false; }
    }
    committed = true;
    clear_decompressed_headers(res);
    return true;
}

// Decompresses `res.body` according to a resolved `Content-Encoding` header value `enc`,
// enforcing `max_decompressed_bytes`. Callers clear `Content-Encoding` and `Content-Length`
// after a successful decode. Returns `(ok, limit_exceeded)`.
//
// Example:
//   enc = "gzip", res.body = <gzip_bytes>
//   returns: true, false (res.body = <plain_bytes>)
fn decode_body_with_enc_checked(
    res:                    Response&,
    enc:                    const u8[:],
    dict_cache:             const DictionaryCache&,
    now_sec:                i64,
    max_decompressed_bytes: i64,
    dest:                   const u8[:] = "",
) -> bool, bool {
    guard enc.len > 0 else { return true, false; }
    if res.body.len == 0 && rfc::is_empty_body_status(res.status_code) {
        return true, false;
    }
    var tokens: u8[..16][..4] = [];
    guard parse_content_encoding_chain(enc, tokens) else { return false, false; }
    let saved_body = copy(res.body);
    var committed = false;
    defer if !committed { res.body = copy(saved_body); };
    var rev_idx = tokens.len;
    while rev_idx > 0 {
        rev_idx--;
        guard rev_idx >= 0 && rev_idx < tokens.len else { break; }
        let tok_buf .= tokens[rev_idx];
        let ok_layer, limit_hit = http_internal::decode_single_dict_encoding(
            tok_buf[..], res, dict_cache, now_sec, max_decompressed_bytes, dest,
        );
        guard ok_layer else { return false, limit_hit; }
    }
    committed = true;
    return true, false;
}

// Automatically decompresses response.body across single or multi-token Content-Encoding chains,
// supporting standard encodings (gzip, deflate, br, zstd) and shared dictionary encodings (dcz, dcb)
// in reverse application order (RFC 9110 §8.4, RFC 9842). Returns `(ok, limit_exceeded)`.
//
// Example:
//   res.headers = [("content-encoding", "dcz")], res.body = <dcz_payload>
//   returns: true, false (res.body = <decompressed_bytes>)
fn decode_body_with_dictionary_checked(
    res:                    Response&,
    dict_cache:             const DictionaryCache&,
    now_sec:                i64         = 0,
    max_decompressed_bytes: i64         = 16777216,
    dest:                   const u8[:] = "",
) -> bool, bool {
    guard has_header(res, "content-encoding") else { return true, false; }
    var enc_buf: u8[..512] = [];
    guard get_combined(res.headers, "content-encoding", enc_buf, 512) else { return false, false; }
    let enc = enc_buf[..];
    let has_enc = enc.len > 0;
    let ok_dec, limit_hit = decode_body_with_enc_checked(
        res, enc, dict_cache, now_sec, max_decompressed_bytes, dest,
    );
    if ok_dec && has_enc {
        clear_decompressed_headers(res);
    }
    return ok_dec, limit_hit;
}

// OverflowArena-aware counterpart to `decode_body_with_dictionary_checked`.
//
// Example:
//   res.headers / arena contain ("content-encoding", "br"), res.body = <br_payload>
//   returns: true, false (res.body = <decompressed_bytes>, Content-Encoding stripped from both map and arena)
fn decode_body_with_dictionary_checked_spill(
    res:                    Response&,
    arena:                  OverflowArena&,
    dict_cache:             const DictionaryCache&,
    now_sec:                i64         = 0,
    max_decompressed_bytes: i64         = 16777216,
    dest:                   const u8[:] = "",
) -> bool, bool {
    guard has_header_spill(res, arena, "content-encoding") else { return true, false; }
    var enc_buf: u8[..512] = [];
    guard get_combined_spill(res.headers, arena, "content-encoding", enc_buf, 512) else {
        return false, false;
    }
    let enc = enc_buf[..];
    let has_enc = enc.len > 0;
    let ok_dec, limit_hit = decode_body_with_enc_checked(
        res, enc, dict_cache, now_sec, max_decompressed_bytes, dest,
    );
    if ok_dec && has_enc {
        clear_decompressed_headers_spill(res, arena);
    }
    return ok_dec, limit_hit;
}

// Automatically decompresses response.body across single or multi-token Content-Encoding chains,
// supporting standard encodings (gzip, deflate, br, zstd) and Chrome 123+ shared dictionary
// encodings (dcz, dcb) in reverse application order (RFC 9110 §8.4, RFC 9842).
// Drops the `limit_exceeded` flag; call `decode_body_with_dictionary_checked` to distinguish
// cap violations from malformed payloads or missing dictionaries.
//
// Example:
//   res.headers = [("content-encoding", "dcz")], res.body = <dcz_payload>
//   returns: true, res.body = <decompressed_bytes>
fn decode_body_with_dictionary(
    res:                    Response&,
    dict_cache:             const DictionaryCache&,
    now_sec:                i64         = 0,
    max_decompressed_bytes: i64         = 16777216,
    dest:                   const u8[:] = "",
) -> bool {
    let ok_dec, _ = decode_body_with_dictionary_checked(res, dict_cache, now_sec, max_decompressed_bytes, dest);
    return ok_dec;
}

// Controls whether `should_auto_decompress` allows automatic decompression of 4xx/5xx bodies.
// Defaults to `Skip4xxAnd5xx` in `DecompressGuardPolicy`. Callers must opt into `DecompressAll`
// explicitly; no code path in `http/` sets `DecompressAll` automatically.
enum ErrorBodyDecompressMode {
    // Skip automatic decompression when status >= 400 (default; limits error-page DoS exposure).
    Skip4xxAnd5xx,
    // Allow automatic decompression on 4xx and 5xx responses as well as 2xx/3xx (opt-in only).
    DecompressAll,
}

struct DecompressGuardPolicy {
    max_decompressed_bytes: u64                     = 16777216,
    error_mode:             ErrorBodyDecompressMode = ErrorBodyDecompressMode.Skip4xxAnd5xx,
}

// Determines whether a client HTTP response body should be automatically decompressed (RFC 9110 Section 8.4).
// Skips decompression for `HEAD` requests, status codes without a message body (`1xx`, `204`, `304`),
// and `4xx`/`5xx` error responses when `policy.error_mode == ErrorBodyDecompressMode.Skip4xxAnd5xx`.
fn should_auto_decompress(
    method: const u8[:],
    status: i32,
    policy: const DecompressGuardPolicy&,
) -> bool {
    guard policy.max_decompressed_bytes > 0 else { return false; }
    guard !method.eq_ascii_fold("HEAD") else { return false; }
    guard status >= rfc::STATUS_OK && !rfc::is_empty_body_status(status) else { return false; }
    if policy.error_mode == ErrorBodyDecompressMode.Skip4xxAnd5xx && status >= rfc::STATUS_BAD_REQUEST {
        return false;
    }
    return true;
}

// ---- json response decoding -------------------------------------------------

// Defense(resp-json-rollback): Snapshots, restores, and zeroizes Secret fields on JSON decode
// failure or trailing tokens.
fn json<T>(res: const Response&, out: T&) -> Error {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    var reader = json::reader(res.body[..]);
    decode_json_struct(out, reader);
    if !json::finish(reader) {
        let msg = json::message(reader);
        return make_error(rfc::STATUS_UNPROCESSABLE_CONTENT, "json_decode", msg[..]);
    }
    committed = true;
    return Error { .. };
}

// Decodes JSON response body into target struct T.
//
// Example:
//   res.body = "{\"status\":\"ok\"}"
//   returns: out = T { status = "ok" }, err.code = 0
fn decode_json<T>(res: const Response&) -> T, Error {
    var out = T { .. };
    let err = json(res, out);
    return out, err;
}

// ---- response builders -----------------------------------------------------

// Populates an HTTP response with a plain-text body and Content-Type header.
fn respond_text(res: Response&, status_code: i32, body_str: const u8[:]) {
    respond_bytes(res, status_code, body_str, "text/plain; charset=utf-8");
}

// Populates an HTTP response with a pre-serialized JSON string and Content-Type header.
fn respond_json_str(res: Response&, status_code: i32, json_str: const u8[:]) {
    respond_bytes(res, status_code, json_str, "application/json");
}

// Serializes struct `payload` as a JSON object into the HTTP response body.
fn respond_json<T>(res: Response&, status_code: i32, payload: const T&) {
    res.status_code = status_code;
    set_header(res, "Content-Type", "application/json");
    res.body.clear();
    encode_json_struct(payload, res.body);
}

// Populates an HTTP response with an HTML body and `text/html; charset=utf-8` Content-Type header.
fn respond_html(res: Response&, status_code: i32, html_str: const u8[:]) {
    respond_bytes(res, status_code, html_str, "text/html; charset=utf-8");
}

// Populates an HTTP response with a binary payload and `Content-Type` header.
fn respond_bytes(
    res:          Response&,
    status_code:  i32,
    raw_bytes:    const u8[:],
    content_type: const u8[:] = "application/octet-stream",
) {
    res.status_code = status_code;
    set_header(res, "Content-Type", content_type);
    res.body.clear();
    res.body.append(raw_bytes);
}

// Populates a `204 No Content` HTTP response with an empty body (RFC 9110 Section 15.3.5).
fn respond_no_content(res: Response&) {
    res.status_code = rfc::STATUS_NO_CONTENT;
    res.body.clear();
    let _ = remove_header(res, "Content-Type");
    let _ = remove_header(res, "Content-Length");
    if res.is_http1() {
        let _ = remove_header(res, "Transfer-Encoding");
    }
}

// Populates a `404 Not Found` plain-text HTTP response.
fn respond_not_found(res: Response&, message: const u8[:] = "Not Found") {
    respond_text(res, rfc::STATUS_NOT_FOUND, message);
}

// Populates `res` as an HTTP redirect (`301`, `302`, `303`, `307`, `308`) with a validated `Location` header.
fn respond_redirect(
    res:         Response&,
    location:    const u8[:],
    status_code: i32 = rfc::STATUS_FOUND,
) -> bool {
    guard rfc::is_redirect_status(status_code) && location.len > 0 && location.len <= 4096 else {
        return false;
    }
    for b in location {
        guard b > 0x20 && b != 0x7F else { return false; }
    }
    guard !http_internal::is_unsafe_uri_scheme(location) else { return false; }
    // Defense(redirect-try-set): Set Location before mutating status_code or clearing body so
    // header-table overflow fails closed without corrupting the response.
    guard try_set_header(res, "Location", location) else { return false; }
    res.status_code = status_code;
    res.body.clear();
    return true;
}

// Appends `field_name` to the `Vary` response header without duplicating
// existing case-insensitive tokens (RFC 9110 Section 12.5.5).
fn is_valid_vary_token(clean: const u8[:]) -> bool {
    if clean == "*" { return true; }
    for b in clean {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

fn append_vary(res: Response&, field_name: const u8[:]) -> bool {
    let clean = field_name.trim_lws();
    guard clean.len > 0 && is_valid_vary_token(clean) else { return false; }

    let vary_slot = well_known_to_slot(WellKnownHeader.Vary) as u8;
    var combined: u8[..2048] = [];
    var has_existing = false;
    var combined_ok = true;
    var has_arena_entry = false;

    for &e in res.headers.entries {
        let is_vary = e.well_known_id == vary_slot || entry_name(res.headers, e).eq_ascii_fold("vary");
        guard is_vary else { continue; }
        if e.reserved == HEADER_SRC_ARENA {
            has_arena_entry = true;
            continue;
        }
        let val = entry_value(res.headers, e).trim_lws();
        guard val.len > 0 else { continue; }
        if http_internal::vary_list_contains_token(val, "*") ||
            http_internal::vary_list_contains_token(val, clean) {
            return true;
        }
        has_existing = true;
        if combined_ok && combined.len > 0 {
            combined_ok = combined.try_append(", ");
        }
        if combined_ok {
            combined_ok = combined.try_append(val);
        }
    }

    if clean == "*" {
        return set_or_replace(res.headers, "Vary", "*");
    }
    if !has_existing && !has_arena_entry {
        return set_or_replace(res.headers, "Vary", clean);
    }
    if !has_arena_entry && combined_ok && combined.try_append(", ") && combined.try_append(clean) {
        if set_or_replace(res.headers, "Vary", combined[..]) {
            return true;
        }
    }
    return append_header(res.headers, "Vary", clean);
}

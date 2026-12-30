// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Declarative zero-allocation request binding (Query, Headers, Params, Cookies, JSON) via const for.
// === Declarative Request Binding (http/bind.goose) ===
//
//   Request -> bind_{query,headers,params,cookies,json{,_strict}}
//     -> ingest_dto (const for over dto::* field wrappers)
//     -> validate / validate_code -> ValidationProblem
//
// Usage:
//   var dto_val = MyQuery { .. };
//   let ok = http::bind_query(req, dto_val);
// ===
namespace wing_http;

import std;
import json;
import core;
import rfc.http;
import .headers;
import .headers.wire_internal;
import .json_codec;
import .problem;
import .dto;
import .request;
import .secret;
import http.message_internal;

namespace core = wing_core;
namespace dto = wing_dto;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

// ---- zero-allocation route parameter spans ---------------------------------

struct ParamSpan {
    name:      u8[..32] = [],
    key_start: u16      = 0,
    key_end:   u16      = 0,
    val_start: u16      = 0,
    val_end:   u16      = 0,
}

struct ZeroAllocParams {
    spans: ParamSpan[8] = [ParamSpan { .. }; 8],
    len:   i64          = 0,
}

fn clear(params: ZeroAllocParams&) {
    params.len = 0;
}

fn add_param(
    params:  ZeroAllocParams&,
    k_start: u16,
    k_end:   u16,
    v_start: u16,
    v_end:   u16,
) -> bool {
    let idx = params.len;
    guard idx >= 0 && idx < params.spans.len else { return false; }
    params.spans[idx] = ParamSpan {
        name:      [],
        key_start: k_start,
        key_end:   k_end,
        val_start: v_start,
        val_end:   v_end,
    };
    params.len += 1;
    return true;
}

fn add_param(
    params:  ZeroAllocParams&,
    name:    const u8[:],
    k_start: u16,
    k_end:   u16,
    v_start: u16,
    v_end:   u16,
) -> bool {
    let idx = params.len;
    guard idx >= 0 && idx < params.spans.len else { return false; }
    let span .= params.spans[idx];
    guard span.name.try_set(name) else { return false; }
    span.key_start = k_start;
    span.key_end = k_end;
    span.val_start = v_start;
    span.val_end = v_end;
    params.len += 1;
    return true;
}

fn param_val(params: const ZeroAllocParams&, idx: i64, req_path: const u8[:]) -> const u8[:] {
    guard idx >= 0 && idx < params.len && idx < params.spans.len else { return ""; }
    let span = params.spans[idx];
    let s = span.val_start as i64;
    let e = span.val_end as i64;
    guard s >= 0 && s <= e && e <= req_path.len else { return ""; }
    return req_path[s..e];
}

fn param_key(params: const ZeroAllocParams&, idx: i64, route_template: const u8[:]) -> const u8[:] {
    guard idx >= 0 && idx < params.len && idx < params.spans.len else { return ""; }
    let span = &params.spans[idx];
    let s = span.key_start as i64;
    let e = span.key_end as i64;
    if s >= 0 && s < e && e <= route_template.len {
        return route_template[s..e];
    }
    if span.name.len > 0 {
        return span.name[..];
    }
    return "";
}

fn param_by_name(
    params:         const ZeroAllocParams&,
    name:           const u8[:],
    route_template: const u8[:],
    req_path:       const u8[:],
) -> const u8[:], bool {
    for idx in params.len {
        let k = params.param_key(idx, route_template);
        if k == name {
            return params.param_val(idx, req_path), true;
        }
    }
    return "", false;
}

fn param_by_name(
    params:   const ZeroAllocParams&,
    name:     const u8[:],
    req_path: const u8[:],
) -> const u8[:], bool {
    for &sp, idx in params.spans {
        guard idx < params.len else { break; }
        if sp.name[..] == name {
            return params.param_val(idx, req_path), true;
        }
    }
    return "", false;
}

// Binds URL query parameters into `out` and records validation failures in `vp`.
// Rolls back `out` on any validation error.
fn bind_query<T>(
    raw_url_or_query: const u8[:],
    out:              T&,
    vp:               ValidationProblem&,
) -> bool {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    let no_frag, _, _ = raw_url_or_query.partition_byte('#');
    let head, q_tail, has_q = no_frag.split_once_byte('?');
    let raw_q = if has_q { q_tail } else { head };
    var all_ok = true;
    const for <Name, Acc> in fields<T> {
        if !(vp.abort_early && !all_ok) {
            let ok_q = out.Acc.query_bind_field(raw_q, Name);
            let loc = ValidationLocation.Query;
            let ok_chk = check_field(vp, ok_q, loc, Name, "invalid_query_param", "missing or invalid query parameter");
            all_ok = all_ok && ok_chk;
        }
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

// Binds HTTP headers from `headers` into `out` (mapping `snake_case` field names to `kebab-case`).
// Rolls back `out` on any validation error.
// Defense(bind-header-fold): Combines repeated foldable headers per RFC 9110 Section 5.3 and fails
// closed on overflow or HEADER_FLAG_NO_COMMA_FOLD headers falling back to single-value lookup.
fn bind_single_header_field<F>(
    dst:      F&,
    headers:  const HeaderMap&,
    hdr_name: const u8[:],
) -> bool {
    guard has_header(headers, hdr_name) else {
        return reset_field_val(dst);
    }
    let wk_id = classify_well_known_header(hdr_name);
    let flags = http_internal::well_known_header_flags(wk_id, hdr_name);
    if (flags & HEADER_FLAG_NO_COMMA_FOLD) != 0 {
        let single_val = get_header(headers, hdr_name);
        return if single_val.len == 0 {
            reset_field_val(dst)
        } else {
            bind_present_field_val(dst, single_val)
        };
    }
    var comb_val: u8[..8192] = [];
    guard get_combined(headers, hdr_name, comb_val, 8192) else { return false; }
    return if comb_val.len == 0 {
        reset_field_val(dst)
    } else {
        bind_present_field_val(dst, comb_val[..])
    };
}

fn bind_headers<T>(
    headers: const HeaderMap&,
    out:     T&,
    vp:      ValidationProblem&,
) -> bool {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    var all_ok = true;
    const for <Name, Acc> in fields<T> {
        if !(vp.abort_early && !all_ok) {
            var hdr_name: u8[..64] = [];
            let name_ok = http_internal::normalize_field_to_header_name(Name, hdr_name);
            let ok_hdr = name_ok && bind_single_header_field(out.Acc, headers, hdr_name[..]);
            let prop = if name_ok { hdr_name[..] } else { Name };
            let loc = ValidationLocation.Header;
            let ok_chk = check_field(vp, ok_hdr, loc, prop, "invalid_header", "missing or invalid request header");
            all_ok = all_ok && ok_chk;
        }
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

// Binds zero-allocation router path parameters from `params` and `req_path` into `out`.
// Rolls back `out` on any validation error.
fn bind_params<T>(
    params:   const ZeroAllocParams&,
    req_path: const u8[:],
    out:      T&,
    vp:       ValidationProblem&,
) -> bool {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    var all_ok = true;
    let limit = min(params.len, params.spans.len);
    const for <Name, Acc> in fields<T> {
        if !(vp.abort_early && !all_ok) {
            var raw_val: const u8[:] = "";
            var found = false;
            for idx in limit {
                guard idx < params.spans.len else { break; }
                let span = params.spans[idx];
                let s_idx = span.val_start as i64;
                let e_idx = span.val_end as i64;
                guard !found && span.name[..] == Name else { continue; }
                guard s_idx >= 0 && s_idx <= e_idx && e_idx <= req_path.len else { continue; }
                raw_val = req_path[s_idx..e_idx];
                found = true;
            }
            let ok_p = found && out.Acc.query_parse(raw_val);
            let loc = ValidationLocation.PathParam;
            let ok_chk = check_field(vp, ok_p, loc, Name, "invalid_path_param", "missing or invalid path parameter");
            all_ok = all_ok && ok_chk;
        }
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

// Binds cookies from a raw `Cookie` request header into `out`.
// Rolls back `out` on any validation error.
fn bind_cookies<T>(
    cookie_hdr: const u8[:],
    out:        T&,
    vp:         ValidationProblem&,
) -> bool {
    var saved = copy(out);
    var committed = false;
    defer zeroize_struct_secrets(saved);
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    var all_ok = true;
    const for <Name, Acc> in fields<T> {
        if !(vp.abort_early && !all_ok) {
            let raw_val, found = http_internal::find_raw_cookie_value(cookie_hdr, Name);
            let ok_c = if !found {
                reset_field_val(out.Acc)
            } else {
                bind_present_field_val(out.Acc, raw_val)
            };
            if !check_field(vp, ok_c, ValidationLocation.Cookie, Name, "invalid_cookie", "missing or invalid cookie") {
                all_ok = false;
            }
        }
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

inline fn is_json_body_field<T>(out: const T&, key: const u8[:]) -> bool {
    var matched = false;
    const for <Name, Acc> in fields<T> {
        if !matched && key == Name {
            matched = field_ingest_source_kind(out.Acc) == INGEST_SRC_JSON_BODY;
        }
    }
    return matched;
}

fn mark_json_body_field_seen<T>(out: const T&, key: const u8[:], seen_fields: bool[>..]&) {
    var fidx: i64 = 0;
    const for <Name, Acc> in fields<T> {
        let _ = out.Acc;
        if fidx < seen_fields.len && key == Name {
            seen_fields[fidx] = true;
        }
        fidx += 1;
    }
}

fn check_missing_required_json_fields<T>(
    out:         T&,
    seen_fields: const bool[>..]&,
    vp:          ValidationProblem&,
) -> bool {
    var all_ok = true;
    var fidx: i64 = 0;
    const for <Name, Acc> in fields<T> {
        if fidx < seen_fields.len && !seen_fields[fidx] &&
            field_ingest_source_kind(out.Acc) == INGEST_SRC_JSON_BODY {
            let is_opt = reset_field_val(out.Acc);
            if !is_opt {
                let loc = ValidationLocation.Body;
                let msg = "missing required JSON field";
                let ok_chk = check_field(vp, false, loc, Name, "missing_required_field", msg);
                all_ok = all_ok && ok_chk;
            }
        }
        fidx += 1;
    }
    return all_ok;
}

inline fn record_invalid_json_if_empty(vp: ValidationProblem&, summary: const u8[:]) {
    guard vp.errors.len == 0 else { return; }
    let _ = http_internal::record_field_error(vp, ValidationLocation.Body, "$", summary, "invalid_json");
}

fn bind_json_object_members<T>(
    reader:      json::Reader&,
    out:         T&,
    vp:          ValidationProblem&,
    require_req: bool = false,
) -> bool {
    var seen_fields: bool[>..] = [];
    if require_req {
        const for <Name, Acc> in fields<T> {
            let _ = Name;
            let _ = out.Acc;
            seen_fields.push(false);
        }
    }
    let has_more, ok_b = json_obj_begin(reader);
    guard ok_b else {
        record_invalid_json_if_empty(vp, "malformed JSON document");
        return false;
    }
    if !has_more {
        return !require_req || check_missing_required_json_fields(out, seen_fields, vp);
    }
    var all_ok = true;
    var key_buf: u8[>..] = [];
    var seen = JsonKeyTable { .. };
    loop {
        key_buf.clear();
        guard json_obj_read_key(reader, key_buf) else {
            record_invalid_json_if_empty(vp, "malformed JSON object key");
            return false;
        }
        guard record_unique_json_key(seen, key_buf[..]) else {
            json::fail(reader, "duplicate object key");
            let _ = http_internal::record_field_error(
                vp, ValidationLocation.Body, key_buf[..], "duplicate JSON object key", "duplicate_key",
            );
            return false;
        }
        if is_json_body_field(out, key_buf[..]) {
            if require_req {
                mark_json_body_field_seen(out, key_buf[..], seen_fields);
            }
            if vp.abort_early && !all_ok {
                skip_json_value_strict(reader);
            } else if !http_internal::bind_json_member(key_buf[..], reader, out, vp) {
                all_ok = false;
            }
        } else {
            skip_json_value_strict(reader);
        }
        let more, ok_n = json_obj_next_or_end(reader);
        guard ok_n else {
            record_invalid_json_if_empty(vp, "malformed JSON object delimiter");
            return false;
        }
        if !more { break; }
    }
    if require_req && !(vp.abort_early && !all_ok) {
        if !check_missing_required_json_fields(out, seen_fields, vp) {
            all_ok = false;
        }
    }
    return all_ok;
}

fn bind_json_impl<T>(
    json_bytes:  const u8[:],
    out:         T&,
    vp:          ValidationProblem&,
    require_req: bool,
) -> bool {
    let saved = copy(out);
    defer zeroize_struct_secrets(saved);
    var committed = false;
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };
    if json_bytes.len == 0 {
        let _ = http_internal::record_field_error(
            vp, ValidationLocation.Body, "$", "empty JSON request body", "invalid_json",
        );
        return false;
    }
    if !prevalidate_json_document(json_bytes) {
        let _ = http_internal::record_field_error(
            vp, ValidationLocation.Body, "$", "malformed JSON document", "invalid_json",
        );
        return false;
    }
    var reader = json::reader(json_bytes);
    var all_ok = bind_json_object_members(reader, out, vp, require_req);
    if !json::finish(reader) {
        if all_ok || vp.errors.len == 0 {
            let _ = http_internal::record_field_error(
                vp, ValidationLocation.Body, "$", "malformed JSON document", "invalid_json",
            );
        }
        all_ok = false;
    }
    guard all_ok else { return false; }
    committed = true;
    return true;
}

// Binds a JSON object payload from `json_bytes` into `out` and records field errors in `vp`.
// Rolls back `out` on any syntax or field validation error.
fn bind_json<T>(
    json_bytes: const u8[:],
    out:        T&,
    vp:         ValidationProblem&,
) -> bool {
    return bind_json_impl(json_bytes, out, vp, false);
}

// Binds a JSON object payload from `json_bytes` into `out`, rejecting missing required fields.
fn bind_json_strict<T>(
    json_bytes: const u8[:],
    out:        T&,
    vp:         ValidationProblem&,
) -> bool {
    return bind_json_impl(json_bytes, out, vp, true);
}

// ---- multi-source DTO ingestion (Path, Query, Header, Cookie, Bearer, ClientIp, JSON body) ----

const INGEST_SRC_JSON_BODY: u8 = 0;
const INGEST_SRC_PATH:      u8 = 1;
const INGEST_SRC_QUERY:     u8 = 2;
const INGEST_SRC_HEADER:    u8 = 3;
const INGEST_SRC_COOKIE:    u8 = 4;
const INGEST_SRC_BEARER:    u8 = 5;
const INGEST_SRC_CLIENT_IP: u8 = 6;

const MIN_BEARER_CAP_BYTES: i64 = 4096;

// Zeroization and JSON-decode skip bridges so `zeroize_struct_secrets` and
// `bind_json_member` compile cleanly across all `dto::*` wrapper fields.
fn wing_dto::zeroize_if_secret<T>(v: dto::Path<T>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret<T>(v: dto::Query<T>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret<T>(v: dto::Header<T>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret<T>(v: dto::Cookie<T>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret<B>(v: dto::Bearer<B>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret(_v: dto::ClientIp&) {}

fn wing_dto::json_decode<T>(_dst: dto::Path<T>&, r: json::Reader&) { http::skip_json_value_strict(r); }
fn wing_dto::json_decode<T>(_dst: dto::Query<T>&, r: json::Reader&) { http::skip_json_value_strict(r); }
fn wing_dto::json_decode<T>(_dst: dto::Header<T>&, r: json::Reader&) { http::skip_json_value_strict(r); }
fn wing_dto::json_decode<T>(_dst: dto::Cookie<T>&, r: json::Reader&) { http::skip_json_value_strict(r); }
fn wing_dto::json_decode<B>(_dst: dto::Bearer<B>&, r: json::Reader&) { http::skip_json_value_strict(r); }
fn wing_dto::json_decode(_dst: dto::ClientIp&, r: json::Reader&) { http::skip_json_value_strict(r); }

// Source-kind identification via receiver-namespace UFCS.
fn ingest_source_kind<T>(_v: const T&) -> u8 { return INGEST_SRC_JSON_BODY; }
fn field_ingest_source_kind<T>(v: const T&) -> u8 { return v.ingest_source_kind(); }
fn wing_dto::ingest_source_kind<T>(_v: const dto::Path<T>&) -> u8 { return http::INGEST_SRC_PATH; }
fn wing_dto::ingest_source_kind<T>(_v: const dto::Query<T>&) -> u8 { return http::INGEST_SRC_QUERY; }
fn wing_dto::ingest_source_kind<T>(_v: const dto::Header<T>&) -> u8 { return http::INGEST_SRC_HEADER; }
fn wing_dto::ingest_source_kind<T>(_v: const dto::Cookie<T>&) -> u8 { return http::INGEST_SRC_COOKIE; }
fn wing_dto::ingest_source_kind<B>(_v: const dto::Bearer<B>&) -> u8 { return http::INGEST_SRC_BEARER; }
fn wing_dto::ingest_source_kind(_v: const dto::ClientIp&) -> u8 { return http::INGEST_SRC_CLIENT_IP; }

fn has_bearer_min_cap<B>(buf: const B&) -> bool {
    return buf.cap >= MIN_BEARER_CAP_BYTES;
}

fn wing_core::has_bearer_min_cap<B>(sec: const core::Secret<B>&) -> bool {
    return sec.val.cap >= http::MIN_BEARER_CAP_BYTES;
}

fn check_bearer_min_cap<B>(v: const B&) -> bool {
    return v.has_bearer_min_cap();
}

fn reset_optional_or_req_val<T>(_dst: T&) -> bool {
    return false;
}

fn wing_core::reset_optional_or_req_val<T>(dst: core::Opt<T>&) -> bool {
    dst.present = false;
    dst.value = default<T>();
    return true;
}

fn wing_core::reset_optional_or_req_val<B>(_dst: core::Secret<B>&) -> bool {
    return false;
}

fn reset_field_val<T>(dst: T&) -> bool {
    return dst.reset_optional_or_req_val();
}

fn bind_present_optional_or_req<T>(dst: T&, raw_val: const u8[:]) -> bool {
    return parse_query_field_val(dst, raw_val);
}

fn wing_core::bind_present_optional_or_req<T>(dst: core::Opt<T>&, raw_val: const u8[:]) -> bool {
    var parsed = default<T>();
    guard http::parse_query_field_val(parsed, raw_val) else { return false; }
    dst.value = copy(parsed);
    dst.present = true;
    return true;
}

fn wing_core::bind_present_optional_or_req<B>(dst: core::Secret<B>&, raw_val: const u8[:]) -> bool {
    return core::query_parse(dst, raw_val);
}

fn bind_present_field_val<T>(dst: T&, raw_val: const u8[:]) -> bool {
    return dst.bind_present_optional_or_req(raw_val);
}

// Default Pass-1 hook for JSON-body fields (returns `true` immediately; bound in Pass 2).
fn bind_ingest_non_body_field<T>(
    _dst:          T&,
    _name:         const u8[:],
    _req:          const Request&,
    _params:       const ZeroAllocParams&,
    _route_path:   const u8[:],
    _peer_ip:      const u8[:],
    _vp:           ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    return true;
}

fn field_bind_non_body<T>(
    dst:          T&,
    name:         const u8[:],
    req:          const Request&,
    params:       const ZeroAllocParams&,
    route_path:   const u8[:],
    peer_ip:      const u8[:],
    vp:           ValidationProblem&,
    has_auth_err: bool&,
) -> bool {
    return dst.bind_ingest_non_body_field(name, req, params, route_path, peer_ip, vp, has_auth_err);
}

fn wing_dto::bind_ingest_non_body_field<T>(
    dst:           dto::Path<T>&,
    name:          const u8[:],
    _req:          const http::Request&,
    params:        const http::ZeroAllocParams&,
    route_path:    const u8[:],
    _peer_ip:      const u8[:],
    vp:            http::ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    let raw_val, found = http::param_by_name(params, name, route_path);
    let ok_p = found && http::parse_query_field_val(dst.val, raw_val);
    let loc = http::ValidationLocation.PathParam;
    return http::check_field(vp, ok_p, loc, name, "invalid_path_param", "missing or invalid path parameter");
}

fn wing_dto::bind_ingest_non_body_field<T>(
    dst:           dto::Query<T>&,
    name:          const u8[:],
    req:           const http::Request&,
    _params:       const http::ZeroAllocParams&,
    _route_path:   const u8[:],
    _peer_ip:      const u8[:],
    vp:            http::ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    for &item in req.query_params {
        if item.key[..] == name {
            let ok_qp = http::bind_present_field_val(dst.val, item.value[..]);
            let loc = http::ValidationLocation.Query;
            return http::check_field(vp, ok_qp, loc, name, "invalid_query_param", "missing or invalid query parameter");
        }
    }
    let raw_q = http::extract_request_query(req.url[..]);
    let ok_q = dst.val.query_bind_field(raw_q, name);
    let loc = http::ValidationLocation.Query;
    return http::check_field(vp, ok_q, loc, name, "invalid_query_param", "missing or invalid query parameter");
}

fn wing_dto::bind_ingest_non_body_field<T>(
    dst:           dto::Header<T>&,
    name:          const u8[:],
    req:           const http::Request&,
    _params:       const http::ZeroAllocParams&,
    _route_path:   const u8[:],
    _peer_ip:      const u8[:],
    vp:            http::ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    var hdr_name: u8[..64] = [];
    let name_ok = http_internal::normalize_field_to_header_name(name, hdr_name);
    let ok_h = name_ok && http::bind_single_header_field(dst.val, req.headers, hdr_name[..]);
    let prop = if name_ok { hdr_name[..] } else { name };
    let loc = http::ValidationLocation.Header;
    return http::check_field(vp, ok_h, loc, prop, "invalid_header", "missing or invalid request header");
}

fn wing_dto::bind_ingest_non_body_field<T>(
    dst:           dto::Cookie<T>&,
    name:          const u8[:],
    req:           const http::Request&,
    _params:       const http::ZeroAllocParams&,
    _route_path:   const u8[:],
    _peer_ip:      const u8[:],
    vp:            http::ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    // Defense(bind-cookie-fold): Joins multiple Cookie entries with "; " per RFC 9113 Section 8.2.3
    // and rejects overflow.
    var cookie_buf: u8[..8192] = [];
    let has_cookie = http::has_header(req.headers, "Cookie");
    let comb_ok = if has_cookie {
        http::get_combined(req.headers, "Cookie", cookie_buf, 8192)
    } else {
        true
    };
    let ok_c = if !comb_ok {
        false
    } else if !has_cookie {
        http::reset_field_val(dst.val)
    } else {
        let raw_val, found = http_internal::find_raw_cookie_value(cookie_buf[..], name);
        if !found { http::reset_field_val(dst.val) } else { http::bind_present_field_val(dst.val, raw_val) }
    };
    let loc = http::ValidationLocation.Cookie;
    return http::check_field(vp, ok_c, loc, name, "invalid_cookie", "missing or invalid cookie");
}

fn wing_dto::bind_ingest_non_body_field<B>(
    dst:          dto::Bearer<B>&,
    _name:        const u8[:],
    req:          const http::Request&,
    _params:      const http::ZeroAllocParams&,
    _route_path:  const u8[:],
    _peer_ip:     const u8[:],
    vp:           http::ValidationProblem&,
    has_auth_err: bool&,
) -> bool {
    guard http::check_bearer_min_cap(dst.val) else {
        has_auth_err = true;
        let loc = http::ValidationLocation.Header;
        return http::check_field(vp, false, loc, "Authorization", "bearer_cap", "bearer buffer capacity < 4096");
    }
    var auth_idx:   i64 = -1;
    var auth_count: i64 = 0;
    for &e, i in req.headers.entries {
        if http::entry_name(req.headers, e).eq_ascii_fold("authorization") {
            auth_count += 1;
            if auth_count == 1 {
                auth_idx = i;
            }
        }
    }
    var ok_b = false;
    if auth_count == 1 && auth_idx >= 0 && auth_idx < req.headers.entries.len {
        let auth_hdr = http::entry_value(req.headers, req.headers.entries[auth_idx]);
        let tok, ok_tok = http_internal::extract_bearer_token(auth_hdr);
        ok_b = ok_tok && http::parse_query_field_val(dst.val, tok);
    }
    if !ok_b {
        has_auth_err = true;
    }
    let loc = http::ValidationLocation.Header;
    return http::check_field(vp, ok_b, loc, "Authorization", "invalid_bearer", "missing or invalid bearer token");
}

fn wing_dto::bind_ingest_non_body_field(
    dst:           dto::ClientIp&,
    _name:         const u8[:],
    _req:          const http::Request&,
    _params:       const http::ZeroAllocParams&,
    _route_path:   const u8[:],
    peer_ip:       const u8[:],
    vp:            http::ValidationProblem&,
    _has_auth_err: bool&,
) -> bool {
    let ok_ip = peer_ip.len > 0 && dst.val.try_set(peer_ip);
    let loc = http::ValidationLocation.Header;
    return http::check_field(vp, ok_ip, loc, "peer_ip", "missing_client_ip", "missing or invalid client IP");
}

// Computes deterministic HTTP error status for failed `ingest_dto` (`401` -> `400` -> `422`).
fn resolve_ingest_error_status(vp: const ValidationProblem&, has_auth_err: bool) -> i32 {
    if has_auth_err {
        return rfc::STATUS_UNAUTHORIZED;
    }
    for &e in vp.errors {
        if e.code[..] == "invalid_json" {
            return rfc::STATUS_BAD_REQUEST;
        }
    }
    return rfc::STATUS_UNPROCESSABLE_CONTENT;
}

// Binds multi-source DTO fields (`Path`, `Query`, `Header`, `Cookie`, `Bearer`, `ClientIp`, and JSON body)
// from `req`, `params` (against canonicalized `route_path`), and `peer_ip`. Rolls back and wipes secret
// fields on any validation failure, setting `vp.problem.status` to `401`, `400`, or `422`.
//
// Example:
//   route_path = "/users/42", params has id=42, req.body = "{\"name\":\"ann\"}"
//   returns: true, out.id.val = 42, out.name = "ann"
fn ingest_dto<T>(
    req:        const Request&,
    params:     const ZeroAllocParams&,
    route_path: const u8[:],
    peer_ip:    const u8[:],
    out:        T&,
    vp:         ValidationProblem&,
) -> bool {
    let saved = copy(out);
    defer zeroize_struct_secrets(saved);
    var committed = false;
    defer if !committed {
        zeroize_struct_secrets(out);
        out = copy(saved);
    };

    var all_ok = true;
    var has_body_fields = false;
    var has_auth_err = false;
    const for <Name, Acc> in fields<T> {
        let is_body = field_ingest_source_kind(out.Acc) == INGEST_SRC_JSON_BODY;
        has_body_fields = has_body_fields || is_body;
        if !is_body && !(vp.abort_early && !all_ok) {
            let ok_f = field_bind_non_body(out.Acc, Name, req, params, route_path, peer_ip, vp, has_auth_err);
            all_ok = all_ok && ok_f;
        }
    }

    if has_body_fields && !(vp.abort_early && !all_ok) {
        let ok_b = bind_json_impl(req.body[..], out, vp, true);
        all_ok = all_ok && ok_b;
    }

    if all_ok && !check_dto_valid(out) {
        var recorded_field = false;
        const for <Name, Acc> in fields<T> {
            if !check_field_is_valid(out.Acc) {
                let loc = ValidationLocation.Body;
                let _ = check_field(vp, false, loc, Name, "validation_failed", "field validation failed");
                recorded_field = true;
            }
        }
        if !recorded_field {
            let code_s = dto_validation_code(out);
            let err_code = if code_s.len > 0 { code_s } else { "validation_failed" };
            let _ = http_internal::record_field_error(
                vp, ValidationLocation.Body, "$", "DTO validation failed", err_code,
            );
        }
        all_ok = false;
    }

    guard all_ok else {
        vp.problem.status = resolve_ingest_error_status(vp, has_auth_err);
        return false;
    }

    committed = true;
    return true;
}

fn wing_dto::zeroize_if_secret<B>(v: dto::NonEmpty<B>&) { http::zeroize_field_val(v.val); }
fn wing_dto::zeroize_if_secret<T>(_v: dto::Positive<T>&) {}
fn wing_dto::ingest_source_kind<B>(_v: const dto::NonEmpty<B>&) -> u8 { return http::INGEST_SRC_JSON_BODY; }
fn wing_dto::ingest_source_kind<T>(_v: const dto::Positive<T>&) -> u8 { return http::INGEST_SRC_JSON_BODY; }

fn wing_dto::json_encode<B>(v: const dto::NonEmpty<B>&, out: u8[>..]&) {
    http::encode_json_field_val(v.val, out);
}

fn wing_dto::encode_json_field_unredacted<B>(v: const dto::NonEmpty<B>&, out: u8[>..]&) {
    http::encode_field_unredacted_val(v.val, out);
}

fn wing_dto::json_decode<B>(dst: dto::NonEmpty<B>&, r: json::Reader&) {
    http::decode_json_field_val(dst.val, r);
    if r.error.len == 0 && dst.val.len == 0 {
        json::fail(r, "expected non-empty value");
    }
}

fn wing_dto::query_parse<B>(dst: dto::NonEmpty<B>&, raw: const u8[:]) -> bool {
    return raw.len > 0 && http::parse_query_field_val(dst.val, raw) && dst.val.len > 0;
}

fn wing_dto::query_format<B, Out>(v: const dto::NonEmpty<B>&, out: Out&) -> bool {
    return http::format_query_field_val(v.val, out);
}

fn wing_dto::json_encode<T>(v: const dto::Positive<T>&, out: u8[>..]&) {
    http::encode_json_field_val(v.val, out);
}

fn wing_dto::encode_json_field_unredacted<T>(v: const dto::Positive<T>&, out: u8[>..]&) {
    http::encode_field_unredacted_val(v.val, out);
}

fn wing_dto::json_decode<T>(dst: dto::Positive<T>&, r: json::Reader&) {
    var parsed = default<T>();
    http::decode_json_field_val(parsed, r);
    if r.error.len == 0 && parsed <= default<T>() {
        json::fail(r, "expected positive value");
        return;
    }
    if r.error.len == 0 {
        dst.val = parsed;
    }
}

fn wing_dto::query_parse<T>(dst: dto::Positive<T>&, raw: const u8[:]) -> bool {
    var parsed = default<T>();
    guard http::parse_query_field_val(parsed, raw) && parsed > default<T>() else { return false; }
    dst.val = parsed;
    return true;
}

fn wing_dto::query_format<T, Out>(v: const dto::Positive<T>&, out: Out&) -> bool {
    return http::format_query_field_val(v.val, out);
}

fn field_is_valid<T>(_v: const T&) -> bool {
    return true;
}

fn wing_dto::field_is_valid<T>(_v: const dto::Path<T>&) -> bool { return true; }
fn wing_dto::field_is_valid<T>(_v: const dto::Query<T>&) -> bool { return true; }
fn wing_dto::field_is_valid<T>(_v: const dto::Header<T>&) -> bool { return true; }
fn wing_dto::field_is_valid<T>(_v: const dto::Cookie<T>&) -> bool { return true; }
fn wing_dto::field_is_valid<B>(_v: const dto::Bearer<B>&) -> bool { return true; }
fn wing_dto::field_is_valid(_v: const dto::ClientIp&) -> bool { return true; }

fn wing_dto::field_is_valid<B>(v: const dto::NonEmpty<B>&) -> bool {
    return v.val.len > 0;
}

fn wing_dto::field_is_valid<T>(v: const dto::Positive<T>&) -> bool {
    return v.val > default<T>();
}

fn check_field_is_valid<T>(v: const T&) -> bool {
    return v.field_is_valid();
}

// Default semantic validation hook overridden per DTO type via receiver-namespace UFCS `fn validate(dto)`.
fn validate<T>(_dto: const T&) -> bool {
    return true;
}

// Evaluates field-level validator types (`dto::NonEmpty`, `dto::Positive`) and struct-level `validate(dto)`.
fn check_dto_valid<T>(dto: const T&) -> bool {
    var all_ok = true;
    const for <Name, Acc> in fields<T> {
        let _ = Name;
        if !check_field_is_valid(dto.Acc) {
            all_ok = false;
        }
    }
    return all_ok && dto.validate();
}

// Optional machine-readable validation error code hook overridden via receiver-namespace UFCS.
fn validate_code<T>(_dto: const T&) -> const u8[:] {
    return "";
}

fn dto_validation_code<T>(dto: const T&) -> const u8[:] {
    return dto.validate_code();
}

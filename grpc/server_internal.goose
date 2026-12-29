// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === gRPC Server Registration & Response Builder Internal Helpers ===
//
// Module map:
//   ingress  -> is_request / is_valid_path_segment / register_method / extract_server_context_status
//   decode   -> decode_and_validate_single_lpm / calc_grpc_gzip_limit / resolve_lpm_encoding_header
//   response -> append_metadata_headers / build_{trailers_only,wire}_response* / finalize_unary_*
//
// Usage:
//   let ok = grpc_internal::is_request(req);
//   grpc_internal::build_trailers_only_response(grpc::StatusCode.Unimplemented, "missing", ctx, res);

// Internal gRPC server registration, wire response builders, and request ingress helpers.
namespace wing_grpc_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import http.headers;
import http.request;
import http.response;
import .constants;
import .framing;
import .status;
import .connect;
import .health;
import .internal;
import .connect_internal;
import .server;

namespace core = wing_core;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace rfc = wing_rfc;

const GRPC_ACCEPT_ENCODING_ALL: const u8[:] = "identity,gzip,deflate,zstd";

inline fn is_valid_path_segment(seg: const u8[:]) -> bool {
    guard seg.len > 0 && seg.len <= 128 else { return false; }
    for b in seg {
        guard b > 0x20 && b < 0x7F && b != '/' && b != '?' && b != '#' else { return false; }
    }
    return true;
}

inline fn is_connect_unary_post(req: const http::Request&, ct: const u8[:]) -> bool {
    guard ct.len > 0 && is_connect_unary_media_type(ct) else { return false; }
    if ct.trim_lws().starts_with_fold(rfc::CONNECT_MIME_PROTO) {
        return true;
    }
    return req.header("connect-protocol-version").trim_lws() == "1";
}

inline fn is_request(req: const http::Request&) -> bool {
    let ct = req.header("content-type");
    if ct.len > 0 && grpc::is_content_type(ct) {
        return true;
    }
    return is_connect_streaming_media_type(ct) || is_connect_unary_post(req, ct) || is_connect_get_request(req);
}

// Defense(grpc-server-path-cap): Guards service/method <= 128 bytes via try_set before assembling
// full_path in u8[..260], preventing registration aborts.
fn register_method(
    d:           grpc::ServerDispatcher&,
    service:     const u8[:],
    method:      const u8[:],
    method_type: grpc::MethodType,
    handler_id:  u16,
    idempotency: grpc::Idempotency = grpc::Idempotency.Default,
) -> bool {
    var entry = grpc::MethodEntry {
        method_type: method_type,
        idempotency: idempotency,
        handler_id:  handler_id,
        ..
    };
    guard entry.service.try_set(service) && entry.method.try_set(method) else { return false; }

    entry.full_path.push('/');
    entry.full_path.append(service);
    entry.full_path.push('/');
    entry.full_path.append(method);

    return d.methods.try_push(entry);
}

// ---- Wire Response Builders ---------------------------------------------

fn append_metadata_headers(target: http::HeaderMap&, metadata: const grpc::Metadata[:]) {
    for &m in metadata {
        if is_valid_custom_metadata(m.key[..], m.value[..]) {
            let _ = target.append_header(m.key[..], m.value[..]);
        }
    }
}

inline fn append_status_details_header(
    target: http::HeaderMap&,
    st:     const grpc::Status&,
) {
    guard st.details.len > 0 else { return; }
    var b64: u8[..6000] = [];
    if grpc::encode_status_details_bin(st, b64) && b64.len > 0 {
        let _ = target.append_header(rfc::HEADER_GRPC_STATUS_DETAILS_BIN, b64[..]);
    }
}

inline fn append_connect_trailer_headers(
    target:   http::HeaderMap&,
    trailers: const grpc::Metadata[:],
) {
    var key_buf: u8[..80] = [];
    for &m in trailers {
        guard is_valid_custom_metadata(m.key[..], m.value[..]) else { continue; }
        key_buf.clear();
        guard key_buf.try_append("trailer-") && key_buf.try_append(m.key[..]) else { continue; }
        let _ = target.append_header(key_buf[..], m.value[..]);
    }
}

inline fn accept_encoding_includes(acc: const u8[:], token: const u8[:]) -> bool {
    guard acc.len > 0 && token.len > 0 else { return false; }
    var tok = goose_core::make_byte_tokenizer(acc, ',');
    loop {
        let item, more = goose_core::token_next(tok);
        guard more else { break; }
        let coding, _, has_q = item.split_once_byte(';');
        let clean = if has_q { coding.trim_lws() } else { item.trim_lws() };
        if clean.eq_ascii_fold(token) { return true; }
    }
    return false;
}

inline fn resolve_response_encoding(
    d_enc: const u8[:],
    ctx:   const grpc::ServerContext&,
) -> const u8[:] {
    let acc = ctx.accept_encoding[..];
    let ctx_enc = ctx.response_encoding[..].trim_lws();
    if ctx_enc.len > 0 {
        if ctx_enc.eq_ascii_fold("identity") { return ""; }
        if is_compressed_grpc_encoding(ctx_enc) && accept_encoding_includes(acc, ctx_enc) {
            return ctx_enc;
        }
        return "";
    }
    let srv_enc = d_enc.trim_lws();
    guard srv_enc.len > 0 && !srv_enc.eq_ascii_fold("identity") else { return ""; }
    if srv_enc.eq_ascii_fold("auto") {
        if accept_encoding_includes(acc, "zstd") { return "zstd"; }
        if accept_encoding_includes(acc, "gzip") { return "gzip"; }
        if accept_encoding_includes(acc, "deflate") { return "deflate"; }
        return "";
    }
    if is_compressed_grpc_encoding(srv_enc) && accept_encoding_includes(acc, srv_enc) {
        return srv_enc;
    }
    return "";
}

fn build_trailers_only_response_status(
    st:  const grpc::Status&,
    ctx: const grpc::ServerContext&,
    res: http::Response&,
) {
    res.headers.clear();
    res.trailers.clear();
    res.body.clear();
    res.presence_mask = 0;

    if ctx.is_connect_stream {
        res.status_code = rfc::STATUS_OK;
        let ct_cs = if ctx.is_connect_json { "application/connect+json" } else { "application/connect+proto" };
        let _ = res.headers.append_header("content-type", ct_cs);
        append_metadata_headers(res.headers, ctx.response_metadata[..]);
        var tr_map = http::HeaderMap { .. };
        append_metadata_headers(tr_map, ctx.response_trailers[..]);
        let _ = grpc::encode_connect_end_stream_with_status(st, tr_map, res.body);
        return;
    }

    if ctx.is_connect {
        append_metadata_headers(res.headers, ctx.response_metadata[..]);
        append_connect_trailer_headers(res.headers, ctx.response_trailers[..]);
        if st.code == grpc::StatusCode.Ok {
            res.status_code = rfc::STATUS_OK;
            let ct_cu = if ctx.is_connect_json { rfc::CONNECT_MIME_JSON } else { rfc::CONNECT_MIME_PROTO };
            let _ = res.headers.append_header("content-type", ct_cu);
            return;
        }
        res.status_code = connect_error_http_status(st.code);
        let _ = res.headers.append_header("content-type", rfc::CONNECT_MIME_JSON);
        encode_connect_unary_error_json(st, res.body);
        return;
    }

    res.status_code = rfc::STATUS_OK;
    if ctx.is_web {
        let ct_val = if ctx.res_is_web_text {
            rfc::GRPC_WEB_TEXT_CONTENT_TYPE
        } else {
            rfc::GRPC_WEB_CONTENT_TYPE_PROTO
        };
        let _ = res.headers.append_header("content-type", ct_val);
        append_metadata_headers(res.headers, ctx.response_metadata[..]);

        var raw_trailers: u8[>..] = [];
        let _ = grpc::encode_web_trailers_full(
            st.code, st.message[..], st.details[..], ctx.response_trailers[..], raw_trailers,
        );
        if ctx.res_is_web_text {
            grpc::encode_web_text(raw_trailers[..], res.body);
        } else {
            res.body.append(raw_trailers[..]);
        }
        return;
    }

    let _ = res.headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    let _ = res.headers.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, GRPC_ACCEPT_ENCODING_ALL);

    var st_val: u8[..32] = [];
    let code = grpc::status_to_code(st.code);
    code.format_u32_dec(st_val);
    let _ = res.headers.append_header(rfc::HEADER_GRPC_STATUS, st_val[..]);

    if st.message.len > 0 {
        var msg_val: u8[..1024] = [];
        grpc::encode_message(st.message[..], msg_val);
        let _ = res.headers.append_header(rfc::HEADER_GRPC_MESSAGE, msg_val[..]);
    }
    append_status_details_header(res.headers, st);
    append_metadata_headers(res.headers, ctx.response_metadata[..]);
    append_metadata_headers(res.headers, ctx.response_trailers[..]);
}

fn build_trailers_only_response(
    status:  grpc::StatusCode,
    message: const u8[:],
    ctx:     const grpc::ServerContext&,
    res:     http::Response&,
) {
    let st = grpc::error(status, message);
    build_trailers_only_response_status(st, ctx, res);
}

fn build_wire_response_status(
    st:           const grpc::Status&,
    raw_lpm_body: const u8[:],
    ctx:          const grpc::ServerContext&,
    res:          http::Response&,
    enc_name:     const u8[:] = "",
) {
    res.status_code = rfc::STATUS_OK;
    res.headers.clear();
    res.trailers.clear();
    res.body.clear();
    res.presence_mask = 0;

    if ctx.is_connect_stream {
        let ct_cs = if ctx.is_connect_json { "application/connect+json" } else { "application/connect+proto" };
        let _ = res.headers.append_header("content-type", ct_cs);
        if enc_name.len > 0 {
            let _ = res.headers.append_header("connect-content-encoding", enc_name);
        }
        append_metadata_headers(res.headers, ctx.response_metadata[..]);
        res.body.append(raw_lpm_body);
        var tr_map = http::HeaderMap { .. };
        append_metadata_headers(tr_map, ctx.response_trailers[..]);
        let _ = grpc::encode_connect_end_stream_with_status(st, tr_map, res.body);
        return;
    }

    if ctx.is_web {
        let ct_val = if ctx.res_is_web_text {
            rfc::GRPC_WEB_TEXT_CONTENT_TYPE
        } else {
            rfc::GRPC_WEB_CONTENT_TYPE_PROTO
        };
        let _ = res.headers.append_header("content-type", ct_val);
        if enc_name.len > 0 {
            let _ = res.headers.append_header(rfc::HEADER_GRPC_ENCODING, enc_name);
        }
        append_metadata_headers(res.headers, ctx.response_metadata[..]);

        var web_body: u8[>..] = [];
        web_body.append(raw_lpm_body);
        let _ = grpc::encode_web_trailers_full(
            st.code, st.message[..], st.details[..], ctx.response_trailers[..], web_body,
        );
        if ctx.res_is_web_text {
            grpc::encode_web_text(web_body[..], res.body);
        } else {
            res.body.append(web_body[..]);
        }
        return;
    }

    let _ = res.headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    let _ = res.headers.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, GRPC_ACCEPT_ENCODING_ALL);
    if enc_name.len > 0 {
        let _ = res.headers.append_header(rfc::HEADER_GRPC_ENCODING, enc_name);
    }
    append_metadata_headers(res.headers, ctx.response_metadata[..]);

    res.body.append(raw_lpm_body);

    var st_val: u8[..32] = [];
    let code = grpc::status_to_code(st.code);
    code.format_u32_dec(st_val);
    let _ = res.trailers.append_header(rfc::HEADER_GRPC_STATUS, st_val[..]);

    if st.message.len > 0 {
        var msg_val: u8[..1024] = [];
        grpc::encode_message(st.message[..], msg_val);
        let _ = res.trailers.append_header(rfc::HEADER_GRPC_MESSAGE, msg_val[..]);
    }
    append_status_details_header(res.trailers, st);
    append_metadata_headers(res.trailers, ctx.response_trailers[..]);
}

fn finalize_unary_response_status(
    d:           const grpc::ServerDispatcher&,
    st:          const grpc::Status&,
    res_payload: const u8[:],
    ctx:         const grpc::ServerContext&,
    res:         http::Response&,
) {
    if ctx.is_connect && !ctx.is_connect_stream {
        if st.code != grpc::StatusCode.Ok {
            build_trailers_only_response_status(st, ctx, res);
            return;
        }
        res.status_code = rfc::STATUS_OK;
        res.headers.clear();
        res.trailers.clear();
        res.body.clear();
        res.presence_mask = 0;
        let ct_cu = if ctx.is_connect_json { rfc::CONNECT_MIME_JSON } else { rfc::CONNECT_MIME_PROTO };
        let _ = res.headers.append_header("content-type", ct_cu);
        append_metadata_headers(res.headers, ctx.response_metadata[..]);
        append_connect_trailer_headers(res.headers, ctx.response_trailers[..]);
        let enc_name = resolve_response_encoding(d.response_encoding[..], ctx);
        if enc_name.len > 0 && compress_grpc_payload(res_payload, enc_name, res.body) {
            let _ = res.headers.append_header("content-encoding", enc_name);
        } else {
            res.body.clear();
            res.body.append(res_payload);
        }
        return;
    }

    if st.code != grpc::StatusCode.Ok && res_payload.len == 0 {
        build_trailers_only_response_status(st, ctx, res);
        return;
    }
    let enc_name = resolve_response_encoding(d.response_encoding[..], ctx);
    var lpm_response: u8[>..] = [];
    if enc_name.len > 0 && grpc::try_encode_lpm(res_payload, lpm_response, true, enc_name) {
        build_wire_response_status(st, lpm_response[..], ctx, res, enc_name);
    } else {
        lpm_response.clear();
        let _ = grpc::try_encode_lpm(res_payload, lpm_response, false);
        build_wire_response_status(st, lpm_response[..], ctx, res, "");
    }
}

// ---- Request Ingress Context Extraction ----------------------------------

inline fn compute_safe_deadline(base_ns: u64, ms: u64) -> u64 {
    guard base_ns > 0 else { return 0; }
    if ms == 0 {
        return if base_ns > 1 { goose_core::sub_sat_u64(base_ns, 1) } else { 1 };
    }
    let nanos = goose_core::mul_sat_u64(ms, core::NANOS_PER_MILLI as u64);
    return goose_core::add_sat_u64(base_ns, nanos);
}

inline fn is_reserved_header(n: const u8[:]) -> bool {
    if n.starts_with_fold(":") { return true; }
    return n.eq_ascii_fold("te")
        || n.eq_ascii_fold("host")
        || rfc::is_connection_specific_header(n)
        || n.eq_ascii_fold("content-length")
        || n.eq_ascii_fold("user-agent");
}

inline fn is_valid_bin_segment(seg: const u8[:]) -> bool {
    if seg.len == 0 { return true; }
    let rem = seg.len & 3;
    guard rem != 1 else { return false; }
    if rem == 0 {
        return core::is_valid_base64(seg);
    }
    for b in seg {
        guard core::base64_val(b) >= 0 else { return false; }
    }
    let last_idx = seg.len - 1;
    guard last_idx >= 0 && last_idx < seg.len else { return false; }
    let last_val = core::base64_val(seg[last_idx]);
    return if rem == 2 { (last_val & 0x0F) == 0 } else { (last_val & 0x03) == 0 };
}

fn is_valid_bin_header_value(raw: const u8[:]) -> bool {
    var rem = raw;
    while rem.len > 0 {
        let head, tail, has_comma = rem.split_once_byte(',');
        let seg = (if has_comma { head } else { rem }).trim_lws();
        guard is_valid_bin_segment(seg) else { return false; }
        if !has_comma { break; }
        rem = tail;
    }
    return true;
}

inline fn is_valid_request_header_pair(n: const u8[:], v: const u8[:]) -> bool {
    guard n.len > 0 else { return false; }
    for b in n {
        guard goose_core::is_tchar(b) else { return false; }
    }
    for vb in v {
        guard vb == '\t' || (vb >= 0x20 && vb <= 0x7E) || vb >= 0x80 else { return false; }
    }
    if n.ends_with_fold("-bin") {
        return is_valid_bin_header_value(v);
    }
    return true;
}

inline fn apply_timeout_header(
    v:                 const u8[:],
    is_connect_ms:     bool,
    ctx:               grpc::ServerContext&,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
) -> grpc::StatusCode {
    let trimmed = v.trim_lws();
    var ms = 0 as u64;
    var ok_to = false;
    if is_connect_ms {
        guard trimmed.len > 0 && trimmed.len <= 10 else { return grpc::StatusCode.InvalidArgument; }
        ms, ok_to = trimmed.parse_u64_dec();
    } else {
        ms, ok_to = grpc::parse_timeout(trimmed);
    }
    guard ok_to else { return grpc::StatusCode.InvalidArgument; }
    ctx.timeout_ms = ms;
    let base_ns = if req_start_mono_ns > 0 { req_start_mono_ns } else { now_mono_ns };
    ctx.deadline_mono_ns = compute_safe_deadline(base_ns, ms);
    return grpc::StatusCode.Ok;
}

inline fn is_valid_rpc_content_type_header(v: const u8[:]) -> bool {
    let trimmed = v.trim_lws();
    return trimmed.len > 0 && (grpc::is_content_type(trimmed) || grpc::is_connect_content_type(trimmed));
}

inline fn apply_accept_encoding_header(v: const u8[:], ctx: grpc::ServerContext&) {
    let trimmed = v.trim_lws();
    let take = min(trimmed.len, ctx.accept_encoding.cap);
    guard take >= 0 && take <= trimmed.len else { return; }
    let _ = ctx.accept_encoding.try_set(trimmed[..take]);
}

fn apply_special_request_header(
    n:                 const u8[:],
    v:                 const u8[:],
    ctx:               grpc::ServerContext&,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
) -> bool, grpc::StatusCode {
    if n.eq_ascii_fold("content-type") {
        let ok_ct = is_valid_rpc_content_type_header(v);
        return true, if ok_ct { grpc::StatusCode.Ok } else { grpc::StatusCode.InvalidArgument };
    }
    if n.eq_ascii_fold("accept") {
        if is_web_text(v) { ctx.res_is_web_text = true; }
        return true, grpc::StatusCode.Ok;
    }
    if n.eq_ascii_fold(rfc::HEADER_GRPC_TIMEOUT) {
        return true, apply_timeout_header(v, false, ctx, now_mono_ns, req_start_mono_ns);
    }
    if (ctx.is_connect || ctx.is_connect_stream) && n.eq_ascii_fold("connect-timeout-ms") {
        return true, apply_timeout_header(v, true, ctx, now_mono_ns, req_start_mono_ns);
    }
    return false, grpc::StatusCode.Ok;
}

inline fn process_request_header(
    n:                 const u8[:],
    v:                 const u8[:],
    ctx:               grpc::ServerContext&,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
) -> grpc::StatusCode {
    if n.starts_with_fold(":") { return grpc::StatusCode.Ok; }
    guard is_valid_request_header_pair(n, v) else {
        return grpc::StatusCode.InvalidArgument;
    }
    let handled, sp_st = apply_special_request_header(n, v, ctx, now_mono_ns, req_start_mono_ns);
    if handled { return sp_st; }
    let is_acc_hdr = if ctx.is_connect_stream {
        n.eq_ascii_fold("connect-accept-encoding")
    } else if ctx.is_connect {
        n.eq_ascii_fold("accept-encoding")
    } else {
        n.eq_ascii_fold(rfc::HEADER_GRPC_ACCEPT_ENCODING)
    };
    if is_acc_hdr {
        apply_accept_encoding_header(v, ctx);
    }
    if is_reserved_header(n) { return grpc::StatusCode.Ok; }
    var item = grpc::Metadata { .. };
    guard n.len <= item.key.cap && item.value.try_set(v) else {
        return grpc::StatusCode.ResourceExhausted;
    }
    n.to_lower_ascii(item.key);
    guard ctx.metadata.try_push(item) else {
        return grpc::StatusCode.ResourceExhausted;
    }
    return grpc::StatusCode.Ok;
}

inline fn init_connect_context_flags(req: const http::Request&, ct: const u8[:], ctx: grpc::ServerContext&) {
    ctx.is_connect_stream = is_connect_streaming_media_type(ct);
    ctx.is_connect = ctx.is_connect_stream || is_connect_unary_media_type(ct) || is_connect_get_request(req);
    ctx.is_connect_json = ctx.is_connect && connect_encoding_from_ct(ct) == "json";
}

inline fn init_context_transport(req: const http::Request&, ctx: grpc::ServerContext&) {
    let ct = req.header("content-type");
    ctx.is_web = is_web(ct);
    ctx.is_web_text = is_web_text(ct);
    let accept_hdr = req.header("accept");
    ctx.res_is_web_text = ctx.is_web_text || is_web_text(accept_hdr);
    init_connect_context_flags(req, ct, ctx);
}

inline fn reset_server_context(ctx: grpc::ServerContext&) {
    ctx.service.clear();
    ctx.method.clear();
    ctx.accept_encoding.clear();
    ctx.response_encoding.clear();
    ctx.metadata.clear();
    ctx.response_metadata.clear();
    ctx.response_trailers.clear();
    ctx.timeout_ms = 0;
    ctx.deadline_mono_ns = 0;
}

// Extracts service, method, timeout, and metadata from an incoming gRPC/Connect HTTP request,
// returning `Ok` or the canonical `grpc::StatusCode` failure reason.
//
// Example:
//   req.url = "/echo.Echo/Ping", req.headers = [content-type: application/grpc]
//   returns: grpc::StatusCode.Ok, ctx.service = "echo.Echo", ctx.method = "Ping"
fn extract_server_context_status(
    req:               const http::Request&,
    ctx:               grpc::ServerContext&,
    now_mono_ns:       u64 = 0,
    req_start_mono_ns: u64 = 0,
) -> grpc::StatusCode {
    reset_server_context(ctx);
    init_context_transport(req, ctx);
    var committed = false;
    defer if !committed {
        reset_server_context(ctx);
        init_context_transport(req, ctx);
    };

    let raw_url = req.url[..];
    let q_idx = raw_url.index_of_byte('?');
    var path_only = raw_url;
    if q_idx >= 0 && q_idx <= raw_url.len {
        if is_connect_get_request(req) {
            path_only = raw_url[..q_idx];
        }
    }
    guard grpc::parse_path(path_only, ctx.service, ctx.method) else {
        return grpc::StatusCode.Unimplemented;
    }

    var seen_ct = false;
    for &e in req.headers.entries {
        let h_name = http::entry_name(req.headers, e);
        if h_name.eq_ascii_fold("content-type") {
            guard !seen_ct else { return grpc::StatusCode.InvalidArgument; }
            seen_ct = true;
        }
        let hdr_st = process_request_header(
            h_name,
            http::entry_value(req.headers, e),
            ctx,
            now_mono_ns,
            req_start_mono_ns,
        );
        guard hdr_st == grpc::StatusCode.Ok else { return hdr_st; }
    }

    committed = true;
    return grpc::StatusCode.Ok;
}

inline fn is_supported_encoding(enc: const u8[:]) -> bool {
    let trimmed = enc.trim_lws();
    if trimmed.len == 0 || trimmed.eq_ascii_fold("identity") { return true; }
    return is_compressed_grpc_encoding(trimmed);
}

inline fn calc_grpc_gzip_limit(comp_len: i64, max_msg: u32) -> i64 {
    let ratio_limit = max(65536, goose_core::mul_sat_i64(comp_len, 100));
    let msg_cap = max_msg as i64;
    return if msg_cap > 0 { min(msg_cap, ratio_limit) } else { ratio_limit };
}

inline fn resolve_lpm_encoding_header(ctx: const grpc::ServerContext&) -> const u8[:] {
    if ctx.is_connect_stream { return grpc::get_metadata(ctx, "connect-content-encoding").trim_lws(); }
    if ctx.is_connect { return grpc::get_metadata(ctx, "content-encoding").trim_lws(); }
    return grpc::get_metadata(ctx, rfc::HEADER_GRPC_ENCODING).trim_lws();
}

inline fn decompress_single_lpm_payload(
    tmp_payload: u8[>..]&,
    enc:         const u8[:],
    max_msg:     u32,
    ctx:         const grpc::ServerContext&,
    res:         http::Response&,
) -> bool {
    var decomp_buf: u8[>..] = [];
    let eff_limit = calc_grpc_gzip_limit(tmp_payload.len, max_msg);
    let ok_dec, dec_st = decompress_grpc_payload(tmp_payload[..], enc, eff_limit, decomp_buf);
    guard ok_dec else {
        let msg = if dec_st == grpc::StatusCode.ResourceExhausted {
            "Decompressed message exceeds max configured message size"
        } else {
            "Failed to decompress gRPC payload"
        };
        build_trailers_only_response(dec_st, msg, ctx, res);
        return false;
    }
    tmp_payload.clear();
    tmp_payload.append(decomp_buf[..]);
    return true;
}

// Validates single-message LPM request body for Unary and ServerStreaming RPCs (gRPC, gRPC-Web, Connect).
//
// Example:
//   req.body = [0x00, 0x00, 0x00, 0x00, 0x04, "ping"], ctx.is_web_text = false
//   returns: true, req_payload = "ping"
// Defense(grpc-lpm-min-len): Rejects request bodies shorter than the 5-byte LPM header with
// InvalidArgument so empty RPC bodies are not accepted as valid frames.
fn decode_and_validate_single_lpm(
    d:           const grpc::ServerDispatcher&,
    req:         const http::Request&,
    ctx:         const grpc::ServerContext&,
    res:         http::Response&,
    req_payload: u8[>..]&,
) -> bool {
    let enc = resolve_lpm_encoding_header(ctx);
    guard is_supported_encoding(enc) else {
        build_trailers_only_response(grpc::StatusCode.Unimplemented, "Unsupported grpc-encoding", ctx, res);
        return false;
    }

    let max_msg = if d.max_message_size > 0 { d.max_message_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    if ctx.is_connect && !ctx.is_connect_stream {
        return decode_connect_unary_post_body(req.body[..], enc, max_msg, ctx, res, req_payload);
    }

    var wire_bytes: u8[>..] = [];
    if ctx.is_web_text {
        guard grpc::decode_web_text(req.body[..], wire_bytes) else {
            build_trailers_only_response(
                grpc::StatusCode.InvalidArgument, "Invalid Base64 gRPC-Web-Text payload", ctx, res,
            );
            return false;
        }
    }
    let wire_slice = if ctx.is_web_text { wire_bytes[..] } else { req.body[..] };

    guard wire_slice.len >= rfc::GRPC_LPM_HEADER_LEN else {
        build_trailers_only_response(grpc::StatusCode.InvalidArgument, "Incomplete 5-byte LPM header", ctx, res);
        return false;
    }

    var is_compressed = false;
    var tmp_payload: u8[>..] = [];
    let consumed, ok_lpm = grpc::decode_lpm(wire_slice, 0, tmp_payload, is_compressed);
    if !ok_lpm || consumed != wire_slice.len {
        build_trailers_only_response(grpc::StatusCode.InvalidArgument, "Malformed LPM framing", ctx, res);
        return false;
    }

    let comp_st = grpc::validate_recv_compression(is_compressed, enc, true);
    guard comp_st == grpc::StatusCode.Ok else {
        build_trailers_only_response(comp_st, "Compressed frame without compression encoding", ctx, res);
        return false;
    }

    if is_compressed {
        guard decompress_single_lpm_payload(tmp_payload, enc, max_msg, ctx, res) else { return false; }
    }
    let msg_cap = max_msg as i64;
    if tmp_payload.len > msg_cap {
        build_trailers_only_response(
            grpc::StatusCode.ResourceExhausted, "Received message exceeds max configured message size", ctx, res,
        );
        return false;
    }
    if ctx.is_connect_json && !tmp_payload[..].validate_utf8() {
        build_trailers_only_response(grpc::StatusCode.InvalidArgument, "Invalid UTF-8 Connect JSON payload", ctx, res);
        return false;
    }

    req_payload.clear();
    req_payload.append(tmp_payload[..]);
    return true;
}

// Validates and decompresses a Connect Unary POST body into `req_payload`.
//
// Example:
//   raw_body = "hello", enc = "", max_msg = 4194304
//   returns: true, req_payload = "hello"
fn decode_connect_unary_post_body(
    raw_body:    const u8[:],
    enc:         const u8[:],
    max_msg:     u32,
    ctx:         const grpc::ServerContext&,
    res:         http::Response&,
    req_payload: u8[>..]&,
) -> bool {
    let msg_cap = max_msg as i64;
    var tmp: u8[>..] = [];
    if is_compressed_grpc_encoding(enc) {
        let eff_limit = calc_grpc_gzip_limit(raw_body.len, max_msg);
        let ok_dec, dec_st = decompress_grpc_payload(raw_body, enc, eff_limit, tmp);
        guard ok_dec else {
            let msg = if dec_st == grpc::StatusCode.ResourceExhausted {
                "Decompressed message exceeds max configured message size"
            } else {
                "Failed to decompress Connect payload"
            };
            build_trailers_only_response(dec_st, msg, ctx, res);
            return false;
        }
    } else {
        guard raw_body.len <= msg_cap else {
            build_trailers_only_response(
                grpc::StatusCode.ResourceExhausted, "Received message exceeds max configured message size", ctx, res,
            );
            return false;
        }
        tmp.append(raw_body);
    }
    if tmp.len > msg_cap {
        build_trailers_only_response(
            grpc::StatusCode.ResourceExhausted, "Received message exceeds max configured message size", ctx, res,
        );
        return false;
    }
    if ctx.is_connect_json {
        guard tmp[..].validate_utf8() else {
            build_trailers_only_response(
                grpc::StatusCode.InvalidArgument, "Invalid UTF-8 Connect JSON payload", ctx, res,
            );
            return false;
        }
    }
    req_payload.clear();
    req_payload.append(tmp[..]);
    return true;
}

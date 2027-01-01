// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/1.1 response status, header, date-cache, and chunked serializers.
// ============================================================================
// Internal HTTP/1.1 Response & Date Serializers (server/h1_serialize_internal.goose)
// ----------------------------------------------------------------------------
//   wire_buf_* traits + ResponseHeaderFilter + ServerHeaderPolicy
//     -> update_server_cached_date -> try_serialize_http1_{headers,response,chunked}
//
// Usage:
//   let ok = server_internal::try_serialize_http1_headers(res, "srv", out);
//   let mask = server_internal::detect_response_presence_mask(res.headers);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import http.headers;
import http.request;
import http.response;
import .prof_hooks;
import .h1_codec;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_prof = wing_server_prof;

// Returns available byte capacity for fixed buffers, or unbounded headroom for `u8[>..]`.
inline fn wire_buf_avail(_out: const u8[>..]&) -> i64 {
    return 0x7FFFFFFF;
}

inline fn wire_buf_avail(out: const core::CorkBuffer&) -> i64 {
    return core::cork_available(out);
}

inline fn wire_buf_avail<B>(out: const B&) -> i64 {
    return goose_core::sub_sat_i64(out.cap, out.len);
}

inline fn wire_buf_try_append(out: u8[>..]&, data: const u8[:]) -> bool {
    out.append(data);
    return true;
}

inline fn wire_buf_try_append(out: core::CorkBuffer&, data: const u8[:]) -> bool {
    guard core::cork_available(out) >= data.len else { return false; }
    out.append(data);
    return true;
}

inline fn wire_buf_try_append<B>(out: B&, data: const u8[:]) -> bool {
    return out.try_append(data);
}

// Soft per-turn response flush ceiling for HTTP/1.1 pipelined batches on grow-only `u8[>..]` buffers.
// A single large response (`total_handled == 0`) still bypasses this cap without truncation.
const PIPELINE_WIRE_SOFT_FLUSH_LIMIT: i64 = 65536;

inline fn wire_buf_pipeline_can_continue<B>(out: const B&, total_handled: i64) -> bool {
    guard total_handled > 0 else { return true; }
    return out.len < PIPELINE_WIRE_SOFT_FLUSH_LIMIT;
}

// Grow-only `u8[>..]` never fails `wire_buf_try_append`; omitting `.resize` preserves Goose §5.1 slice aliasing.
inline fn wire_buf_rollback(_out: u8[>..]&, _saved_len: i64) {
}

inline fn wire_buf_rollback<B>(out: B&, saved_len: i64) {
    out.resize(saved_len);
}

// Serializes an HTTP/1.1 response status line into `out`, returning false without mutation on overflow.
fn try_serialize_status_line<B>(status_code: i32, out: B&) -> bool {
    let saved_len = out.len;
    let pre = rfc::status_line_h1(status_code);
    if pre.len > 0 {
        return wire_buf_try_append(out, pre);
    }
    var code_buf: u8[16] = [0; 16];
    let n = goose_core::fast_u64toa(status_code as u64, code_buf[..]);
    var num_str: u8[..24] = [];
    if n > 0 && n <= code_buf.len {
        let _ = num_str.try_set(code_buf[..n]);
    } else {
        status_code.format_i64_dec(num_str);
    }
    if wire_buf_try_append(out, "HTTP/1.1 ")
        && wire_buf_try_append(out, num_str[..])
        && wire_buf_try_append(out, " ")
        && wire_buf_try_append(out, rfc::status_phrase(status_code))
        && wire_buf_try_append(out, "\r\n") {
        return true;
    }
    wire_buf_rollback(out, saved_len);
    return false;
}

fn try_serialize_server_header<B>(server_name: const u8[:], out: B&) -> bool {
    guard server_name.len > 0 else { return true; }
    if server_name == "goose-wing" {
        return wire_buf_try_append(out, server::DEFAULT_SERVER_HEADER);
    }
    let saved_len = out.len;
    if wire_buf_try_append(out, "Server: ")
        && wire_buf_try_append(out, server_name)
        && wire_buf_try_append(out, "\r\n") {
        return true;
    }
    wire_buf_rollback(out, saved_len);
    return false;
}

inline fn try_serialize_trailer_names_header<B>(trailers: const http::HeaderMap&, out_wire: B&) -> bool {
    guard trailers.entries.len > 0 else { return true; }
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    guard wire_buf_try_append(out_wire, "Trailer: ") else { return false; }
    for i in trailers.entries.len {
        if i > 0 {
            guard wire_buf_try_append(out_wire, ", ") else { return false; }
        }
        guard wire_buf_try_append(out_wire, http::entry_name(trailers, trailers.entries[i])) else { return false; }
    }
    guard wire_buf_try_append(out_wire, "\r\n") else { return false; }
    committed = true;
    return true;
}

fn try_encode_chunked_payload_wire<B>(
    body:       const u8[:],
    trailers:   const http::HeaderMap&,
    chunk_size: i64,
    out_wire:   B&,
) -> bool {
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    let step = if chunk_size > 0 { chunk_size } else { 4096 };
    var rem = body;
    for _ in body.len {
        guard rem.len > 0 else { break; }
        let take = min(step, rem.len);
        let piece = rem[..take];
        var chdr: u8[..24] = [];
        (piece.len as u64).format_u64_hex(chdr, false);
        guard chdr.try_append("\r\n")
            && wire_buf_try_append(out_wire, chdr[..])
            && wire_buf_try_append(out_wire, piece)
            && wire_buf_try_append(out_wire, "\r\n") else { return false; }
        rem = rem[take..];
    }
    guard wire_buf_try_append(out_wire, "0\r\n") else { return false; }
    for &e in trailers.entries {
        let tname = http::entry_name(trailers, e);
        let tval = http::entry_value(trailers, e);
        if http::is_valid_header_name(tname) && http::is_valid_header_value(tval) &&
            !rfc::is_disallowed_trailer_field(tname) {
            guard wire_buf_try_append(out_wire, tname)
                && wire_buf_try_append(out_wire, ": ")
                && wire_buf_try_append(out_wire, tval)
                && wire_buf_try_append(out_wire, "\r\n") else { return false; }
        }
    }
    guard wire_buf_try_append(out_wire, "\r\n") else { return false; }
    committed = true;
    return true;
}

inline fn try_serialize_te_headers<B>(headers: const http::HeaderMap&, out: B&) -> bool {
    let saved_len = out.len;
    for &e in headers.entries {
        let hname = http::entry_name(headers, e);
        guard hname.eq_ascii_fold(rfc::HEADER_TRANSFER_ENCODING) else { continue; }
        guard wire_buf_try_append(out, hname)
            && wire_buf_try_append(out, ": ")
            && wire_buf_try_append(out, http::entry_value(headers, e))
            && wire_buf_try_append(out, "\r\n") else {
            wire_buf_rollback(out, saved_len);
            return false;
        }
    }
    return true;
}

fn try_serialize_http1_chunked_response<Res, B>(
    res:           const Res&,
    server_name:   const u8[:],
    chunk_size:    i64,
    out_wire:      B&,
    header_policy: server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    update_server_cached_date(g_compat_date, 0);
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    guard try_serialize_status_line(res.status_code, out_wire) else { return false; }
    if !policy_omits_server_header(header_policy) {
        guard try_serialize_server_header(server_name, out_wire) else { return false; }
    }
    if !policy_omits_date_header(header_policy) && !res.has_header("date") {
        guard wire_buf_try_append(out_wire, g_compat_date.header_str[..]) else { return false; }
    }
    let ok_te = if response_has_chunked_te(res) {
        try_serialize_te_headers(res.headers, out_wire)
    } else {
        wire_buf_try_append(out_wire, "Transfer-Encoding: chunked\r\n")
    };
    guard ok_te
        && try_serialize_trailer_names_header(res.trailers, out_wire)
        && try_serialize_chunked_header_fields(res.headers, res.trailers.entries.len > 0, out_wire) else {
        return false;
    }
    if !res.has_header("connection") {
        guard wire_buf_try_append(out_wire, "Connection: keep-alive\r\n") else { return false; }
    }
    guard wire_buf_try_append(out_wire, "\r\n")
        && try_encode_chunked_payload_wire(res.body[..], res.trailers, chunk_size, out_wire) else {
        return false;
    }
    committed = true;
    return true;
}

const HTTP1_200_SERVER_GOOSE: const u8[:] = "HTTP/1.1 200 OK\r\nServer: goose-wing\r\n";

const HTTP1_200_SERVER_GOOSE_V1: const u8[:] = "HTTP/1.1 200 OK\r\nServer: goose-wing/1.0\r\n";

inline fn update_server_cached_date(
    date:         server::CachedHttpDate&,
    now_sec:      i64,
    _server_name: const u8[:] = "goose-wing",
) {
    if now_sec > 0 && now_sec == date.last_sec && date.header_str.len > 0 {
        return;
    }
    let tick_sec = if now_sec > 0 { now_sec } else { core::now().wall_sec };
    if date.header_str.len == 0 || date.last_sec != tick_sec {
        date.last_sec = tick_sec;
        date.last_tsc = server_prof::lit_rdtsc();
        let wall_sec = if now_sec >= 1577836800 { now_sec } else { core::now().wall_sec };
        date.header_str.clear();
        date.header_str.append("Date: ");
        core::format_http(date.header_str, core::unix(wall_sec, 0));
        date.header_str.append("\r\n");

        date.fast_prefix.clear();
        date.fast_prefix.append(HTTP1_200_SERVER_GOOSE);
        date.fast_prefix.append(date.header_str[..]);

        date.fast_prefix_v1.clear();
        date.fast_prefix_v1.append(HTTP1_200_SERVER_GOOSE_V1);
        date.fast_prefix_v1.append(date.header_str[..]);
    }
}

var g_compat_date: server::CachedHttpDate = server::CachedHttpDate { .. };

// Formats Content-Length decimal header fast without divisions for common lengths.
const CL_HEADER_PREFIX: const u8[:] = "Content-Length: ";

fn try_serialize_content_length_header<B>(body_len: i64, out: B&) -> bool {
    if body_len <= 0 {
        return wire_buf_try_append(out, "Content-Length: 0\r\n");
    }
    var buf: u8[48] = [0; 48];
    buf[..16].copy_from(CL_HEADER_PREFIX);
    let n = goose_core::fast_u64toa(body_len as u64, buf[16..]);
    guard n >= 0 && n <= 30 else { return false; }
    let pos = 16 + n;
    buf[pos] = '\r';
    buf[pos + 1] = '\n';
    return wire_buf_try_append(out, buf[..pos + 2]);
}

inline fn response_header_presence_bit(hname: const u8[:]) -> u16 {
    if hname.eq_ascii_fold("date") { return http::RES_PRESENCE_DATE; }
    if hname.eq_ascii_fold("server") { return http::RES_PRESENCE_SERVER; }
    if hname.eq_ascii_fold("connection") { return http::RES_PRESENCE_CONNECTION; }
    if hname.eq_ascii_fold("content-type") { return http::RES_PRESENCE_CONTENT_TYPE; }
    if hname.eq_ascii_fold("content-length") { return http::RES_PRESENCE_CONTENT_LENGTH; }
    if hname.eq_ascii_fold("transfer-encoding") { return http::RES_PRESENCE_TRANSFER_ENCODING; }
    return 0;
}

fn detect_response_presence_mask(headers: const http::HeaderMap&) -> u16 {
    var mask: u16 = 0;
    for &e in headers.entries {
        mask = mask | response_header_presence_bit(http::entry_name(headers, e));
    }
    return mask;
}

struct ResponseHeaderFilter {
    skip_cl:         bool = false,
    is_no_te_status: bool = false,
}

inline fn try_emit_response_header_entry<B>(
    hname:  const u8[:],
    hval:   const u8[:],
    filter: ResponseHeaderFilter,
    out:    B&,
) -> bool {
    let nlen = hname.len;
    if filter.skip_cl && nlen == 14 && hname.eq_ascii_fold("content-length") { return true; }
    if filter.is_no_te_status && nlen == 17 && hname.eq_ascii_fold("transfer-encoding") { return true; }
    if nlen == 12 && hname.eq_ascii_fold(rfc::HEADER_CONTENT_TYPE) {
        if hval == rfc::MIME_TEXT_PLAIN {
            return wire_buf_try_append(out, rfc::HTTP1_CT_TEXT_PLAIN);
        }
        if hval == rfc::MIME_APPLICATION_JSON {
            return wire_buf_try_append(out, rfc::HTTP1_CT_APP_JSON);
        }
    }
    return wire_buf_try_append(out, hname)
        && wire_buf_try_append(out, ": ")
        && wire_buf_try_append(out, hval)
        && wire_buf_try_append(out, "\r\n");
}

fn try_serialize_response_headers_list<B>(
    headers:     const http::HeaderMap&,
    status_code: i32,
    has_te:      bool,
    out:         B&,
) -> bool {
    // RFC 9110 Section 8.6: Content-Length - Forbid on 1xx and 204 responses; allow on 304 Not Modified.
    let saved_len = out.len;
    let forbid_wire_cl = (status_code >= 100 && status_code < 200) || status_code == 204;
    let filter = ResponseHeaderFilter {
        skip_cl:         forbid_wire_cl || has_te,
        is_no_te_status: forbid_wire_cl || status_code == 304,
    };
    for &e in headers.entries {
        guard try_emit_response_header_entry(
            http::entry_name(headers, e),
            http::entry_value(headers, e),
            filter,
            out,
        ) else {
            wire_buf_rollback(out, saved_len);
            return false;
        }
    }
    return true;
}

// FastCtSerializeResult reports whether `try_serialize_http1_fast_single_ct` handled
// a 200 OK single-`Content-Type` HTTP/1.1 header block using pre-baked prefix buffers.
enum FastCtSerializeResult {
    // Request did not match fast-path preconditions; fall back to full serializer.
    NotHandled,
    // Pre-baked status line and headers were written completely into `out_wire`.
    Ok,
    // Output buffer lacked space; `out_wire` was rolled back to `saved_len`.
    Overflow,
}

// Emits a pre-baked 200 OK prefix directly, then packs Content-Length + Content-Type + Connection into one tail append.
inline fn try_serialize_fast_200_hdr_block<B>(
    pref:      const u8[:],
    body_len:  i64,
    ct_line:   const u8[:],
    conn_line: const u8[:],
    out_wire:  B&,
) -> bool {
    guard ct_line.len <= 40 && conn_line.len <= 32 else { return false; }
    var tail: u8[112] = [0; 112];
    var pos:  i64     = 0;
    if body_len <= 0 {
        tail[..19].copy_from("Content-Length: 0\r\n");
        pos = 19;
    } else {
        tail[..16].copy_from(CL_HEADER_PREFIX);
        pos = 16;
        let n = goose_core::fast_u64toa(body_len as u64, tail[pos..]);
        guard n > 0 && n <= 20 else { return false; }
        let cr = pos + n;
        let cr_end = cr + 2;
        guard cr >= 0 && cr <= cr_end && cr_end <= 112 else { return false; }
        tail[cr..cr_end].copy_from("\r\n");
        pos = cr_end;
    }
    if ct_line.len > 0 {
        let next = pos + ct_line.len;
        guard pos >= 0 && pos <= next && next <= 112 else { return false; }
        tail[pos..next].copy_from(ct_line);
        pos = next;
    }
    let end_pos = pos + conn_line.len;
    guard pos >= 0 && pos <= end_pos && end_pos <= 112 else { return false; }
    tail[pos..end_pos].copy_from(conn_line);
    pos = end_pos;
    let saved_len = out_wire.len;
    guard pos >= 0 && pos <= 112 else { return false; }
    if wire_buf_try_append(out_wire, pref) && wire_buf_try_append(out_wire, tail[..pos]) {
        return true;
    }
    wire_buf_rollback(out_wire, saved_len);
    return false;
}

// Defense(h1-fast-ct-and-bounds): Verifies entry 0 is Content-Type before fast-path emission;
// removing emits wrong header names when another header occupies slot 0.
inline fn try_serialize_http1_fast_single_ct<Res, B>(
    res:          const Res&,
    server_name:  const u8[:],
    eff_body_len: i64,
    mask:         u16,
    date_cache:   const server::CachedHttpDate&,
    out_wire:     B&,
) -> FastCtSerializeResult {
    guard res.status_code == 200 && (server_name == "goose-wing" || server_name == "goose-wing/1.0") else {
        return FastCtSerializeResult.NotHandled;
    }
    guard mask == http::RES_PRESENCE_CONTENT_TYPE
        && res.headers.entries.len == 1
        && res.trailers.entries.len == 0 else {
        return FastCtSerializeResult.NotHandled;
    }
    let h0 = res.headers.entries[0];
    let h0_name = http::entry_name(res.headers, h0);
    guard h0_name.eq_ascii_fold("content-type") else { return FastCtSerializeResult.NotHandled; }
    let pref = if server_name == "goose-wing" {
        date_cache.fast_prefix[..]
    } else {
        date_cache.fast_prefix_v1[..]
    };
    let h0_val = http::entry_value(res.headers, h0);
    let ct_line = if h0_val == rfc::MIME_TEXT_PLAIN {
        rfc::HTTP1_CT_TEXT_PLAIN
    } else if h0_val == rfc::MIME_APPLICATION_JSON {
        rfc::HTTP1_CT_APP_JSON
    } else {
        ""
    };
    if ct_line.len > 0 {
        return if try_serialize_fast_200_hdr_block(
            pref, eff_body_len, ct_line, rfc::HTTP1_CONN_KEEP_ALIVE, out_wire,
        ) {
            FastCtSerializeResult.Ok
        } else {
            FastCtSerializeResult.Overflow
        };
    }
    let saved_len = out_wire.len;
    guard wire_buf_try_append(out_wire, pref)
        && try_serialize_content_length_header(eff_body_len, out_wire)
        && wire_buf_try_append(out_wire, h0_name)
        && wire_buf_try_append(out_wire, ": ")
        && wire_buf_try_append(out_wire, h0_val)
        && wire_buf_try_append(out_wire, "\r\n")
        && wire_buf_try_append(out_wire, rfc::HTTP1_CONN_KEEP_ALIVE) else {
        wire_buf_rollback(out_wire, saved_len);
        return FastCtSerializeResult.Overflow;
    }
    return FastCtSerializeResult.Ok;
}

inline fn policy_omits_server_header(policy: server::ServerHeaderPolicy) -> bool {
    return policy == server::ServerHeaderPolicy.OmitServer || policy == server::ServerHeaderPolicy.OmitBoth;
}

inline fn policy_omits_date_header(policy: server::ServerHeaderPolicy) -> bool {
    return policy == server::ServerHeaderPolicy.OmitDate || policy == server::ServerHeaderPolicy.OmitBoth;
}

inline fn try_serialize_http1_status_and_meta<B>(
    status_code:   i32,
    server_name:   const u8[:],
    date_cache:    const server::CachedHttpDate&,
    mask:          u16,
    header_policy: server::ServerHeaderPolicy,
    out_wire:      B&,
) -> bool {
    let saved_len = out_wire.len;
    let omit_server = policy_omits_server_header(header_policy);
    let omit_date = policy_omits_date_header(header_policy);
    if header_policy == server::ServerHeaderPolicy.Standard && status_code == 200
        && (mask & (http::RES_PRESENCE_SERVER | http::RES_PRESENCE_DATE)) == 0 {
        if server_name == "goose-wing" {
            return wire_buf_try_append(out_wire, date_cache.fast_prefix[..]);
        }
        if server_name == "goose-wing/1.0" {
            return wire_buf_try_append(out_wire, date_cache.fast_prefix_v1[..]);
        }
    }
    guard try_serialize_status_line(status_code, out_wire) else { return false; }
    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    if !omit_server && (mask & http::RES_PRESENCE_SERVER) == 0 {
        guard try_serialize_server_header(server_name, out_wire) else { return false; }
    }
    if !omit_date && (mask & http::RES_PRESENCE_DATE) == 0 {
        guard wire_buf_try_append(out_wire, date_cache.header_str[..]) else { return false; }
    }
    committed = true;
    return true;
}

inline fn try_serialize_chunked_header_fields<B>(
    headers:      const http::HeaderMap&,
    has_trailers: bool,
    out_wire:     B&,
) -> bool {
    let saved_len = out_wire.len;
    for &e in headers.entries {
        let hname = http::entry_name(headers, e);
        let skip = hname.eq_ascii_fold("content-length")
            || hname.eq_ascii_fold("transfer-encoding")
            || (has_trailers && hname.eq_ascii_fold("trailer"));
        guard !skip else { continue; }
        guard wire_buf_try_append(out_wire, hname)
            && wire_buf_try_append(out_wire, ": ")
            && wire_buf_try_append(out_wire, http::entry_value(headers, e))
            && wire_buf_try_append(out_wire, "\r\n") else {
            wire_buf_rollback(out_wire, saved_len);
            return false;
        }
    }
    return true;
}

fn format_local_http_date(out: u8[..64]&, now_sec: i64) {
    update_server_cached_date(g_compat_date, now_sec);
    let _ = out.try_set(g_compat_date.header_str[..]);
}

inline fn response_has_te_header<Res>(res: const Res&) -> bool {
    if res.presence_mask != 0 {
        return (res.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0;
    }
    return res.headers.entries.len > 0 &&
        (detect_response_presence_mask(res.headers) & http::RES_PRESENCE_TRANSFER_ENCODING) != 0;
}

// RFC 9112 Section 6.3: Message Body Length - Inspects every `Transfer-Encoding` header field
// (including compound comma-separated values such as `gzip, chunked`) to determine whether
// chunked transfer coding is specified on `res`.
fn response_has_chunked_te<Res>(res: const Res&) -> bool {
    guard response_has_te_header(res) else { return false; }
    var has_chunked = false;
    for &e in res.headers.entries {
        guard http::entry_name(res.headers, e).eq_ascii_fold(rfc::HEADER_TRANSFER_ENCODING) else {
            continue;
        }
        var tok = goose_core::make_byte_tokenizer(http::entry_value(res.headers, e), ',');
        loop {
            let item, ok = goose_core::token_next(tok);
            guard ok else { break; }
            let trimmed = item.trim_lws();
            if trimmed.len > 0 {
                has_chunked = trimmed.eq_ascii_fold("chunked");
            }
        }
    }
    return has_chunked;
}

fn try_serialize_http1_headers_with_date<Res, B>(
    res:               const Res&,
    server_name:       const u8[:],
    cached_date:       server::CachedHttpDate&,
    out_wire:          B&,
    now_sec:           i64                        = 0,
    override_body_len: i64                        = -1,
    header_policy:     server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    let saved_len = out_wire.len;
    update_server_cached_date(cached_date, now_sec);
    let eff_body_len = if override_body_len >= 0 { override_body_len } else { res.body.len };

    var mask = res.presence_mask;
    if mask == 0 && res.headers.entries.len > 0 {
        mask = detect_response_presence_mask(res.headers);
    }
    if header_policy == server::ServerHeaderPolicy.Standard {
        let fast_res = try_serialize_http1_fast_single_ct(
            res, server_name, eff_body_len, mask, cached_date, out_wire,
        );
        if fast_res != FastCtSerializeResult.NotHandled {
            return fast_res == FastCtSerializeResult.Ok;
        }
    }

    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    guard try_serialize_http1_status_and_meta(
        res.status_code, server_name, cached_date, mask, header_policy, out_wire,
    ) else { return false; }

    let is_empty_status = rfc::is_empty_body_status(res.status_code);
    let has_te = (mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0;
    if !is_empty_status && (mask & http::RES_PRESENCE_CONTENT_LENGTH) == 0 && !has_te {
        guard try_serialize_content_length_header(eff_body_len, out_wire) else { return false; }
    }

    guard try_serialize_response_headers_list(res.headers, res.status_code, has_te, out_wire) else { return false; }

    let has_conn = (mask & http::RES_PRESENCE_CONNECTION) != 0;
    let ok_end = if !has_conn {
        // RFC 9112 Section 6.3: A response with Transfer-Encoding whose final coding is not chunked
        // is terminated by closing the connection rather than keep-alive.
        let conn_line = if !is_empty_status && has_te {
            "Connection: close\r\n\r\n"
        } else {
            rfc::HTTP1_CONN_KEEP_ALIVE
        };
        wire_buf_try_append(out_wire, conn_line)
    } else {
        wire_buf_try_append(out_wire, "\r\n")
    };
    guard ok_end else { return false; }
    committed = true;
    return true;
}

fn try_serialize_http1_headers<Res, B>(
    res:               const Res&,
    server_name:       const u8[:],
    out_wire:          B&,
    now_sec:           i64                        = 0,
    override_body_len: i64                        = -1,
    header_policy:     server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    return try_serialize_http1_headers_with_date(
        res, server_name, g_compat_date, out_wire, now_sec, override_body_len, header_policy,
    );
}

// Serializes an empty-body `Connection: close` error response without allocating `http::Response`.
fn try_serialize_empty_close_response<B>(
    status_code:   i32,
    server_name:   const u8[:],
    out_wire:      B&,
    now_sec:       i64                        = 0,
    header_policy: server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    let saved_len = out_wire.len;
    var committed = false;
    defer if !committed { wire_buf_rollback(out_wire, saved_len); };
    update_server_cached_date(g_compat_date, now_sec);
    guard try_serialize_http1_status_and_meta(
        status_code, server_name, g_compat_date, http::RES_PRESENCE_CONNECTION, header_policy, out_wire,
    ) else { return false; }
    if !rfc::is_empty_body_status(status_code) {
        guard wire_buf_try_append(out_wire, "Content-Length: 0\r\n") else { return false; }
    }
    guard wire_buf_try_append(out_wire, "Connection: close\r\n\r\n") else { return false; }
    committed = true;
    return true;
}

fn try_serialize_http1_response_with_date<Res, B>(
    res:           const Res&,
    server_name:   const u8[:],
    cached_date:   server::CachedHttpDate&,
    out_wire:      B&,
    now_sec:       i64                        = 0,
    header_policy: server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    let saved_len = out_wire.len;
    let is_empty_status = rfc::is_empty_body_status(res.status_code);
    if !is_empty_status {
        if res.trailers.entries.len > 0 || response_has_chunked_te(res) {
            return try_serialize_http1_chunked_response(res, server_name, 4096, out_wire, header_policy);
        }
    }

    guard try_serialize_http1_headers_with_date(
        res, server_name, cached_date, out_wire, now_sec, -1, header_policy,
    ) else {
        wire_buf_rollback(out_wire, saved_len);
        return false;
    }

    // RFC 9110 §8.6 & Go #81642 / uWS #1370: Status 204, 304, and 1xx MUST NOT emit a message body on wire
    if res.body.len > 0 && !is_empty_status {
        guard wire_buf_try_append(out_wire, res.body[..]) else {
            wire_buf_rollback(out_wire, saved_len);
            return false;
        }
    }
    return true;
}

fn try_serialize_http1_response<Res, B>(
    res:           const Res&,
    server_name:   const u8[:],
    out_wire:      B&,
    now_sec:       i64                        = 0,
    header_policy: server::ServerHeaderPolicy = server::ServerHeaderPolicy.Standard,
) -> bool {
    return try_serialize_http1_response_with_date(
        res, server_name, g_compat_date, out_wire, now_sec, header_policy,
    );
}

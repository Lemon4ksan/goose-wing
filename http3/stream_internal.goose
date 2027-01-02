// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === HTTP/3 Outbound Headers, Validation & Bidi Stream Internal Helpers ===
//
// Module map:
//   buffers  -> get_stream_body_slice / drain_stream_body_slice / release_stream_large_bufs
//   validate -> validate_h3_{pseudo_headers,push_promise_fields} / validate_single_h3_header
//   dispatch -> handle_bidi_{headers,stream_frames} / handle_server_wt_bidi_stream / fail_h3_*
//
// Usage:
//   let err = h3_internal::handle_bidi_stream_frames(conn, s_idx, data, fin);
//   let code = h3_internal::fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);

// Internal HTTP/3 outbound header encoding, request/trailer/push validation,
// and bidirectional stream frame dispatch helpers (RFC 9114, RFC 9204).
namespace wing_h3_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import core.io.molt;
import rfc.h2;
import rfc.h3_quic;
import http.headers;
import quic.packet;
import .internal;
import .types;
import .framing;
import .qpack_codec;
import .qpack_internal;
import .qpack;

namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

// ---- Large Body / Header Pools & Stream Error Isolation ----------------

struct H3ConnLargeBuf {
    data: u8[..65536] = [],
}

var g_h3_conn_bodies: core::NestSlot<H3ConnLargeBuf>[>..] = [];
var g_h3_conn_bodies_fs = core::NestFreeState { .. };
var g_h3_conn_hdrs: core::NestSlot<H3ConnLargeBuf>[>..] = [];
var g_h3_conn_hdrs_fs = core::NestFreeState { .. };

fn acquire_large_buf(
    pool: core::NestSlot<H3ConnLargeBuf>[>..]&,
    fs:   core::NestFreeState&,
) -> i64 {
    let h, ok = core::nest_arena_acquire(pool, fs, 0, H3ConnLargeBuf { .. });
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < pool.len else { return -1; }
    pool[idx].value.data.clear();
    return idx;
}

fn free_large_buf(
    pool:     core::NestSlot<H3ConnLargeBuf>[>..]&,
    fs:       core::NestFreeState&,
    buf_slot: i64&,
) {
    let idx = buf_slot;
    buf_slot = -1;
    guard idx >= 0 && idx < pool.len else { return; }
    let ns .= pool[idx];
    guard ns.molt.phase == core::MoltPhase.Live else { return; }
    let h = core::NestHandle { slot_idx: idx, generation: ns.molt.generation };
    let ok = core::nest_release_with(pool[..], fs, h) { v =>
        v.data.clear();
    };
    guard ok else { return; }
}

fn release_stream_large_bufs(st: http3::StreamEntry&) {
    free_large_buf(g_h3_conn_bodies, g_h3_conn_bodies_fs, st.body_buf_idx);
    free_large_buf(g_h3_conn_hdrs, g_h3_conn_hdrs_fs, st.hdr_buf_idx);
}

fn get_stream_body_slice(st: const http3::StreamEntry&) -> const u8[:] {
    let idx = st.body_buf_idx;
    if idx >= 0 && idx < g_h3_conn_bodies.len {
        let entry .= g_h3_conn_bodies[idx];
        if entry.molt.phase == core::MoltPhase.Live {
            return entry.value.data[..];
        }
    }
    let rlen = st.received_body.len;
    if rlen >= 0 && rlen <= st.received_body.cap {
        return st.received_body[0..rlen];
    }
    return "";
}

fn drain_stream_body_slice(st: http3::StreamEntry&, out: u8[>..]&) -> i64 {
    let idx = st.body_buf_idx;
    if idx >= 0 && idx < g_h3_conn_bodies.len &&
       g_h3_conn_bodies[idx].molt.phase == core::MoltPhase.Live {
        let buf .= g_h3_conn_bodies[idx].value.data;
        let n = buf.len;
        if n > 0 {
            out.append(buf[..]);
            buf.clear();
        }
        return n;
    }
    let n = st.received_body.len;
    if n > 0 && n <= st.received_body.cap {
        out.append(st.received_body[0..n]);
        st.received_body.clear();
    }
    return n;
}

fn fail_h3_conn(conn: http3::Connection&, err: u64) -> u64 {
    conn.state = http3::ConnState.Closed;
    conn.error_code = err;
    return err;
}

fn fail_h3_conn_release(conn: http3::Connection&, err: u64) -> u64 {
    http3::qpack_release_all_blocked(conn.qpack_table);
    http3::qpack_release_all_blocked(conn.qpack_dec_table);
    return fail_h3_conn(conn, err);
}

// Isolates per-stream HTTP message errors to `H3_ERR_MESSAGE_ERROR` when `strict_stream_errors` is enabled.
fn fail_h3_stream_or_conn(conn: http3::Connection&, s_idx: i32, legacy_err: u64) -> u64 {
    if conn.strict_stream_errors && s_idx >= 0 && s_idx < conn.streams.len {
        let st .= conn.streams[s_idx];
        let sid = st.stream_id;
        st.error_code = rfc::H3_ERR_MESSAGE_ERROR;
        st.reset_pending = true;
        st.state = http3::StreamState.Closed;
        release_stream_large_bufs(st);
        let _ = http3::qpack_unblock_stream(conn.qpack_table, sid);
        let _ = http3::qpack_unblock_stream(conn.qpack_dec_table, sid);
        return rfc::H3_ERR_MESSAGE_ERROR;
    }
    return fail_h3_conn(conn, legacy_err);
}

// Distinguishes initial HTTP/3 header sections from trailing headers when encoding outbound
// extra headers in `encode_single_h3_extra_header` / `encode_h3_extra_headers`.
enum H3ExtraHeaderRole {
    // Initial request or response header section (permits `content-length`).
    Headers,
    // Trailing header section (rejects `content-length` per RFC 9110 Section 6.5.1).
    Trailers,
}

fn encode_single_h3_extra_header<B1, B2>(
    tbl:           http3::QpackTable&,
    stream_id:     u64,
    base:          u64,
    extra_headers: const http::HeaderMap&,
    entry:         const http::HeaderEntry&,
    body_fields:   B1&,
    enc_stream:    B2&,
    max_dyn_abs:   u64&,
    used_any_dyn:  bool&,
    role:          H3ExtraHeaderRole = H3ExtraHeaderRole.Headers,
) -> bool {
    let raw_len = extra_headers.raw_buf.len;
    let nb = entry.name_begin as i64;
    let ne = entry.name_end as i64;
    let vb = entry.values_begin as i64;
    let ve = entry.values_end as i64;
    guard nb >= 0 && ne >= nb && ne <= raw_len && vb >= 0 && ve >= vb && ve <= raw_len else {
        return false;
    }
    let raw_name = extra_headers.raw_buf[nb..ne];
    let val = extra_headers.raw_buf[vb..ve];
    var lower_name: u8[..256] = [];
    guard raw_name.len > 0 && raw_name.len <= lower_name.cap && raw_name[0] != ':' else {
        return false;
    }
    raw_name.to_lower_ascii(lower_name);
    guard http3::validate_qpack_field_name(lower_name[..]) && http3::validate_qpack_field_val(val) else {
        return false;
    }
    if role == H3ExtraHeaderRole.Trailers && lower_name[..] == "content-length" {
        return false;
    }
    if wire::is_h2_skipped_header_name(raw_name) {
        return true;
    }
    if raw_name.eq_ascii_fold("te") && !val.trim_lws().eq_ascii_fold("trailers") {
        return true;
    }
    let is_sens = http::is_sensitive(entry) ||
        lower_name[..] == "authorization" ||
        lower_name[..] == "proxy-authorization" ||
        lower_name[..] == "cookie" ||
        lower_name[..] == "set-cookie";
    if is_sens {
        return http3::encode_qpack_field(
            body_fields, lower_name[..], val, false, http3::QpackIndexingPolicy.NeverIndex,
        );
    }
    return http3::encode_qpack_field_dynamic(
        tbl, stream_id, base, lower_name[..], val,
        body_fields, enc_stream, max_dyn_abs, used_any_dyn, false,
    );
}

fn encode_h3_extra_headers<B1, B2>(
    tbl:           http3::QpackTable&,
    stream_id:     u64,
    base:          u64,
    extra_headers: const http::HeaderMap&,
    body_fields:   B1&,
    enc_stream:    B2&,
    max_dyn_abs:   u64&,
    used_any_dyn:  bool&,
    role:          H3ExtraHeaderRole = H3ExtraHeaderRole.Headers,
) -> bool {
    for &entry in extra_headers.entries {
        let ok = encode_single_h3_extra_header(
            tbl, stream_id, base, extra_headers, entry,
            body_fields, enc_stream, max_dyn_abs, used_any_dyn, role,
        );
        guard ok else { return false; }
    }
    return true;
}

// ---- Request Header, Trailer, Push Promise, and Data Validation ------------

// RFC 9114 Section 4.3.1: Request Pseudo-Header Fields - All HTTP/3 requests MUST include exactly one value for the :method, :scheme, and :path pseudo-header fields, unless the request is a CONNECT request; see Section 4.4.
// RFC 9114 Section 4.4: The CONNECT Method - The :scheme and :path pseudo-header fields are omitted and :authority is present.
// RFC 9220 Section 3: WebSockets Upgrade over HTTP/3 - Extended CONNECT requests include :protocol, :scheme, :authority, and :path.
fn validate_h3_pseudo_headers(
    role:           http3::ConnRole,
    status_count:   i32,
    method_count:   i32,
    scheme_count:   i32,
    path_count:     i32,
    auth_count:     i32,
    is_connect:     bool = false,
    protocol_count: i32  = 0,
) -> bool {
    if role == http3::ConnRole.Client {
        return status_count == 1 && method_count == 0 && scheme_count == 0
            && path_count == 0 && auth_count == 0 && protocol_count == 0;
    }
    if is_connect && protocol_count > 0 {
        return status_count == 0 && method_count == 1 && scheme_count == 1
            && path_count == 1 && auth_count == 1 && protocol_count == 1;
    }
    if is_connect {
        return status_count == 0 && method_count == 1 && scheme_count == 0
            && path_count == 0 && auth_count == 1 && protocol_count == 0;
    }
    return status_count == 0 && method_count == 1 && scheme_count == 1 && path_count == 1 && protocol_count == 0;
}

fn validate_h3_trailers<F>(conn: http3::Connection&, s_idx: i32, fields: const F&) -> u64 {
    for &field in fields {
        let fname = field.name[..];
        let fval = field.value[..];
        if fname.len > 0 && fname[0] == ':' {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        if fname.eq_ascii_fold("content-length") ||
           fname.eq_ascii_fold("host") ||
           fname.eq_ascii_fold("trailer") ||
           fname.eq_ascii_fold("te") ||
           rfc::is_connection_specific_header(fname) ||
           rfc::is_disallowed_trailer_field(fname) ||
           has_ctl_chars(fval) ||
           is_forbidden_connection_header(fname, fval) {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_pseudo_status(field: const http3::HeaderField&, counts: H3HeaderCounts&) -> i32, bool {
    counts.pseudo_status++;
    guard counts.pseudo_status == 1 && field.value.len == 3 else { return 0, false; }
    let sc, ok_sc = field.value[..].parse_i32_dec();
    guard ok_sc && sc >= 100 && sc <= 599 && sc != 101 else { return 0, false; }
    return sc, true;
}

fn validate_pseudo_method(field: const http3::HeaderField&, counts: H3HeaderCounts&) -> bool {
    counts.pseudo_method++;
    guard counts.pseudo_method == 1 && is_valid_http_method_token(field.value[..]) else { return false; }
    counts.is_connect = (field.value[..] == "CONNECT");
    return true;
}

fn validate_pseudo_scheme(field: const http3::HeaderField&, counts: H3HeaderCounts&) -> bool {
    counts.pseudo_scheme++;
    return counts.pseudo_scheme == 1 && is_valid_uri_scheme(field.value[..]);
}

fn validate_pseudo_authority(field: const http3::HeaderField&, counts: H3HeaderCounts&, auth_val: u8[..256]&) -> bool {
    counts.pseudo_authority++;
    guard counts.pseudo_authority == 1 && is_valid_authority_or_host(field.value[..]) else { return false; }
    return auth_val.try_set(field.value[..]);
}

fn validate_pseudo_path(field: const http3::HeaderField&, counts: H3HeaderCounts&) -> bool {
    counts.pseudo_path++;
    return counts.pseudo_path == 1 && is_valid_h3_path_bytes(field.value[..]);
}

fn validate_pseudo_protocol(
    field:             const http3::HeaderField&,
    counts:            H3HeaderCounts&,
    enable_conn_proto: bool,
) -> bool {
    guard enable_conn_proto else { return false; }
    counts.pseudo_protocol = goose_core::add_sat_i64(counts.pseudo_protocol, 1) as i32;
    guard counts.pseudo_protocol == 1 && field.value.len > 0 else { return false; }
    for b in field.value {
        guard goose_core::is_tchar(b) else { return false; }
    }
    return true;
}

inline fn apply_h3_pseudo_field(
    conn:     http3::Connection&,
    s_idx:    i32,
    field:    const http3::HeaderField&,
    counts:   H3HeaderCounts&,
    auth_val: u8[..256]&,
) -> bool {
    guard s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    let fname = field.name[..];
    if fname == ":status" {
        let sc, ok_sc = validate_pseudo_status(field, counts);
        guard ok_sc else { return false; }
        st.status_code = sc;
        return true;
    }
    if fname == ":method" {
        return validate_pseudo_method(field, counts) && st.req_method.try_set(field.value[..]);
    }
    if fname == ":scheme" {
        return validate_pseudo_scheme(field, counts) && st.req_scheme.try_set(field.value[..]);
    }
    if fname == ":authority" {
        return validate_pseudo_authority(field, counts, auth_val)
            && st.req_authority.try_set(field.value[..]);
    }
    if fname == ":path" {
        return validate_pseudo_path(field, counts) && st.req_path.try_set(field.value[..]);
    }
    if fname == ":protocol" {
        let enable_proto = conn.role == http3::ConnRole.Server && conn.local_settings.enable_connect_protocol > 0;
        guard validate_pseudo_protocol(field, counts, enable_proto) && st.req_protocol.try_set(field.value[..]) else {
            return false;
        }
        if field.value[..].eq_ascii_fold(rfc::WEBTRANSPORT_PROTOCOL) {
            st.is_webtransport = true;
        }
        return true;
    }
    return false;
}

fn process_h3_pseudo_field(
    conn:     http3::Connection&,
    s_idx:    i32,
    field:    const http3::HeaderField&,
    counts:   H3HeaderCounts&,
    auth_val: u8[..256]&,
) -> u64 {
    guard apply_h3_pseudo_field(conn, s_idx, field, counts, auth_val) else {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn apply_h3_content_length(conn: http3::Connection&, s_idx: i32, fval: const u8[:]) -> bool {
    guard s_idx >= 0 && s_idx < conn.streams.len else { return false; }
    let st .= conn.streams[s_idx];
    let cl, ok_cl = fval.parse_i64_dec();
    let _, ok_u = fval.parse_u64_dec();
    guard ok_cl && ok_u else { return false; }
    guard st.content_length < 0 || st.content_length == cl else {
        return false;
    }
    st.content_length = cl;
    return true;
}

fn process_h3_regular_field(
    conn:     http3::Connection&,
    s_idx:    i32,
    field:    const http3::HeaderField&,
    counts:   H3HeaderCounts&,
    host_val: u8[..256]&,
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    let fname = field.name[..];
    let fval = field.value[..];
    if fname.eq_ascii_fold("host") {
        counts.host = goose_core::add_sat_i64(counts.host, 1) as i32;
        guard counts.host == 1 && is_valid_authority_or_host(fval) && host_val.try_set(fval) else {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        return rfc::H3_ERR_NO_ERROR;
    }
    if fname.eq_ascii_fold("content-length") {
        guard apply_h3_content_length(conn, s_idx, fval) else {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        return rfc::H3_ERR_NO_ERROR;
    }
    if fname.eq_ascii_fold("priority") && !st.priority_updated && fval.trim_ascii_space().len > 0 {
        let parsed_p, ok_p = parse_h3_priority_field_value(fval, false);
        if ok_p {
            st.priority = parsed_p;
        }
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn validate_single_h3_header(
    conn:         http3::Connection&,
    s_idx:        i32,
    field:        const http3::HeaderField&,
    seen_regular: bool&,
    counts:       H3HeaderCounts&,
    auth_val:     u8[..256]&,
    host_val:     u8[..256]&,
) -> u64 {
    if has_ctl_chars(field.value[..]) {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }

    let is_pseudo = field.name.len > 0 && field.name[0] == ':';
    if is_pseudo {
        guard !seen_regular else {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
        return process_h3_pseudo_field(conn, s_idx, field, counts, auth_val);
    }

    seen_regular = true;
    if is_forbidden_connection_header(field.name[..], field.value[..])
        || (conn.role == http3::ConnRole.Client && field.name[..].eq_ascii_fold("te")) {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    return process_h3_regular_field(conn, s_idx, field, counts, host_val);
}

inline fn validate_push_promise_pseudo_field(
    field:      const http3::HeaderField&,
    counts:     H3HeaderCounts&,
    req_method: u8[..16]&,
    req_path:   u8[..1024]&,
    auth_val:   u8[..256]&,
) -> bool {
    let fname = field.name[..];
    let fval = field.value[..];
    if fname == ":method" {
        return validate_pseudo_method(field, counts) && !counts.is_connect && req_method.try_set(fval);
    }
    if fname == ":scheme" {
        return validate_pseudo_scheme(field, counts);
    }
    if fname == ":authority" {
        return validate_pseudo_authority(field, counts, auth_val);
    }
    if fname == ":path" {
        return validate_pseudo_path(field, counts) && req_path.try_set(fval);
    }
    return false;
}

fn validate_single_push_promise_field(
    field:        const http3::HeaderField&,
    seen_regular: bool&,
    counts:       H3HeaderCounts&,
    req_method:   u8[..16]&,
    req_path:     u8[..1024]&,
    auth_val:     u8[..256]&,
    host_val:     u8[..256]&,
) -> bool {
    let fname = field.name[..];
    let fval = field.value[..];
    guard http::is_valid_header_name_h2(fname) && !has_ctl_chars(fval) else { return false; }
    if fname.len > 0 && fname[0] == ':' {
        guard !seen_regular else { return false; }
        return validate_push_promise_pseudo_field(field, counts, req_method, req_path, auth_val);
    }
    seen_regular = true;
    guard !is_forbidden_connection_header(fname, fval) && !fname.eq_ascii_fold("content-length") else {
        return false;
    }
    if fname.eq_ascii_fold("host") {
        guard counts.host == 0 && is_valid_authority_or_host(fval) && host_val.try_set(fval) else {
            return false;
        }
        counts.host = 1;
    }
    return true;
}

// RFC 9114 Section 4.6: Server Push - Promised requests MUST include :method, :scheme, :authority, and :path, and MUST NOT use CONNECT.
fn validate_h3_push_promise_fields<F>(
    conn:           http3::Connection&,
    decoded_fields: const F&,
) -> u64 {
    var seen_regular = false;
    var counts = H3HeaderCounts { .. };
    var req_method: u8[..16]   = [];
    var req_path:   u8[..1024] = [];
    var auth_val:   u8[..256]  = [];
    var host_val:   u8[..256]  = [];

    for &f in decoded_fields {
        let ok = validate_single_push_promise_field(
            f, seen_regular, counts, req_method, req_path, auth_val, host_val,
        );
        guard ok else {
            return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
        }
    }

    let ok_host = counts.host == 0 || auth_val[..].eq_ascii_fold(host_val[..]);
    let ok_req = counts.pseudo_method == 1 && counts.pseudo_scheme == 1 &&
        counts.pseudo_authority == 1 && counts.pseudo_path == 1 &&
        counts.pseudo_status == 0 && counts.pseudo_protocol == 0;
    let bad_asterisk = req_path[..] == "*" && req_method[..] != "OPTIONS";
    guard ok_host && ok_req && !bad_asterisk else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn compute_header_fields_hash<F>(fields: const F&) -> u64 {
    var h = 0xcbf29ce484222325;
    for &f in fields {
        h = core::wyhash64(f.name[..], h ^ 0x9e3779b97f4a7c15);
        h = core::wyhash64(f.value[..], h ^ 0x517cc1b727220a95);
    }
    return h;
}

// RFC 9114 Section 7.2.5: PUSH_PROMISE - Receiving a duplicate push ID with different header fields MUST be treated as H3_GENERAL_PROTOCOL_ERROR.
fn record_or_verify_promised_push<F>(
    conn:           http3::Connection&,
    push_id:        u64,
    decoded_fields: const F&,
) -> u64 {
    let field_hash = compute_header_fields_hash(decoded_fields);
    for &rec in conn.promised_pushes {
        if rec.push_id == push_id {
            guard rec.field_hash == field_hash else {
                return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
            }
            return rfc::H3_ERR_NO_ERROR;
        }
    }
    let new_rec = PromisedPushRecord { push_id: push_id, field_hash: field_hash };
    guard conn.promised_pushes.try_push(new_rec) else {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn emit_or_queue_qpack_section_ack(conn: http3::Connection&, sid: u64, ric: u64) -> bool {
    guard ric > 0 else { return true; }
    if http3::encode_qpack_section_ack(conn.decoder_stream_buf, sid) {
        if ric > conn.qpack_enc_acked_count {
            conn.qpack_enc_acked_count = ric;
        }
        return true;
    }
    return conn.pending_qpack_acks.try_push(sid) && conn.pending_qpack_ack_rics.try_push(ric);
}

// Decodes a QPACK field section from `qpack_data` into `decoded_fields` (RFC 9204 Section 4.5).
//
// Example:
//   qpack_data = "\x00\x00\xd1", sid = 0 -> decoded_fields = [(":method", "GET")], returns QpackError.None
fn decode_bidi_qpack_fields<F>(
    conn:           http3::Connection&,
    sid:            u64,
    qpack_data:     const u8[:],
    decoded_fields: F&,
    is_push:        bool = false,
    push_id:        u64  = 0,
) -> http3::QpackError {
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    let q_err = http3::decode_or_block_qpack_section(
        dec_tbl, sid, qpack_data, decoded_fields,
        conn.local_settings.max_field_section_size, is_push, push_id,
    );
    guard q_err == http3::QpackError.None else { return q_err; }
    let ric, ric_err = http3::decode_qpack_section_ric(dec_tbl, qpack_data);
    if ric_err == http3::QpackError.None && ric > 0 && !emit_or_queue_qpack_section_ack(conn, sid, ric) {
        return http3::QpackError.HeaderListTooLarge;
    }
    return q_err;
}

inline fn is_connect_tunnel_success(method: const u8[:], status_code: i32) -> bool {
    return method == "CONNECT" && status_code >= 200 && status_code < 300;
}

inline fn is_connect_tunnel_stream(conn: const http3::Connection&, s_idx: i32) -> bool {
    return s_idx >= 0 && s_idx < conn.streams.len && conn.streams[s_idx].connect_tunnel_open;
}

inline fn mark_connect_tunnel_response(conn: http3::Connection&, s_idx: i32, status_code: i32) {
    guard s_idx >= 0 && s_idx < conn.streams.len else { return; }
    let st .= conn.streams[s_idx];
    if is_connect_tunnel_success(st.req_method[..], status_code) {
        st.connect_tunnel_open = true;
    }
}

inline fn is_valid_push_promise_id(conn: const http3::Connection&, push_id: u64) -> bool {
    return conn.max_push_id_sent && push_id <= conn.max_push_id_advertised;
}

// Defense(h3-push-qpack-sid): Keys QPACK-blocked PUSH_PROMISE on bidi stream_id rather than
// push_id to stop cross-stream smuggling (RFC 9114).
fn handle_bidi_push_promise(conn: http3::Connection&, s_idx: i32, payload: const u8[:]) -> u64 {
    if conn.role == http3::ConnRole.Server || is_connect_tunnel_stream(conn, s_idx) {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    guard payload.len > 0 && s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    let sid = conn.streams[s_idx].stream_id;
    let push_id, qpack_off, ok_p = rfc::decode_varint(payload, 0);
    guard ok_p else { return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR); }
    if !is_valid_push_promise_id(conn, push_id) {
        return fail_h3_conn(conn, rfc::H3_ERR_ID_ERROR);
    }
    let qoff = qpack_off as i64;
    guard qoff >= 0 && qoff <= payload.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    var decoded_fields: http3::HeaderField[..128] = [];
    let q_err = decode_bidi_qpack_fields(conn, sid, payload[qoff..], decoded_fields, true, push_id);
    if q_err != http3::QpackError.None && q_err != http3::QpackError.StreamBlocked {
        return fail_h3_conn_release(conn, rfc::H3_ERR_QPACK_DECOMPRESSION_FAILED);
    }
    if q_err == http3::QpackError.None {
        let v_err = validate_h3_push_promise_fields(conn, decoded_fields);
        guard v_err == rfc::H3_ERR_NO_ERROR else { return v_err; }
        let dup_err = record_or_verify_promised_push(conn, push_id, decoded_fields);
        guard dup_err == rfc::H3_ERR_NO_ERROR else { return dup_err; }
    }
    if !conn.has_promised_push_id || push_id > conn.max_promised_push_id {
        conn.max_promised_push_id = push_id;
    }
    conn.has_promised_push_id = true;
    return rfc::H3_ERR_NO_ERROR;
}

fn store_bidi_trailers<F>(conn: http3::Connection&, s_idx: i32, decoded_fields: const F&) -> u64 {
    let t_err = validate_h3_trailers(conn, s_idx, decoded_fields);
    guard t_err == rfc::H3_ERR_NO_ERROR else { return t_err; }
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    st.trailers.clear();
    for &f in decoded_fields {
        guard http::append_header(st.trailers, f.name[..], f.value[..]) else {
            return fail_h3_conn_release(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
    }
    st.trailers_received = true;
    return rfc::H3_ERR_NO_ERROR;
}

fn store_bidi_headers<F>(conn: http3::Connection&, s_idx: i32, decoded_fields: const F&) -> u64 {
    let v_err = http3::validate_h3_headers(conn, s_idx, decoded_fields);
    guard v_err == rfc::H3_ERR_NO_ERROR else { return v_err; }
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    st.headers.clear();
    for &f in decoded_fields {
        if f.name.len > 0 && f.name[0] != ':' {
            guard http::append_header(st.headers, f.name[..], f.value[..]) else {
                return fail_h3_conn_release(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
        }
    }
    if conn.role == http3::ConnRole.Client &&
       is_connect_tunnel_success(st.req_method[..], st.status_code) {
        st.connect_tunnel_open = true;
    }
    return rfc::H3_ERR_NO_ERROR;
}

// Defense(h3-connect-only-data): After a 2xx response to CONNECT, only DATA (and unknown
// extension frames) may arrive on the stream; HEADERS/PUSH_PROMISE are connection errors
// H3_FRAME_UNEXPECTED (RFC 9114 §4.4).
fn handle_bidi_headers(conn: http3::Connection&, s_idx: i32, payload: const u8[:]) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    // RFC 9114 §4.1: Extra HEADERS frame after trailers is forbidden
    if conn.streams[s_idx].trailers_received {
        return fail_h3_conn_release(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if conn.streams[s_idx].connect_tunnel_open {
        return fail_h3_conn_release(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    let sid = conn.streams[s_idx].stream_id;
    var decoded_fields: http3::HeaderField[..128] = [];
    let q_err = decode_bidi_qpack_fields(conn, sid, payload, decoded_fields);
    if q_err == http3::QpackError.StreamBlocked { return rfc::H3_ERR_NO_ERROR; }
    if q_err != http3::QpackError.None {
        return fail_h3_conn_release(conn, rfc::H3_ERR_QPACK_DECOMPRESSION_FAILED);
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if st.headers_received && (conn.role == http3::ConnRole.Server || st.status_code >= 200) {
        return store_bidi_trailers(conn, s_idx, decoded_fields);
    }
    return store_bidi_headers(conn, s_idx, decoded_fields);
}

fn check_h3_empty_streak(conn: http3::Connection&, payload_len: u64) -> bool {
    if payload_len == 0 {
        conn.empty_frame_streak = goose_core::add_sat_u32(conn.empty_frame_streak, 1);
        return conn.empty_frame_streak <= MAX_H3_EMPTY_FRAME_STREAK;
    }
    conn.empty_frame_streak = 0;
    return true;
}

fn is_h3_data_allowed(stream: const http3::StreamEntry&) -> bool {
    if !stream.headers_received || stream.trailers_received {
        return false;
    }
    if stream.connect_tunnel_open {
        return true;
    }
    let sc = stream.status_code;
    if sc == 204 || sc == 205 || sc == 304 || (sc >= 100 && sc < 200) {
        return false;
    }
    if sc > 0 && stream.req_method[..] == "HEAD" {
        return false;
    }
    return true;
}

fn append_wt_payload_and_fin(
    conn:    http3::Connection&,
    s_idx:   i32,
    payload: const u8[:],
    fin:     bool,
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if payload.len > 0 {
        let err = append_stream_body(st, payload);
        guard err == rfc::H3_ERR_NO_ERROR else {
            return fail_h3_stream_or_conn(conn, s_idx, err);
        };
    }
    if fin {
        st.fin_received = true;
        st.state = if st.fin_sent { http3::StreamState.Closed } else { http3::StreamState.HalfClosedRemote };
    }
    return rfc::H3_ERR_NO_ERROR;
}

// RFC 9297 / WebTransport: a server-initiated stream must reference an established
// 2xx extended-CONNECT WebTransport session on this connection.
inline fn wt_session_accepts_stream(s: const http3::StreamEntry&) -> bool {
    return s.connect_tunnel_open || !s.headers_sent || !s.headers_received;
}

inline fn wt_session_stream_matches(s: const http3::StreamEntry&, session_id: u64) -> bool {
    return s.stream_id == session_id && s.kind == http3::StreamKind.Request &&
        s.req_method[..] == "CONNECT" && s.is_webtransport &&
        s.state != http3::StreamState.Closed && wt_session_accepts_stream(s);
}

fn is_active_wt_session(conn: const http3::Connection&, session_id: u64) -> bool {
    // Client-initiated bidirectional streams have low bits 0; server WT bidi streams
    // cannot name themselves or another server stream as a session.
    guard (session_id & 0x03) == 0 else { return false; }
    for &s in conn.streams {
        if wt_session_stream_matches(s, session_id) { return true; }
    }
    return false;
}

fn validate_wt_bidi_stream_state(
    conn:         http3::Connection&,
    s_idx:        i32,
    sid:          u64,
    consumed_new: i64,
    data_len:     i64,
) -> u64 {
    guard consumed_new >= 0 && consumed_new <= data_len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    guard is_active_wt_session(conn, sid) else {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_STREAM_CREATION);
    }
    return rfc::H3_ERR_NO_ERROR;
}

// Defense(h3-wt-bidi-preamble): Decodes the WebTransport bidi preamble (0x41 || session_id)
// incrementally and delivers remaining bytes as application data (RFC 9297 / WebTransport).
fn handle_webtransport_bidi_stream_data(
    conn:  http3::Connection&,
    s_idx: i32,
    data:  const u8[:],
    fin:   bool,
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if st.wt_preamble_ready {
        return append_wt_payload_and_fin(conn, s_idx, data, fin);
    }
    let old_len = st.rx_hdr_buf.len;
    let take = min(16 - old_len, data.len);
    guard old_len >= 0 && old_len <= 16 && take >= 0 && take <= data.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    };
    guard st.rx_hdr_buf.try_append(data[..take]) else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    };
    var idx: i64 = 0;
    let sid, ok = http3::decode_wt_bidi_stream_header(st.rx_hdr_buf[..], idx);
    if !ok {
        if fin || st.rx_hdr_buf.len >= 16 {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
        }
        return rfc::H3_ERR_NO_ERROR;
    }
    let consumed_new = idx - old_len;
    let state_err = validate_wt_bidi_stream_state(
        conn, s_idx, sid, consumed_new, data.len,
    );
    guard state_err == rfc::H3_ERR_NO_ERROR else { return state_err; };
    st.wt_session_id = sid;
    st.wt_preamble_ready = true;
    st.rx_hdr_buf.clear();
    let rest_start = min(max(consumed_new, 0), data.len);
    return append_wt_payload_and_fin(conn, s_idx, data[rest_start..], fin);
}

fn handle_server_wt_bidi_stream(
    conn:  http3::Connection&,
    s_idx: i32,
    data:  const u8[:],
    fin:   bool,
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if st.kind == http3::StreamKind.Request {
        st.kind = http3::StreamKind.WebTransport;
        st.is_webtransport = true;
    }
    return handle_webtransport_bidi_stream_data(conn, s_idx, data, fin);
}

fn append_stream_body(stream: http3::StreamEntry&, payload: const u8[:]) -> u64 {
    guard payload.len > 0 else { return rfc::H3_ERR_NO_ERROR; }
    let b_slot = stream.body_buf_idx;
    if b_slot >= 0 && b_slot < g_h3_conn_bodies.len {
        let buf .= g_h3_conn_bodies[b_slot].value.data;
        guard buf.try_append(payload) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        }
    } else if goose_core::add_sat_i64(stream.received_body.len, payload.len) <= stream.received_body.cap {
        guard stream.received_body.try_append(payload) else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        }
    } else {
        let b_idx = acquire_large_buf(g_h3_conn_bodies, g_h3_conn_bodies_fs);
        guard b_idx >= 0 && b_idx < g_h3_conn_bodies.len else {
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        }
        let buf .= g_h3_conn_bodies[b_idx].value.data;
        guard buf.try_append(stream.received_body[..]) && buf.try_append(payload) else {
            free_large_buf(g_h3_conn_bodies, g_h3_conn_bodies_fs, b_idx);
            return rfc::H3_ERR_EXCESSIVE_LOAD;
        }
        stream.received_body.clear();
        stream.body_buf_idx = b_idx;
    }
    stream.body_received_len = goose_core::add_sat_u64(stream.body_received_len, payload.len as u64);

    if stream.content_length >= 0 && stream.body_received_len > (stream.content_length as u64) {
        return rfc::H3_ERR_GENERAL_PROTOCOL;
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn handle_bidi_data(
    conn:        http3::Connection&,
    s_idx:       i32,
    payload_len: u64,
    payload:     const u8[:],
) -> u64 {
    guard check_h3_empty_streak(conn, payload_len) else {
        return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
    }

    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }

    guard is_h3_data_allowed(conn.streams[s_idx]) else {
        return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_FRAME_UNEXPECTED);
    }

    let b_err = append_stream_body(conn.streams[s_idx], payload);
    guard b_err == rfc::H3_ERR_NO_ERROR else {
        return fail_h3_stream_or_conn(conn, s_idx, b_err);
    }
    return rfc::H3_ERR_NO_ERROR;
}

fn dispatch_bidi_stream_frame(
    conn:    http3::Connection&,
    s_idx:   i32,
    hdr:     const http3::FrameHeader&,
    payload: const u8[:],
) -> u64 {
    if !rfc::is_allowed_on_request_stream(hdr.frame_type) {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    if hdr.frame_type == rfc::H3_FRAME_PUSH_PROMISE {
        return handle_bidi_push_promise(conn, s_idx, payload);
    }
    if hdr.frame_type == rfc::H3_FRAME_HEADERS {
        return handle_bidi_headers(conn, s_idx, payload);
    }
    if hdr.frame_type == rfc::H3_FRAME_DATA {
        return handle_bidi_data(conn, s_idx, hdr.payload_len, payload);
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn prepend_partial_wire<B1, B2>(
    conn:     http3::Connection&,
    partial:  B1&,
    incoming: const u8[:],
    work_buf: B2&,
    err_code: u64,
) -> bool {
    guard partial.len > 0 else { return true; }
    guard work_buf.try_append(partial[..]) && work_buf.try_append(incoming) else {
        let _ = fail_h3_conn(conn, err_code);
        return false;
    }
    partial.clear();
    return true;
}

// Result of one incremental step reading an HTTP/3 varint frame header (`read_h3_varint_hdr_step`).
// Package-internal twin of `H3HdrReadState` in `http3/server_session.goose` (same three states,
// declared in different variant order: `NeedMore, Ready, Error` vs `Ready, NeedMore, Error`).
enum H3VarintHdrReadState {
    // Fewer than a complete `(frame_type, payload_len)` varint pair arrived; keep feeding bytes.
    NeedMore,
    // `out_hdr` is populated and `hdr_buf` was cleared; `pos` points to the first payload byte.
    Ready,
    // Bounds violation or buffered header reached 16 bytes without decoding valid varints.
    Error,
}

// Reads a varint HTTP/3 frame header across chunk boundaries into `out_hdr`, advancing `pos`.
// Leaves `pos` at the consumed byte count and buffers incomplete header bytes in `hdr_buf`.
//
// Example:
//   data = "\x00\x05hello", pos = 0 -> out_hdr.frame_type = 0, payload_len = 5, Ready, pos = 2
fn read_h3_varint_hdr_step(
    hdr_buf: u8[..16]&,
    data:    const u8[:],
    pos:     i64&,
    out_hdr: http3::FrameHeader&,
) -> H3VarintHdrReadState {
    let cur = pos;
    guard cur >= 0 && cur <= data.len else { return H3VarintHdrReadState.Error; }
    let n = hdr_buf.len;
    guard n >= 0 && n <= 16 else { return H3VarintHdrReadState.Error; }
    let take = min(16 - n, data.len - cur);
    let end = cur + take;
    guard take > 0 && end > cur && end <= data.len else { return H3VarintHdrReadState.NeedMore; }
    guard hdr_buf.try_append(data[cur..end]) else { return H3VarintHdrReadState.Error; }
    let hdr, ok = http3::parse_frame_header(hdr_buf[..], 0);
    if !ok {
        pos = cur + take;
        if hdr_buf.len < 16 { return H3VarintHdrReadState.NeedMore; }
        return H3VarintHdrReadState.Error;
    }
    let consumed = hdr.header_len as i64;
    let from_data = consumed - n;
    guard from_data >= 0 && cur + from_data <= data.len else { return H3VarintHdrReadState.Error; }
    hdr_buf.clear();
    pos = cur + from_data;
    out_hdr = hdr;
    return H3VarintHdrReadState.Ready;
}

inline fn start_bidi_frame_payload(
    conn:  http3::Connection&,
    s_idx: i32,
    hdr:   const http3::FrameHeader&,
) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_GENERAL_PROTOCOL);
    }
    let st .= conn.streams[s_idx];
    if !rfc::is_allowed_on_request_stream(hdr.frame_type)
        || (st.kind == http3::StreamKind.Push && hdr.frame_type == rfc::H3_FRAME_PUSH_PROMISE) {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_UNEXPECTED);
    }
    st.rx_frame_type = hdr.frame_type;
    st.rx_remaining = hdr.payload_len;
    if hdr.payload_len == 0 {
        return dispatch_bidi_stream_frame(conn, s_idx, hdr, "");
    }
    if hdr.frame_type == rfc::H3_FRAME_DATA {
        guard check_h3_empty_streak(conn, hdr.payload_len) else {
            return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        guard is_h3_data_allowed(st) else {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_FRAME_UNEXPECTED);
        }
        st.rx_stage = http3::H3BidiRxStage.ReadDataPayload;
        return rfc::H3_ERR_NO_ERROR;
    }
    if hdr.frame_type == rfc::H3_FRAME_HEADERS || hdr.frame_type == rfc::H3_FRAME_PUSH_PROMISE {
        let max_fs = max(conn.local_settings.max_field_section_size, 16384);
        guard hdr.payload_len <= max_fs else {
            return fail_h3_stream_or_conn(conn, s_idx, rfc::H3_ERR_EXCESSIVE_LOAD);
        }
        st.rx_partial_buf.clear();
        if hdr.payload_len > (st.rx_partial_buf.cap as u64) {
            let h_idx = acquire_large_buf(g_h3_conn_hdrs, g_h3_conn_hdrs_fs);
            guard h_idx >= 0 else { return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD); }
            st.hdr_buf_idx = h_idx;
        }
        st.rx_stage = http3::H3BidiRxStage.ReadHeadersPayload;
        return rfc::H3_ERR_NO_ERROR;
    }
    st.rx_stage = http3::H3BidiRxStage.SkipUnknownPayload;
    return rfc::H3_ERR_NO_ERROR;
}

// Streams one payload chunk of DATA/HEADERS/unknown frame on `s_idx`, advancing `pos`.
// Dispatches complete HEADERS/PUSH_PROMISE sections once `rx_remaining` reaches 0.
//
// Example:
//   rx_stage = ReadDataPayload, rx_remaining = 4, buf = "body", pos = 0
//   returns: H3_ERR_NO_ERROR, pos = 4
inline fn step_bidi_payload_chunk(
    conn:  http3::Connection&,
    s_idx: i32,
    buf:   const u8[:],
    pos:   i64&,
) -> u64 {
    let cur = pos;
    guard s_idx >= 0 && s_idx < conn.streams.len && cur >= 0 && cur <= buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    let st .= conn.streams[s_idx];
    let avail = (buf.len - cur) as u64;
    let take = min(st.rx_remaining, avail) as i64;
    let next_pos = cur + take;
    guard next_pos >= cur && next_pos <= buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    if st.rx_stage == http3::H3BidiRxStage.ReadDataPayload {
        let b_err = append_stream_body(st, buf[cur..next_pos]);
        guard b_err == rfc::H3_ERR_NO_ERROR else {
            return fail_h3_stream_or_conn(conn, s_idx, b_err);
        }
    } else if st.rx_stage == http3::H3BidiRxStage.ReadHeadersPayload {
        let h_slot = st.hdr_buf_idx;
        if h_slot >= 0 && h_slot < g_h3_conn_hdrs.len {
            guard g_h3_conn_hdrs[h_slot].value.data.try_append(buf[cur..next_pos]) else {
                return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD);
            }
        } else {
            guard st.rx_partial_buf.try_append(buf[cur..next_pos]) else {
                return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
            }
        }
    }
    pos = next_pos;
    st.rx_remaining = goose_core::sub_sat_u64(st.rx_remaining, take as u64);
    guard st.rx_remaining == 0 else { return rfc::H3_ERR_NO_ERROR; }

    let prev_stage = st.rx_stage;
    let ftype = st.rx_frame_type;
    st.rx_stage = http3::H3BidiRxStage.ReadHeader;
    guard prev_stage == http3::H3BidiRxStage.ReadHeadersPayload else { return rfc::H3_ERR_NO_ERROR; }

    let h_idx = st.hdr_buf_idx;
    if h_idx >= 0 && h_idx < g_h3_conn_hdrs.len {
        let h_entry .= g_h3_conn_hdrs[h_idx].value;
        let hdr = http3::FrameHeader {
            frame_type: ftype, payload_len: h_entry.data.len as u64, header_len: 0,
        };
        let d_err = dispatch_bidi_stream_frame(conn, s_idx, hdr, h_entry.data[..]);
        free_large_buf(g_h3_conn_hdrs, g_h3_conn_hdrs_fs, st.hdr_buf_idx);
        return d_err;
    }
    let hdr = http3::FrameHeader { frame_type: ftype, payload_len: st.rx_partial_buf.len as u64, header_len: 0 };
    var sec_copy: u8[..4096] = [];
    let _ = sec_copy.try_set(st.rx_partial_buf[..]);
    st.rx_partial_buf.clear();
    return dispatch_bidi_stream_frame(conn, s_idx, hdr, sec_copy[..]);
}

// Consumes one HTTP/3 frame or payload chunk from `buf[offset..]` with zero 4096 B cap.
//
// Example:
//   buf = "\x00\x01a", offset = 0, fin = true -> offset = 3, returns (H3_ERR_NO_ERROR, false)
fn step_bidi_frame_or_blocked(
    conn:   http3::Connection&,
    s_idx:  i32,
    buf:    const u8[:],
    offset: i64&,
    fin:    bool,
) -> u64, bool {
    let cur = offset;
    guard s_idx >= 0 && s_idx < conn.streams.len && cur >= 0 && cur <= buf.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
    }
    var dec_tbl .= conn.qpack_table;
    if conn.local_qpack_enc_activated {
        dec_tbl .= conn.qpack_dec_table;
    }
    if http3::qpack_is_stream_blocked(dec_tbl, conn.streams[s_idx].stream_id) {
        guard conn.streams[s_idx].blocked_wire.try_append(buf[cur..]) else {
            return fail_h3_conn(conn, rfc::H3_ERR_EXCESSIVE_LOAD), true;
        }
        return rfc::H3_ERR_NO_ERROR, true;
    }
    if conn.streams[s_idx].rx_stage == http3::H3BidiRxStage.ReadHeader {
        var hdr = http3::FrameHeader { .. };
        let rstate = read_h3_varint_hdr_step(conn.streams[s_idx].rx_hdr_buf, buf, offset, hdr);
        if rstate == H3VarintHdrReadState.Error {
            return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
        }
        if rstate == H3VarintHdrReadState.NeedMore {
            if fin {
                return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
            }
            return rfc::H3_ERR_NO_ERROR, true;
        }
        let s_err = start_bidi_frame_payload(conn, s_idx, hdr);
        return s_err, s_err != rfc::H3_ERR_NO_ERROR;
    }
    let p_err = step_bidi_payload_chunk(conn, s_idx, buf, offset);
    if p_err != rfc::H3_ERR_NO_ERROR {
        return p_err, true;
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
    }
    if fin && offset == buf.len &&
       (conn.streams[s_idx].rx_stage != http3::H3BidiRxStage.ReadHeader ||
        conn.streams[s_idx].rx_hdr_buf.len > 0) {
           return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR), true;
       }
    return rfc::H3_ERR_NO_ERROR, false;
}

// RFC 9204 Section 2.2.1: Blocked Decoding - Wait for Required Insert Count entries before processing remaining frames on the blocked stream.
fn handle_bidi_stream_frames(conn: http3::Connection&, s_idx: i32, data: const u8[:], fin: bool = true) -> u64 {
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    var offset = 0;
    for _ in data.len {
        if offset >= data.len { break; }
        let step_err, done = step_bidi_frame_or_blocked(conn, s_idx, data, offset, fin);
        if done { return step_err; }
    }
    guard s_idx >= 0 && s_idx < conn.streams.len else {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    if fin && (conn.streams[s_idx].rx_stage != http3::H3BidiRxStage.ReadHeader ||
               conn.streams[s_idx].rx_hdr_buf.len > 0) {
        return fail_h3_conn(conn, rfc::H3_ERR_FRAME_ERROR);
    }
    return rfc::H3_ERR_NO_ERROR;
}

inline fn is_better_h3_tx_candidate(
    cand: const http3::StreamEntry&,
    best: const http3::StreamEntry&,
) -> bool {
    if cand.priority.urgency != best.priority.urgency {
        return cand.priority.urgency < best.priority.urgency;
    }
    if cand.priority.incremental {
        if cand.last_scheduled_cycle != best.last_scheduled_cycle {
            return cand.last_scheduled_cycle < best.last_scheduled_cycle;
        }
    }
    return cand.stream_id < best.stream_id;
}

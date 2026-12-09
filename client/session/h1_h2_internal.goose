// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal pooled HTTP/1.1 and HTTP/2 hop dispatch, H2 request encoding, and H2 response frame loops.
namespace wing_client_internal;

import std;
import core;
import rfc.http;
import rfc.h2;
import http.request;
import http.response;
import http.headers;
import net.pool;
import net.transport;
import http2.framing;
import http2.hpack;
import wire.types;
import wire.h1_exchange;
import wire.hpack;
import wire.h2;
import client.client;
import .dns_dial_internal;
import .hop_context_internal;
import .stage_bricks_internal;

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn dispatch_pooled_h1_hop(
    session:     client::Session&,
    conn_id:     i32,
    curr_method: const u8[:],
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    now_sec:     i64,
    now_ns:      i64,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let c_idx: i64 = session.pool.find_connection_index(conn_id);
    guard c_idx >= 0 else { return false; }

    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };

    var hop_req = http::Request { .. };
    let _ = hop_req.method.try_set(curr_method);
    http::copy_headers(ctx.headers, hop_req.headers);
    hop_req.body_prechunked = ctx.body_prechunked;
    hop_req.body.append(ctx.body[..]);

    let eff_timeout = calc_effective_timeout_ms(session.timeout_ms, ctx.timeout_ms);
    let max_body_bytes: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let ok_ex, keep_alive = wing::execute_h1_exchange_spill(
        session.pool.conns[c_idx],
        hop_req,
        current_url,
        resp,
        out_arena,
        eff_timeout,
        max_body_bytes,
    );
    guard ok_ex else { return false; }

    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }
    let h1_conn .= session.pool.conns[c_idx];
    let can_pool_h1 = keep_alive
        && resp.is_http1()
        && resp.status_code != rfc::STATUS_SWITCHING_PROTOCOLS
        && h1_conn.rx_buf.len == 0
        && !h1_conn.source_exhausted;
    resp.effective_url = copy(current_url.href);
    http::copy_headers(ctx.headers, resp.sent_headers);
    if can_pool_h1 {
        session.pool.release_connection(conn_id, now_ns);
        released = true;
    }
    return true;
}

enum H2RecvStatus {
    Continue,
    Complete,
    Error,
    BodyTooLarge,
}

struct H2RecvState {
    got_hdrs:             bool               = false,
    saw_goaway:           bool               = false,
    retire_conn:          bool               = false,
    await_cont:           bool               = false,
    defer_window_updates: bool               = false,
    body_limit_exceeded:  bool               = false,
    pending_conn_wu:      u32                = 0,
    pending_stream_wu:    u32                = 0,
    max_body_bytes:       u64                = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
    cont_hdr:             http2::FrameHeader = http2::FrameHeader { .. },
    cont_buf:             u8[..65536]        = [],
}

fn build_h2_request_pseudo_headers(
    curr_method: const u8[:],
    current_url: const core::Url&,
    is_https:    bool,
    headers:     const http::HeaderMap&,
) -> http2::PseudoHeaders, bool {
    var pseudo = http2::PseudoHeaders { .. };
    var auth_buf: u8[..300] = [];
    core::format_outgoing_host(current_url, auth_buf);
    let auth_str = auth_buf[..];
    let proto_hdr = http::find_header(headers, ":protocol");
    if curr_method.eq_ascii_fold("CONNECT") && proto_hdr.len == 0 {
        pseudo.has_method = true;
        pseudo.has_authority = true;
        let ok_c = pseudo.method.try_set("CONNECT") && pseudo.authority.try_set(auth_str);
        return pseudo, ok_c;
    }
    let scheme_str: const u8[:] = if is_https { "https" } else { "http" };
    var path_buf: u8[..2048] = [];
    guard format_h2_request_target_path(current_url, path_buf) else { return pseudo, false; }

    pseudo.has_method = true;
    pseudo.has_scheme = true;
    pseudo.has_authority = true;
    pseudo.has_path = true;
    guard pseudo.method.try_set(curr_method) &&
        pseudo.scheme.try_set(scheme_str) &&
        pseudo.authority.try_set(auth_str) &&
        pseudo.path.try_set(path_buf[..]) else {
        return pseudo, false;
    }
    if proto_hdr.len > 0 {
        pseudo.has_protocol = true;
        guard pseudo.protocol.try_set(proto_hdr) else { return pseudo, false; }
    }
    return pseudo, true;
}

fn encode_h2_request<B>(
    curr_method:     const u8[:],
    current_url:     const core::Url&,
    is_https:        bool,
    ctx:             const RequestExecutionContext&,
    enc_dt:          http2::DynamicTable&,
    stream_id:       u32,
    send_preface:    bool,
    out:             B&,
    max_send_window: i64 = rfc::H2_DEFAULT_WINDOW_SIZE,
) -> bool {
    guard ctx.body.len <= max_send_window else { return false; }
    let pseudo, ok_pseudo = build_h2_request_pseudo_headers(
        curr_method, current_url, is_https, ctx.headers,
    );
    guard ok_pseudo else { return false; }

    let saved_dt = copy(enc_dt);
    var committed = false;
    defer if !committed { out.clear(); enc_dt = copy(saved_dt); };
    out.clear();

    if send_preface {
        guard out.try_append(rfc::H2_CLIENT_PREFACE) else { return false; }
        let cli_settings: wire::WireSetting[1] = [
            wire::WireSetting { id: rfc::H2_SETTING_ENABLE_PUSH, val: 0 },
        ];
        guard wire::encode_settings_frame(cli_settings[..], out) else { return false; }
    }
    guard wire::encode_h2_headers_frame_from_map(
        enc_dt, stream_id, pseudo, ctx.headers, ctx.body.len == 0, out, 16384,
    ) else { return false; }
    var rem = ctx.body[..];
    while rem.len > 0 {
        let chunk_len = min(rem.len, rfc::H2_DEFAULT_MAX_FRAME_SIZE as i64);
        guard chunk_len > 0 && chunk_len <= rem.len else { return false; }
        guard wire::encode_data_frame(stream_id, rem[..chunk_len], chunk_len >= rem.len, out) else {
            return false;
        }
        rem = rem[chunk_len..];
    }
    committed = true;
    return true;
}

inline fn apply_h2_server_setting(
    id:     u16,
    val:    u32,
    conn:   net::PooledConnection&,
    enc_dt: http2::DynamicTable&,
    state:  H2RecvState&,
) -> bool {
    if id == rfc::H2_SETTING_ENABLE_PUSH {
        // RFC 9113 Section 6.5.2: Defined Settings - A client MUST treat receipt of
        // SETTINGS_ENABLE_PUSH with any value other than 0 as a connection error of type PROTOCOL_ERROR.
        return val == 0;
    }
    if id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
        guard val <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
        conn.h2_peer_initial_window_size = val;
        return true;
    }
    if id == rfc::H2_SETTING_MAX_FRAME_SIZE {
        return val >= rfc::H2_DEFAULT_MAX_FRAME_SIZE && val <= rfc::H2_MAX_FRAME_SIZE_LIMIT;
    }
    if id == rfc::H2_SETTING_MAX_CONCURRENT_STREAMS {
        if val == 0 {
            state.retire_conn = true;
        } else {
            conn.max_concurrent_streams = min(val as i64, 100) as i32;
        }
        return true;
    }
    if id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
        let clamped = min(val as u64, http2::HPACK_MAX_ARENA_BYTES);
        if clamped < enc_dt.current_max_size {
            enc_dt.max_allowed_size = clamped;
            let _ = http2::update_dynamic_table_max_size(enc_dt, clamped);
            state.retire_conn = true;
        }
        return true;
    }
    return true;
}

fn process_h2_control_frame<B>(
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    conn:    net::PooledConnection&,
    enc_dt:  http2::DynamicTable&,
    state:   H2RecvState&,
    out:     B&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
            return payload.len == 0;
        }
        guard (payload.len % 6) == 0 else { return false; }
        var off: i64 = 0;
        loop {
            guard off >= 0 && off < payload.len else { break; }
            let sid = core::read_be_u16(payload, off);
            let sval = core::read_be_u32(payload, off + 2);
            guard apply_h2_server_setting(sid, sval, conn, enc_dt, state) else { return false; }
            off += 6;
        }
        let ack_hdr = wire::WireFrameHeader {
            length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
        };
        return wire::encode_frame_header(ack_hdr, out);
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        guard payload.len == 8 else { return false; }
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ping_data: u8[8] = [0; 8];
            for i in 8 { ping_data[i] = payload[i]; }
            return wire::encode_ping_frame(ping_data, true, out);
        }
        return true;
    }
    return true;
}

inline fn record_h2_rst_stream_error(payload: const u8[:], resp: http::Response&) {
    guard payload.len >= 4 else { return; }
    let rst_code = core::read_be_u32(payload, 0);
    var rst_buf: u8[..16] = [];
    rst_code.format_u64_dec(rst_buf);
    let _ = http::append_header(resp.trailers, "x-wing-h2-rst-code", rst_buf[..]);
}

inline fn verify_h2_response_content_length(
    resp:      const http::Response&,
    is_head:   bool,
    out_arena: const http::OverflowArena&,
) -> bool {
    if is_head || rfc::is_empty_body_status(resp.status_code) {
        return true;
    }
    let cl_hdr = http::header_spill(resp, out_arena, "Content-Length").trim_lws();
    if cl_hdr.len == 0 {
        return true;
    }
    let cl_val, ok_cl = cl_hdr.parse_u64_dec();
    return ok_cl && (resp.body.len as u64) == cl_val;
}

inline fn update_response_presence_spill(resp: http::Response&, out_arena: const http::OverflowArena&) {
    for &e in resp.headers.entries {
        http::update_response_presence(resp, http::entry_name_spill(resp.headers, out_arena, e));
    }
    for &e in out_arena.spill_entries {
        http::update_response_presence(resp, http::entry_name_spill(resp.headers, out_arena, e));
    }
}

inline fn apply_initial_h2_response_headers(
    hdr:       const http2::FrameHeader&,
    frag:      const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    var pseudo = http2::PseudoHeaders { .. };
    let d_err = wire::decode_hpack_to_map_spill(dec_dt, frag, pseudo, resp.headers, out_arena, 65535, true);
    guard d_err == rfc::H2_ERR_NO_ERROR && pseudo.has_status &&
        pseudo.status != rfc::STATUS_SWITCHING_PROTOCOLS else {
        return H2RecvStatus.Error;
    }
    resp.status_code = pseudo.status;
    update_response_presence_spill(resp, out_arena);
    if pseudo.status >= 100 && pseudo.status < 200 {
        guard (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 else { return H2RecvStatus.Error; }
        resp.headers.clear();
        http::reset_overflow_arena(out_arena);
        resp.presence_mask = 0;
        return H2RecvStatus.Continue;
    }
    if !is_head && !rfc::is_empty_body_status(resp.status_code) {
        let cl_hdr = http::header_spill(resp, out_arena, "Content-Length").trim_lws();
        if cl_hdr.len > 0 {
            let cl_val, ok_cl = cl_hdr.parse_u64_dec();
            guard ok_cl else { return H2RecvStatus.Error; }
            guard cl_val <= state.max_body_bytes else { return H2RecvStatus.BodyTooLarge; }
        }
    }
    state.got_hdrs = true;
    return H2RecvStatus.Continue;
}

fn finish_h2_response_header_block(
    hdr:       const http2::FrameHeader&,
    frag:      const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    if !state.got_hdrs {
        let init_st = apply_initial_h2_response_headers(hdr, frag, is_head, dec_dt, resp, out_arena, state);
        guard init_st == H2RecvStatus.Continue else { return init_st; }
    } else {
        guard (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 else { return H2RecvStatus.Error; }
        var pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        let d_err = wire::decode_hpack_to_map(dec_dt, frag, pseudo, resp.trailers, 8192, true);
        guard d_err == rfc::H2_ERR_NO_ERROR && !pseudo.has_status else { return H2RecvStatus.Error; }
    }
    let saw_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    let end_s = saw_end_stream ||
        (state.got_hdrs && (is_head || rfc::is_empty_body_status(resp.status_code)));
    if end_s {
        guard verify_h2_response_content_length(resp, is_head, out_arena) else { return H2RecvStatus.Error; }
        if !saw_end_stream {
            state.retire_conn = true;
        }
        return H2RecvStatus.Complete;
    }
    return H2RecvStatus.Continue;
}

fn process_h2_response_headers_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    let frag, f_err = http2::extract_headers_frame_payload(hdr, payload);
    guard f_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        state.cont_buf.clear();
        guard state.cont_buf.try_append(frag) else { return H2RecvStatus.Error; }
        state.cont_hdr = hdr;
        state.await_cont = true;
        return H2RecvStatus.Continue;
    }
    return finish_h2_response_header_block(hdr, frag, is_head, dec_dt, resp, out_arena, state);
}

fn process_h2_continuation_frame(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    guard state.await_cont && hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == stream_id else {
        return H2RecvStatus.Error;
    }
    guard state.cont_buf.try_append(payload) else { return H2RecvStatus.Error; }
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        return H2RecvStatus.Continue;
    }
    state.await_cont = false;
    return finish_h2_response_header_block(
        state.cont_hdr, state.cont_buf[..], is_head, dec_dt, resp, out_arena, state,
    );
}

inline fn flush_h2_pending_window_updates<B>(
    stream_id: u32,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    if state.pending_conn_wu > 0 {
        guard wire::encode_window_update_frame(0, state.pending_conn_wu, out_ctrl) else {
            return false;
        }
        state.pending_conn_wu = 0;
    }
    if state.pending_stream_wu > 0 {
        guard wire::encode_window_update_frame(stream_id, state.pending_stream_wu, out_ctrl) else {
            return false;
        }
        state.pending_stream_wu = 0;
    }
    return true;
}

inline fn credit_h2_data_window<B>(
    stream_id: u32,
    frame_len: u32,
    end_d:     bool,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> bool {
    guard frame_len > 0 else { return true; }
    if !state.defer_window_updates {
        guard wire::encode_window_update_frame(0, frame_len, out_ctrl) else { return false; }
        if !end_d {
            guard wire::encode_window_update_frame(stream_id, frame_len, out_ctrl) else { return false; }
        }
        return true;
    }
    let next_conn = core::add_sat_u64(state.pending_conn_wu as u64, frame_len as u64);
    let next_stream = if end_d { 0 } else { core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) };
    if next_conn > (rfc::H2_MAX_WINDOW_SIZE as u64) || next_stream > (rfc::H2_MAX_WINDOW_SIZE as u64) {
        guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else { return false; }
    }
    state.pending_conn_wu = core::add_sat_u64(state.pending_conn_wu as u64, frame_len as u64) as u32;
    state.pending_stream_wu = if end_d {
        0
    } else {
        core::add_sat_u64(state.pending_stream_wu as u64, frame_len as u64) as u32
    };
    return true;
}

fn process_h2_data_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    resp:      http::Response&,
    out_arena: const http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    guard state.got_hdrs else { return H2RecvStatus.Error; }
    let d_slice, d_err = http2::extract_padded_frame_payload(hdr, payload);
    guard d_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
    let next_len = core::add_sat_u64(resp.body.len as u64, d_slice.len as u64);
    guard next_len <= state.max_body_bytes else {
        resp.body.clear();
        return H2RecvStatus.BodyTooLarge;
    }
    resp.body.append(d_slice);
    let end_d = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    guard credit_h2_data_window(stream_id, hdr.length, end_d, state, out_ctrl) else {
        return H2RecvStatus.Error;
    }
    if end_d {
        guard verify_h2_response_content_length(resp, is_head, out_arena) else { return H2RecvStatus.Error; }
    }
    return if end_d { H2RecvStatus.Complete } else { H2RecvStatus.Continue };
}

fn process_h2_non_stream_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus, bool {
    guard rfc::validate_stream_id_association(hdr.stream_id, hdr.frame_type) == rfc::H2_ERR_NO_ERROR else {
        return H2RecvStatus.Error, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE {
        return H2RecvStatus.Error, true;
    }
    if hdr.stream_id == 0 && (hdr.frame_type == rfc::H2_FRAME_SETTINGS || hdr.frame_type == rfc::H2_FRAME_PING) {
        guard process_h2_control_frame(hdr, payload, conn, enc_dt, state, out_ctrl) else {
            return H2RecvStatus.Error, true;
        }
        return H2RecvStatus.Continue, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM && hdr.stream_id == stream_id {
        record_h2_rst_stream_error(payload, resp);
        return H2RecvStatus.Error, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        guard hdr.stream_id == 0 && payload.len >= 8 && (core::read_be_u32(payload, 0) & 0x7FFFFFFF) >= stream_id else {
            return H2RecvStatus.Error, true;
        }
        state.saw_goaway = true;
        return H2RecvStatus.Continue, true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return H2RecvStatus.Error, true; }
        let inc = (core::read_be_u32(payload, 0) & 0x7FFFFFFF) as i64;
        guard inc > 0 else { return H2RecvStatus.Error, true; }
        if hdr.stream_id == 0 {
            let next_win = core::add_sat_i64(conn.h2_peer_conn_send_window, inc);
            guard next_win <= rfc::H2_MAX_WINDOW_SIZE else {
                return H2RecvStatus.Error, true;
            }
            conn.h2_peer_conn_send_window = next_win;
        }
        return H2RecvStatus.Continue, true;
    }
    if hdr.stream_id != stream_id {
        let is_stateful_frame = hdr.frame_type == rfc::H2_FRAME_HEADERS ||
            hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE ||
            hdr.frame_type == rfc::H2_FRAME_CONTINUATION ||
            hdr.frame_type == rfc::H2_FRAME_DATA;
        guard !is_stateful_frame else { return H2RecvStatus.Error, true; }
        return H2RecvStatus.Continue, true;
    }
    return H2RecvStatus.Continue, false;
}

fn process_h2_data_frame_tx<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    resp:      http::Response&,
    out_arena: const http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    let saved_body_len = resp.body.len;
    let saved_conn_wu = state.pending_conn_wu;
    let saved_stream_wu = state.pending_stream_wu;
    var committed = false;
    defer if !committed {
        resp.body.resize(saved_body_len);
        state.pending_conn_wu = saved_conn_wu;
        state.pending_stream_wu = saved_stream_wu;
    };
    let st = process_h2_data_frame(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    committed = true;
    return st;
}

fn process_h2_headers_frame_tx(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    is_head:   bool,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
) -> H2RecvStatus {
    let saved_resp = copy(resp);
    let saved_dt = copy(dec_dt);
    let saved_got_hdrs = state.got_hdrs;
    let saved_retire_conn = state.retire_conn;
    let saved_await_cont = state.await_cont;
    let saved_cont_hdr = state.cont_hdr;
    var committed = false;
    defer if !committed {
        resp = copy(saved_resp);
        dec_dt = copy(saved_dt);
        state.got_hdrs = saved_got_hdrs;
        state.retire_conn = saved_retire_conn;
        state.await_cont = saved_await_cont;
        state.cont_hdr = saved_cont_hdr;
        state.cont_buf.clear();
        http::reset_overflow_arena(out_arena);
    };
    let st = process_h2_response_headers_frame(hdr, payload, is_head, dec_dt, resp, out_arena, state);
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    committed = true;
    return st;
}

fn process_h2_response_frame<B>(
    hdr:       const http2::FrameHeader&,
    payload:   const u8[:],
    stream_id: u32,
    is_head:   bool,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B&,
) -> H2RecvStatus {
    if state.await_cont {
        return process_h2_continuation_frame(hdr, payload, stream_id, is_head, dec_dt, resp, out_arena, state);
    }
    guard hdr.frame_type != rfc::H2_FRAME_CONTINUATION else { return H2RecvStatus.Error; }
    let ctrl_st, handled = process_h2_non_stream_frame(
        hdr, payload, stream_id, conn, enc_dt, resp, state, out_ctrl,
    );
    if handled {
        return ctrl_st;
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return process_h2_data_frame_tx(hdr, payload, stream_id, is_head, resp, out_arena, state, out_ctrl);
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        return process_h2_headers_frame_tx(hdr, payload, is_head, dec_dt, resp, out_arena, state);
    }
    return H2RecvStatus.Continue;
}

fn drain_h2_response_frames<B1, B2>(
    rx_accum:  B1&,
    stream_id: u32,
    is_head:   bool,
    conn:      net::PooledConnection&,
    enc_dt:    http2::DynamicTable&,
    dec_dt:    http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    out_ctrl:  B2&,
) -> H2RecvStatus {
    var consumed: i64 = 0;
    defer rx_accum.compact_wire_buffer(consumed);
    let prev_defer = state.defer_window_updates;
    state.defer_window_updates = true;
    defer state.defer_window_updates = prev_defer;
    while consumed >= 0 && consumed <= rx_accum.len && rx_accum.len - consumed >= 9 {
        let hdr, h_err = http2::parse_frame_header(rx_accum[consumed..], 16384);
        guard h_err == rfc::H2_ERR_NO_ERROR else { return H2RecvStatus.Error; }
        let frame_total = 9 + (hdr.length as i64);
        guard rx_accum.len - consumed >= frame_total else { break; }
        let pay_start = consumed + 9;
        let pay_end = consumed + frame_total;
        guard pay_start >= 0 && pay_start <= pay_end && pay_end <= rx_accum.len else {
            return H2RecvStatus.Error;
        }
        let payload = rx_accum[pay_start..pay_end];
        consumed = pay_end;
        let st = process_h2_response_frame(
            hdr, payload, stream_id, is_head, conn, enc_dt, dec_dt, resp, out_arena, state, out_ctrl,
        );
        guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
        if st == H2RecvStatus.Complete {
            guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else {
                return H2RecvStatus.Error;
            }
            return H2RecvStatus.Complete;
        }
    }
    guard flush_h2_pending_window_updates(stream_id, state, out_ctrl) else {
        return H2RecvStatus.Error;
    }
    return H2RecvStatus.Continue;
}

inline fn rollback_h2_response_preserving_rst(
    resp:                http::Response&,
    saved_resp:          const http::Response&,
    body_limit_exceeded: bool = false,
) {
    let rst_val = http::trailer(resp, "x-wing-h2-rst-code");
    var rst_copy: u8[..16] = [];
    let has_rst = rst_val.len > 0 && rst_copy.try_set(rst_val);
    resp = copy(saved_resp);
    resp.body_limit_exceeded = body_limit_exceeded;
    if has_rst {
        let _ = http::append_header(resp.trailers, "x-wing-h2-rst-code", rst_copy[..]);
    }
}

fn pump_h2_response_frames(
    conn:      net::PooledConnection&,
    rx_accum:  u8[..65536]&,
    stream_id: u32,
    is_head:   bool,
    hpack_enc: http2::DynamicTable&,
    hpack_dec: http2::DynamicTable&,
    resp:      http::Response&,
    out_arena: http::OverflowArena&,
    state:     H2RecvState&,
    ctrl_out:  u8[..4096]&,
) -> H2RecvStatus {
    ctrl_out.clear();
    let st = drain_h2_response_frames(
        rx_accum, stream_id, is_head, conn, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
    );
    guard st != H2RecvStatus.Error && st != H2RecvStatus.BodyTooLarge else { return st; }
    if ctrl_out.len > 0 {
        if !wing::send_all(conn.transport, ctrl_out[..]) {
            guard st == H2RecvStatus.Complete else {
                return H2RecvStatus.Error;
            }
            state.retire_conn = true;
        }
    }
    return st;
}

fn run_h2_recv_frame_loop(
    conn:        net::PooledConnection&,
    rx_accum:    u8[..65536]&,
    stream_id:   u32,
    is_head:     bool,
    eff_timeout: u32,
    hpack_enc:   http2::DynamicTable&,
    hpack_dec:   http2::DynamicTable&,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
    state:       H2RecvState&,
) -> bool {
    let deadline_ns = wing::calc_body_deadline_ns(eff_timeout);
    var chunk:    u8[4096]   = [0; 4096];
    var ctrl_out: u8[..4096] = [];
    for _ in 4096 {
        if rx_accum.len >= 9 {
            let st_pre = pump_h2_response_frames(
                conn, rx_accum, stream_id, is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
            );
            if st_pre == H2RecvStatus.BodyTooLarge {
                state.body_limit_exceeded = true;
                return false;
            }
            guard st_pre != H2RecvStatus.Error else { return false; }
            if st_pre == H2RecvStatus.Complete { return true; }
        }
        let step_tmo, ok_tmo = wing::next_body_step_timeout_ms(deadline_ns, eff_timeout);
        guard ok_tmo else { return false; }
        let n = conn.transport.recv_slice(chunk[..], step_tmo);
        if n > 0 {
            guard n <= chunk.len && rx_accum.try_append(chunk[..n]) else { return false; }
        }
        let st = pump_h2_response_frames(
            conn, rx_accum, stream_id, is_head, hpack_enc, hpack_dec, resp, out_arena, state, ctrl_out,
        );
        if st == H2RecvStatus.BodyTooLarge {
            state.body_limit_exceeded = true;
            return false;
        }
        guard st != H2RecvStatus.Error else { return false; }
        if st == H2RecvStatus.Complete { return true; }
        if n <= 0 { return false; }
    }
    return false;
}

fn recv_h2_response_loop(
    conn:           net::PooledConnection&,
    stream_id:      u32,
    is_head:        bool,
    eff_timeout:    u32,
    resp:           http::Response&,
    out_arena:      http::OverflowArena&,
    max_body_bytes: u64 = wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
) -> bool {
    let hpack_idx, is_new_hpack = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 else { return false; }
    if is_new_hpack { http2::reset_hpack_slot(hpack_idx); }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let hpack_dec .= http2::hpack_dec_slot(hpack_idx);
    let saved_resp = copy(resp);
    let saved_dt = copy(hpack_dec);
    var state = H2RecvState { max_body_bytes: wing::resolve_max_body_bytes(max_body_bytes), .. };
    var committed = false;
    defer if !committed {
        rollback_h2_response_preserving_rst(resp, saved_resp, state.body_limit_exceeded);
        hpack_dec = copy(saved_dt);
        http::reset_overflow_arena(out_arena);
    };
    var rx_accum: u8[..65536] = [];
    if conn.rx_buf.len > 0 {
        guard rx_accum.try_append(conn.rx_buf[..]) else { return false; }
        conn.rx_buf.clear();
    }
    let is_done = run_h2_recv_frame_loop(
        conn, rx_accum, stream_id, is_head, eff_timeout, hpack_enc, hpack_dec, resp, out_arena, state,
    );
    guard state.got_hdrs && is_done && !state.await_cont else { return false; }
    guard conn.rx_buf.try_set(rx_accum[..]) else { return false; }
    if state.saw_goaway || state.retire_conn {
        conn.no_new_exchanges = true;
    }
    committed = true;
    return true;
}

fn dispatch_pooled_h2_hop(
    session:     client::Session&,
    conn_id:     i32,
    curr_method: const u8[:],
    ctx:         RequestExecutionContext&,
    current_url: const core::Url&,
    is_https:    bool,
    origin_buf:  const u8[:],
    curr_path:   const u8[:],
    now_sec:     i64,
    now_ns:      i64,
    resp:        http::Response&,
    out_arena:   http::OverflowArena&,
) -> bool {
    let c_idx: i64 = session.pool.find_connection_index(conn_id);
    var released = false;
    defer if !released { session.pool.close_pooled_connection(conn_id); };
    guard c_idx >= 0 && c_idx < session.pool.conns.len else { return false; }

    let conn .= session.pool.conns[c_idx];
    let stream_id = conn.next_h2_stream_id;
    guard stream_id > 0 && stream_id <= rfc::H2_MAX_STREAM_ID && (stream_id & 1) == 1 else {
        conn.no_new_exchanges = true;
        return false;
    }
    let hpack_idx, is_new_hpack = net::acquire_hpack_slot_id(conn);
    guard hpack_idx >= 0 else { return false; }
    if is_new_hpack { http2::reset_hpack_slot(hpack_idx); }
    let hpack_enc .= http2::hpack_enc_slot(hpack_idx);
    let send_preface = !conn.h2_preface_sent;
    let peer_stream_win: i64 = conn.h2_peer_initial_window_size;
    let max_send_win = min(peer_stream_win, conn.h2_peer_conn_send_window);
    var wire_out: u8[..65536] = [];
    guard encode_h2_request(
        curr_method, current_url, is_https, ctx, hpack_enc, stream_id, send_preface, wire_out, max_send_win,
    ) else {
        return false;
    }
    guard wing::send_all(conn.transport, wire_out[..]) else {
        return false;
    }
    conn.h2_peer_conn_send_window = core::sub_sat_i64(conn.h2_peer_conn_send_window, ctx.body.len);
    conn.h2_preface_sent = true;
    let next_sid = core::add_sat_u64(stream_id, 2);
    if next_sid > rfc::H2_MAX_STREAM_ID {
        conn.next_h2_stream_id = 0x80000001;
        conn.no_new_exchanges = true;
    } else {
        conn.next_h2_stream_id = next_sid as u32;
    }
    http::reset_response(resp);
    http::reset_overflow_arena(out_arena);
    let _ = resp.protocol.try_set("HTTP/2");
    let eff_timeout = calc_phase_timeout_ms(session.read_timeout_ms, session.timeout_ms, ctx.timeout_ms);
    let max_body_bytes: u64 = if session.max_response_body_bytes > 0 {
        session.max_response_body_bytes as u64
    } else {
        wing::DEFAULT_MAX_RESPONSE_BODY_BYTES
    };
    let is_head = curr_method == "HEAD";
    guard recv_h2_response_loop(conn, stream_id, is_head, eff_timeout, resp, out_arena, max_body_bytes) else {
        return false;
    }
    resp.effective_url = copy(current_url.href);
    http::copy_headers(ctx.headers, resp.sent_headers);
    if !conn.no_new_exchanges {
        session.pool.release_connection(conn_id, now_ns);
        released = true;
    }
    return true;
}

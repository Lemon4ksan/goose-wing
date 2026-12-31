// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/2 inbound frame validators and decoders (RFC 9113 SETTINGS, WINDOW_UPDATE, HEADERS, DATA).
// ============================================================================
// Internal HTTP/2 Inbound Frame Decoders (server/h2_mux_frames_internal.goose)
// ----------------------------------------------------------------------------
//   SETTINGS / WINDOW_UPDATE / HEADERS / CONTINUATION / DATA frames
//     -> pseudo-header & flow-control checks -> spill slabs / RST_STREAM
//
// Usage:
//   let err = server_internal::process_ingress_headers(sess, hdr, pay, out);
//   server_internal::flush_pending_ingress_windows(sess, out);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core;
import rfc.http;
import rfc.h2;
import http.headers;
import http.request;
import http.response;
import http2.framing;
import http2.hpack;
import http2.connection;
import .router;
import .pool;
import .pipeline;
import .pipeline_internal;
import .router_internal;
import .h2_mux_types_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace server = wing_server;

const MAX_H2_CONN_SPILL_SLABS: i64 = 16;

inline fn count_active_conn_spill_slabs(sess: const H2ServerSession&) -> i64 {
    var count: i64 = 0;
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if st.active && st.spill_slab_idx >= 0 {
            count++;
        }
    }
    return count;
}

// Emits RST_STREAM while debiting `sess.conn.reset_limiter` (MadeYouReset defense).
// Sends GOAWAY(ENHANCE_YOUR_CALM) and returns false when the reset budget is exhausted or `out_wire` is full.
fn emit_rate_limited_rst_stream<B>(
    sess:       H2ServerSession&,
    stream_id:  u32,
    error_code: u32,
    out_wire:   B&,
) -> bool {
    let now_ms = (max(0, core::sim_now_ns()) as u64) / 1000000;
    guard core::token_bucket_consume(sess.conn.reset_limiter, now_ms) else {
        let _ = emit_goaway(sess, rfc::H2_ERR_ENHANCE_YOUR_CALM, out_wire);
        return false;
    }
    return emit_rst_stream(stream_id, error_code, out_wire);
}

fn rst_and_terminate_stream<B>(
    sess:       H2ServerSession&,
    pipeline:   server::ServerPipelineConfig&,
    stream_id:  u32,
    error_code: u32,
    out_wire:   B&,
) -> bool {
    let ok_rst = emit_rate_limited_rst_stream(sess, stream_id, error_code, out_wire);
    terminate_server_stream(sess, pipeline, stream_id);
    return ok_rst;
}

inline fn validate_request_pseudo_headers(
    pseudo:                  const http2::PseudoHeaders&,
    end_stream:              bool,
    enable_connect_protocol: u32 = 1,
) -> bool {
    guard !(end_stream && pseudo.has_content_length && pseudo.content_length_val != 0) else { return false; }
    let is_connect = pseudo.has_method && pseudo.method[..] == "CONNECT";
    if pseudo.has_protocol {
        return is_connect && enable_connect_protocol == 1
            && pseudo.has_scheme && pseudo.has_path && pseudo.has_authority;
    }
    if is_connect {
        return pseudo.has_authority && !pseudo.has_scheme && !pseudo.has_path;
    }
    return pseudo.has_method && pseudo.has_scheme && pseudo.has_path;
}

fn process_ingress_window_update<B>(
    sess:          H2ServerSession&,
    pipeline:      server::ServerPipelineConfig&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    guard frame_payload.len == 4 else { return true; }
    let raw_inc = goose_core::read_be_u32(frame_payload, 0);
    let inc = raw_inc & 0x7FFFFFFF;
    if hdr.stream_id != 0 && ((hdr.stream_id & 1) == 0 || hdr.stream_id > sess.conn.last_peer_stream_id) {
        // RFC 9113 §5.1: Frame other than HEADERS or PRIORITY on idle stream is connection error PROTOCOL_ERROR
        // RFC 9113 §6.4: RST_STREAM frames MUST NOT be sent for an idle stream
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return false;
    }
    let wu_err = http2::apply_window_update(sess.conn, hdr.stream_id, inc);
    guard wu_err != rfc::H2_ERR_NO_ERROR else { return true; }
    if hdr.stream_id == 0 || http2::is_conn_error_on_window_update(sess.conn, hdr.stream_id) {
        emit_goaway(sess, wu_err, out_wire);
        return false;
    }
    return rst_and_terminate_stream(sess, pipeline, hdr.stream_id, wu_err, out_wire);
}

// Invariant(hpack-min-size-update): Records the minimum SETTINGS_HEADER_TABLE_SIZE seen before
// the next HEADERS so emit_pending_dyn_size_updates emits min then final; removing desyncs peer
// eviction (RFC 7541 Section 4.2).
inline fn apply_header_table_size_setting(sess: H2ServerSession&, param_val: u32) {
    let allowed_max = min(param_val as u64, http2::HPACK_MAX_ARENA_BYTES);
    let clamped_i64 = allowed_max as i64;
    sess.hpack_enc.max_allowed_size = allowed_max;
    if !sess.pending_dyn_size_update || allowed_max < sess.pending_min_dyn_size {
        sess.pending_min_dyn_size = allowed_max;
    }
    if !sess.pending_dyn_size_update || clamped_i64 < sess.min_pending_max_size {
        sess.min_pending_max_size = clamped_i64;
    }
    if sess.hpack_enc.current_max_size != allowed_max {
        sess.hpack_enc.current_max_size = allowed_max;
        http2::evict_until(sess.hpack_enc, allowed_max);
        sess.pending_dyn_size_update = true;
    }
}

inline fn active_streams_fit_window_delta(
    conn:         const http2::Connection&,
    cur_init_win: i64,
    new_init_win: i64,
) -> bool {
    guard new_init_win <= rfc::H2_MAX_WINDOW_SIZE else { return false; }
    let delta = new_init_win - cur_init_win;
    for &stream in conn.streams {
        if stream.active && stream.state != http2::StreamState.Closed {
            guard stream.send_window + delta <= rfc::H2_MAX_WINDOW_SIZE else {
                return false;
            }
        }
    }
    return true;
}

// RFC 9113 Section 6.5: SETTINGS - validates all 6-byte parameters before mutating session state.
// Defense(rfc9218-prio-setting): Validates all SETTINGS atomically and forbids toggling
// H2_SETTING_NO_RFC7540_PRIORITIES once set; removing lets peers switch priority modes
// mid-connection (RFC 9218 Section 2.1).
fn check_ingress_settings_frame(sess: const H2ServerSession&, frame_payload: const u8[:]) -> u32 {
    var sim_peer_win = sess.conn.peer_initial_window_size;
    var sim_win_updates = sess.conn.initial_window_update_count;
    var sim_no_prio_set = sess.conn.peer_no_rfc7540_set;
    var sim_no_prio = sess.conn.no_rfc7540_priorities;
    var rem = frame_payload;
    while rem.len >= 6 {
        let param_id = goose_core::read_be_u16(rem, 0);
        let param_val = goose_core::read_be_u32(rem, 2);
        rem = rem[6..];
        let val_err = http2::validate_settings_parameter(param_id, param_val, false);
        guard val_err == rfc::H2_ERR_NO_ERROR else { return val_err; }
        if param_id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            guard active_streams_fit_window_delta(sess.conn, sim_peer_win, param_val) else {
                return rfc::H2_ERR_FLOW_CONTROL_ERROR;
            }
            guard sim_win_updates < 16 else { return rfc::H2_ERR_ENHANCE_YOUR_CALM; }
            sim_win_updates++;
            sim_peer_win = param_val;
        } else if param_id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES {
            let no_prio = (param_val == 1);
            if sim_no_prio_set && no_prio != sim_no_prio {
                return rfc::H2_ERR_PROTOCOL_ERROR;
            }
            sim_no_prio = no_prio;
            sim_no_prio_set = true;
        }
    }
    guard rem.len == 0 else { return rfc::H2_ERR_FRAME_SIZE_ERROR; }
    return rfc::H2_ERR_NO_ERROR;
}

// RFC 9113 Section 6.9.2: Initial Flow-Control Window Size - Applies the delta between
// the server's advertised window and the 65,535 default to streams opened before SETTINGS ACK.
inline fn apply_pre_ack_stream_window_delta(sess: H2ServerSession&) {
    let win_delta = sess.conn.local_initial_window_size - rfc::H2_DEFAULT_WINDOW_SIZE;
    for &st in sess.conn.streams {
        if st.active && st.state != http2::StreamState.Closed {
            st.recv_window += win_delta;
        }
    }
}

fn process_ingress_settings<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
        guard hdr.length == 0 else {
            let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
            return false;
        }
        guard sess.pending_settings_ack else {
            let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
            return false;
        }
        sess.pending_settings_ack = false;
        if !sess.client_settings_acked {
            sess.client_settings_acked = true;
            apply_pre_ack_stream_window_delta(sess);
        }
        http2::ack_control_frame_flushed(sess.conn);
        return true;
    }

    let pre_err = check_ingress_settings_frame(sess, frame_payload);
    guard pre_err == rfc::H2_ERR_NO_ERROR else {
        let _ = emit_goaway(sess.conn.last_peer_stream_id, pre_err, out_wire);
        return false;
    }
    var rem = frame_payload;
    while rem.len >= 6 {
        let param_id = goose_core::read_be_u16(rem, 0);
        let param_val = goose_core::read_be_u32(rem, 2);
        rem = rem[6..];
        if param_id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            let _ = http2::apply_peer_initial_window_size_delta(sess.conn, param_val);
        } else if param_id == rfc::H2_SETTING_MAX_FRAME_SIZE {
            sess.conn.peer_max_frame_size = param_val;
        } else if param_id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
            apply_header_table_size_setting(sess, param_val);
        } else if param_id == rfc::H2_SETTING_NO_RFC7540_PRIORITIES {
            sess.conn.no_rfc7540_priorities = (param_val == 1);
            sess.conn.peer_no_rfc7540_set = true;
        }
    }
    // Defense(cve-2019-9515): Cap un-drained SETTINGS ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES.
    // Counter is already incremented in http2::on_ingress_frame_header; do not double-count.
    if sess.conn.pending_control_frames > http2::MAX_PENDING_CTRL_FRAMES {
        let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_ENHANCE_YOUR_CALM, out_wire);
        return false;
    }
    return emit_settings_ack(out_wire);
}

// Invariant(rfc9218-prio-header): Applies Priority request header only when no explicit
// PRIORITY_UPDATE arrived; removing drops initial priority or overrides a newer PRIORITY_UPDATE
// (RFC 9218 Section 5).
inline fn apply_request_priority_header(
    conn:      http2::Connection&,
    stream_id: u32,
    headers:   const http::HeaderMap&,
) {
    let s_idx, found = http2::find_stream_idx(conn, stream_id);
    if found && s_idx >= 0 && s_idx < conn.streams.len && conn.streams[s_idx].has_explicit_priority_update {
        return;
    }
    let prio_hdr = http::get_header(headers, "priority");
    guard prio_hdr.len > 0 else { return; }
    let parsed_prio, ok_prio = http::parse_priority(prio_hdr, false);
    if ok_prio {
        let _ = http2::apply_priority_update(conn, stream_id, parsed_prio);
    }
}

// Strips optional PADDED and PRIORITY prefixes from an HTTP/2 HEADERS payload (RFC 9113 Section 6.2).
//
// Example:
//   hdr.flags = H2_FLAG_PADDED, frame_payload = "\x02abc\x00\x00"
//   returns: "abc", ok = true
fn extract_h2_headers_fragment<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> const u8[:], bool {
    var block_start: i64 = 0;
    var block_end:   i64 = frame_payload.len;
    if (hdr.flags & rfc::H2_FLAG_PADDED) != 0 {
        guard frame_payload.len >= 1 else {
            emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
            return "", false;
        }
        let pad_len = frame_payload[0] as i64;
        guard pad_len < frame_payload.len else {
            emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
            return "", false;
        }
        block_start = 1;
        block_end = goose_core::sub_sat_i64(block_end, pad_len);
    }
    if (hdr.flags & rfc::H2_FLAG_PRIORITY) != 0 {
        guard goose_core::sub_sat_i64(block_end, block_start) >= 5 else {
            emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
            return "", false;
        }
        let dep_raw = goose_core::read_be_u32(frame_payload, block_start) & 0x7FFFFFFF;
        if !sess.conn.no_rfc7540_priorities && dep_raw == hdr.stream_id {
            // RFC 9113 Section 5.3.1: Stream Dependencies - Still decompress HPACK block (RFC 9113 Section 4.3).
            sess.header_accum_rejected_err = rfc::H2_ERR_PROTOCOL_ERROR;
        }
        block_start = goose_core::add_sat_i64(block_start, 5);
    }
    guard block_start >= 0 && block_start <= block_end && block_end <= frame_payload.len else { return "", true; }
    return frame_payload[block_start..block_end], true;
}

inline fn clear_h2_header_accumulator(sess: H2ServerSession&) {
    sess.header_accum_stream_id = 0;
    sess.conn.continuation_stream_id = 0;
    sess.header_accumulator.clear();
}

inline fn sync_conn_stream_on_trailer(conn: http2::Connection&, stream_id: u32) {
    let c_idx, c_found = http2::find_stream_idx(conn, stream_id);
    guard c_found && c_idx >= 0 && c_idx < conn.streams.len else { return; }
    let cs .= conn.streams[c_idx];
    cs.trailers_received = true;
    cs.state = http2::StreamState.HalfClosedRemote;
}

inline fn append_h2_headers_checked(src: const http::HeaderMap&, dst: http::HeaderMap&) -> bool {
    for &e in src.entries {
        let name = http::entry_name(src, e);
        guard name.len > 0 else { continue; }
        guard dst.append_header(name, http::entry_value(src, e)) else {
            return false;
        }
        if (e.flags & http::HEADER_FLAG_SENSITIVE) != 0 && dst.entries.len > 0 {
            dst.entries[dst.entries.len - 1].flags |= http::HEADER_FLAG_SENSITIVE;
        }
    }
    return true;
}

inline fn apply_h2_trailer_block<B>(
    sess:         H2ServerSession&,
    pipeline:     server::ServerPipelineConfig&,
    stream_id:    u32,
    dec_headers:  const http::HeaderMap&,
    is_cancelled: bool,
    out_wire:     B&,
) -> bool {
    guard !is_cancelled else { return true; }
    let s_idx = find_active_h2_stream_by_id(sess, stream_id);
    let p_idx = h2_stream_pool_idx(sess, s_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return true; }
    guard validate_decoded_map_bounds(dec_headers) else {
        return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
    }
    let st .= g_h2_srv_streams[p_idx].value;
    if dec_headers.entries.len > 0 {
        let ext_i = ensure_h2_stream_ext(st);
        guard ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len else {
            return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        guard append_h2_headers_checked(dec_headers, g_h2_srv_stream_ext[ext_i].value.trailers) else {
            return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
    }
    st.body_received = true;
    st.phase = H2StreamPhase.HalfClosedRemote;
    sync_conn_stream_on_trailer(sess.conn, stream_id);
    return true;
}

inline fn sync_conn_stream_on_request(
    sess:      H2ServerSession&,
    stream_id: u32,
    pseudo:    const http2::PseudoHeaders&,
) {
    let c_idx, c_found = http2::find_stream_idx(sess.conn, stream_id);
    guard c_found && c_idx >= 0 && c_idx < sess.conn.streams.len else { return; }
    let cs .= sess.conn.streams[c_idx];
    // RFC 9113 Section 6.9.2: Before client ACKs server SETTINGS, allow default 65,535B stream window.
    if !sess.client_settings_acked {
        cs.recv_window = rfc::H2_DEFAULT_WINDOW_SIZE;
    }
    if pseudo.has_content_length {
        cs.declared_content_length = pseudo.content_length_val;
    }
}

struct H2HeaderCommitFlags {
    is_trailer:   bool = false,
    end_stream:   bool = false,
    is_cancelled: bool = false,
    clear_accum:  bool = false,
}

inline fn apply_h2_request_block<B>(
    sess:        H2ServerSession&,
    pipeline:    server::ServerPipelineConfig&,
    stream_id:   u32,
    pseudo:      const http2::PseudoHeaders&,
    dec_headers: const http::HeaderMap&,
    flags:       H2HeaderCommitFlags,
    out_wire:    B&,
) -> bool {
    guard validate_request_pseudo_headers(pseudo, flags.end_stream, sess.conn.enable_connect_protocol) else {
        // RFC 9113 Section 8.1.1: Malformed Messages - Invalid pseudo-headers trigger PROTOCOL_ERROR.
        return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
    }
    guard !flags.is_cancelled else {
        terminate_server_stream(sess, pipeline, stream_id);
        return true;
    }
    let s_idx, found = find_or_alloc_stream(sess, stream_id);
    let p_idx = if found { h2_stream_pool_idx(sess, s_idx as i64) } else { -1 };
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else {
        if (stream_id & 1) == 1 && stream_id > sess.conn.last_peer_stream_id
            && !(sess.conn.goaway_received || sess.conn.goaway_sent) {
            sess.conn.last_peer_stream_id = stream_id;
        }
        return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_REFUSED_STREAM, out_wire);
    }
    let st .= g_h2_srv_streams[p_idx].value;
    guard validate_decoded_map_bounds(dec_headers) && apply_decoded_pseudo_to_stream(st, pseudo) &&
        append_h2_headers_checked(dec_headers, st.headers) else {
        return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
    }
    apply_request_priority_header(sess.conn, stream_id, dec_headers);
    sync_conn_stream_on_request(sess, stream_id, pseudo);
    if pseudo.has_content_length {
        st.declared_content_length = pseudo.content_length_val;
    }
    if flags.end_stream {
        st.body_received = true;
        st.phase = H2StreamPhase.HalfClosedRemote;
    }
    return true;
}

// Defense(h2-max-header-list-size): Passes sess.conn.max_header_list_size to decode_hpack_to_map
// instead of a literal 16384; removing ignores server max_header_bytes settings.
fn commit_decoded_h2_header_block<B>(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    stream_id: u32,
    hdr_block: const u8[:],
    flags:     H2HeaderCommitFlags,
    out_wire:  B&,
) -> bool {
    var pseudo = http2::PseudoHeaders { is_trailer: flags.is_trailer, .. };
    var dec_headers = http::HeaderMap { .. };
    let dec_err = http2::decode_hpack_to_map(
        sess.conn.hpack_dec,
        hdr_block,
        pseudo,
        dec_headers,
        sess.conn.max_header_list_size,
        sess.header_accum_rejected_err == 0,
    );
    if flags.clear_accum { clear_h2_header_accumulator(sess); }
    let rej_err = sess.header_accum_rejected_err;
    sess.header_accum_rejected_err = 0;
    if dec_err == rfc::H2_ERR_COMPRESSION_ERROR || dec_err == rfc::H2_ERR_ENHANCE_YOUR_CALM {
        emit_goaway(sess, dec_err, out_wire);
        return false;
    }
    let stream_err = if rej_err != 0 { rej_err } else { dec_err };
    guard stream_err == rfc::H2_ERR_NO_ERROR else {
        return rst_and_terminate_stream(sess, pipeline, stream_id, stream_err, out_wire);
    }
    if flags.is_trailer {
        return apply_h2_trailer_block(sess, pipeline, stream_id, dec_headers, flags.is_cancelled, out_wire);
    }
    return apply_h2_request_block(sess, pipeline, stream_id, pseudo, dec_headers, flags, out_wire);
}

inline fn detect_h2_trailer_and_reject(
    sess: H2ServerSession&,
    hdr:  const http2::FrameHeader&,
) -> bool {
    let s_idx = find_active_h2_stream_by_id(sess, hdr.stream_id);
    let p_idx = h2_stream_pool_idx(sess, s_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return false; }
    let st .= g_h2_srv_streams[p_idx].value;
    guard st.headers_received else { return false; }
    if st.body_received {
        sess.header_accum_rejected_err = rfc::H2_ERR_STREAM_CLOSED;
    } else if (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 {
        sess.header_accum_rejected_err = rfc::H2_ERR_PROTOCOL_ERROR;
    }
    return true;
}

fn process_ingress_headers<B>(
    sess:              H2ServerSession&,
    pipeline:          server::ServerPipelineConfig&,
    hdr:               const http2::FrameHeader&,
    frame_payload:     const u8[:],
    cancelled_streams: const u32[:],
    out_wire:          B&,
) -> bool {
    let is_cancelled = cancelled_streams.contains(hdr.stream_id);
    sess.header_accum_rejected_err = 0;
    let fragment, ok_frag = extract_h2_headers_fragment(sess, hdr, frame_payload, out_wire);
    guard ok_frag else { return false; }
    let is_trailer = detect_h2_trailer_and_reject(sess, hdr);
    let end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
        sess.header_accumulator.clear();
        sess.header_accum_stream_id = hdr.stream_id;
        sess.header_accum_end_stream = end_stream;
        sess.header_accum_is_trailer = is_trailer;
        if sess.header_accumulator.try_set(fragment) { return true; }
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
        return false;
    }
    let cflags = H2HeaderCommitFlags {
        is_trailer:   is_trailer,
        end_stream:   end_stream,
        is_cancelled: is_cancelled,
        clear_accum:  false,
    };
    return commit_decoded_h2_header_block(sess, pipeline, hdr.stream_id, fragment, cflags, out_wire);
}

fn process_ingress_continuation<B>(
    sess:              H2ServerSession&,
    pipeline:          server::ServerPipelineConfig&,
    hdr:               const http2::FrameHeader&,
    frame_payload:     const u8[:],
    cancelled_streams: const u32[:],
    out_wire:          B&,
) -> bool {
    guard hdr.stream_id == sess.header_accum_stream_id else { return true; }
    let is_cancelled = cancelled_streams.contains(hdr.stream_id);
    guard sess.header_accumulator.try_append(frame_payload) else {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
        return false;
    }
    guard (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0 else { return true; }
    let cflags = H2HeaderCommitFlags {
        is_trailer:   sess.header_accum_is_trailer,
        end_stream:   sess.header_accum_end_stream,
        is_cancelled: is_cancelled,
        clear_accum:  true,
    };
    return commit_decoded_h2_header_block(
        sess, pipeline, hdr.stream_id, sess.header_accumulator[..], cflags, out_wire,
    );
}

// RFC 9113 Section 6.9: WINDOW_UPDATE - Window credit increment when promoting 16 KiB stream to 64 KiB spill slab
const H2_SLAB_WINDOW_INCREMENT: u32 = 49152;

// RFC 9113 Section 6.1: DATA - Reassembles ingress stream payload with chained 64 KiB slab promotion.
//
// Example:
//   sess.streams[s_idx].spill_slab_idx = -1, payload.len = 16384, stream_id = 1
//   returns: true, true (promoted to slab)
fn append_to_spill_slab_chain(
    pool:    SpillSlabPool&,
    st:      H2ServerStream&,
    payload: const u8[:],
) -> bool {
    var rem = payload;
    while rem.len > 0 {
        let taken, ok_app = spill_slab_append_avail(pool, st.spill_tail_idx, rem);
        guard ok_app else { return false; }
        if taken > 0 {
            guard taken <= rem.len else { return false; }
            rem = rem[taken..];
            continue;
        }
        let next_idx = acquire_spill_slab(pool);
        guard next_idx >= 0 && next_idx < 16 else { return false; }
        spill_slab_set_next(pool, st.spill_tail_idx, next_idx);
        st.spill_tail_idx = next_idx;
    }
    return true;
}

fn process_stream_data_ingress<B>(
    sess:           H2ServerSession&,
    pool:           SpillSlabPool&,
    s_idx:          i32,
    payload:        const u8[:],
    stream_id:      u32,
    out_wire:       B&,
    max_body_bytes: i64 = 1048576,
) -> bool, bool {
    let p_idx = h2_stream_pool_idx(sess, s_idx as i64);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return false, true; }
    let st .= g_h2_srv_streams[p_idx].value;

    let total_bytes = goose_core::add_sat_i64(st.body_bytes_len, payload.len);
    let body_cap = if max_body_bytes > 0 { min(max_body_bytes, 1048576) } else { 1048576 };
    guard total_bytes <= body_cap else {
        return false, emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_CANCEL, out_wire);
    }
    if st.spill_slab_idx < 0 && total_bytes <= H2_SERVER_STREAM_INLINE_BODY_CAP {
        guard append_h2_inline_body(st, payload, total_bytes) else {
            return false, emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_REFUSED_STREAM, out_wire);
        }
        return true, true;
    }

    if st.spill_slab_idx < 0 {
        guard count_active_conn_spill_slabs(sess) < MAX_H2_CONN_SPILL_SLABS &&
            spill_h2_inline_body(pool, st) else {
            return false, emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_REFUSED_STREAM, out_wire);
        }
    }

    if core::monotonic_now().as_nanos() > st.slab_lease_deadline_ns {
        return false, emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_CANCEL, out_wire);
    }

    guard append_to_spill_slab_chain(pool, st, payload) else {
        return false, emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_CANCEL, out_wire);
    }
    st.body_bytes_len = total_bytes;
    return true, true;
}

// Defense(h2-conn-window-leak): Replenishes connection receive window on stream-level DATA errors
// and resets; removing wedges the connection after 65,535 B (RFC 9113 Section 6.9).
inline fn replenish_conn_window_direct<B>(sess: H2ServerSession&, length: u32, out_wire: B&) {
    guard length > 0 else { return; }
    if emit_window_update(0, length, out_wire) {
        sess.conn.conn_recv_window = goose_core::add_sat_i64(sess.conn.conn_recv_window, length as i64);
    } else {
        sess.conn.unclaimed_recv_window = goose_core::add_sat_i64(sess.conn.unclaimed_recv_window, length as i64);
    }
}

inline fn replenish_closed_stream_conn_window<B>(
    sess:     H2ServerSession&,
    data_len: u32,
    out_wire: B&,
) -> bool {
    sess.conn.conn_recv_window = goose_core::sub_sat_i64(sess.conn.conn_recv_window, data_len as i64);
    guard sess.conn.conn_recv_window >= 0 else {
        let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FLOW_CONTROL_ERROR, out_wire);
        return false;
    }
    replenish_conn_window_direct(sess, data_len, out_wire);
    return true;
}

// Defense(h2-no-end-stream-wu): Skips stream window updates when is_end_stream is set and checks
// !st.body_received before deferred flush; removing sends redundant WINDOW_UPDATE on half-closed
// streams (RFC 9113 Section 6.9).
inline fn replenish_ingress_data_windows<B>(
    sess:               H2ServerSession&,
    s_idx:              i32,
    stream_id:          u32,
    frame_len:          u32,
    skip_stream_window: bool,
    out_wire:           B&,
) {
    guard frame_len > 0 else { return; }
    let f_len = frame_len as i64;
    let threshold: i64 = if sess.conn.coalesce_window_updates && sess.conn.local_initial_window_size > 0 {
        ((sess.conn.local_initial_window_size as u64) >> 1) as i64
    } else {
        1
    };
    sess.conn.unclaimed_recv_window = goose_core::add_sat_i64(sess.conn.unclaimed_recv_window, f_len);
    if !sess.defer_ingress_window_updates && sess.conn.unclaimed_recv_window >= threshold {
        let conn_inc = sess.conn.unclaimed_recv_window;
        if emit_window_update(0, conn_inc as u32, out_wire) {
            sess.conn.conn_recv_window = goose_core::add_sat_i64(sess.conn.conn_recv_window, conn_inc);
            sess.conn.unclaimed_recv_window = 0;
        }
    }
    guard !skip_stream_window else { return; }
    let p_idx = h2_stream_pool_idx(sess, s_idx as i64);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return; }
    let st .= g_h2_srv_streams[p_idx].value;
    st.unclaimed_local_window = goose_core::add_sat_i64(st.unclaimed_local_window, f_len);
    guard !sess.defer_ingress_window_updates && st.unclaimed_local_window >= threshold else { return; }
    let st_inc = st.unclaimed_local_window;
    guard emit_window_update(stream_id, st_inc as u32, out_wire) else { return; }
    st.unclaimed_local_window = 0;
    let c_idx, c_found = http2::find_stream_idx(sess.conn, stream_id);
    guard c_found else { return; }
    let c_slot = c_idx as i64;
    if c_slot >= 0 && c_slot < sess.conn.streams.len {
        let cs .= sess.conn.streams[c_slot];
        cs.recv_window = goose_core::add_sat_i64(cs.recv_window, st_inc);
    }
}

// Emits deferred connection- and stream-level ingress WINDOW_UPDATE frames after stream dispatch
// so HEADERS/DATA frames precede flow-control replenishment (RFC 9113 & h2spec 4.2 #1).
fn flush_pending_ingress_windows<B>(sess: H2ServerSession&, out_wire: B&) {
    let threshold: i64 = if sess.conn.coalesce_window_updates && sess.conn.local_initial_window_size > 0 {
        ((sess.conn.local_initial_window_size as u64) >> 1) as i64
    } else {
        1
    };
    if sess.conn.unclaimed_recv_window >= threshold {
        let conn_inc = sess.conn.unclaimed_recv_window;
        if emit_window_update(0, conn_inc as u32, out_wire) {
            sess.conn.conn_recv_window = goose_core::add_sat_i64(sess.conn.conn_recv_window, conn_inc);
            sess.conn.unclaimed_recv_window = 0;
        }
    }
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        guard st.active && !st.body_received && st.unclaimed_local_window >= threshold else { continue; }
        let st_inc = st.unclaimed_local_window;
        guard emit_window_update(st.stream_id, st_inc as u32, out_wire) else { continue; }
        st.unclaimed_local_window = 0;
        let c_idx, c_found = http2::find_stream_idx(sess.conn, st.stream_id);
        guard c_found else { continue; }
        let c_slot = c_idx as i64;
        if c_slot >= 0 && c_slot < sess.conn.streams.len {
            let cs .= sess.conn.streams[c_slot];
            let rw = cs.recv_window;
            cs.recv_window = if rw <= goose_core::I64_MAX - st_inc { rw + st_inc } else { goose_core::I64_MAX };
        }
    }
}

// Strips optional PADDED byte range from an HTTP/2 DATA payload (RFC 9113 Section 6.1).
//
// Example:
//   hdr.flags = H2_FLAG_PADDED, frame_payload = "\x02hi\x00\x00"
//   returns: "hi", ok = true
fn extract_h2_data_payload_slice<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> const u8[:], bool {
    guard (hdr.flags & rfc::H2_FLAG_PADDED) != 0 else { return frame_payload, true; }
    guard frame_payload.len >= 1 else {
        let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
        return "", false;
    }
    let pad_len = frame_payload[0] as i64;
    guard pad_len < frame_payload.len else {
        let _ = emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return "", false;
    }
    let d_end = goose_core::sub_sat_i64(frame_payload.len, pad_len);
    guard d_end >= 1 && d_end <= frame_payload.len else { return "", true; }
    return frame_payload[1..d_end], true;
}

inline fn finalize_h2_data_end_stream<B>(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    st:        H2ServerStream&,
    stream_id: u32,
    out_wire:  B&,
) -> bool {
    let ext_i = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
    let actual_len = if st.spill_slab_idx >= 0 {
        st.body_bytes_len
    } else if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
        g_h2_srv_stream_ext[ext_i].value.body.len
    } else {
        0
    };
    if st.declared_content_length >= 0 && st.declared_content_length != actual_len {
        return rst_and_terminate_stream(sess, pipeline, stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
    }
    st.body_received = true;
    st.phase = H2StreamPhase.HalfClosedRemote;
    return true;
}

inline fn handle_h2_data_flow_error<B>(
    sess:     H2ServerSession&,
    pipeline: server::ServerPipelineConfig&,
    hdr:      const http2::FrameHeader&,
    flow_err: u32,
    out_wire: B&,
) -> bool {
    if flow_err == rfc::H2_ERR_STREAM_CLOSED || flow_err == rfc::H2_ERR_PROTOCOL_ERROR {
        guard rst_and_terminate_stream(sess, pipeline, hdr.stream_id, flow_err, out_wire) else {
            return false;
        }
        replenish_conn_window_direct(sess, hdr.length, out_wire);
        return true;
    }
    emit_goaway(sess, flow_err, out_wire);
    terminate_server_stream(sess, pipeline, hdr.stream_id);
    return false;
}

fn reject_closed_data_stream<B>(
    sess:      H2ServerSession&,
    stream_id: u32,
    frame_len: u32,
    out_wire:  B&,
) -> i32, bool, bool {
    guard replenish_closed_stream_conn_window(sess, frame_len, out_wire) else { return -1, false, false; }
    let ok_rst = emit_rate_limited_rst_stream(sess, stream_id, rfc::H2_ERR_STREAM_CLOSED, out_wire);
    return -1, false, ok_rst;
}

fn resolve_open_h2_data_stream<B>(
    sess:     H2ServerSession&,
    pipeline: server::ServerPipelineConfig&,
    hdr:      const http2::FrameHeader&,
    out_wire: B&,
) -> i32, bool, bool {
    let s_idx = find_active_h2_stream_by_id(sess, hdr.stream_id);
    let p_idx = h2_stream_pool_idx(sess, s_idx);
    if p_idx < 0 || p_idx >= g_h2_srv_streams.len {
        if (hdr.stream_id & 1) == 1 && hdr.stream_id <= sess.conn.last_peer_stream_id {
            return reject_closed_data_stream(sess, hdr.stream_id, hdr.length, out_wire);
        }
        emit_goaway(sess, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return -1, false, false;
    }
    if g_h2_srv_streams[p_idx].value.body_received {
        terminate_server_stream(sess, pipeline, hdr.stream_id);
        return reject_closed_data_stream(sess, hdr.stream_id, hdr.length, out_wire);
    }
    return s_idx as i32, true, true;
}

inline fn emit_slab_promotion_window_update<B>(
    sess:      H2ServerSession&,
    stream_id: u32,
    out_wire:  B&,
) {
    guard emit_window_update(stream_id, H2_SLAB_WINDOW_INCREMENT, out_wire) else { return; }
    let c_idx, c_found = http2::find_stream_idx(sess.conn, stream_id);
    if c_found && c_idx >= 0 && c_idx < sess.conn.streams.len {
        let cs .= sess.conn.streams[c_idx];
        cs.recv_window = goose_core::add_sat_i64(cs.recv_window, H2_SLAB_WINDOW_INCREMENT);
    }
}

fn process_ingress_data<B>(
    sess:          H2ServerSession&,
    pipeline:      server::ServerPipelineConfig&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    let data_slice, ok_pad = extract_h2_data_payload_slice(sess, hdr, frame_payload, out_wire);
    guard ok_pad else { return false; }

    let s_idx, ready, conn_ok = resolve_open_h2_data_stream(sess, pipeline, hdr, out_wire);
    guard ready else { return conn_ok; }
    let p_idx = h2_stream_pool_idx(sess, s_idx as i64);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return true; }
    let st .= g_h2_srv_streams[p_idx].value;

    let d_len = data_slice.len;
    let flow_err = http2::on_data_frame_received(sess.conn, hdr, d_len as u32);
    if flow_err != rfc::H2_ERR_NO_ERROR {
        return handle_h2_data_flow_error(sess, pipeline, hdr, flow_err, out_wire);
    }

    let had_slab = st.spill_slab_idx >= 0;
    if d_len > 0 {
        let data_ok, data_conn_ok = process_stream_data_ingress(
            sess, pipeline.slab_pool, s_idx, data_slice, hdr.stream_id, out_wire, pipeline.max_body_bytes,
        );
        if !data_ok {
            terminate_server_stream(sess, pipeline, hdr.stream_id);
            guard data_conn_ok else { return false; }
            replenish_conn_window_direct(sess, hdr.length, out_wire);
            return true;
        }
    }
    let promoted_now = !had_slab && st.spill_slab_idx >= 0;
    let is_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    if promoted_now && !is_end_stream {
        emit_slab_promotion_window_update(sess, hdr.stream_id, out_wire);
    }
    replenish_ingress_data_windows(sess, s_idx, hdr.stream_id, hdr.length, promoted_now || is_end_stream, out_wire);
    if is_end_stream {
        return finalize_h2_data_end_stream(sess, pipeline, st, hdr.stream_id, out_wire);
    }
    return true;
}

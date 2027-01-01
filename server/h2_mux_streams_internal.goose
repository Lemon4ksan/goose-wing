// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/2 stream dispatch, async pipeline integration, response flushing, and ingress loop.
// ============================================================================
// Internal HTTP/2 Stream Dispatch & Ingress (server/h2_mux_streams_internal.goose)
// ----------------------------------------------------------------------------
//   ingest_h2_server_frames -> next_ready_h2_stream -> execute_h2_stream_async
//     -> complete_pending_h2_stream_response -> emit_h2_stream_response / tails
//   H1 upgrade probe -> try_upgrade_h1_to_h2c
//
// Usage:
//   let ok = server_internal::handle_h2_server_ingress(sess, in_wire, out, stage);
//   let idx = server_internal::next_ready_h2_stream(sess);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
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
import .sni;
import .h2_mux_types_internal;
import .h2_mux_frames_internal;

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

// ---- Complete Ingress Frame Processing & Pipeline Dispatch ---------------

// Processes incoming HTTP/2 wire data, executing complete streams through the server pipeline.
// Returns (total_bytes_consumed, success)
// Scans wire frames in batch to record stream IDs cancelled by RST_STREAM (CVE-2023-44487).
fn collect_cancelled_streams(
    sess:              const H2ServerSession&,
    wire:              const u8[:],
    offset:            i64,
    cancelled_streams: u32[..128]&,
) {
    guard offset >= 0 && offset <= wire.len else { return; }
    var rem = wire[offset..];
    while rem.len >= 9 {
        let sc_hdr, sc_err = http2::parse_frame_header(rem[..9], sess.conn.local_max_frame_size);
        guard sc_err == rfc::H2_ERR_NO_ERROR else { break; }
        let sc_tot = 9 + (sc_hdr.length as i64);
        guard sc_tot <= rem.len else { break; }
        if sc_hdr.frame_type == rfc::H2_FRAME_RST_STREAM && sc_hdr.stream_id != 0 && sc_hdr.length == 4 {
            guard cancelled_streams.try_push(sc_hdr.stream_id) else { break; }
        }
        rem = rem[sc_tot..];
    }
}

fn process_ingress_goaway<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    guard hdr.stream_id == 0 else {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return false;
    }
    guard frame_payload.len >= 8 else {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
        return false;
    }
    let last_stream_id = goose_core::read_be_u32(frame_payload, 0) & 0x7FFFFFFF;
    let err_code = goose_core::read_be_u32(frame_payload, 4);
    sess.conn.is_server = true;
    let ga_err = http2::apply_goaway(sess.conn, last_stream_id, err_code);
    guard ga_err == rfc::H2_ERR_NO_ERROR else {
        emit_goaway(sess.conn.last_peer_stream_id, ga_err, out_wire);
        return false;
    }
    return true;
}

inline fn process_ingress_priority<B>(
    sess:          H2ServerSession&,
    pipeline:      server::ServerPipelineConfig&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    guard frame_payload.len == 5 else {
        // RFC 9113 §6.3: PRIORITY with length other than 5 is stream error FRAME_SIZE_ERROR
        return rst_and_terminate_stream(sess, pipeline, hdr.stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
    }
    let dep_raw = goose_core::read_be_u32(frame_payload, 0) & 0x7FFFFFFF;
    if !sess.conn.no_rfc7540_priorities && dep_raw == hdr.stream_id {
        // RFC 9113 §5.3.1: Stream cannot depend on itself -> stream error PROTOCOL_ERROR
        return rst_and_terminate_stream(sess, pipeline, hdr.stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
    }
    return true;
}

inline fn process_ingress_ping<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    guard frame_payload.len == 8 else { return true; }
    if (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
        // Defense(cve-2019-9512): Cap un-drained PING ACKs per ingress batch at MAX_PENDING_CTRL_FRAMES.
        // Counter is already incremented in http2::on_ingress_frame_header; do not double-count.
        if sess.conn.pending_control_frames > http2::MAX_PENDING_CTRL_FRAMES {
            let _ = emit_goaway(sess, rfc::H2_ERR_ENHANCE_YOUR_CALM, out_wire);
            return false;
        }
        var opaque: u8[8] = [0; 8];
        opaque[..].copy_from(frame_payload);
        return emit_ping_ack(opaque, out_wire);
    }
    let rx_opaque = goose_core::read_be_u64(frame_payload, 0);
    if sess.conn.shutdown_notice_sent && !sess.conn.goaway_sent && rx_opaque == sess.conn.shutdown_ping_opaque {
        let _ = emit_goaway(sess, rfc::H2_ERR_NO_ERROR, out_wire);
    }
    return true;
}

inline fn process_ingress_priority_update<B>(
    sess:          H2ServerSession&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    let now_ms = (max(0, core::sim_now_ns()) as u64) / 1000000;
    guard core::token_bucket_consume(sess.conn.reset_limiter, now_ms) else {
        emit_goaway(sess, rfc::H2_ERR_ENHANCE_YOUR_CALM, out_wire);
        return false;
    }
    let prio_stream_id, prio_param, prio_err = http2::parse_priority_update_payload(frame_payload, false);
    if prio_err != rfc::H2_ERR_NO_ERROR || (prio_stream_id & 1) == 0 {
        let final_err = if prio_err != rfc::H2_ERR_NO_ERROR { prio_err } else { rfc::H2_ERR_PROTOCOL_ERROR };
        emit_goaway(sess, final_err, out_wire);
        return false;
    }
    let ap_err = http2::apply_priority_update(sess.conn, prio_stream_id, prio_param);
    guard ap_err == rfc::H2_ERR_NO_ERROR else {
        emit_goaway(sess, ap_err, out_wire);
        return false;
    }
    return true;
}

inline fn process_ingress_rst_stream(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    stream_id: u32,
) {
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        guard st.active && st.stream_id == stream_id else { continue; }
        if st.spill_slab_idx >= 0 {
            release_spill_slab_chain(pipeline.slab_pool, st.spill_slab_idx);
        }
        detach_h2_stream_at(sess, i);
    }
}

fn dispatch_ingress_frame<B>(
    sess:              H2ServerSession&,
    pipeline:          server::ServerPipelineConfig&,
    hdr:               const http2::FrameHeader&,
    frame_payload:     const u8[:],
    cancelled_streams: const u32[:],
    out_wire:          B&,
) -> bool {
    return match hdr.frame_type {
        rfc::H2_FRAME_SETTINGS => process_ingress_settings(sess, hdr, frame_payload, out_wire),
        rfc::H2_FRAME_GOAWAY => process_ingress_goaway(sess, hdr, frame_payload, out_wire),
        rfc::H2_FRAME_PING => process_ingress_ping(sess, hdr, frame_payload, out_wire),
        rfc::H2_FRAME_PRIORITY => process_ingress_priority(sess, pipeline, hdr, frame_payload, out_wire),
        rfc::H2_FRAME_PRIORITY_UPDATE => process_ingress_priority_update(sess, frame_payload, out_wire),
        rfc::H2_FRAME_WINDOW_UPDATE => process_ingress_window_update(sess, pipeline, hdr, frame_payload, out_wire),
        rfc::H2_FRAME_RST_STREAM => {
            process_ingress_rst_stream(sess, pipeline, hdr.stream_id);
            true
        },
        rfc::H2_FRAME_HEADERS => {
            process_ingress_headers(sess, pipeline, hdr, frame_payload, cancelled_streams, out_wire)
        },
        rfc::H2_FRAME_CONTINUATION => {
            process_ingress_continuation(sess, pipeline, hdr, frame_payload, cancelled_streams, out_wire)
        },
        rfc::H2_FRAME_DATA => process_ingress_data(sess, pipeline, hdr, frame_payload, out_wire),
        _ => true,
    };
}

inline fn copy_stream_headers_and_trailers(st: const H2ServerStream&, req: http::Request&) -> bool {
    if st.authority.len > 0 && !http::has_header(st.headers, "host") {
        guard http::append_header(req.headers, "host", st.authority[..]) else { return false; }
        req.presence_mask |= http::HDR_PRESENCE_HOST;
    }
    for &e in st.headers.entries {
        let name = http::entry_name(st.headers, e);
        let val = http::entry_value(st.headers, e);
        guard http::append_header(req.headers, name, val) else { return false; }
        let known_id = http::identify_known_header(name);
        req.presence_mask |= http::header_id_to_bit(known_id);
    }
    let ext_i = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
    if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
        http::append_all_headers(g_h2_srv_stream_ext[ext_i].value.trailers, req.trailers);
    }
    return true;
}

fn close_conn_stream(conn: http2::Connection&, target_stream_id: u32) {
    let c_idx, c_found = http2::find_stream_idx(conn, target_stream_id);
    guard c_found && c_idx >= 0 && c_idx < conn.streams.len else { return; }
    conn.streams[c_idx].state = http2::StreamState.Closed;
    http2::release_active_stream_slot(conn, c_idx, target_stream_id);
    http2::sync_stream_urgency_node(conn, c_idx);
}

inline fn complete_server_stream_response(
    sess:             H2ServerSession&,
    stream_idx:       i64,
    st:               H2ServerStream&,
    target_stream_id: u32,
) {
    st.response_sent = true;
    st.phase = H2StreamPhase.Closed;
    close_conn_stream(sess.conn, target_stream_id);
    detach_h2_stream_at(sess, stream_idx);
}

fn flush_pending_slab_stream<B>(
    sess:             H2ServerSession&,
    pipeline:         server::ServerPipelineConfig&,
    st:               H2ServerStream&,
    target_stream_id: u32,
    has_trailers:     bool,
    out_wire:         B&,
) -> bool {
    let now_ns = core::monotonic_now().as_nanos();
    if st.slab_lease_deadline_ns > 0 && now_ns > st.slab_lease_deadline_ns {
        if !rst_and_terminate_stream(sess, pipeline, target_stream_id, rfc::H2_ERR_CANCEL, out_wire) {
            let _ = emit_goaway(sess, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        return false;
    }
    for _ in 16 {
        let s_idx = st.spill_slab_idx;
        guard s_idx >= 0 && s_idx < 16 else { break; }
        let slab_bytes = spill_slab_data(pipeline.slab_pool, s_idx);
        let nxt = spill_slab_next(pipeline.slab_pool, s_idx);
        let is_final_slab = nxt < 0;
        let sent = emit_response_data(
            sess, target_stream_id, slab_bytes, sess.conn.peer_max_frame_size,
            out_wire, is_final_slab && !has_trailers,
        );
        if sent < slab_bytes.len {
            spill_slab_compact_data(pipeline.slab_pool, s_idx, sent);
            return false;
        }
        release_spill_slab(pipeline.slab_pool, s_idx);
        st.spill_slab_idx = nxt;
        if nxt < 0 {
            st.spill_tail_idx = -1;
            return true;
        }
    }
    return st.spill_slab_idx < 0;
}

inline fn flush_pending_inline_body<B>(
    sess:             H2ServerSession&,
    ext_i:            i64,
    target_stream_id: u32,
    has_trailers:     bool,
    out_wire:         B&,
) -> bool {
    guard ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len else { return true; }
    let ext_body .= g_h2_srv_stream_ext[ext_i].value.body;
    let sent = emit_response_data(
        sess, target_stream_id, ext_body[..], sess.conn.peer_max_frame_size, out_wire, !has_trailers,
    );
    if sent < ext_body.len {
        ext_body.compact_wire_buffer(sent);
        return false;
    }
    ext_body.clear();
    return true;
}

inline fn flush_pending_trailers<B>(
    sess:             H2ServerSession&,
    ext_i:            i64,
    target_stream_id: u32,
    out_wire:         B&,
) -> bool {
    guard ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len else { return true; }
    return try_emit_response_trailers(sess, target_stream_id, g_h2_srv_stream_ext[ext_i].value.trailers, out_wire);
}

fn flush_pending_server_stream<B>(
    sess:       H2ServerSession&,
    pipeline:   server::ServerPipelineConfig&,
    stream_idx: i64,
    out_wire:   B&,
) {
    let p_idx = h2_stream_pool_idx(sess, stream_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return; }
    let st .= g_h2_srv_streams[p_idx].value;
    let target_stream_id = st.stream_id;

    // Enforce SpillSlab lease expiry even when peer send quota is 0 so stalled peers cannot pin slabs.
    if st.spill_slab_idx >= 0 && st.slab_lease_deadline_ns > 0 &&
        core::monotonic_now().as_nanos() > st.slab_lease_deadline_ns {
        if !rst_and_terminate_stream(sess, pipeline, target_stream_id, rfc::H2_ERR_CANCEL, out_wire) {
            let _ = emit_goaway(sess, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        return;
    }

    let has_trailers = st.pending_has_trailers;
    let ext_i = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
    let has_inline_body = ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len &&
        g_h2_srv_stream_ext[ext_i].value.body.len > 0;
    if st.spill_slab_idx >= 0 || has_inline_body {
        guard http2::compute_stream_send_quota(sess.conn, target_stream_id) > 0 else { return; }
        let flushed = if st.spill_slab_idx >= 0 {
            flush_pending_slab_stream(sess, pipeline, st, target_stream_id, has_trailers, out_wire)
        } else {
            flush_pending_inline_body(sess, ext_i, target_stream_id, has_trailers, out_wire)
        };
        guard flushed else { return; }
    }
    // RFC 9113 Section 6.9: Trailing HEADERS frames are exempt from flow control.
    if has_trailers {
        guard flush_pending_trailers(sess, ext_i, target_stream_id, out_wire) else { return; }
    }
    complete_server_stream_response(sess, stream_idx, st, target_stream_id);
}

// Defense(h2-body-spill-isolation): Spills >8 KiB response tails into SpillSlabPool and resets
// stream on exhaustion; removing drops or corrupts unsent HTTP/2 response bodies.
inline fn stash_pending_response_body(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    st:        H2ServerStream&,
    rem_slice: const u8[:],
) -> bool {
    if rem_slice.len <= H2_SERVER_STREAM_INLINE_BODY_CAP {
        let ext_i = ensure_h2_stream_ext(st);
        if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len &&
            g_h2_srv_stream_ext[ext_i].value.body.try_set(rem_slice) {
            return true;
        }
    }
    guard count_active_conn_spill_slabs(sess) < MAX_H2_CONN_SPILL_SLABS else { return false; }
    return lease_spill_slab_with_data(pipeline.slab_pool, st, rem_slice);
}

inline fn stash_pending_trailers(st: H2ServerStream&, trailers: const http::HeaderMap&, has_trailers: bool) {
    if has_trailers {
        let ext_i = ensure_h2_stream_ext(st);
        if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
            let ext_tr .= g_h2_srv_stream_ext[ext_i].value.trailers;
            ext_tr.reset_for_keep_alive();
            http::append_all_headers(trailers, ext_tr);
            st.pending_has_trailers = true;
            return;
        }
    }
    let ext_i = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
    if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
        g_h2_srv_stream_ext[ext_i].value.trailers.reset_for_keep_alive();
    }
    st.pending_has_trailers = false;
    maybe_release_h2_stream_ext_if_empty(st);
}

inline fn buffer_unsent_response_tail<B>(
    sess:             H2ServerSession&,
    pipeline:         server::ServerPipelineConfig&,
    st:               H2ServerStream&,
    target_stream_id: u32,
    sent:             i64,
    res:              const http::Response&,
    has_trailers:     bool,
    out_wire:         B&,
) -> bool {
    let safe_sent = min(max(sent, 0), res.body.len);
    guard safe_sent >= 0 && safe_sent <= res.body.len else { return false; }
    let tail = res.body[safe_sent..];
    if !stash_pending_response_body(sess, pipeline, st, tail) {
        let ok_rst = rst_and_terminate_stream(sess, pipeline, target_stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        if !ok_rst {
            let _ = emit_goaway(sess, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        return ok_rst;
    }
    stash_pending_trailers(st, res.trailers, has_trailers);
    return true;
}

fn emit_h2_stream_response<B>(
    sess:             H2ServerSession&,
    pipeline:         server::ServerPipelineConfig&,
    stream_idx:       i64,
    st:               H2ServerStream&,
    target_stream_id: u32,
    res:              const http::Response&,
    out_wire:         B&,
) -> bool {
    let has_body = res.body.len > 0 && !rfc::is_empty_body_status(res.status_code);
    let has_trailers = res.trailers.entries.len > 0;
    guard try_emit_response_headers(sess, target_stream_id, res, !has_body && !has_trailers, out_wire) else {
        let ok_rst = rst_and_terminate_stream(sess, pipeline, target_stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        if !ok_rst {
            let _ = emit_goaway(sess, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        return ok_rst;
    }
    st.headers_sent = true;
    if has_body {
        let sent = emit_response_data(
            sess, target_stream_id, res.body[..], sess.conn.peer_max_frame_size, out_wire, !has_trailers,
        );
        if sent < res.body.len {
            return buffer_unsent_response_tail(
                sess, pipeline, st, target_stream_id, sent, res, has_trailers, out_wire,
            );
        }
    }
    if has_trailers && !try_emit_response_trailers(sess, target_stream_id, res.trailers, out_wire) {
        stash_pending_trailers(st, res.trailers, true);
        return true;
    }
    complete_server_stream_response(sess, stream_idx, st, target_stream_id);
    return true;
}

fn next_ready_h2_stream(sess: const H2ServerSession&) -> i64 {
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if st.active && !st.response_sent && !st.headers_sent &&
           !st.pending_async && st.headers_received && st.body_received {
            return i;
        }
    }
    return -1;
}

fn flush_h2_stream_tails<B>(
    sess:     H2ServerSession&,
    pipeline: server::ServerPipelineConfig&,
    out_wire: B&,
) {
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if st.active && !st.response_sent && st.headers_sent {
            flush_pending_server_stream(sess, pipeline, i, out_wire);
        }
    }
}

// Strips an optional port suffix from an already-trimmed authority or host slice.
//
// Example:
//   trimmed = "[::1]:8080" -> "[::1]"
//   trimmed = "example.com:8080" -> "example.com"
inline fn extract_authority_host(trimmed: const u8[:]) -> const u8[:] {
    if trimmed[0] == '[' {
        let head, _, ok_b = trimmed.split_once_byte(']');
        if ok_b && head.len > 0 && head.len < trimmed.len {
            return trimmed[..head.len + 1];
        }
        return trimmed;
    }
    let head, _, ok_c = trimmed.rsplit_once_byte(':');
    return if ok_c && head.len > 0 { head } else { trimmed };
}

inline fn strip_authority_port_and_dot(raw: const u8[:]) -> const u8[:] {
    let trimmed = raw.trim_lws();
    guard trimmed.len > 0 else { return ""; }
    let host_only = extract_authority_host(trimmed);
    return if host_only.len > 1 && host_only[host_only.len - 1] == '.' {
        host_only[..^1]
    } else {
        host_only
    };
}

inline fn h2_stream_conflicts_with_sni(
    tls_sni:   const u8[:],
    authority: const u8[:],
    headers:   const http::HeaderMap&,
) -> bool {
    let sni_host = strip_authority_port_and_dot(tls_sni);
    guard sni_host.len > 0 else { return false; }
    let raw_auth = if authority.len > 0 { authority } else { http::find_header(headers, rfc::HEADER_HOST) };
    let auth_host = strip_authority_port_and_dot(raw_auth);
    guard auth_host.len > 0 else { return true; }
    return !auth_host.eq_ascii_fold(sni_host);
}

// Defense(h2-body-spill-isolation): Clears st.body after copying into out_req.body and releases
// spill slabs; removing leaks client request bytes into response DATA on partial send.
inline fn load_h2_stream_body(
    pipeline: server::ServerPipelineConfig&,
    st:       H2ServerStream&,
    out_req:  http::Request&,
) -> bool {
    if st.spill_slab_idx >= 0 {
        var cur = st.spill_slab_idx;
        for _ in 16 {
            guard cur >= 0 && cur < 16 else { break; }
            out_req.body.append(spill_slab_data(pipeline.slab_pool, cur));
            let nxt = spill_slab_next(pipeline.slab_pool, cur);
            release_spill_slab(pipeline.slab_pool, cur);
            cur = nxt;
        }
        st.spill_slab_idx = -1;
        st.spill_tail_idx = -1;
    } else {
        let ext_i = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
        if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
            let ext_body .= g_h2_srv_stream_ext[ext_i].value.body;
            let body_n = ext_body.len;
            guard body_n >= 0 && body_n <= ext_body.len else { return false; }
            out_req.body.append(ext_body[..body_n]);
            ext_body.clear();
            maybe_release_h2_stream_ext_if_empty(st);
        }
    }
    return true;
}

fn h2_session_stream_sni_conflict(
    sess:        const H2ServerSession&,
    authority:   const u8[:],
    req_headers: const http::HeaderMap&,
) -> bool {
    if sess.tls_sni.len > 0 {
        return h2_stream_conflicts_with_sni(sess.tls_sni[..], authority, req_headers);
    }
    guard sess.is_tls_conn && server::sni_registry_count(sess.sni_registry) > 0 else { return false; }
    let raw_h = if authority.len > 0 { authority } else { http::find_header(req_headers, rfc::HEADER_HOST) };
    let norm_h = strip_authority_port_and_dot(raw_h);
    let _, has_vhost = server::resolve_sni_registry(sess.sni_registry, norm_h);
    return has_vhost;
}

fn execute_h2_stream_async<Stage, B>(
    sess:       H2ServerSession&,
    stream_idx: i64,
    pipeline:   server::ServerPipelineConfig&,
    timer:      server_internal::ConnectionTimer&,
    client_ip:  const u8[:],
    now_ms:     u64,
    wake_token: core::WakeToken,
    out_req:    http::Request&,
    out_res:    http::Response&,
    out_sctx:   server::ServerStageCtx&,
    out_wire:   B&,
    stage:      Stage&,
) -> server::PipelineOutcome {
    let p_idx = h2_stream_pool_idx(sess, stream_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else {
        return server::PipelineOutcome.RateLimited;
    }
    let st .= g_h2_srv_streams[p_idx].value;
    let target_stream_id = st.stream_id;
    server::reset_server_request_fast(out_req);
    // Defense(h2-https-transport): Derive is_https from actual TLS transport (not peer-forged :scheme on h2c).
    out_req.is_https = sess.is_tls_conn && !st.scheme[..].eq_ascii_fold("http");
    out_req.body_consumed = false;
    out_req.tainted_origin = false;
    let _ = out_req.method.try_set(st.method[..]);
    let _ = out_req.url.try_set(st.path[..]);
    guard copy_stream_headers_and_trailers(st, out_req) else {
        if !rst_and_terminate_stream(sess, pipeline, target_stream_id, rfc::H2_ERR_INTERNAL_ERROR, out_wire) {
            let _ = emit_goaway(sess, rfc::H2_ERR_INTERNAL_ERROR, out_wire);
        }
        return server::PipelineOutcome.RateLimited;
    }
    guard load_h2_stream_body(pipeline, st, out_req) else {
        return server::PipelineOutcome.RateLimited;
    }

    server_internal::reset_server_response_fast(out_res);
    out_res.status_code = 0;
    if h2_session_stream_sni_conflict(sess, st.authority[..], out_req.headers) {
        out_res.status_code = rfc::STATUS_MISDIRECTED_REQUEST;
        emit_h2_stream_response(sess, pipeline, stream_idx, st, target_stream_id, out_res, out_wire);
        return server::PipelineOutcome.Handled;
    }
    var future = server_internal::new_inline_handler_future(0);
    let now_ns = goose_core::mul_sat_u64(now_ms, 1000000);
    out_sctx = server::ServerStageCtx { wake_token: wake_token, now_ns: now_ns, .. };
    let outcome = server::execute_server_pipeline_async(
        pipeline, timer, client_ip, out_req, now_ns, out_res, future, out_sctx, stage,
    );
    if outcome == server::PipelineOutcome.Pending {
        st.pending_async = true;
        return server::PipelineOutcome.Pending;
    }
    if out_res.status_code <= 0 {
        out_res.status_code = rfc::STATUS_INTERNAL_SERVER_ERROR;
    }
    emit_h2_stream_response(sess, pipeline, stream_idx, st, target_stream_id, out_res, out_wire);
    return outcome;
}

fn complete_pending_h2_stream_response<Stage, B>(
    sess:             H2ServerSession&,
    target_stream_id: u32,
    pipeline:         server::ServerPipelineConfig&,
    now_ms:           u64,
    req:              const http::Request&,
    sctx:             server::ServerStageCtx&,
    out_wire:         B&,
    stage:            Stage&,
) -> bool {
    let stream_idx = find_active_h2_stream_by_id(sess, target_stream_id);
    let p_idx = h2_stream_pool_idx(sess, stream_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len && g_h2_srv_streams[p_idx].value.pending_async else {
        return false;
    }
    let st .= g_h2_srv_streams[p_idx].value;
    st.pending_async = false;

    var res = http::Response { .. };
    let now_ns = goose_core::mul_sat_u64(now_ms, 1000000);
    let _ = server::resume_server_pipeline_egress(pipeline, req, now_ns, sctx, res, stage);
    if res.status_code <= 0 {
        res.status_code = rfc::STATUS_INTERNAL_SERVER_ERROR;
    }
    emit_h2_stream_response(sess, pipeline, stream_idx, st, target_stream_id, res, out_wire);
    return true;
}

fn dispatch_ready_server_streams<Stage, B>(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    timer:     server_internal::ConnectionTimer&,
    client_ip: const u8[:],
    now_ms:    u64,
    out_wire:  B&,
    stage:     Stage&,
) -> bool {
    var req = http::Request { .. };
    var res = http::Response { .. };
    var sctx = server::ServerStageCtx { .. };
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        guard st.active && !st.response_sent else { continue; }
        if st.headers_sent {
            flush_pending_server_stream(sess, pipeline, i, out_wire);
            continue;
        }
        guard !st.pending_async && st.headers_received && st.body_received else { continue; }
        let had_goaway = sess.conn.goaway_sent;
        let _ = execute_h2_stream_async(
            sess, i, pipeline, timer, client_ip, now_ms, core::WakeToken { .. },
            req, res, sctx, out_wire, stage,
        );
        if !had_goaway && sess.conn.goaway_sent {
            return false;
        }
    }
    return true;
}

// Validates HTTP/2 connection preface from client and advances wire offset.
//
// Example:
//   wire = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", offset = 0
//   returns: true, offset = 24
fn check_ingress_preface<B>(sess: H2ServerSession&, wire: const u8[:], offset: i64&, out_wire: B&) -> bool {
    if sess.awaiting_h2c_preface {
        if wire.len < 24 {
            return wire.len == 0 || wire == rfc::H2_CLIENT_PREFACE[..wire.len];
        }
        guard wire[..24] == rfc::H2_CLIENT_PREFACE[..] else { return false; }
        sess.awaiting_h2c_preface = false;
        offset = goose_core::add_sat_i64(offset, 24);
        return true;
    }
    guard !sess.preface_handled else { return true; }
    guard wire.len >= 24 && wire[..24] == rfc::H2_CLIENT_PREFACE[..] else {
        return false;
    }
    guard emit_server_settings(out_wire, sess.conn.max_concurrent_streams) else {
        return false;
    }
    sess.preface_handled = true;
    offset = goose_core::add_sat_i64(offset, 24);
    sess.server_settings_sent = true;
    sess.pending_settings_ack = true;
    return true;
}

inline fn h2c_csv_has_token(val: const u8[:], target: const u8[:]) -> bool {
    var tok = goose_core::make_byte_tokenizer(val, ',');
    loop {
        let item, has = goose_core::token_next(tok);
        guard has else { break; }
        if item.trim_lws().eq_ascii_fold(target) {
            return true;
        }
    }
    return false;
}

inline fn h2c_copy_upgrade_request_to_stream(
    sess:     H2ServerSession&,
    pipeline: server::ServerPipelineConfig&,
    req:      const http::Request&,
    st_idx:   i64,
) -> bool {
    let p_idx = h2_stream_pool_idx(sess, st_idx);
    guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { return false; }
    let st .= g_h2_srv_streams[p_idx].value;
    let path_str = if req.url.len > 0 { req.url[..] } else { "/" };
    let host_str = http::header(req, "host").trim_lws();
    guard st.method.try_set(req.method[..]) && st.path.try_set(path_str) &&
        st.scheme.try_set("http") && st.authority.try_set(host_str) else {
        return false;
    }
    for &e in req.headers.entries {
        let n = http::entry_name(req.headers, e);
        let v = http::entry_value(req.headers, e);
        if n.eq_ascii_fold("connection") || n.eq_ascii_fold("upgrade") ||
            n.eq_ascii_fold("http2-settings") || n.eq_ascii_fold("host") {
            continue;
        }
        guard http::append_header(st.headers, n, v) else { return false; }
    }
    if req.body.len > 0 {
        let stored = if req.body.len <= H2_SERVER_STREAM_INLINE_BODY_CAP {
            append_h2_inline_body(st, req.body[..], req.body.len)
        } else {
            lease_spill_slab_with_data(pipeline.slab_pool, st, req.body[..])
        };
        guard stored else { return false; }
    }
    st.headers_received = true;
    st.body_received = true;
    st.phase = H2StreamPhase.HalfClosedRemote;
    return true;
}

// Upgrades a cleartext HTTP/1.1 request carrying `Upgrade: h2c` + `HTTP2-Settings` (RFC 9113 Section 3.2).
// Writes `101 Switching Protocols`, initial server `SETTINGS`, and Stream 1 response into `out_wire`.
fn try_upgrade_h1_to_h2c<Stage, B>(
    sess:          H2ServerSession&,
    pipeline:      server::ServerPipelineConfig&,
    timer:         server_internal::ConnectionTimer&,
    server_name:   const u8[:],
    max_streams:   u32,
    max_hdr_bytes: i64,
    omit_server:   bool,
    client_ip:     const u8[:],
    req:           const http::Request&,
    now_ns:        u64,
    out_wire:      B&,
    stage:         Stage&,
) -> bool {
    guard !req.is_http10 && req.method[..] != "CONNECT" else { return false; }
    let upg_val = req.header("upgrade");
    guard upg_val.len > 0 && h2c_csv_has_token(upg_val, "h2c") else { return false; }
    let conn_val = req.header("connection");
    guard conn_val.len > 0 && h2c_csv_has_token(conn_val, "upgrade") else { return false; }
    let settings_b64 = req.header("http2-settings").trim_lws();
    guard settings_b64.len > 0 else { return false; }

    var settings_raw: u8[..1024] = [];
    guard core::base64url_decode(settings_b64, settings_raw) else { return false; }
    guard (settings_raw.len % 6) == 0 else { return false; }

    let now_ms = div_euclid(now_ns, 1000000);
    let eff_max_st = if max_streams > 0 { max_streams } else { 100 };
    reset_h2_server_session_inplace(sess, server_name, now_ms, eff_max_st);
    if max_hdr_bytes > 0 {
        sess.conn.max_header_list_size = min(max_hdr_bytes, 0x7FFFFFFF) as u32;
    }
    if omit_server { sess.server_name.clear(); }

    let shdr = http2::FrameHeader {
        length: settings_raw.len as u32, frame_type: rfc::H2_FRAME_SETTINGS, flags: 0, stream_id: 0,
    };
    var ignored_ack: u8[..64] = [];
    guard process_ingress_settings(sess, shdr, settings_raw[..], ignored_ack) else { return false; }

    let h1_101: const u8[:] = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n";
    let saved_wire_len = out_wire.len;
    guard wire_out_has_space(out_wire, h1_101.len + 33) else { return false; }
    out_wire.append(h1_101);
    guard emit_server_settings(out_wire, sess.conn.max_concurrent_streams) else {
        out_wire.resize(saved_wire_len);
        return false;
    }
    sess.preface_handled = true;
    sess.awaiting_h2c_preface = true;
    sess.server_settings_sent = true;
    sess.pending_settings_ack = true;

    let s1_hdr = http2::FrameHeader {
        length: 0, frame_type: rfc::H2_FRAME_HEADERS,
        flags:  rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM, stream_id: 1,
    };
    guard http2::on_ingress_frame_header(sess.conn, s1_hdr, now_ms) == rfc::H2_ERR_NO_ERROR else {
        out_wire.resize(saved_wire_len);
        return false;
    }
    let st_idx, ok_st = find_or_alloc_stream(sess, 1);
    guard ok_st && h2c_copy_upgrade_request_to_stream(sess, pipeline, req, st_idx as i64) else {
        out_wire.resize(saved_wire_len);
        return false;
    }
    if !dispatch_ready_server_streams(sess, pipeline, timer, client_ip, now_ms, out_wire, stage) {
        out_wire.resize(saved_wire_len);
        return false;
    }
    return true;
}

inline fn validate_continuation_boundary(sess: const H2ServerSession&, hdr: const http2::FrameHeader&) -> bool {
    if sess.header_accum_stream_id != 0 {
        return hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == sess.header_accum_stream_id;
    }
    return hdr.frame_type != rfc::H2_FRAME_CONTINUATION;
}

// Accumulates or discards an HPACK header block for a rejected HEADERS frame (RFC 9113 Section 4.3).
// Leaves `offset` unchanged on `false`; advances `offset` by `total_frame_len` on `true`.
//
// Example:
//   frame_payload = "\x82\x86\x84", total_frame_len = 12, offset = 0
//   returns: true, offset = 12
// Defense(h2-rejected-continuation): Retains continuation_stream_id until END_HEADERS on
// stream-level rejections and decompresses rejected HEADERS; removing causes false GOAWAY and
// HPACK desync (RFC 9113 Section 4.3).
inline fn accumulate_rejected_headers_block<B>(
    sess:            H2ServerSession&,
    hdr:             const http2::FrameHeader&,
    frame_payload:   const u8[:],
    err:             u32,
    total_frame_len: i64,
    now_ms:          u64,
    offset:          i64&,
    out_wire:        B&,
) -> bool {
    let frag, f_err = http2::extract_headers_frame_payload(hdr, frame_payload, true);
    guard f_err == rfc::H2_ERR_NO_ERROR else {
        emit_goaway(sess.conn.last_peer_stream_id, f_err, out_wire);
        return false;
    }
    guard sess.header_accumulator.try_set(frag) else {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_FRAME_SIZE_ERROR, out_wire);
        return false;
    }
    sess.header_accum_stream_id = hdr.stream_id;
    sess.header_accum_rejected_err = err;
    sess.header_accum_end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    sess.header_accum_is_trailer = false;
    sess.conn.continuation_stream_id = hdr.stream_id;
    sess.conn.continuation_frames_cnt = 0;
    sess.conn.accumulated_header_size = hdr.length;
    sess.conn.continuation_start_ms = now_ms;
    offset = goose_core::add_sat_i64(offset, total_frame_len);
    return true;
}

inline fn decompress_rejected_headers_frame<B>(
    sess:          H2ServerSession&,
    hdr:           const http2::FrameHeader&,
    frame_payload: const u8[:],
    out_wire:      B&,
) -> bool {
    let frag, f_err = http2::extract_headers_frame_payload(hdr, frame_payload, true);
    guard f_err == rfc::H2_ERR_NO_ERROR else {
        emit_goaway(sess.conn.last_peer_stream_id, f_err, out_wire);
        return false;
    }
    var dummy_pseudo = http2::PseudoHeaders { .. };
    var dummy_headers = http::HeaderMap { .. };
    let dec_err = http2::decode_hpack_to_map(
        sess.conn.hpack_dec, frag, dummy_pseudo, dummy_headers, sess.conn.max_header_list_size, false,
    );
    guard dec_err != rfc::H2_ERR_COMPRESSION_ERROR && dec_err != rfc::H2_ERR_ENHANCE_YOUR_CALM else {
        emit_goaway(sess, dec_err, out_wire);
        return false;
    }
    return true;
}

// Defense(h2-stream-err-boundary): Routes PROTOCOL_ERROR on an active stream HEADERS frame
// (except 0-byte non-END_HEADERS) to RST_STREAM instead of GOAWAY so one bad trailer cannot kill
// the connection (RFC 9113 Section 8.1).
inline fn is_h2_stream_level_header_error(
    sess: const H2ServerSession&,
    hdr:  const http2::FrameHeader&,
    err:  u32,
) -> bool {
    if err == rfc::H2_ERR_STREAM_CLOSED || err == rfc::H2_ERR_REFUSED_STREAM { return true; }
    if hdr.frame_type == rfc::H2_FRAME_PRIORITY && err == rfc::H2_ERR_FRAME_SIZE_ERROR { return true; }
    guard hdr.frame_type == rfc::H2_FRAME_HEADERS && err == rfc::H2_ERR_PROTOCOL_ERROR else { return false; }
    let has_open_st = find_active_h2_stream_by_id(sess, hdr.stream_id) >= 0;
    return has_open_st && !(hdr.length == 0 && (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0);
}

inline fn check_closed_headers_stream<B>(
    sess:      H2ServerSession&,
    stream_id: u32,
    out_wire:  B&,
) -> bool {
    // RFC 9113 Section 5.1: Stream States - Receiving HEADERS on a half-closed (remote) stream
    // MUST be treated as a stream error of type STREAM_CLOSED rather than a connection error.
    let open_idx, open_found = http2::find_stream_idx(sess.conn, stream_id);
    if open_found && open_idx >= 0 && open_idx < sess.conn.streams.len &&
        sess.conn.streams[open_idx].state == http2::StreamState.HalfClosedRemote {
        return true;
    }
    let c_idx, c_closed = http2::find_closed_stream_idx(sess.conn, stream_id);
    if !c_closed || c_idx < 0 || c_idx >= sess.conn.streams.len {
        // RFC 9113 Section 5.1.1: Stream Identifiers - New stream <= highest opened ID is PROTOCOL_ERROR.
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return false;
    }
    if !sess.conn.streams[c_idx].closed_by_rst {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_STREAM_CLOSED, out_wire);
        return false;
    }
    return true;
}

// Handles frame header ingress errors, emitting stream resets and advancing offset.
fn handle_ingress_header_error<B>(
    sess:            H2ServerSession&,
    pipeline:        server::ServerPipelineConfig&,
    hdr:             const http2::FrameHeader&,
    frame_payload:   const u8[:],
    err:             u32,
    total_frame_len: i64,
    now_ms:          u64,
    offset:          i64&,
    out_wire:        B&,
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_HEADERS && err == rfc::H2_ERR_STREAM_CLOSED {
        guard check_closed_headers_stream(sess, hdr.stream_id, out_wire) else { return false; }
    }
    guard is_h2_stream_level_header_error(sess, hdr, err) else {
        emit_goaway(sess.conn.last_peer_stream_id, err, out_wire);
        return false;
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS && err == rfc::H2_ERR_REFUSED_STREAM
        && (hdr.stream_id & 1) == 1 && hdr.stream_id > sess.conn.last_peer_stream_id
        && !(sess.conn.goaway_received || sess.conn.goaway_sent) {
        sess.conn.last_peer_stream_id = hdr.stream_id;
    }
    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
            return accumulate_rejected_headers_block(
                sess, hdr, frame_payload, err, total_frame_len, now_ms, offset, out_wire,
            );
        }
        guard decompress_rejected_headers_frame(sess, hdr, frame_payload, out_wire) else {
            return false;
        }
    }
    guard rst_and_terminate_stream(sess, pipeline, hdr.stream_id, err, out_wire) else { return false; }
    offset = goose_core::add_sat_i64(offset, total_frame_len);
    return true;
}

// RFC 7838 Section 4: The ALTSVC HTTP/2 Frame - server MUST ignore client ALTSVC frames
// RFC 8336 Section 2.2: Processing ORIGIN Frames - server ignores client ORIGIN frames
fn skip_server_ignored_extension_frame<B>(
    sess:     H2ServerSession&,
    hdr:      const http2::FrameHeader&,
    out_wire: B&,
) -> bool, bool {
    guard hdr.frame_type == rfc::H2_FRAME_ALTSVC || hdr.frame_type == rfc::H2_FRAME_ORIGIN else {
        return false, true;
    }
    if sess.conn.continuation_stream_id != 0 {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return true, false;
    }
    if hdr.length == 0 {
        sess.conn.empty_frame_streak = goose_core::add_sat_u32(sess.conn.empty_frame_streak, 1);
        if sess.conn.empty_frame_streak > http2::MAX_EMPTY_FRAME_STREAK {
            emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_ENHANCE_YOUR_CALM, out_wire);
            return true, false;
        }
    } else {
        sess.conn.empty_frame_streak = 0;
    }
    return true, true;
}

// Validates and dispatches one HTTP/2 server ingress frame, advancing `offset` on success.
// Leaves `offset` unchanged on connection-fatal `false`.
//
// Example:
//   hdr = FrameHeader { length: 0, frame_type: 4, flags: 1, stream_id: 0 }, next_offset = 33, offset = 24
//   returns: true, offset = 33
inline fn step_h2_server_ingress_frame<B>(
    sess:              H2ServerSession&,
    pipeline:          server::ServerPipelineConfig&,
    hdr:               const http2::FrameHeader&,
    frame_payload:     const u8[:],
    total_frame_len:   i64,
    next_offset:       i64,
    now_ms:            u64,
    cancelled_streams: const u32[:],
    offset:            i64&,
    out_wire:          B&,
) -> bool {
    guard validate_continuation_boundary(sess, hdr) else {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return false;
    }
    let ignored, ok_ext = skip_server_ignored_extension_frame(sess, hdr, out_wire);
    if ignored {
        if ok_ext {
            offset = next_offset;
        }
        return ok_ext;
    }

    let err = http2::on_ingress_frame_header(sess.conn, hdr, now_ms);
    if err != rfc::H2_ERR_NO_ERROR {
        return handle_ingress_header_error(
            sess, pipeline, hdr, frame_payload, err, total_frame_len, now_ms, offset, out_wire,
        );
    }

    if hdr.frame_type == rfc::H2_FRAME_PUSH_PROMISE {
        emit_goaway(sess.conn.last_peer_stream_id, rfc::H2_ERR_PROTOCOL_ERROR, out_wire);
        return false;
    }
    guard dispatch_ingress_frame(sess, pipeline, hdr, frame_payload, cancelled_streams, out_wire) else {
        return false;
    }
    offset = next_offset;
    return true;
}

// Parses and dispatches all complete HTTP/2 frames in `wire` without executing ready streams yet.
// Returns `(bytes_consumed, connection_ok)`.
//
// Example:
//   wire = H2_CLIENT_PREFACE + SETTINGS_FRAME, offset = 0
//   returns: consumed = 33, ok = true
// Defense(h2-slab-reclaim-err): Reclaims 64 KiB SpillSlabs via cleanup_h2_server_session on fatal
// ingress errors.
fn ingest_h2_server_frames<B>(
    sess:     H2ServerSession&,
    pipeline: server::ServerPipelineConfig&,
    wire:     const u8[:],
    now_ms:   u64,
    out_wire: B&,
) -> i64, bool {
    var offset: i64 = 0;
    var ok_conn = false;
    defer if !ok_conn { cleanup_h2_server_session(sess, pipeline); };
    guard check_ingress_preface(sess, wire, offset, out_wire) else { return 0, false; }
    if sess.awaiting_h2c_preface {
        ok_conn = true;
        return offset, true;
    }
    let start_off = offset;
    guard start_off >= 0 && start_off <= wire.len else { return 0, false; }

    var cancelled_streams: u32[..128] = [];
    collect_cancelled_streams(sess, wire, start_off, cancelled_streams);

    var rem = wire[start_off..];
    while rem.len >= 9 {
        let hdr, err_hdr = http2::parse_frame_header(rem[..9], sess.conn.local_max_frame_size);
        guard err_hdr == rfc::H2_ERR_NO_ERROR else {
            emit_goaway(sess.conn.last_peer_stream_id, err_hdr, out_wire);
            return offset, false;
        }
        let total_frame_len = 9 + (hdr.length as i64);
        guard total_frame_len <= rem.len else { break; }
        let next_offset = offset + total_frame_len;
        let frame_payload = rem[9..total_frame_len];
        guard step_h2_server_ingress_frame(
            sess, pipeline, hdr, frame_payload, total_frame_len, next_offset, now_ms,
            cancelled_streams[..], offset, out_wire,
        ) else {
            return next_offset, false;
        }
        rem = rem[total_frame_len..];
    }

    flush_server_control_frames(sess);
    ok_conn = true;
    return offset, true;
}

// Processes incoming HTTP/2 wire data, executing complete streams through the server pipeline with `<Stage>`.
// Returns (total_bytes_consumed, success)
fn handle_h2_server_ingress<Stage, B>(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    timer:     server_internal::ConnectionTimer&,
    client_ip: const u8[:],
    wire:      const u8[:],
    now_ms:    u64,
    out_wire:  B&,
    stage:     Stage&,
) -> i64, bool {
    sess.defer_ingress_window_updates = true;
    let offset, ok_conn = ingest_h2_server_frames(sess, pipeline, wire, now_ms, out_wire);
    sess.defer_ingress_window_updates = false;
    guard ok_conn else { return offset, false; }
    let ok_disp = dispatch_ready_server_streams(sess, pipeline, timer, client_ip, now_ms, out_wire, stage);
    flush_pending_ingress_windows(sess, out_wire);
    return offset, ok_disp;
}

// Processes incoming HTTP/2 wire data, executing complete streams through the server pipeline.
// Returns (total_bytes_consumed, success)
fn handle_h2_server_ingress<B>(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    timer:     server_internal::ConnectionTimer&,
    client_ip: const u8[:],
    wire:      const u8[:],
    now_ms:    u64,
    out_wire:  B&,
) -> i64, bool {
    var noop = wire::NoOpStage {};
    return handle_h2_server_ingress(sess, pipeline, timer, client_ip, wire, now_ms, out_wire, noop);
}

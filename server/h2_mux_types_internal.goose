// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal HTTP/2 server session and stream descriptors, lifecycle, and response frame emitters.
// ============================================================================
// Internal HTTP/2 Session & Stream Types (server/h2_mux_types_internal.goose)
// ----------------------------------------------------------------------------
//   H2ServerSession -> H2ServerStream (+ lazy H2ServerStreamExtra & SpillSlab)
//     -> emit_server_settings / emit_response_data / try_emit_response_headers
//     -> initiate_graceful_shutdown / terminate_server_stream / cleanup
//
// Usage:
//   let sid, ok = server_internal::find_or_alloc_stream(sess, stream_id);
//   let _ = server_internal::emit_rst_stream(stream_id, code, out);
// ============================================================================
namespace wing_server_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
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

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace server = wing_server;

// ---- Server Stream Descriptor --------------------------------------------

// H2StreamPhase tracks the RFC 9113 Section 5.1 lifecycle state of a server-side
// `H2ServerStream`. Default is `Idle`.
enum H2StreamPhase {
    // Unallocated or reset stream slot with no active peer request.
    Idle,
    // Request headers received (or slot allocated); stream may still receive DATA frames.
    Open,
    // Client sent `END_STREAM` (remote side closed); server may still emit response frames.
    HalfClosedRemote,
    // Stream terminated after response completion or `RST_STREAM`.
    Closed,
}

const H2_SERVER_STREAM_INLINE_BODY_CAP: i64 = 8192;

// Lazily attached per-stream buffers kept out of `H2ServerStream` so GET/HEAD streams
// skip ~18 KiB of unused `HeaderMap` trailers and inline 8 KiB body storage.
struct H2ServerStreamExtra {
    trailers: http::HeaderMap = http::HeaderMap { .. },
    body:     u8[..8192]      = [],
}

struct H2ServerStream {
    stream_id:               u32              = 0,
    phase:                   H2StreamPhase    = H2StreamPhase.Idle,
    active:                  bool             = false,
    headers_received:        bool             = false,
    body_received:           bool             = false,
    headers_sent:            bool             = false,
    response_sent:           bool             = false,
    pending_has_trailers:    bool             = false,
    pending_async:           bool             = false,
    declared_content_length: i64              = -1,
    unclaimed_local_window:  i64              = 0,
    spill_slab_idx:          i32              = -1,
    spill_tail_idx:          i32              = -1,
    ext_h:                   core::NestHandle = core::NestHandle { .. },
    body_bytes_len:          i64              = 0,
    slab_lease_deadline_ns:  u64              = 0,
    method:                  u8[..16]         = [],
    path:                    u8[..2048]       = [],
    scheme:                  u8[..16]         = [],
    authority:               u8[..256]        = [],
    headers:                 http::HeaderMap  = http::HeaderMap { .. },
}

// H1TransportSecurity indicates whether an HTTP/1.1 connection arrived over cleartext
// TCP or TLS. Used to set `req.is_https` and gate SNI registry checks.
enum H1TransportSecurity {
    // Unencrypted TCP connection (`req.is_https = false`).
    Plaintext,
    // TLS-terminated connection (`req.is_https = true`; enables SNI checks when populated).
    Tls,
}

// Negotiated HTTP/1.1 -> WebSocket upgrade configuration carried explicitly across dispatch boundaries.
struct H1WsUpgradeHandoff {
    upgraded:                    bool      = false,
    is_client:                   bool      = false,
    subprotocol:                 u8[..64]  = [],
    max_payload_length:          u64       = 65536,
    max_backpressure:            u64       = 1048576,
    close_on_backpressure_limit: bool      = false,
    idle_timeout_s:              u32       = 120,
    max_lifetime_s:              u32       = 0,
    send_pings_automatically:    bool      = false,
    reset_idle_timeout_on_send:  bool      = true,
    compress_mode:               u16       = 0,
    permessage_deflate:          bool      = false,
    server_no_context_takeover:  bool      = true,
    client_no_context_takeover:  bool      = true,
    server_max_window_bits:      u8        = 15,
    client_max_window_bits:      u8        = 15,
    user_tag:                    u64       = 0,
    user_data:                   u8[..128] = [],
}

// ---- Server Connection Session -------------------------------------------

const MAX_H2_SERVER_STREAMS: i64 = 128;

var g_h2_srv_streams:       core::NestSlot<H2ServerStream>[>..]      = [];
var g_h2_srv_streams_fs:    core::NestFreeState                      = core::NestFreeState { .. };
var g_h2_srv_stream_ext:    core::NestSlot<H2ServerStreamExtra>[>..] = [];
var g_h2_srv_stream_ext_fs: core::NestFreeState                      = core::NestFreeState { .. };

struct H2ServerSession {
    conn:                         http2::Connection       = http2::Connection { .. },
    hpack_enc:                    http2::DynamicTable     = http2::DynamicTable { .. },
    stream_slots:                 core::NestHandle[..128] = [],
    preface_handled:              bool                    = false,
    awaiting_h2c_preface:         bool                    = false,
    server_settings_sent:         bool                    = false,
    client_settings_acked:        bool                    = false,
    pending_settings_ack:         bool                    = false,
    pending_dyn_size_update:      bool                    = false,
    pending_min_dyn_size:         u64                     = 4096,
    min_pending_max_size:         i64                     = 4096,
    server_name:                  u8[..64]                = "goose-wing/1.0",
    header_accumulator:           u8[..16384]             = [],
    header_accum_stream_id:       u32                     = 0,
    header_accum_rejected_err:    u32                     = 0,
    header_accum_end_stream:      bool                    = false,
    header_accum_is_trailer:      bool                    = false,
    tls_sni:                      u8[..255]               = [],
    is_tls_conn:                  bool                    = false,
    sni_registry:                 server::SniRegistry     = server::SniRegistry { .. },
    ws_handoff:                   H1WsUpgradeHandoff      = H1WsUpgradeHandoff { .. },
    proxy_done:                   bool                    = false,
    proxy_prefix_end:             i64                     = 0,
    proxy_ip:                     u8[..64]                = [],
    defer_ingress_window_updates: bool                    = false,
    h1_mode_locked:               bool                    = false,
}

fn flush_server_control_frames(sess: H2ServerSession&) {
    while sess.conn.pending_control_frames > 0 {
        http2::ack_control_frame_flushed(sess.conn);
    }
}

// RFC 9113 Section 6.5.2: Defined Settings - Initial stream receive window advertised by server
// (matches RFC 9113 default SETTINGS_MAX_FRAME_SIZE so a full 16,384B DATA frame fits without stall).
const H2_SERVER_INITIAL_STREAM_WINDOW: u32 = 16384;

fn new_h2_server_session(
    server_name_str: const u8[:] = "goose-wing/1.0",
    now_ms:          u64         = 0,
    max_streams:     u32         = 100,
) -> H2ServerSession {
    var conn = http2::new_h2_connection(now_ms);
    conn.is_server = true;
    conn.enable_push = false;
    conn.max_concurrent_streams = min(max(max_streams, 1), 128);
    conn.local_initial_window_size = H2_SERVER_INITIAL_STREAM_WINDOW;
    conn.max_header_list_size = 16384;
    var sess = H2ServerSession {
        conn:        conn,
        hpack_enc:   http2::new_dynamic_table(rfc::HPACK_DEFAULT_MAX_DYN_SIZE),
        server_name: [],
        ..
    };
    let srv_name = if server_name_str.len > 64 { server_name_str[..64] } else { server_name_str };
    let _ = sess.server_name.try_set(srv_name);
    return sess;
}

inline fn reset_h2_stream_ext_entry(ext: H2ServerStreamExtra&) {
    ext.trailers.reset_for_keep_alive();
    ext.body.clear();
}

inline fn h2_stream_ext_idx(st: const H2ServerStream&) -> i64 {
    return core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
}

inline fn ensure_h2_stream_ext(st: H2ServerStream&) -> i64 {
    let cur = core::nest_lookup(g_h2_srv_stream_ext[..], st.ext_h);
    if cur >= 0 && cur < g_h2_srv_stream_ext.len {
        return cur;
    }
    let h, ok = core::nest_arena_acquire(
        g_h2_srv_stream_ext, g_h2_srv_stream_ext_fs, 0, H2ServerStreamExtra { .. },
    );
    let idx = h.slot_idx;
    guard ok && idx >= 0 && idx < g_h2_srv_stream_ext.len else { return -1; }
    reset_h2_stream_ext_entry(g_h2_srv_stream_ext[idx].value);
    st.ext_h = h;
    return idx;
}

inline fn release_h2_stream_ext(st: H2ServerStream&) {
    let h = st.ext_h;
    st.ext_h = core::NestHandle { .. };
    guard h.generation != 0 else { return; }
    let _ = core::nest_release_with(g_h2_srv_stream_ext[..], g_h2_srv_stream_ext_fs, h) { v =>
        reset_h2_stream_ext_entry(v);
    };
}

inline fn maybe_release_h2_stream_ext_if_empty(st: H2ServerStream&) {
    let idx = h2_stream_ext_idx(st);
    guard idx >= 0 && idx < g_h2_srv_stream_ext.len && !st.pending_has_trailers else { return; }
    let ext .= g_h2_srv_stream_ext[idx].value;
    if ext.body.len == 0 && ext.trailers.entries.len == 0 {
        release_h2_stream_ext(st);
    }
}

inline fn append_h2_inline_body(st: H2ServerStream&, payload: const u8[:], total_bytes: i64) -> bool {
    if payload.len > 0 {
        let ext_i = ensure_h2_stream_ext(st);
        guard ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len else { return false; }
        g_h2_srv_stream_ext[ext_i].value.body.append(payload);
    }
    st.body_bytes_len = total_bytes;
    return true;
}

inline fn spill_h2_inline_body(pool: SpillSlabPool&, st: H2ServerStream&) -> bool {
    let ext_i = h2_stream_ext_idx(st);
    if ext_i >= 0 && ext_i < g_h2_srv_stream_ext.len {
        let ext_body .= g_h2_srv_stream_ext[ext_i].value.body;
        let body_n = ext_body.len;
        guard body_n >= 0 && body_n <= ext_body.len else { return false; }
        guard lease_spill_slab_with_data(pool, st, ext_body[..body_n]) else { return false; }
        ext_body.clear();
        maybe_release_h2_stream_ext_if_empty(st);
        return true;
    }
    return lease_spill_slab_with_data(pool, st, "");
}

inline fn reset_h2_stream_entry(st: H2ServerStream&, stream_id: u32, active: bool) {
    release_h2_stream_ext(st);
    st.stream_id = stream_id;
    st.phase = if active { H2StreamPhase.Open } else { H2StreamPhase.Idle };
    st.active = active;
    st.headers_received = false;
    st.body_received = false;
    st.headers_sent = false;
    st.response_sent = false;
    st.pending_has_trailers = false;
    st.pending_async = false;
    st.declared_content_length = -1;
    st.unclaimed_local_window = 0;
    st.spill_slab_idx = -1;
    st.spill_tail_idx = -1;
    st.body_bytes_len = 0;
    st.slab_lease_deadline_ns = 0;
    st.method.clear();
    st.path.clear();
    st.scheme.clear();
    st.authority.clear();
    st.headers.clear();
}

inline fn h2_stream_pool_idx(sess: const H2ServerSession&, local_idx: i64) -> i64 {
    guard local_idx >= 0 && local_idx < sess.stream_slots.len else { return -1; }
    return core::nest_lookup(g_h2_srv_streams[..], sess.stream_slots[local_idx]);
}

inline fn alloc_h2_stream_pool_slot(stream_id: u32) -> core::NestHandle {
    let h, ok = core::nest_arena_acquire(
        g_h2_srv_streams,
        g_h2_srv_streams_fs,
        0,
        H2ServerStream {
            stream_id: stream_id,
            phase:     H2StreamPhase.Open,
            active:    true,
            ..
        },
    );
    guard ok else { return core::NestHandle { .. }; }
    return h;
}

inline fn release_h2_stream_pool_slot(pool_h: core::NestHandle) {
    guard pool_h.generation != 0 else { return; }
    let _ = core::nest_release_with(g_h2_srv_streams[..], g_h2_srv_streams_fs, pool_h) { v =>
        reset_h2_stream_entry(v, 0, false);
    };
}

inline fn detach_h2_stream_at(sess: H2ServerSession&, local_idx: i64) {
    guard local_idx >= 0 && local_idx < sess.stream_slots.len else { return; }
    let pool_h = sess.stream_slots[local_idx];
    sess.stream_slots[local_idx] = core::NestHandle { .. };
    release_h2_stream_pool_slot(pool_h);
}

fn release_all_h2_session_streams(sess: H2ServerSession&) {
    for i in sess.stream_slots.len {
        detach_h2_stream_at(sess, i);
    }
    sess.stream_slots.clear();
}

fn reset_h2_server_session_inplace(
    sess:            H2ServerSession&,
    server_name_str: const u8[:] = "goose-wing/1.0",
    now_ms:          u64         = 0,
    max_streams:     u32         = 100,
) {
    release_all_h2_session_streams(sess);
    sess.conn = http2::new_h2_connection(now_ms);
    sess.conn.is_server = true;
    sess.conn.enable_push = false;
    sess.conn.max_concurrent_streams = min(max(max_streams, 1), MAX_H2_SERVER_STREAMS as u32);
    sess.conn.local_initial_window_size = H2_SERVER_INITIAL_STREAM_WINDOW;
    sess.conn.max_header_list_size = 16384;
    sess.hpack_enc = http2::new_dynamic_table(rfc::HPACK_DEFAULT_MAX_DYN_SIZE);
    sess.preface_handled = false;
    sess.awaiting_h2c_preface = false;
    sess.server_settings_sent = false;
    sess.client_settings_acked = false;
    sess.pending_settings_ack = false;
    sess.pending_dyn_size_update = false;
    sess.pending_min_dyn_size = rfc::HPACK_DEFAULT_MAX_DYN_SIZE;
    sess.min_pending_max_size = rfc::HPACK_DEFAULT_MAX_DYN_SIZE as i64;
    let srv_name = if server_name_str.len > 64 { server_name_str[..64] } else { server_name_str };
    let _ = sess.server_name.try_set(srv_name);
    sess.header_accumulator.clear();
    sess.header_accum_stream_id = 0;
    sess.header_accum_rejected_err = 0;
    sess.header_accum_end_stream = false;
    sess.header_accum_is_trailer = false;
    sess.tls_sni.clear();
    sess.is_tls_conn = false;
    sess.sni_registry = server::SniRegistry { .. };
    sess.ws_handoff = H1WsUpgradeHandoff { .. };
    sess.proxy_done = false;
    sess.proxy_prefix_end = 0;
    sess.proxy_ip.clear();
    sess.h1_mode_locked = false;
    sess.defer_ingress_window_updates = false;
}

// Finds an active server stream slot by `target_stream_id`, returning its index or `-1`.
fn find_active_h2_stream_by_id(sess: const H2ServerSession&, target_stream_id: u32) -> i64 {
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        guard p_idx >= 0 && p_idx < g_h2_srv_streams.len else { continue; }
        let st .= g_h2_srv_streams[p_idx].value;
        if st.active && st.stream_id == target_stream_id {
            return i;
        }
    }
    return -1;
}

// Finds an active server stream slot or allocates a pooled stream for a new stream ID.
fn find_or_alloc_stream(sess: H2ServerSession&, stream_id: u32) -> i32, bool {
    let existing = find_active_h2_stream_by_id(sess, stream_id);
    if existing >= 0 {
        return existing as i32, true;
    }

    let slot_count = sess.stream_slots.len;
    for i in slot_count {
        guard i < sess.stream_slots.len else { break; }
        if sess.stream_slots[i].generation == 0 {
            let pool_h = alloc_h2_stream_pool_slot(stream_id);
            guard pool_h.generation != 0 else { return -1, false; }
            guard i < sess.stream_slots.len else {
                release_h2_stream_pool_slot(pool_h);
                return -1, false;
            }
            sess.stream_slots[i] = pool_h;
            return i as i32, true;
        }
    }

    if sess.stream_slots.len < sess.stream_slots.cap {
        let pool_h = alloc_h2_stream_pool_slot(stream_id);
        guard pool_h.generation != 0 else { return -1, false; }
        guard sess.stream_slots.try_push(pool_h) else {
            release_h2_stream_pool_slot(pool_h);
            return -1, false;
        }
        return (sess.stream_slots.len - 1) as i32, true;
    }

    return -1, false;
}

// ---- Protocol Frame Serialization Helpers --------------------------------

inline fn wire_out_has_space(_out: const u8[>..]&, _need: i64) -> bool {
    return true;
}

inline fn wire_out_has_space<B>(out: const B&, need: i64) -> bool {
    return goose_core::sub_sat_i64(out.cap, out.len) >= need;
}

inline fn begin_ctrl_frame<B>(
    out:        B&,
    frame_len:  u32,
    frame_type: u8,
    flags:      u8,
    stream_id:  u32,
) -> bool {
    guard wire_out_has_space(out, rfc::H2_FRAME_HEADER_LEN + frame_len) else { return false; }
    let hdr = http2::FrameHeader {
        length:     frame_len,
        frame_type: frame_type,
        flags:      flags,
        stream_id:  stream_id,
    };
    http2::encode_frame_header_to(hdr, out);
    return true;
}

// Emits the server's initial SETTINGS frame (RFC 9113 Section 6.5)
fn emit_server_settings<B>(out: B&, max_concurrent_streams: u32 = 100) -> bool {
    guard begin_ctrl_frame(out, 24, rfc::H2_FRAME_SETTINGS, 0, 0) else { return false; }
    out.append_u16_be(rfc::H2_SETTING_MAX_CONCURRENT_STREAMS);
    out.append_u32_be(min(max(max_concurrent_streams, 1), 128));
    out.append_u16_be(rfc::H2_SETTING_INITIAL_WINDOW_SIZE);
    out.append_u32_be(H2_SERVER_INITIAL_STREAM_WINDOW);
    out.append_u16_be(rfc::H2_SETTING_MAX_FRAME_SIZE);
    out.append_u32_be(16384);
    out.append_u16_be(rfc::H2_SETTING_ENABLE_CONNECT_PROTO);
    out.append_u32_be(1);
    return true;
}

// Emits a SETTINGS ACK frame
fn emit_settings_ack<B>(out: B&) -> bool {
    return begin_ctrl_frame(out, 0, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_ACK, 0);
}

// Emits a PING ACK frame echoing the client's 8-byte opaque payload
fn emit_ping_ack<B>(opaque: const u8[8]&, out: B&) -> bool {
    guard begin_ctrl_frame(out, 8, rfc::H2_FRAME_PING, rfc::H2_FLAG_ACK, 0) else { return false; }
    out.append(opaque[..]);
    return true;
}

// Emits a WINDOW_UPDATE frame
fn emit_window_update<B>(stream_id: u32, increment: u32, out: B&) -> bool {
    guard begin_ctrl_frame(out, 4, rfc::H2_FRAME_WINDOW_UPDATE, 0, stream_id) else { return false; }
    out.append_u32_be(increment & 0x7FFFFFFF);
    return true;
}

// Emits a RST_STREAM frame
fn emit_rst_stream<B>(stream_id: u32, error_code: u32, out: B&) -> bool {
    guard begin_ctrl_frame(out, 4, rfc::H2_FRAME_RST_STREAM, 0, stream_id) else { return false; }
    out.append_u32_be(error_code);
    return true;
}

// Emits a GOAWAY frame
fn emit_goaway<B>(last_stream_id: u32, error_code: u32, out: B&) -> bool {
    guard begin_ctrl_frame(out, 8, rfc::H2_FRAME_GOAWAY, 0, 0) else { return false; }
    out.append_u32_be(last_stream_id & 0x7FFFFFFF);
    out.append_u32_be(error_code);
    return true;
}

// Emits a final GOAWAY frame with `sess.conn.last_peer_stream_id` and sets `goaway_sent = true`.
fn emit_goaway<B>(sess: H2ServerSession&, error_code: u32, out: B&) -> bool {
    let ok = emit_goaway(sess.conn.last_peer_stream_id, error_code, out);
    sess.conn.goaway_sent = true;
    sess.conn.goaway_last_stream_id = sess.conn.last_peer_stream_id;
    sess.conn.goaway_error_code = error_code;
    return ok;
}

// Initiates RFC 9113 §6.8 two-phase graceful shutdown by sending GOAWAY(2^31-1, NO_ERROR)
// followed by a non-ACK PING frame carrying `shutdown_ping_opaque`.
fn initiate_graceful_shutdown<B>(sess: H2ServerSession&, out: B&) {
    guard !sess.conn.shutdown_notice_sent && !sess.conn.goaway_sent else { return; }
    guard wire_out_has_space(out, 34) else { return; }
    let _ = emit_goaway(0x7FFFFFFF, rfc::H2_ERR_NO_ERROR, out);
    let _ = begin_ctrl_frame(out, 8, rfc::H2_FRAME_PING, 0, 0);
    out.append_u64_be(sess.conn.shutdown_ping_opaque);
    sess.conn.shutdown_notice_sent = true;
}

inline fn is_h2_forbidden_hop_header(name_slice: const u8[:]) -> bool {
    return rfc::is_connection_specific_header(name_slice) || name_slice.eq_ascii_fold("te");
}

// Defense(hpack-dyn-size-sync): Tracks min pending size and emits 0x20 dynamic table size updates
// after SETTINGS_HEADER_TABLE_SIZE; removing desyncs encoder/decoder dynamic tables (RFC 7541
// Section 4.2).
inline fn emit_pending_dyn_size_updates<B>(sess: H2ServerSession&, hpack_block: B&) -> bool {
    guard sess.pending_dyn_size_update else { return true; }
    let min_sz = if sess.min_pending_max_size >= 0 {
        min(sess.min_pending_max_size as u64, sess.pending_min_dyn_size)
    } else {
        sess.pending_min_dyn_size
    };
    if min_sz < sess.hpack_enc.current_max_size {
        guard rfc::hpack_encode_int(hpack_block, min_sz, 5, 0x20) else { return false; }
    }
    guard rfc::hpack_encode_int(hpack_block, sess.hpack_enc.current_max_size, 5, 0x20) else { return false; }
    sess.pending_dyn_size_update = false;
    sess.pending_min_dyn_size = sess.hpack_enc.current_max_size;
    sess.min_pending_max_size = sess.hpack_enc.current_max_size as i64;
    return true;
}

inline fn encode_h2_res_field<H>(
    sess:        H2ServerSession&,
    hpack_block: H&,
    name:        const u8[:],
    val:         const u8[:],
    max_tbl:     i64,
) -> bool {
    let mode = http2::select_hpack_indexing(name, val, max_tbl);
    return http2::encode_hpack_field(sess.hpack_enc, hpack_block, name, val, mode, true);
}

// Defense(h2-header-name-cap): Sizes lower_name to 256 B and guards name_slice.len <=
// lower_name.cap before lowercasing; removing aborts on response header names > 64 B.
fn encode_h2_response_headers_block<H>(
    sess:        H2ServerSession&,
    res:         const http::Response&,
    hpack_block: H&,
) -> bool {
    guard emit_pending_dyn_size_updates(sess, hpack_block) else { return false; }
    let max_tbl = sess.hpack_enc.current_max_size as i64;

    var status_buf: u8[..16] = [];
    format(status_buf, res.status_code as i64);
    guard encode_h2_res_field(sess, hpack_block, ":status", status_buf[..], max_tbl) else { return false; }

    if sess.server_name.len > 0 && !res.has_header("server") {
        guard encode_h2_res_field(sess, hpack_block, "server", sess.server_name[..], max_tbl) else {
            return false;
        }
    }

    let is_grpc = res.header("content-type").starts_with_fold("application/grpc");
    let has_cl = res.header("content-length").len > 0;
    if !is_grpc && !has_cl && res.status_code >= 200 && res.status_code != 204 && res.status_code != 304 {
        var cl_buf: u8[..32] = [];
        format(cl_buf, res.body.len);
        guard encode_h2_res_field(sess, hpack_block, "content-length", cl_buf[..], max_tbl) else {
            return false;
        }
    }

    for &e in res.headers.entries {
        let name_slice = http::entry_name(res.headers, e);
        let val_slice = http::entry_value(res.headers, e);
        guard !is_h2_forbidden_hop_header(name_slice) else { continue; }
        var lower_name: u8[..256] = [];
        guard name_slice.len <= lower_name.cap else { continue; }
        name_slice.to_lower_ascii(lower_name);
        guard encode_h2_res_field(sess, hpack_block, lower_name[..], val_slice, max_tbl) else {
            return false;
        }
    }
    return true;
}

inline fn calc_h2_headers_wire_len(block_len: i64, max_frame_sz: u32) -> i64 {
    let chunk_cap = max(max_frame_sz as i64, 16384);
    let n_frames = if block_len <= 0 { 1 } else { (block_len + chunk_cap - 1) / chunk_cap };
    return goose_core::add_sat_i64(goose_core::mul_sat_i64(n_frames, rfc::H2_FRAME_HEADER_LEN), block_len);
}

inline fn emit_headers_frame_payload<B>(
    stream_id:    u32,
    hpack_block:  const u8[:],
    max_frame_sz: u32,
    end_stream:   bool,
    out:          B&,
) {
    let chunk_cap = max(max_frame_sz as i64, 16384);
    let first_len = min(hpack_block.len, chunk_cap);
    var first_flags: u8 = if end_stream { rfc::H2_FLAG_END_STREAM } else { 0 };
    if hpack_block.len <= chunk_cap {
        first_flags |= rfc::H2_FLAG_END_HEADERS;
    }
    let frame_hdr = http2::FrameHeader {
        length:     first_len as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      first_flags,
        stream_id:  stream_id,
    };
    http2::encode_frame_header_to(frame_hdr, out);
    if first_len > 0 && first_len <= hpack_block.len {
        out.append(hpack_block[..first_len]);
    }
    let block_n = hpack_block.len;
    var off = first_len;
    while off >= 0 && off < block_n {
        let take = min(hpack_block.len - off, chunk_cap);
        let next_off = off + take;
        guard take >= 0 && next_off >= off && next_off <= hpack_block.len else { break; }
        let cont_flags: u8 = if next_off >= hpack_block.len { rfc::H2_FLAG_END_HEADERS } else { 0 };
        let chdr = http2::FrameHeader {
            length:     take as u32,
            frame_type: rfc::H2_FRAME_CONTINUATION,
            flags:      cont_flags,
            stream_id:  stream_id,
        };
        http2::encode_frame_header_to(chdr, out);
        out.append(hpack_block[off..next_off]);
        off = next_off;
    }
}

fn try_emit_response_headers_slow<B>(
    sess:       H2ServerSession&,
    stream_id:  u32,
    res:        const http::Response&,
    end_stream: bool,
    out:        B&,
) -> bool {
    var hpack_block: u8[..32768] = [];
    let max_fsz = sess.conn.peer_max_frame_size;
    if wire_out_has_space(out, 32790) && res.headers.raw_buf.len <= 8192 && res.headers.entries.len <= 64 {
        guard encode_h2_response_headers_block(sess, res, hpack_block) else { return false; }
        emit_headers_frame_payload(stream_id, hpack_block[..], max_fsz, end_stream, out);
        return true;
    }
    let saved_hpack = sess.hpack_enc;
    let saved_dyn_flag = sess.pending_dyn_size_update;
    let saved_min_dyn = sess.pending_min_dyn_size;
    let saved_min_max = sess.min_pending_max_size;
    let ok_enc = encode_h2_response_headers_block(sess, res, hpack_block);
    let wire_need = calc_h2_headers_wire_len(hpack_block.len, max_fsz);
    guard ok_enc && wire_out_has_space(out, wire_need) else {
        sess.hpack_enc = saved_hpack;
        sess.pending_dyn_size_update = saved_dyn_flag;
        sess.pending_min_dyn_size = saved_min_dyn;
        sess.min_pending_max_size = saved_min_max;
        return false;
    }
    emit_headers_frame_payload(stream_id, hpack_block[..], max_fsz, end_stream, out);
    return true;
}

// Encodes HTTP/2 Response HEADERS (and CONTINUATION frames if > peer_max_frame_size) using HPACK,
// returning false without emitting when `out` lacks capacity.
fn try_emit_response_headers<B>(
    sess:       H2ServerSession&,
    stream_id:  u32,
    res:        const http::Response&,
    end_stream: bool,
    out:        B&,
) -> bool {
    if wire_out_has_space(out, 4118) && res.headers.raw_buf.len <= 2048 && res.headers.entries.len <= 32 {
        var small_hpack: u8[..4096] = [];
        guard encode_h2_response_headers_block(sess, res, small_hpack) else { return false; }
        emit_headers_frame_payload(stream_id, small_hpack[..], sess.conn.peer_max_frame_size, end_stream, out);
        return true;
    }
    return try_emit_response_headers_slow(sess, stream_id, res, end_stream, out);
}

inline fn deduct_send_windows(
    conn:     http2::Connection&,
    c_idx:    i64,
    found:    bool,
    send_len: i64,
) {
    conn.conn_send_window = goose_core::sub_sat_i64(conn.conn_send_window, send_len);
    if found && c_idx >= 0 && c_idx < conn.streams.len {
        let cs .= conn.streams[c_idx];
        cs.send_window = goose_core::sub_sat_i64(cs.send_window, send_len);
    }
}

inline fn calc_wire_out_avail_payload(_out: const u8[>..]&) -> i64 {
    return 1048576;
}

inline fn calc_wire_out_avail_payload<B>(out: const B&) -> i64 {
    let rem = goose_core::sub_sat_i64(out.cap, out.len);
    return goose_core::sub_sat_i64(rem, rfc::H2_FRAME_HEADER_LEN);
}

fn emit_one_data_frame<B>(
    sess:       H2ServerSession&,
    stream_id:  u32,
    rem:        const u8[:],
    limit:      i64,
    quota:      i64,
    c_idx:      i64,
    found:      bool,
    out:        B&,
    end_stream: bool,
) -> i64 {
    let avail_payload = calc_wire_out_avail_payload(out);
    guard avail_payload > 0 else { return 0; }
    let eff_limit = min(limit, avail_payload);
    let chunk_size = min(rem.len, min(eff_limit, quota));
    guard chunk_size > 0 && chunk_size <= rem.len else { return 0; }
    let is_last = (chunk_size == rem.len);
    let flags: u8 = if is_last && end_stream { rfc::H2_FLAG_END_STREAM } else { 0 };
    let hdr = http2::FrameHeader {
        length:     chunk_size as u32,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      flags,
        stream_id:  stream_id,
    };
    http2::encode_frame_header_to(hdr, out);
    out.append(rem[..chunk_size]);
    deduct_send_windows(sess.conn, c_idx, found, chunk_size);
    return chunk_size;
}

// Encodes HTTP/2 Response DATA chunks with flow-control window enforcement
fn emit_response_data<B>(
    sess:           H2ServerSession&,
    stream_id:      u32,
    body:           const u8[:],
    max_frame_size: u32,
    out:            B&,
    end_stream:     bool = true,
) -> i64 {
    guard body.len > 0 else { return 0; }

    var rem = body;
    var sent: i64 = 0;
    let limit = max(max_frame_size as i64, 16384);
    let c_idx, found = http2::find_stream_idx(sess.conn, stream_id);

    while rem.len > 0 {
        let quota = http2::compute_stream_send_quota(sess.conn, stream_id);
        guard quota > 0 else { break; }
        let chunk_size = emit_one_data_frame(
            sess, stream_id, rem, limit, quota, c_idx, found, out, end_stream,
        );
        guard chunk_size > 0 && chunk_size <= rem.len else { break; }
        sent += chunk_size;
        rem = rem[chunk_size..];
    }
    return sent;
}

// Defense(h2-header-name-cap): Sizes lower_name to 256 B and guards name_slice.len <=
// lower_name.cap before lowercasing; removing aborts on trailer header names > 64 B.
fn encode_h2_response_trailers_block<H>(
    sess:        H2ServerSession&,
    trailers:    const http::HeaderMap&,
    hpack_block: H&,
) -> bool {
    for &e in trailers.entries {
        let name_slice = http::entry_name(trailers, e);
        let val_slice = http::entry_value(trailers, e);
        // RFC 9113 §8.1 / §8.2.2 & RFC 9110 §6.5.1: Trailers MUST NOT include pseudo-headers,
        // hop-by-hop connection headers, or disallowed framing/routing trailer fields.
        guard name_slice.len > 0 && name_slice[0] != ':' &&
            !is_h2_forbidden_hop_header(name_slice) &&
            !rfc::is_disallowed_trailer_field(name_slice) else {
            continue;
        }
        var lower_name: u8[..256] = [];
        guard name_slice.len <= lower_name.cap else { continue; }
        name_slice.to_lower_ascii(lower_name);
        if sess.pending_dyn_size_update && hpack_block.len == 0 {
            guard emit_pending_dyn_size_updates(sess, hpack_block) else { return false; }
        }
        guard http2::encode_hpack_field(
            sess.hpack_enc, hpack_block, lower_name[..], val_slice, http2::HpackIndexing.Incremental, false,
        ) else {
            return false;
        }
    }
    return true;
}

inline fn emit_trailers_frame_payload<B>(
    stream_id:    u32,
    hpack_block:  const u8[:],
    max_frame_sz: u32,
    out:          B&,
) {
    if hpack_block.len == 0 {
        let empty_data = http2::FrameHeader {
            length:     0,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      rfc::H2_FLAG_END_STREAM,
            stream_id:  stream_id,
        };
        http2::encode_frame_header_to(empty_data, out);
        return;
    }
    emit_headers_frame_payload(stream_id, hpack_block, max_frame_sz, true, out);
}

// Encodes HTTP/2 Response Trailing HEADERS (and CONTINUATION frames if > peer_max_frame_size) using HPACK,
// returning false without mutation when `out` lacks capacity.
fn try_emit_response_trailers<B>(
    sess:      H2ServerSession&,
    stream_id: u32,
    trailers:  const http::HeaderMap&,
    out:       B&,
) -> bool {
    guard trailers.entries.len > 0 else { return true; }
    var hpack_block: u8[..16384] = [];
    let max_fsz = sess.conn.peer_max_frame_size;
    if wire_out_has_space(out, 16402) && trailers.raw_buf.len <= 2048 && trailers.entries.len <= 32 {
        guard encode_h2_response_trailers_block(sess, trailers, hpack_block) else { return false; }
        emit_trailers_frame_payload(stream_id, hpack_block[..], max_fsz, out);
        return true;
    }
    let saved_hpack = sess.hpack_enc;
    let saved_dyn_flag = sess.pending_dyn_size_update;
    let saved_min_dyn = sess.pending_min_dyn_size;
    let saved_min_max = sess.min_pending_max_size;
    let ok_enc = encode_h2_response_trailers_block(sess, trailers, hpack_block);
    let wire_need = calc_h2_headers_wire_len(hpack_block.len, max_fsz);
    guard ok_enc && wire_out_has_space(out, wire_need) else {
        sess.hpack_enc = saved_hpack;
        sess.pending_dyn_size_update = saved_dyn_flag;
        sess.pending_min_dyn_size = saved_min_dyn;
        sess.min_pending_max_size = saved_min_max;
        return false;
    }
    emit_trailers_frame_payload(stream_id, hpack_block[..], max_fsz, out);
    return true;
}

// Encodes HTTP/2 Response Trailing HEADERS using HPACK
fn emit_response_trailers<B>(
    sess:      H2ServerSession&,
    stream_id: u32,
    trailers:  const http::HeaderMap&,
    out:       B&,
) {
    let _ = try_emit_response_trailers(sess, stream_id, trailers, out);
}

fn apply_decoded_pseudo_to_stream(st: H2ServerStream&, pseudo: const http2::PseudoHeaders&) -> bool {
    guard (!pseudo.has_method || st.method.try_set(pseudo.method[..]))
        && (!pseudo.has_path || st.path.try_set(pseudo.path[..]))
        && (!pseudo.has_scheme || st.scheme.try_set(pseudo.scheme[..]))
        && (!pseudo.has_authority || st.authority.try_set(pseudo.authority[..])) else {
        return false;
    }
    if pseudo.has_protocol {
        guard http::append_header(st.headers, ":protocol", pseudo.protocol[..]) &&
              http::append_header(st.headers, ":scheme", pseudo.scheme[..]) &&
              http::append_header(st.headers, ":path", pseudo.path[..]) &&
              http::append_header(st.headers, ":authority", pseudo.authority[..]) else {
            return false;
        }
    }
    st.headers_received = true;
    st.phase = H2StreamPhase.Open;
    return true;
}

inline fn validate_decoded_map_bounds(map: const http::HeaderMap&) -> bool {
    for &e in map.entries {
        let n = http::entry_name(map, e);
        let v = http::entry_value(map, e);
        guard n.len <= 256 && v.len <= 8192 else { return false; }
    }
    return true;
}

fn lease_spill_slab_with_data(
    pool:         SpillSlabPool&,
    st:           H2ServerStream&,
    initial_data: const u8[:],
) -> bool {
    if initial_data.len == 0 {
        let slab_idx = acquire_spill_slab(pool);
        guard slab_idx >= 0 && slab_idx < 16 else { return false; }
        spill_slab_clear_data(pool, slab_idx);
        st.spill_slab_idx = slab_idx;
        st.spill_tail_idx = slab_idx;
        st.body_bytes_len = 0;
        st.slab_lease_deadline_ns = goose_core::add_sat_u64(core::monotonic_now().as_nanos(), 3000000000);
        return true;
    }
    var head_idx: i32 = -1;
    var tail_idx: i32 = -1;
    var off:      i64 = 0;
    loop {
        let slab_idx = acquire_spill_slab(pool);
        guard slab_idx >= 0 && slab_idx < 16 else {
            release_spill_slab_chain(pool, head_idx);
            return false;
        }
        guard off >= 0 && off < initial_data.len else { break; }
        let end_off = off + min(initial_data.len - off, 65536);
        guard end_off >= off && end_off <= initial_data.len else {
            release_spill_slab(pool, slab_idx);
            release_spill_slab_chain(pool, head_idx);
            return false;
        }
        guard spill_slab_try_set_data(pool, slab_idx, initial_data[off..end_off]) else {
            release_spill_slab(pool, slab_idx);
            release_spill_slab_chain(pool, head_idx);
            return false;
        }
        if head_idx < 0 {
            head_idx = slab_idx;
        } else if tail_idx >= 0 && tail_idx < 16 {
            spill_slab_set_next(pool, tail_idx, slab_idx);
        }
        tail_idx = slab_idx;
        off = end_off;
        if off >= initial_data.len { break; }
    }
    st.spill_slab_idx = head_idx;
    st.spill_tail_idx = tail_idx;
    st.body_bytes_len = initial_data.len;
    st.slab_lease_deadline_ns = goose_core::add_sat_u64(core::monotonic_now().as_nanos(), 3000000000);
    return true;
}

fn terminate_server_stream(
    sess:      H2ServerSession&,
    pipeline:  server::ServerPipelineConfig&,
    stream_id: u32,
) {
    http2::reset_stream(sess.conn, stream_id);
    if sess.conn.continuation_stream_id == stream_id {
        sess.conn.continuation_stream_id = 0;
    }
    if sess.header_accum_stream_id == stream_id {
        sess.header_accum_stream_id = 0;
        sess.header_accumulator.clear();
    }
    let s_idx = find_active_h2_stream_by_id(sess, stream_id);
    let p_idx = h2_stream_pool_idx(sess, s_idx);
    if p_idx >= 0 && p_idx < g_h2_srv_streams.len {
        let st .= g_h2_srv_streams[p_idx].value;
        if st.spill_slab_idx >= 0 {
            release_spill_slab_chain(pipeline.slab_pool, st.spill_slab_idx);
        }
        detach_h2_stream_at(sess, s_idx);
    }
}

// Reclaims trailing free H2 server stream and extra slots while preserving ABA generations.
// Caller must hold no references or slices into `g_h2_srv_streams` or `g_h2_srv_stream_ext`.
fn trim_h2_srv_stream_pools() {
    if g_h2_srv_streams_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_h2_srv_streams, g_h2_srv_streams_fs);
    }
    if g_h2_srv_stream_ext_fs.live_count == 0 {
        let _ = core::nest_arena_trim(g_h2_srv_stream_ext, g_h2_srv_stream_ext_fs);
    }
}

fn cleanup_h2_server_session(sess: H2ServerSession&, pipeline: server::ServerPipelineConfig&) {
    for i in sess.stream_slots.len {
        let p_idx = h2_stream_pool_idx(sess, i);
        if p_idx >= 0 && p_idx < g_h2_srv_streams.len {
            let st .= g_h2_srv_streams[p_idx].value;
            if st.active && st.spill_slab_idx >= 0 {
                release_spill_slab_chain(pipeline.slab_pool, st.spill_slab_idx);
            }
        }
        detach_h2_stream_at(sess, i);
    }
    sess.stream_slots.clear();
}

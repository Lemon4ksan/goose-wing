// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal gRPC server method dispatch, stream decompression, and H2/gRPC-Web connection loops.
namespace wing_grpc_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import core;
import rfc.http;
import rfc.h2;
import rfc.grpc;
import wire.types;
import wire.h2;
import wire.hpack;
import wire.h1_exchange;
import http2.connection;
import http2.framing;
import http2.hpack;
import http.headers;
import http.request;
import http.response;
import net.tcp;
import net.transport;
import server.server;
import server.pipeline;
import .constants;
import .framing;
import .status;
import .connect;
import .health;
import .internal;
import .connect_internal;
import .server_internal;
import .server;

namespace core = wing_core;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace wire = wing_wire;

// =========================================================================
// grpc/server_dispatch_internal.goose - gRPC / Connect / gRPC-Web Dispatch
// -------------------------------------------------------------------------
//
//   serve_transport_{fn,stage}
//     +-> 24 B H2 preface -> serve_h2_mux_transport_{fn,stage}
//     |     |
//     |     +-> drain_h2_mux_frames -> process_one_mux_frame
//     |     |     +-> await_cont lock (cont_buf <= 64 KiB)
//     |     |     +-> HEADERS -> odd sid & !goaway_sent & <= 16 streams
//     |     |     +-> DATA    -> refund pending_conn_wu on drop/overflow
//     |     |     +-> CTRL    -> SETTINGS / PING / WINDOW_UPDATE / GOAWAY
//     |     +-> step_ready_mux_streams_{fn,stage}
//     |     |     +-> deadline check -> bidi (64-msg budget) / unary
//     |     +-> flush_mux_outbound_streams (DATA <= 16384 B)
//     |
//     +-> H1 request -> serve_web_http1_transport_{fn,stage}
//           (legacy GET /shutdown gated by server.allow_shutdown_route)
//
//   GrpcH2MuxState owns per-conn slabs (rx_slabs, tx_slabs, 32 KiB each,
//   GRPC_H2_MAX_CONN_RX_BYTES = 16 MiB) with zero global mutable state.
//
// =========================================================================

// Usage:
//   grpc_internal::serve_transport_fn<my_handler>(server, d, trans, peer_ip, false);

fn build_connect_unary_get_response(
    st:          const grpc::Status&,
    res_payload: const u8[:],
    encoding:    const u8[:],
    ctx:         const grpc::ServerContext&,
    res:         http::Response&,
) {
    res.headers.clear();
    res.trailers.clear();
    res.body.clear();
    res.presence_mask = 0;

    append_metadata_headers(res.headers, ctx.response_metadata[..]);
    if st.code == grpc::StatusCode.Ok {
        res.status_code = rfc::STATUS_OK;
        let ct = if encoding == "json" { rfc::CONNECT_MIME_JSON } else { rfc::CONNECT_MIME_PROTO };
        let _ = res.headers.append_header("content-type", ct);
        res.body.append(res_payload);
        return;
    }

    res.status_code = connect_error_http_status(st.code);
    let _ = res.headers.append_header("content-type", rfc::CONNECT_MIME_JSON);
    encode_connect_unary_error_json(st, res.body);
}

fn validate_connect_unary_get_params<B>(
    d:           const grpc::ServerDispatcher&,
    req:         const http::Request&,
    entry:       const grpc::MethodEntry&,
    now_mono_ns: u64,
    ctx:         grpc::ServerContext&,
    res:         http::Response&,
    req_payload: B&,
    out_enc:     u8[..16]&,
) -> bool {
    if entry.idempotency != grpc::Idempotency.NoSideEffects {
        res.status_code = rfc::STATUS_METHOD_NOT_ALLOWED;
        let _ = res.headers.append_header("allow", "POST");
        return false;
    }
    if ctx.is_deadline_exceeded(now_mono_ns) {
        let dl_st = grpc::error(grpc::StatusCode.DeadlineExceeded, "Deadline exceeded before handler dispatch");
        build_connect_unary_get_response(dl_st, "", "proto", ctx, res);
        return false;
    }
    let q_idx = req.url[..].index_of_byte('?');
    let q_start = goose_core::add_sat_i64(q_idx, 1);
    let query_slice = if q_idx >= 0 && q_start > 0 && q_start <= req.url.len {
        req.url[q_start..]
    } else {
        ""
    };
    var params = grpc::ConnectUnaryGetParams { .. };
    let q_code = grpc::parse_connect_get_query(query_slice, params, req_payload);
    if q_code != grpc::StatusCode.Ok {
        let q_err = grpc::error(q_code, "Invalid Connect GET query parameters");
        build_connect_unary_get_response(q_err, "", "json", ctx, res);
        return false;
    }
    let max_msg = if d.max_message_size > 0 { d.max_message_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    if (req_payload.len as u32) > max_msg {
        let sz_err = grpc::error(grpc::StatusCode.ResourceExhausted, "Message exceeds max size");
        build_connect_unary_get_response(sz_err, "", params.encoding[..], ctx, res);
        return false;
    }
    let _ = out_enc.try_set(params.encoding[..]);
    return true;
}

fn prepare_connect_unary_get_call<B>(
    d:                 const grpc::ServerDispatcher&,
    req:               const http::Request&,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
    ctx:               grpc::ServerContext&,
    res:               http::Response&,
    out_method_idx:    i64&,
    req_payload:       B&,
    out_enc:           u8[..16]&,
) -> bool {
    init_context_transport(req, ctx);
    let ctx_st = extract_server_context_status(req, ctx, now_mono_ns, req_start_mono_ns);
    if ctx_st != grpc::StatusCode.Ok {
        let ctx_msg = if ctx_st == grpc::StatusCode.Unimplemented {
            "Malformed gRPC URI path"
        } else {
            "Malformed gRPC request headers"
        };
        build_trailers_only_response(ctx_st, ctx_msg, ctx, res);
        return false;
    }
    var path_buf: u8[..260] = [];
    path_buf.push('/');
    path_buf.append(ctx.service[..]);
    path_buf.push('/');
    path_buf.append(ctx.method[..]);
    let method_idx, ok_method = d.find_method(path_buf[..]);
    if !ok_method {
        reply_method_not_found(path_buf[..], ctx, res);
        return false;
    }
    guard method_idx >= 0 && method_idx < d.methods.len else { return false; }
    let entry .= d.methods[method_idx];
    if entry.method_type != grpc::MethodType.Unary {
        build_trailers_only_response(grpc::StatusCode.Unimplemented, "Method type mismatch", ctx, res);
        return false;
    }
    out_method_idx = method_idx;
    return validate_connect_unary_get_params(d, req, entry, now_mono_ns, ctx, res, req_payload, out_enc);
}

fn dispatch_connect_unary_get<HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status>(
    d:           const grpc::ServerDispatcher&,
    req:         const http::Request&,
    entry:       const grpc::MethodEntry&,
    now_mono_ns: u64,
    ctx:         grpc::ServerContext&,
    res:         http::Response&,
) -> bool {
    var req_payload: u8[>..]  = [];
    var enc_buf:     u8[..16] = [];
    guard validate_connect_unary_get_params(d, req, entry, now_mono_ns, ctx, res, req_payload, enc_buf) else {
        return true;
    }
    var res_payload: u8[>..] = [];
    let st = HandlerFn(entry.handler_id, ctx, req_payload[..], res_payload);
    build_connect_unary_get_response(st, res_payload[..], enc_buf[..], ctx, res);
    return true;
}

fn reply_method_not_found(
    path: const u8[:],
    ctx:  const grpc::ServerContext&,
    res:  http::Response&,
) {
    var err_msg: u8[..288] = [];
    if !err_msg.try_append("Method not found: ") || !err_msg.try_append(path) {
        let _ = err_msg.try_set("Method not found");
    }
    build_trailers_only_response(grpc::StatusCode.Unimplemented, err_msg[..], ctx, res);
}

inline fn is_supported_rpc_content_type(ct_hdr: const u8[:]) -> bool {
    return ct_hdr.len > 0 && (grpc::is_content_type(ct_hdr) || grpc::is_connect_content_type(ct_hdr));
}

fn prepare_method_dispatch(
    d:                 const grpc::ServerDispatcher&,
    req:               const http::Request&,
    expected_type:     grpc::MethodType,
    now_mono_ns:       u64,
    req_start_mono_ns: u64,
    ctx:               grpc::ServerContext&,
    res:               http::Response&,
) -> i64, bool {
    init_context_transport(req, ctx);
    if !req.method[..].eq_ascii_fold("POST") {
        build_trailers_only_response(grpc::StatusCode.Internal, "HTTP method must be POST", ctx, res);
        return 0, false;
    }
    let ct_hdr = req.header("content-type").trim_lws();
    if !is_supported_rpc_content_type(ct_hdr) {
        build_trailers_only_response(grpc::StatusCode.InvalidArgument, "Invalid Content-Type header", ctx, res);
        return 0, false;
    }
    let ctx_st = extract_server_context_status(req, ctx, now_mono_ns, req_start_mono_ns);
    if ctx_st != grpc::StatusCode.Ok {
        let ctx_msg = if ctx_st == grpc::StatusCode.Unimplemented {
            "Malformed gRPC URI path"
        } else {
            "Malformed gRPC request headers"
        };
        build_trailers_only_response(ctx_st, ctx_msg, ctx, res);
        return 0, false;
    }
    var path_buf: u8[..260] = [];
    path_buf.push('/');
    path_buf.append(ctx.service[..]);
    path_buf.push('/');
    path_buf.append(ctx.method[..]);
    let method_idx, ok_method = d.find_method(path_buf[..]);
    if !ok_method {
        reply_method_not_found(path_buf[..], ctx, res);
        return 0, false;
    }
    guard method_idx >= 0 && method_idx < d.methods.len else { return 0, false; }
    let entry .= d.methods[method_idx];
    if ctx.is_web && !d.enable_web {
        build_trailers_only_response(grpc::StatusCode.PermissionDenied, "gRPC-Web transport disabled", ctx, res);
        return 0, false;
    }
    if entry.method_type != expected_type {
        build_trailers_only_response(grpc::StatusCode.Unimplemented, "Method type mismatch", ctx, res);
        return 0, false;
    }
    if ctx.is_deadline_exceeded(now_mono_ns) {
        build_trailers_only_response(
            grpc::StatusCode.DeadlineExceeded, "Deadline exceeded before handler dispatch", ctx, res,
        );
        return 0, false;
    }
    return method_idx, true;
}

// Defense(decomp-bomb-4gib): Rejects byte offsets above 0xFFFFFFFF (4 GiB) before narrowing to
// MessageSpan.offset: u32, caps stream entries via MessageSpan[..32], and bounds gzip expansion
// with calc_grpc_gzip_limit.
fn append_decompressed_stream_span(
    raw_msg:   const u8[:],
    span:      grpc::MessageSpan,
    max_size:  u32,
    ctx:       const grpc::ServerContext&,
    res:       http::Response&,
    new_wire:  u8[>..]&,
    new_spans: grpc::MessageSpan[..32]&,
    enc:       const u8[:] = "gzip",
) -> bool {
    let wire_start = new_wire.len as u64;
    guard wire_start <= 0xFFFFFFFF else {
        build_trailers_only_response(grpc::StatusCode.ResourceExhausted, "Decompressed stream exceeds 4 GiB", ctx, res);
        return false;
    }
    let offset_start = wire_start as u32;
    if !span.compressed {
        guard goose_core::add_sat_u64(wire_start, raw_msg.len as u64) <= 0xFFFFFFFF else {
            build_trailers_only_response(grpc::StatusCode.ResourceExhausted, "Stream exceeds 4 GiB", ctx, res);
            return false;
        }
        new_wire.append(raw_msg);
        guard new_spans.try_push(grpc::MessageSpan { offset: offset_start, len: span.len, compressed: false }) else {
            build_trailers_only_response(grpc::StatusCode.ResourceExhausted, "Too many stream messages", ctx, res);
            return false;
        }
        return true;
    }
    let eff_limit = calc_grpc_gzip_limit(raw_msg.len, max_size);
    let ok_dec, code = decompress_grpc_payload(raw_msg, enc, eff_limit, new_wire);
    guard ok_dec else {
        build_trailers_only_response(code, "Failed to decompress client stream message", ctx, res);
        return false;
    }
    let wire_end = new_wire.len as u64;
    guard wire_end >= wire_start && wire_end <= 0xFFFFFFFF else {
        build_trailers_only_response(grpc::StatusCode.ResourceExhausted, "Decompressed stream exceeds 4 GiB", ctx, res);
        return false;
    }
    let decomp_len = (wire_end - wire_start) as u32;
    guard new_spans.try_push(grpc::MessageSpan { offset: offset_start, len: decomp_len, compressed: false }) else {
        build_trailers_only_response(grpc::StatusCode.ResourceExhausted, "Too many stream messages", ctx, res);
        return false;
    }
    return true;
}

// Defense(grpc-encoding-mismatch): Rejects unsupported grpc-encoding values with gRPC status 12
// and rejects frames carrying the compressed flag when encoding is identity.
fn validate_and_decompress_client_stream(
    reader:   grpc::ClientStreamReader&,
    max_size: u32,
    ctx:      const grpc::ServerContext&,
    res:      http::Response&,
) -> bool {
    let eff_max = if max_size > 0 { max_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    let enc = resolve_lpm_encoding_header(ctx);
    guard is_supported_encoding(enc) else {
        build_trailers_only_response(grpc::StatusCode.Unimplemented, "Unsupported grpc-encoding", ctx, res);
        return false;
    }
    var any_compressed = false;
    for &span in reader.spans {
        if span.compressed {
            any_compressed = true;
        } else if span.len > eff_max {
            build_trailers_only_response(
                grpc::StatusCode.ResourceExhausted, "Received message exceeds max configured message size", ctx, res,
            );
            return false;
        }
    }
    guard any_compressed else { return true; }
    guard is_compressed_grpc_encoding(enc) else {
        build_trailers_only_response(
            grpc::StatusCode.Internal, "Compressed frame without compression encoding", ctx, res,
        );
        return false;
    }

    var new_wire:  u8[>..]                 = [];
    var new_spans: grpc::MessageSpan[..32] = [];
    let span_cnt = reader.spans.len;
    for i in span_cnt {
        guard i >= 0 && i < reader.spans.len else {
            break;
        }
        let span = reader.spans[i];
        let raw_msg = grpc::get_client_stream_message(reader, i);
        guard append_decompressed_stream_span(raw_msg, span, eff_max, ctx, res, new_wire, new_spans, enc) else {
            return false;
        }
    }
    reader.wire.clear();
    reader.wire.append(new_wire[..]);
    reader.spans = new_spans;
    return true;
}

// ---- HTTP/2 & gRPC-Web Connection Loop Helpers --------------------------

inline fn run_server_pipeline_admission(
    server:    server::HttpServer&,
    client_ip: const u8[:],
    req:       const http::Request&,
    now_ns:    u64,
    res:       http::Response&,
) -> bool {
    server.pipeline.trust_proxy_headers = server.trust_proxy_headers;
    var future = server_internal::new_inline_handler_future(0);
    let outcome = server::execute_pipeline(server.pipeline, server.timer, client_ip, req, now_ns, res, future);
    server.requests_processed = goose_core::add_sat_u64(server.requests_processed, 1);
    return outcome == server::PipelineOutcome.RouteNotFound ||
        (outcome == server::PipelineOutcome.Handled &&
            res.status_code == rfc::STATUS_OK &&
            res.body.len == 0 &&
            is_request(req));
}

fn execute_server_unary<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:    server::HttpServer&,
    d:         const grpc::ServerDispatcher&,
    client_ip: const u8[:],
    req:       const http::Request&,
    res:       http::Response&,
) {
    let now_ns = core::as_nanos(core::monotonic_now());
    if run_server_pipeline_admission(server, client_ip, req, now_ns, res) {
        let _ = grpc::dispatch_unary(d, req, now_ns, res, HandlerFn);
    }
}

inline fn is_valid_h2_settings_frame(hdr: const wire::WireFrameHeader&) -> bool {
    guard hdr.stream_id == 0 else { return false; }
    if (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
        return hdr.length == 0;
    }
    return (hdr.length % 6) == 0;
}

inline fn validate_h2_settings_payload(payload: const u8[:]) -> bool {
    var off: i64 = 0;
    let total = payload.len;
    while off <= total - 6 {
        let s = wire::WireSetting {
            id:  goose_core::read_be_u16(payload, off),
            val: goose_core::read_be_u32(payload, off + 2),
        };
        guard wire::is_valid_wire_setting(s) else { return false; }
        off += 6;
    }
    return off == total;
}

fn slice_h2_data_payload(payload: const u8[:], flags: u8) -> const u8[:], bool {
    if (flags & rfc::H2_FLAG_PADDED) == 0 {
        return payload, true;
    }
    guard payload.len > 0 else { return "", false; }
    let pad_len = payload[0] as i64;
    let data_end = goose_core::sub_sat_i64(payload.len, pad_len);
    guard data_end >= 1 && data_end <= payload.len && pad_len < payload.len else { return "", false; }
    return payload[1..data_end], true;
}

// Slab ownership and buffering model: each GrpcH2StreamSlot owns a singly linked chain of
// 32 KiB slabs from rx_slabs/tx_slabs, handed out and returned through rx_free_slab/tx_free_slab.
// rx_active_bytes and tx_active_bytes track and cap bytes held in slabs per connection at
// GRPC_H2_MAX_CONN_RX_BYTES and GRPC_H2_MAX_CONN_TX_BYTES (16 MiB each); inline rx_body and
// tx_body bytes are not counted in these totals. Until the first spill, a slot keeps RX/TX
// bytes in the inline 32 KiB rx_body/tx_body. Hot-path LPM reads use peek_mux_rx_bytes, which
// copies only the requested range and never the full slab chain.

// ---- Multiplexed HTTP/2 Stream Engine (Zero Global State) ---------------

const GRPC_H2_MAX_STREAMS:       i64 = 16;
const GRPC_H2_MAX_CONN_RX_BYTES: i64 = 16777216;
const GRPC_H2_MAX_CONN_TX_BYTES: i64 = 16777216;

struct GrpcTxSlab {
    next_idx: i32       = -1,
    len:      i64       = 0,
    data:     u8[32768] = [0; 32768],
}

struct GrpcH2StreamSlot {
    active:                  bool                = false,
    stream_id:               u32                 = 0,
    method:                  u8[..16]            = "POST",
    url:                     u8[..512]           = [],
    headers:                 http::HeaderMap     = http::HeaderMap { .. },
    req_trailers:            http::HeaderMap     = http::HeaderMap { .. },
    out_trailers:            http::HeaderMap     = http::HeaderMap { .. },
    rx_body:                 u8[..32768]         = [],
    rx_head_slab:            i32                 = -1,
    rx_tail_slab:            i32                 = -1,
    rx_slab_off:             i64                 = 0,
    rx_total_len:            i64                 = 0,
    tx_body:                 u8[..32768]         = [],
    tx_head_slab:            i32                 = -1,
    tx_tail_slab:            i32                 = -1,
    tx_slab_off:             i64                 = 0,
    tx_total_len:            i64                 = 0,
    ctx:                     grpc::ServerContext = grpc::ServerContext { .. },
    negotiated_encoding:     u8[..16]            = [],
    method_type:             grpc::MethodType    = grpc::MethodType.Unary,
    handler_id:              u16                 = 0,
    is_builtin_health_check: bool                = false,
    is_builtin_health_list:  bool                = false,
    is_builtin_health_watch: bool                = false,
    is_builtin_reflection:   bool                = false,
    headers_sent:            bool                = false,
    end_stream_recv:         bool                = false,
    request_dispatched:      bool                = false,
    has_pending_trailers:    bool                = false,
    end_stream_sent:         bool                = false,
    lpm_cursor:              i64                 = 0,
    out_cursor:              i64                 = 0,
    pending_wu:              u32                 = 0,
}

// Classification of a HEADERS (+ optional CONTINUATION) block inside GrpcH2MuxState.
// Default on GrpcH2MuxState.cont_kind is InitialOpen.
enum MuxHeaderKind {
    // Opening HEADERS on a new odd client stream without END_STREAM; expects DATA/trailers later.
    InitialOpen,
    // Opening HEADERS on a new odd client stream with END_STREAM already set (empty request body).
    InitialEndStream,
    // Trailing HEADERS on an existing stream. handle_mux_headers_frame requires END_STREAM;
    // finish_mux_header_block rejects :method and :path pseudo-headers with GOAWAY(PROTOCOL_ERROR).
    Trailers,
}

root struct GrpcH2MuxState {
    conn:                http2::Connection     = http2::Connection { .. },
    hpack_dec:           http2::DynamicTable   = http2::DynamicTable { .. },
    hpack_enc:           http2::DynamicTable   = http2::DynamicTable { .. },
    peer_max_frame_size: u32                   = rfc::H2_DEFAULT_MAX_FRAME_SIZE,
    await_cont:          bool                  = false,
    cont_stream_id:      u32                   = 0,
    cont_kind:           MuxHeaderKind         = MuxHeaderKind.InitialOpen,
    pending_conn_wu:     u32                   = 0,
    goaway_sent:         bool                  = false,
    peer_ip:             u8[..64]              = [],
    rx_free_slab:        i32                   = -1,
    rx_active_bytes:     i64                   = 0,
    tx_free_slab:        i32                   = -1,
    tx_active_bytes:     i64                   = 0,
    in_buf:              u8[>..]               = [],
    cont_buf:            u8[>..]               = [],
    rx_scratch:          u8[>..]               = [],
    rx_slabs:            GrpcTxSlab[>..]       = [],
    tx_slabs:            GrpcTxSlab[>..]       = [],
    slots:               GrpcH2StreamSlot[>..] = [],
}

inline fn init_grpc_h2_mux(mux: GrpcH2MuxState&, peer_ip: const u8[:], now_ms: u64) {
    var conn = http2::new_h2_connection(now_ms, 16384, false);
    conn.is_server = true;
    conn.enable_push = false;
    conn.max_concurrent_streams = GRPC_H2_MAX_STREAMS as u32;
    conn.local_initial_window_size = rfc::H2_DEFAULT_WINDOW_SIZE;
    mux.conn = conn;
    mux.hpack_dec = http2::new_dynamic_table(4096);
    mux.hpack_enc = http2::new_dynamic_table(4096);
    let _ = mux.peer_ip.try_set(peer_ip);
}

inline fn find_mux_slot(mux: const GrpcH2MuxState&, stream_id: u32) -> i32 {
    for &s, i in mux.slots {
        if s.active && s.stream_id == stream_id {
            return i as i32;
        }
    }
    return -1;
}

inline fn alloc_mux_slot(mux: GrpcH2MuxState&, stream_id: u32) -> i32 {
    for &s, i in mux.slots {
        if !s.active {
            s = GrpcH2StreamSlot { active: true, stream_id: stream_id, .. };
            return i as i32;
        }
    }
    guard mux.slots.len < GRPC_H2_MAX_STREAMS else { return -1; }
    mux.slots.push(GrpcH2StreamSlot { active: true, stream_id: stream_id, .. });
    return (mux.slots.len - 1) as i32;
}

fn release_mux_tx_slabs(mux: GrpcH2MuxState&, slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    let slabs_n = mux.tx_slabs.len;
    var cur = slot.tx_head_slab;
    while cur >= 0 && cur < slabs_n {
        guard cur < mux.tx_slabs.len else { break; }
        let nxt = mux.tx_slabs[cur].next_idx;
        mux.tx_slabs[cur].len = 0;
        mux.tx_slabs[cur].next_idx = -1;
        core::intrusive_release(mux.tx_slabs, mux.tx_free_slab, cur);
        cur = nxt;
    }
    // Invariant(grpc-mux-tx-release): Remaining slab chain length equals
    // tx_total_len - (out_cursor - tx_slab_off), and is 0 when tx_head_slab < 0.
    let popped = max(goose_core::sub_sat_i64(slot.out_cursor, slot.tx_slab_off), 0);
    let rem = max(goose_core::sub_sat_i64(slot.tx_total_len, popped), 0);
    mux.tx_active_bytes = max(goose_core::sub_sat_i64(mux.tx_active_bytes, rem), 0);
    slot.tx_head_slab = -1;
    slot.tx_tail_slab = -1;
    slot.tx_slab_off = 0;
    slot.tx_total_len = 0;
}

fn release_mux_rx_slabs(mux: GrpcH2MuxState&, slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    let slabs_n = mux.rx_slabs.len;
    var cur = slot.rx_head_slab;
    while cur >= 0 && cur < slabs_n {
        guard cur < mux.rx_slabs.len else { break; }
        let nxt = mux.rx_slabs[cur].next_idx;
        mux.rx_slabs[cur].len = 0;
        mux.rx_slabs[cur].next_idx = -1;
        core::intrusive_release(mux.rx_slabs, mux.rx_free_slab, cur);
        cur = nxt;
    }
    mux.rx_active_bytes = goose_core::sub_sat_i64(mux.rx_active_bytes, slot.rx_total_len);
    slot.rx_head_slab = -1;
    slot.rx_tail_slab = -1;
    slot.rx_slab_off = 0;
    slot.rx_total_len = 0;
}

fn release_mux_slot(mux: GrpcH2MuxState&, slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let sid = mux.slots[slot_idx].stream_id;
    release_mux_rx_slabs(mux, slot_idx);
    release_mux_tx_slabs(mux, slot_idx);
    mux.slots[slot_idx] = GrpcH2StreamSlot { .. };
    if sid > 0 {
        http2::reset_stream(mux.conn, sid);
    }
}

inline fn mux_slot_rx_len(mux: const GrpcH2MuxState&, slot_idx: i32) -> i64 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return 0; }
    let slot .= mux.slots[slot_idx];
    return if slot.rx_head_slab >= 0 { slot.rx_total_len } else { slot.rx_body.len };
}

// Contract: collects the unconsumed slab tail into one slice. Used only after
// compact_mux_slot_rx_consumed has checked that rx_total_len <= slot.rx_body.cap, so the
// chain fits in the inline rx_body buffer. Hot-path LPM reads must use peek_mux_rx_bytes,
// which copies only the requested range instead of the whole chain.
fn move_mux_rx_tail_to_inline(mux: GrpcH2MuxState&, slot_idx: i32) -> const u8[:] {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return ""; }
    let slot .= mux.slots[slot_idx];
    if slot.rx_head_slab < 0 {
        return slot.rx_body[..];
    }
    mux.rx_scratch.clear();
    let slabs_n = mux.rx_slabs.len;
    var cur = slot.rx_head_slab;
    var off = slot.rx_slab_off;
    while cur >= 0 && cur < slabs_n {
        guard cur < mux.rx_slabs.len else { break; }
        let s .= mux.rx_slabs[cur];
        let s_len = s.len;
        if off >= 0 && off < s_len && s_len <= s.data.len {
            mux.rx_scratch.append(s.data[off..s_len]);
        }
        off = 0;
        cur = s.next_idx;
    }
    return mux.rx_scratch[..];
}

inline fn mux_slot_tx_len(mux: const GrpcH2MuxState&, slot_idx: i32) -> i64 {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return 0; }
    let slot .= mux.slots[slot_idx];
    return if slot.tx_head_slab >= 0 { slot.tx_total_len } else { slot.tx_body.len };
}

// Defense(grpc-mux-lpm-peek): Reads a bounded byte range directly from rx_body or the slab chain
// so header checks and LPM extraction avoid copying the full remaining chain (O(N^2) DoS).
fn peek_mux_rx_bytes(
    mux:      const GrpcH2MuxState&,
    slot_idx: i32,
    start:    i64,
    dst:      u8[:],
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len && start >= 0 else { return false; }
    let need = dst.len;
    guard need > 0 else { return true; }
    let slot .= mux.slots[slot_idx];
    if slot.rx_head_slab < 0 {
        let end = goose_core::add_sat_i64(start, need);
        guard start >= 0 && need <= slot.rx_body.len - start && end >= start && end <= slot.rx_body.len else {
            return false;
        }
        dst.copy_from(slot.rx_body[start..end]);
        return true;
    }
    var skip = start;
    var written: i64 = 0;
    var cur = slot.rx_head_slab;
    var off = slot.rx_slab_off;
    let slabs_n = mux.rx_slabs.len;
    while written < need && cur >= 0 && cur < slabs_n {
        guard cur < mux.rx_slabs.len else { return false; }
        let s .= mux.rx_slabs[cur];
        let avail = if off >= 0 && off < s.len && s.len <= s.data.len { s.len - off } else { 0 };
        if skip >= avail {
            skip -= avail;
        } else {
            let take = min(avail - skip, need - written);
            let rs = off + skip;
            let re = rs + take;
            let we = written + take;
            guard written >= 0 && we >= written && we <= dst.len &&
                rs >= 0 && re >= rs && re <= s.data.len else {
                return false;
            }
            dst[written..we].copy_from(s.data[rs..re]);
            written = we;
            skip = 0;
        }
        off = 0;
        cur = s.next_idx;
    }
    return written == need;
}

// Contract: appends exactly [start, start + length) bytes from rx_body or the slab chain into
// out_buf without releasing slabs or moving lpm_cursor; the caller advances lpm_cursor. Returns
// false when the range is invalid or queued bytes are shorter than the requested range, which
// callers treat as Internal.
fn append_mux_rx_range(
    mux:      const GrpcH2MuxState&,
    slot_idx: i32,
    start:    i64,
    length:   i64,
    out_buf:  u8[>..]&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len && start >= 0 && length >= 0 else { return false; }
    guard length > 0 else { return true; }
    let slot .= mux.slots[slot_idx];
    if slot.rx_head_slab < 0 {
        let end = goose_core::add_sat_i64(start, length);
        guard start >= 0 && length <= slot.rx_body.len - start && end >= start && end <= slot.rx_body.len else {
            return false;
        }
        out_buf.append(slot.rx_body[start..end]);
        return true;
    }
    var skip = start;
    var rem = length;
    var cur = slot.rx_head_slab;
    var off = slot.rx_slab_off;
    let slabs_n = mux.rx_slabs.len;
    while rem > 0 && cur >= 0 && cur < slabs_n {
        guard cur < mux.rx_slabs.len else { return false; }
        let s .= mux.rx_slabs[cur];
        let avail = if off >= 0 && off < s.len && s.len <= s.data.len { s.len - off } else { 0 };
        if skip >= avail {
            skip -= avail;
        } else {
            let take = min(avail - skip, rem);
            let rs = off + skip;
            let re = rs + take;
            guard rs >= 0 && re >= rs && re <= s.data.len else { return false; }
            out_buf.append(s.data[rs..re]);
            rem -= take;
            skip = 0;
        }
        off = 0;
        cur = s.next_idx;
    }
    return rem == 0;
}

fn append_to_mux_tx_slabs(mux: GrpcH2MuxState&, slot_idx: i32, data: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    // Defense(grpc-mux-tx-cap): Caps queued outbound slab bytes at GRPC_H2_MAX_CONN_TX_BYTES so
    // INITIAL_WINDOW_SIZE=0 peers cannot grow tx_slabs without bound.
    guard goose_core::add_sat_i64(mux.tx_active_bytes, data.len) <= GRPC_H2_MAX_CONN_TX_BYTES else {
        return false;
    }
    let slot .= mux.slots[slot_idx];
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        var tail = slot.tx_tail_slab;
        if tail < 0 || tail >= mux.tx_slabs.len || mux.tx_slabs[tail].len >= 32768 {
            let n_idx = core::intrusive_acquire(mux.tx_slabs, mux.tx_free_slab);
            guard n_idx >= 0 && n_idx < mux.tx_slabs.len else { return false; }
            mux.tx_slabs[n_idx] = GrpcTxSlab { .. };
            let prev_tail = slot.tx_tail_slab;
            if prev_tail >= 0 && prev_tail < mux.tx_slabs.len {
                mux.tx_slabs[prev_tail].next_idx = n_idx;
            } else {
                slot.tx_head_slab = n_idx;
            }
            slot.tx_tail_slab = n_idx;
            tail = n_idx;
        }
        guard tail >= 0 && tail < mux.tx_slabs.len else { return false; }
        let s .= mux.tx_slabs[tail];
        let s_len = s.len;
        guard s_len >= 0 && s_len < 32768 else { return false; }
        let space = 32768 - s_len;
        let take = min(data_n - off, space);
        let s_end = s_len + take;
        let d_end = off + take;
        guard take > 0 && s_len <= s_end && s_end <= s.data.len &&
            off <= d_end && d_end <= data.len else {
            return false;
        }
        s.data[s_len..s_end].copy_from(data[off..d_end]);
        s.len += take;
        slot.tx_total_len = if slot.tx_total_len <= goose_core::I64_MAX - take {
            slot.tx_total_len + take
        } else {
            goose_core::I64_MAX
        };
        mux.tx_active_bytes += take;
        off += take;
    }
    return true;
}

fn append_to_mux_rx_slabs(mux: GrpcH2MuxState&, slot_idx: i32, data: const u8[:]) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    guard goose_core::add_sat_i64(mux.rx_active_bytes, data.len) <= GRPC_H2_MAX_CONN_RX_BYTES else {
        return false;
    }
    let slot .= mux.slots[slot_idx];
    let data_n = data.len;
    var off: i64 = 0;
    while off >= 0 && off < data_n {
        var tail = slot.rx_tail_slab;
        if tail < 0 || tail >= mux.rx_slabs.len || mux.rx_slabs[tail].len >= 32768 {
            let n_idx = core::intrusive_acquire(mux.rx_slabs, mux.rx_free_slab);
            guard n_idx >= 0 && n_idx < mux.rx_slabs.len else { return false; }
            mux.rx_slabs[n_idx] = GrpcTxSlab { .. };
            let prev_tail = slot.rx_tail_slab;
            if prev_tail >= 0 && prev_tail < mux.rx_slabs.len {
                mux.rx_slabs[prev_tail].next_idx = n_idx;
            } else {
                slot.rx_head_slab = n_idx;
            }
            slot.rx_tail_slab = n_idx;
            tail = n_idx;
        }
        guard tail >= 0 && tail < mux.rx_slabs.len else { return false; }
        let s .= mux.rx_slabs[tail];
        let s_len = s.len;
        guard s_len >= 0 && s_len < 32768 else { return false; }
        let space = 32768 - s_len;
        let take = min(data_n - off, space);
        let s_end = s_len + take;
        let d_end = off + take;
        guard take > 0 && s_len <= s_end && s_end <= s.data.len &&
            off <= d_end && d_end <= data.len else {
            return false;
        }
        s.data[s_len..s_end].copy_from(data[off..d_end]);
        s.len += take;
        slot.rx_total_len = if slot.rx_total_len <= goose_core::I64_MAX - take {
            slot.rx_total_len + take
        } else {
            goose_core::I64_MAX
        };
        mux.rx_active_bytes += take;
        off += take;
    }
    return true;
}

fn append_mux_stream_rx(mux: GrpcH2MuxState&, slot_idx: i32, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if slot.rx_head_slab >= 0 {
        return append_to_mux_rx_slabs(mux, slot_idx, data);
    }
    if goose_core::add_sat_i64(slot.rx_body.len, data.len) <= slot.rx_body.cap {
        return slot.rx_body.try_append(data);
    }
    var spill_head: u8[32768] = [0; 32768];
    let head_len = slot.rx_body.len;
    guard head_len >= 0 && head_len <= spill_head.len else { return false; }
    if head_len > 0 {
        spill_head[..head_len].copy_from(slot.rx_body[..head_len]);
        slot.rx_body.clear();
        guard append_to_mux_rx_slabs(mux, slot_idx, spill_head[..head_len]) else { return false; }
    }
    return append_to_mux_rx_slabs(mux, slot_idx, data);
}

// Contract: drops the first slot.lpm_cursor bytes from rx_body or the slab chain, subtracts them
// from rx_total_len and mux.rx_active_bytes, returns emptied slabs to rx_free_slab, and resets
// lpm_cursor to 0. If the remaining chain fits in rx_body.cap, it moves the tail inline and
// releases the slabs. Skipping it keeps consumed slabs charged against the 16 MiB RX cap until
// release_mux_slot.
fn compact_mux_slot_rx_consumed(mux: GrpcH2MuxState&, slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    var rem = slot.lpm_cursor;
    guard rem > 0 else { return; }
    slot.lpm_cursor = 0;
    if slot.rx_head_slab < 0 {
        slot.rx_body.compact_wire_buffer(rem);
        return;
    }
    let slabs_n = mux.rx_slabs.len;
    while rem > 0 && slot.rx_head_slab >= 0 && slot.rx_head_slab < slabs_n {
        let h_idx = slot.rx_head_slab;
        guard h_idx >= 0 && h_idx < mux.rx_slabs.len else { break; }
        let s .= mux.rx_slabs[h_idx];
        let avail = if slot.rx_slab_off >= 0 && slot.rx_slab_off < s.len { s.len - slot.rx_slab_off } else { 0 };
        if rem >= avail {
            let nxt = s.next_idx;
            s.len = 0;
            s.next_idx = -1;
            core::intrusive_release(mux.rx_slabs, mux.rx_free_slab, h_idx);
            slot.rx_head_slab = nxt;
            slot.rx_slab_off = 0;
            slot.rx_total_len = if avail < slot.rx_total_len { slot.rx_total_len - avail } else { 0 };
            mux.rx_active_bytes = if avail < mux.rx_active_bytes { mux.rx_active_bytes - avail } else { 0 };
            rem -= avail;
        } else {
            slot.rx_slab_off += rem;
            slot.rx_total_len = if rem < slot.rx_total_len { slot.rx_total_len - rem } else { 0 };
            mux.rx_active_bytes = if rem < mux.rx_active_bytes { mux.rx_active_bytes - rem } else { 0 };
            rem = 0;
        }
    }
    if slot.rx_head_slab < 0 {
        slot.rx_tail_slab = -1;
        slot.rx_slab_off = 0;
        slot.rx_total_len = 0;
    } else if slot.rx_total_len <= slot.rx_body.cap {
        let tail_bytes = move_mux_rx_tail_to_inline(mux, slot_idx);
        let _ = slot.rx_body.try_set(tail_bytes);
        release_mux_rx_slabs(mux, slot_idx);
    }
}

fn append_mux_stream_tx(mux: GrpcH2MuxState&, slot_idx: i32, data: const u8[:]) -> bool {
    guard data.len > 0 else { return true; }
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if slot.tx_head_slab >= 0 {
        return append_to_mux_tx_slabs(mux, slot_idx, data);
    }
    if slot.tx_body.try_append(data) {
        return true;
    }
    let head_len = slot.tx_body.len;
    let cur = clamp(slot.out_cursor, 0, head_len);
    let unsent_len = head_len - cur;
    guard head_len >= 0 && head_len <= slot.tx_body.len && cur >= 0 && cur <= head_len &&
        unsent_len >= 0 && unsent_len <= 32768 else {
        return false;
    }
    if unsent_len > 0 {
        var spill_first: u8[32768] = [0; 32768];
        guard unsent_len <= spill_first.len else { return false; }
        spill_first[..unsent_len].copy_from(slot.tx_body[cur..head_len]);
        slot.tx_body.clear();
        slot.out_cursor = 0;
        guard append_to_mux_tx_slabs(mux, slot_idx, spill_first[..unsent_len]) else { return false; }
    } else {
        slot.tx_body.clear();
        slot.out_cursor = 0;
    }
    return append_to_mux_tx_slabs(mux, slot_idx, data);
}

fn build_http_req_from_slot(mux: const GrpcH2MuxState&, slot_idx: i32, out_req: http::Request&) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    http::reset_request(out_req);
    let _ = out_req.method.try_set(slot.method[..]);
    let _ = out_req.url.try_set(slot.url[..]);
    http::copy_headers(slot.headers, out_req.headers);
    http::copy_headers(slot.req_trailers, out_req.trailers);
    if slot.rx_head_slab < 0 {
        if slot.rx_body.len > 0 {
            out_req.body.append(slot.rx_body[..]);
        }
        return;
    }
    let slabs_n = mux.rx_slabs.len;
    var cur = slot.rx_head_slab;
    var off = slot.rx_slab_off;
    while cur >= 0 && cur < slabs_n {
        guard cur < mux.rx_slabs.len else { break; }
        let s .= mux.rx_slabs[cur];
        let s_len = s.len;
        if off >= 0 && off < s_len && s_len <= s.data.len {
            out_req.body.append(s.data[off..s_len]);
        }
        off = 0;
        cur = s.next_idx;
    }
}

// Sends all bytes in `buf` over `trans`, looping on partial writes and enforcing `deadline_ns` if > 0.
fn send_transport_all(trans: net::Transport&, buf: const u8[:], deadline_ns: u64 = 0) -> bool {
    var sent_total: i64 = 0;
    for _ in buf.len {
        guard sent_total >= 0 && sent_total < buf.len else { return true; }
        if deadline_ns > 0 && core::as_nanos(core::monotonic_now()) > deadline_ns {
            return false;
        }
        let sent = trans.send(buf[sent_total..]);
        guard sent > 0 else { return false; }
        sent_total += sent;
    }
    return sent_total >= buf.len;
}

fn send_h2_goaway(mux: GrpcH2MuxState&, trans: net::Transport&, err_code: u32) -> bool {
    if !mux.goaway_sent {
        mux.goaway_sent = true;
        var out: u8[..32] = [];
        let hdr = wire::WireFrameHeader {
            length: 8, frame_type: rfc::H2_FRAME_GOAWAY, flags: 0, stream_id: 0,
        };
        if wire::encode_frame_header(hdr, out) {
            out.append_u32_be(mux.conn.last_peer_stream_id & 0x7FFFFFFF);
            out.append_u32_be(err_code);
            let _ = send_transport_all(trans, out[..]);
        }
    }
    return false;
}

fn send_h2_rst_stream(
    mux:       GrpcH2MuxState&,
    trans:     net::Transport&,
    stream_id: u32,
    err_code:  u32,
) {
    var rst: u8[..16] = [];
    if wire::encode_rst_stream_frame(stream_id, err_code, rst) {
        let _ = send_transport_all(trans, rst[..]);
    }
    let idx = find_mux_slot(mux, stream_id);
    if idx >= 0 {
        release_mux_slot(mux, idx);
    } else {
        http2::reset_stream(mux.conn, stream_id);
    }
}

fn flush_mux_window_updates(mux: GrpcH2MuxState&, trans: net::Transport&) -> bool {
    var out: u8[..512] = [];
    if mux.pending_conn_wu > 0 {
        guard wire::encode_window_update_frame(0, mux.pending_conn_wu, out) else { return false; }
        mux.conn.conn_recv_window = goose_core::add_sat_i64(mux.conn.conn_recv_window, mux.pending_conn_wu);
        mux.pending_conn_wu = 0;
    }
    for &slot in mux.slots {
        guard slot.active && slot.pending_wu > 0 else { continue; }
        let inc = slot.pending_wu;
        slot.pending_wu = 0;
        guard !slot.end_stream_recv else { continue; }
        guard wire::encode_window_update_frame(slot.stream_id, inc, out) else { return false; }
        let s_idx, found = http2::find_stream_idx(mux.conn, slot.stream_id);
        if found && s_idx >= 0 && s_idx < mux.conn.streams.len {
            let inc_i64 = inc as i64;
            let rw = mux.conn.streams[s_idx].recv_window;
            let next_rw = if rw <= goose_core::I64_MAX - inc_i64 { rw + inc_i64 } else { goose_core::I64_MAX };
            mux.conn.streams[s_idx].recv_window = next_rw;
        }
    }
    guard out.len > 0 else { return true; }
    return send_transport_all(trans, out[..]);
}

fn apply_mux_client_settings(
    mux:     GrpcH2MuxState&,
    trans:   net::Transport&,
    payload: const u8[:],
) -> u32 {
    guard (payload.len % 6) == 0 else { return rfc::H2_ERR_FRAME_SIZE_ERROR; }
    var off: i64 = 0;
    loop {
        guard off >= 0 && off + 6 <= payload.len else { break; }
        let s = wire::WireSetting {
            id:  goose_core::read_be_u16(payload, off),
            val: goose_core::read_be_u32(payload, off + 2),
        };
        guard wire::is_valid_wire_setting(s) else {
            return if s.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
                rfc::H2_ERR_FLOW_CONTROL_ERROR
            } else {
                rfc::H2_ERR_PROTOCOL_ERROR
            };
        }
        if s.id == rfc::H2_SETTING_HEADER_TABLE_SIZE {
            let cap = min(s.val as u64, http2::HPACK_MAX_ARENA_BYTES);
            mux.hpack_enc.max_allowed_size = cap;
            mux.hpack_enc.current_max_size = cap;
            http2::evict_until(mux.hpack_enc, cap);
        } else if s.id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
            let d_err = http2::apply_peer_initial_window_size_delta(mux.conn, s.val);
            guard d_err == rfc::H2_ERR_NO_ERROR else { return d_err; }
        } else if s.id == rfc::H2_SETTING_MAX_FRAME_SIZE {
            mux.peer_max_frame_size = s.val;
        }
        off += 6;
    }
    var ack: u8[..16] = [];
    let ack_hdr = wire::WireFrameHeader {
        length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
    };
    guard wire::encode_frame_header(ack_hdr, ack) && send_transport_all(trans, ack[..]) else {
        return rfc::H2_ERR_INTERNAL_ERROR;
    }
    return rfc::H2_ERR_NO_ERROR;
}

fn build_mux_status_trailers(
    st:      const grpc::Status&,
    ctx:     const grpc::ServerContext&,
    out_hdr: http::HeaderMap&,
) {
    out_hdr.clear();
    var st_val: u8[..32] = [];
    let code = grpc::status_to_code(st.code);
    code.format_u32_dec(st_val);
    let _ = out_hdr.append_header(rfc::HEADER_GRPC_STATUS, st_val[..]);
    if st.message.len > 0 {
        var msg_val: u8[..1024] = [];
        grpc::encode_message(st.message[..], msg_val);
        let _ = out_hdr.append_header(rfc::HEADER_GRPC_MESSAGE, msg_val[..]);
    }
    append_status_details_header(out_hdr, st);
    append_metadata_headers(out_hdr, ctx.response_trailers[..]);
}

fn emit_mux_stream_initial_headers(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
    enc_name: const u8[:],
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    guard !slot.headers_sent else { return true; }
    var hdrs = http::HeaderMap { .. };
    let ct_val = if slot.ctx.is_connect_stream {
        if slot.ctx.is_connect_json { "application/connect+json" } else { "application/connect+proto" }
    } else if slot.ctx.is_web {
        if slot.ctx.res_is_web_text { rfc::GRPC_WEB_TEXT_CONTENT_TYPE } else { rfc::GRPC_WEB_CONTENT_TYPE_PROTO }
    } else {
        rfc::GRPC_CONTENT_TYPE_PROTO
    };
    let _ = hdrs.append_header("content-type", ct_val);
    if !slot.ctx.is_connect_stream && !slot.ctx.is_web {
        let _ = hdrs.append_header(rfc::HEADER_GRPC_ACCEPT_ENCODING, GRPC_ACCEPT_ENCODING_ALL);
    }
    if enc_name.len > 0 {
        let h_name = if slot.ctx.is_connect_stream { "connect-content-encoding" } else { rfc::HEADER_GRPC_ENCODING };
        let _ = hdrs.append_header(h_name, enc_name);
    }
    append_metadata_headers(hdrs, slot.ctx.response_metadata[..]);
    let pseudo = http2::PseudoHeaders { status: 200, has_status: true, .. };
    var wire_out: u8[..16384] = [];
    guard wire::encode_h2_headers_frame_from_map(
        mux.hpack_enc, slot.stream_id, pseudo, hdrs, false, wire_out, mux.peer_max_frame_size,
    ) else {
        return false;
    }
    guard send_transport_all(trans, wire_out[..]) else { return false; }
    slot.headers_sent = true;
    let _ = slot.negotiated_encoding.try_set(enc_name);
    return true;
}

fn append_mux_writer_body(
    mux:      GrpcH2MuxState&,
    slot_idx: i32,
    body:     const u8[:],
) -> bool {
    guard body.len > 0 else { return true; }
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if slot.ctx.is_web && slot.ctx.res_is_web_text {
        var b64_buf: u8[>..] = [];
        core::base64_encode(body, b64_buf);
        return append_mux_stream_tx(mux, slot_idx, b64_buf[..]);
    }
    return append_mux_stream_tx(mux, slot_idx, body);
}

fn queue_mux_unary_response(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
    res:      const http::Response&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];

    let end_hdr = res.body.len == 0 && res.trailers.entries.len == 0;
    let code_val = if res.status_code > 0 { res.status_code } else { 200 };
    let pseudo = http2::PseudoHeaders { status: code_val, has_status: true, .. };
    var wire_out: u8[>..] = [];
    guard wire::encode_h2_headers_frame_from_map(
        mux.hpack_enc, slot.stream_id, pseudo, res.headers, end_hdr, wire_out, mux.peer_max_frame_size,
    ) else {
        return false;
    }
    guard send_transport_all(trans, wire_out[..]) else { return false; }
    slot.headers_sent = true;
    slot.request_dispatched = true;

    if end_hdr {
        slot.end_stream_sent = true;
        http2::close_local_stream(mux.conn, slot.stream_id);
        if slot.end_stream_recv {
            release_mux_slot(mux, slot_idx);
        } else {
            release_mux_rx_slabs(mux, slot_idx);
            slot.rx_body.clear();
        }
        return true;
    }

    slot.tx_body.clear();
    release_mux_tx_slabs(mux, slot_idx);
    guard append_mux_stream_tx(mux, slot_idx, res.body[..]) else { return false; }
    slot.out_cursor = 0;
    slot.out_trailers.clear();
    http::copy_headers(res.trailers, slot.out_trailers);
    slot.has_pending_trailers = res.trailers.entries.len > 0;
    return true;
}

fn queue_mux_stream_end(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    slot_idx: i32,
    st:       const grpc::Status&,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    slot.request_dispatched = true;

    if !slot.headers_sent {
        if st.code != grpc::StatusCode.Ok && mux_slot_tx_len(mux, slot_idx) == 0 {
            var res = http::Response { .. };
            build_trailers_only_response_status(st, slot.ctx, res);
            return queue_mux_unary_response(mux, trans, slot_idx, res);
        }
        let enc_name = resolve_response_encoding(d.response_encoding[..], slot.ctx);
        guard emit_mux_stream_initial_headers(mux, trans, slot_idx, enc_name) else { return false; }
    }

    if slot.ctx.is_connect_stream {
        var tr_map = http::HeaderMap { .. };
        append_metadata_headers(tr_map, slot.ctx.response_trailers[..]);
        var end_buf: u8[>..] = [];
        let _ = grpc::encode_connect_end_stream_with_status(st, tr_map, end_buf);
        let _ = append_mux_stream_tx(mux, slot_idx, end_buf[..]);
        slot.has_pending_trailers = false;
        return true;
    }

    if slot.ctx.is_web {
        var web_tr: u8[>..] = [];
        guard grpc::encode_web_trailers_full(
            st.code, st.message[..], st.details[..], slot.ctx.response_trailers[..], web_tr,
        ) else {
            return false;
        }
        slot.has_pending_trailers = false;
        return append_mux_writer_body(mux, slot_idx, web_tr[..]);
    }

    build_mux_status_trailers(st, slot.ctx, slot.out_trailers);
    slot.has_pending_trailers = true;
    return true;
}

// Contract: encodes one DATA payload of at most min(quota, peer frame cap, 16384) bytes from
// tx_body or the head tx slab into wire_chunk and reports is_last/end_data. It does not advance
// out_cursor or release slabs; the caller calls advance_mux_tx_slab_cursor after a successful
// send. The 16384-byte cap keeps the encoded frame inside wire_chunk (16400 bytes).
// Quirk(grpc-tx-frame-cap): Caps outbound DATA payloads at min(peer_max_frame_size, 16384) so
// encoded frames fit wire_chunk: u8[..16400] even when the peer negotiates larger frames.
fn mux_tx_slice_and_consume(
    mux:        GrpcH2MuxState&,
    slot_idx:   i32,
    quota:      i64,
    wire_chunk: u8[..16400]&,
    is_last:    bool&,
    end_data:   bool&,
) -> i64, bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return 0, false; }
    let slot .= mux.slots[slot_idx];
    let max_f = min(mux.peer_max_frame_size as i64, rfc::H2_DEFAULT_MAX_FRAME_SIZE);
    let total_len = mux_slot_tx_len(mux, slot_idx);
    if slot.tx_head_slab < 0 {
        let cur = slot.out_cursor;
        let body = slot.tx_body[..];
        guard cur >= 0 && cur < body.len else { return 0, false; }
        let chunk = min(body.len - cur, min(quota, max_f));
        guard chunk > 0 && chunk <= body.len - cur else { return 0, false; }
        let cur_end = cur + chunk;
        guard cur <= cur_end && cur_end <= body.len else { return 0, false; }
        is_last = slot.request_dispatched && (cur_end >= total_len);
        end_data = is_last && !slot.has_pending_trailers;
        wire_chunk.clear();
        guard wire::encode_data_frame(slot.stream_id, body[cur..cur_end], end_data, wire_chunk) else {
            return -1, false;
        }
        return chunk, true;
    }
    let h_idx = slot.tx_head_slab;
    guard h_idx >= 0 && h_idx < mux.tx_slabs.len else { return 0, false; }
    let s .= mux.tx_slabs[h_idx];
    let off = slot.tx_slab_off;
    guard off >= 0 && off < s.len && s.len <= 32768 else { return 0, false; }
    let chunk = min(s.len - off, min(quota, max_f));
    guard chunk > 0 && chunk <= s.len - off else { return 0, false; }
    let off_end = off + chunk;
    guard off >= 0 && off <= off_end && off_end <= s.data.len else { return 0, false; }
    is_last = slot.request_dispatched && (slot.out_cursor + chunk >= total_len);
    end_data = is_last && !slot.has_pending_trailers;
    wire_chunk.clear();
    guard wire::encode_data_frame(slot.stream_id, s.data[off..off_end], end_data, wire_chunk) else {
        return -1, false;
    }
    return chunk, true;
}

fn advance_mux_tx_slab_cursor(mux: GrpcH2MuxState&, slot_idx: i32, chunk: i64) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    let h_idx = slot.tx_head_slab;
    guard h_idx >= 0 && h_idx < mux.tx_slabs.len else { return; }
    slot.tx_slab_off += chunk;
    let h_len = mux.tx_slabs[h_idx].len;
    guard slot.tx_slab_off >= h_len else { return; }
    let nxt = mux.tx_slabs[h_idx].next_idx;
    mux.tx_active_bytes = goose_core::sub_sat_i64(mux.tx_active_bytes, h_len);
    mux.tx_slabs[h_idx].len = 0;
    mux.tx_slabs[h_idx].next_idx = -1;
    core::intrusive_release(mux.tx_slabs, mux.tx_free_slab, h_idx);
    slot.tx_head_slab = nxt;
    if nxt < 0 {
        slot.tx_tail_slab = -1;
        slot.tx_total_len = 0;
        slot.out_cursor = 0;
    }
    slot.tx_slab_off = 0;
}

fn drain_mux_outbound_data_chunks(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool, bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false, false; }
    let slot .= mux.slots[slot_idx];
    var wire_chunk: u8[..16400] = [];
    while slot.out_cursor >= 0 && slot.out_cursor < mux_slot_tx_len(mux, slot_idx) {
        let quota = http2::compute_stream_send_quota(mux.conn, slot.stream_id);
        if quota <= 0 { return true, false; }
        var is_last = false;
        var end_data = false;
        let chunk, ok_enc = mux_tx_slice_and_consume(mux, slot_idx, quota, wire_chunk, is_last, end_data);
        if chunk < 0 { return false, false; }
        guard ok_enc && chunk > 0 else { return true, false; }
        guard send_transport_all(trans, wire_chunk[..]) else { return false, false; }
        mux.conn.conn_send_window = if chunk < mux.conn.conn_send_window {
            mux.conn.conn_send_window - chunk
        } else {
            0
        };
        let s_idx, found = http2::find_stream_idx(mux.conn, slot.stream_id);
        if found && s_idx >= 0 && s_idx < mux.conn.streams.len {
            let sw = mux.conn.streams[s_idx].send_window;
            mux.conn.streams[s_idx].send_window = if chunk < sw { sw - chunk } else { 0 };
        }
        slot.out_cursor += chunk;
        advance_mux_tx_slab_cursor(mux, slot_idx, chunk);
        if end_data { return true, true; }
    }
    return true, false;
}

fn finalize_mux_local_end_stream(mux: GrpcH2MuxState&, slot_idx: i32) {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return; }
    let slot .= mux.slots[slot_idx];
    slot.end_stream_sent = true;
    http2::close_local_stream(mux.conn, slot.stream_id);
    if slot.end_stream_recv {
        release_mux_slot(mux, slot_idx);
        return;
    }
    release_mux_rx_slabs(mux, slot_idx);
    slot.rx_body.clear();
}

fn flush_one_mux_outbound_stream(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    guard slot.active && slot.headers_sent && !slot.end_stream_sent else { return true; }
    let ok_chunks, sent_end_data = drain_mux_outbound_data_chunks(mux, trans, slot_idx);
    guard ok_chunks else { return false; }
    if sent_end_data {
        finalize_mux_local_end_stream(mux, slot_idx);
        return true;
    }

    let body_len = mux_slot_tx_len(mux, slot_idx);
    guard slot.out_cursor >= body_len else { return true; }
    if slot.has_pending_trailers {
        let tr_pseudo = http2::PseudoHeaders { is_trailer: true, .. };
        var tr_wire: u8[..16384] = [];
        guard wire::encode_h2_headers_frame_from_map(
            mux.hpack_enc, slot.stream_id, tr_pseudo, slot.out_trailers, true, tr_wire, mux.peer_max_frame_size,
        ) else {
            return false;
        }
        guard send_transport_all(trans, tr_wire[..]) else { return false; }
        slot.has_pending_trailers = false;
        finalize_mux_local_end_stream(mux, slot_idx);
        return true;
    }
    if slot.request_dispatched && !slot.end_stream_sent {
        var wire_end: u8[..16] = [];
        guard wire::encode_data_frame(slot.stream_id, "", true, wire_end)
            && send_transport_all(trans, wire_end[..]) else {
            return false;
        }
        finalize_mux_local_end_stream(mux, slot_idx);
    }
    return true;
}

fn flush_mux_outbound_streams(mux: GrpcH2MuxState&, trans: net::Transport&) -> bool {
    let cnt = mux.slots.len;
    for i in cnt {
        guard flush_one_mux_outbound_stream(mux, trans, i as i32) else { return false; }
    }
    return true;
}

fn fail_mux_stream_status(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
    code:     grpc::StatusCode,
    msg:      const u8[:],
) -> bool {
    let st = grpc::error(code, msg);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if !slot.headers_sent {
        var res = http::Response { .. };
        build_trailers_only_response_status(st, slot.ctx, res);
        return queue_mux_unary_response(mux, trans, slot_idx, res);
    }
    let empty_disp = grpc::ServerDispatcher { .. };
    return queue_mux_stream_end(mux, empty_disp, trans, slot_idx, st);
}

inline fn reject_connect_get_method_not_allowed(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    var res405 = http::Response { status_code: rfc::STATUS_METHOD_NOT_ALLOWED, .. };
    let _ = res405.headers.append_header("allow", "POST");
    return queue_mux_unary_response(mux, trans, slot_idx, res405);
}

inline fn is_builtin_grpc_route(path: const u8[:]) -> bool {
    return path == "/grpc.health.v1.Health/Check"
        || path == "/grpc.health.v1.Health/List"
        || path == "/grpc.health.v1.Health/Watch"
        || path == "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"
        || path == "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo";
}

fn try_reject_builtin_connect_get(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
    path:     const u8[:],
) -> bool, bool {
    guard is_builtin_grpc_route(path) else { return false, true; }
    if path == "/grpc.health.v1.Health/Check" || path == "/grpc.health.v1.Health/List" {
        return true, reject_connect_get_method_not_allowed(mux, trans, slot_idx);
    }
    return true, fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.Internal, "HTTP method must be POST");
}

fn setup_mux_stream_route(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    slot_idx: i32,
    now_ns:   u64,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    var req = http::new_request(slot.method[..], slot.url[..]);
    http::copy_headers(slot.headers, req.headers);

    init_context_transport(req, slot.ctx);
    let _ = slot.ctx.peer_ip.try_set(mux.peer_ip[..]);
    let ctx_st = extract_server_context_status(req, slot.ctx, now_ns, now_ns);
    if ctx_st != grpc::StatusCode.Ok {
        let msg = if ctx_st == grpc::StatusCode.Unimplemented {
            "Malformed gRPC URI path"
        } else {
            "Malformed headers"
        };
        return fail_mux_stream_status(mux, trans, slot_idx, ctx_st, msg);
    }
    // Defense(grpc-mux-method-ct): Rejects non-POST (except Connect unary GET) and missing/unsupported
    // content-type before routing built-in Health/Reflection or streaming handlers.
    let is_cget = is_connect_get_request(req);
    if !slot.method[..].eq_ascii_fold("POST") && !is_cget {
        return fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.Internal, "HTTP method must be POST");
    }
    if !is_cget && !is_supported_rpc_content_type(slot.headers.get_header("content-type").trim_lws()) {
        return fail_mux_stream_status(
            mux, trans, slot_idx, grpc::StatusCode.InvalidArgument, "Invalid Content-Type header",
        );
    }
    if slot.ctx.is_web && !d.enable_web {
        return fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.PermissionDenied, "gRPC-Web disabled");
    }

    var path_buf: u8[..260] = [];
    path_buf.push('/');
    path_buf.append(slot.ctx.service[..]);
    path_buf.push('/');
    path_buf.append(slot.ctx.method[..]);

    if is_cget {
        let handled_bi, ok_bi = try_reject_builtin_connect_get(mux, trans, slot_idx, path_buf[..]);
        if handled_bi { return ok_bi; }
    }
    if path_buf[..] == "/grpc.health.v1.Health/Check" {
        slot.is_builtin_health_check = true;
        return true;
    }
    if path_buf[..] == "/grpc.health.v1.Health/List" {
        slot.is_builtin_health_list = true;
        return true;
    }
    if path_buf[..] == "/grpc.health.v1.Health/Watch" {
        slot.is_builtin_health_watch = true;
        slot.method_type = grpc::MethodType.ServerStreaming;
        return true;
    }
    if path_buf[..] == "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"
        || path_buf[..] == "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo" {
        guard d.enable_reflection else {
            return fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.Unimplemented, "Reflection disabled");
        }
        slot.is_builtin_reflection = true;
        slot.method_type = grpc::MethodType.BidiStreaming;
        return true;
    }

    let m_idx, ok_m = d.find_method(path_buf[..]);
    guard ok_m && m_idx >= 0 && m_idx < d.methods.len else {
        return fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.Unimplemented, "Method not found");
    }
    let entry .= d.methods[m_idx];
    // Defense(grpc-cget-unary-only): Connect GET omits POST/Content-Type checks and is restricted
    // to NoSideEffects unary RPCs; non-NoSideEffects unary GET returns HTTP 405 with Allow: POST.
    if is_cget {
        guard entry.method_type == grpc::MethodType.Unary else {
            return fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.Internal, "HTTP method must be POST");
        }
        if entry.idempotency != grpc::Idempotency.NoSideEffects {
            return reject_connect_get_method_not_allowed(mux, trans, slot_idx);
        }
    }
    slot.method_type = entry.method_type;
    slot.handler_id = entry.handler_id;
    return true;
}

// Invariant(grpc-h2-pseudo-rules): Trailing blocks forbid :method and :path. Initial blocks
// require :method, :scheme (http or https), and :path, and forbid :status and :protocol; any
// violation sends GOAWAY(PROTOCOL_ERROR).
fn finish_mux_header_block(
    mux:       GrpcH2MuxState&,
    d:         const grpc::ServerDispatcher&,
    trans:     net::Transport&,
    stream_id: u32,
    kind:      MuxHeaderKind,
    frag:      const u8[:],
    now_ns:    u64,
) -> bool {
    let slot_idx = find_mux_slot(mux, stream_id);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else {
        return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let slot .= mux.slots[slot_idx];

    var pseudo = http2::PseudoHeaders { .. };
    if kind == MuxHeaderKind.Trailers {
        pseudo.is_trailer = true;
        let d_err = wire::decode_hpack_to_map(
            mux.hpack_dec, frag, pseudo, slot.req_trailers, mux.conn.max_header_list_size, true,
        );
        guard d_err == rfc::H2_ERR_NO_ERROR && !pseudo.has_method && !pseudo.has_path else {
            return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        slot.end_stream_recv = true;
        if slot.end_stream_sent {
            release_mux_slot(mux, slot_idx);
        }
        return true;
    }

    let d_err = wire::decode_hpack_to_map(
        mux.hpack_dec, frag, pseudo, slot.headers, mux.conn.max_header_list_size, true,
    );
    guard d_err == rfc::H2_ERR_NO_ERROR
        && pseudo.has_method && pseudo.has_scheme && pseudo.has_path
        && (pseudo.scheme[..].eq_ascii_fold("http") || pseudo.scheme[..].eq_ascii_fold("https"))
        && !pseudo.has_status && !pseudo.has_protocol else {
        return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    let _ = slot.method.try_set(pseudo.method[..]);
    let _ = slot.url.try_set(pseudo.path[..]);
    if pseudo.authority.len > 0 && slot.headers.get_header("host").len == 0 {
        let _ = slot.headers.append_header("host", pseudo.authority[..]);
    }
    if kind == MuxHeaderKind.InitialEndStream {
        slot.end_stream_recv = true;
    }
    return setup_mux_stream_route(mux, d, trans, slot_idx, now_ns);
}

// Defense(grpc-h2-stream-admission): Rejects trailing HEADERS without END_STREAM and rejects new
// streams that are even or follow mux.goaway_sent. Exceeding GRPC_H2_MAX_STREAMS (16) answers
// with RST_STREAM(REFUSED_STREAM) without closing the connection.
fn handle_mux_headers_frame(
    mux:     GrpcH2MuxState&,
    d:       const grpc::ServerDispatcher&,
    trans:   net::Transport&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    now_ns:  u64,
) -> bool {
    let end_stream = (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0;
    let end_hdrs = (hdr.flags & rfc::H2_FLAG_END_HEADERS) != 0;
    let frag, f_err = http2::extract_headers_frame_payload(hdr, payload);
    guard f_err == rfc::H2_ERR_NO_ERROR else {
        return send_h2_goaway(mux, trans, f_err);
    }

    let existing = find_mux_slot(mux, hdr.stream_id);
    let is_trailer = existing >= 0;
    if is_trailer && !end_stream {
        return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
    }
    if !is_trailer {
        guard (hdr.stream_id & 1) == 1 && !mux.goaway_sent else {
            return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        let slot_idx = alloc_mux_slot(mux, hdr.stream_id);
        if slot_idx < 0 {
            send_h2_rst_stream(mux, trans, hdr.stream_id, rfc::H2_ERR_REFUSED_STREAM);
            return true;
        }
    }

    let kind = if is_trailer {
        MuxHeaderKind.Trailers
    } else if end_stream {
        MuxHeaderKind.InitialEndStream
    } else {
        MuxHeaderKind.InitialOpen
    };
    if !end_hdrs {
        mux.cont_buf.clear();
        guard mux.cont_buf.try_append(frag) else {
            return send_h2_goaway(mux, trans, rfc::H2_ERR_COMPRESSION_ERROR);
        }
        mux.await_cont = true;
        mux.cont_stream_id = hdr.stream_id;
        mux.cont_kind = kind;
        return true;
    }
    return finish_mux_header_block(mux, d, trans, hdr.stream_id, kind, frag, now_ns);
}

// Invariant(h2-conn-wu-refund): Adds hdr.length to mux.pending_conn_wu and flushes before failing
// an overflowed stream. Emits RST_STREAM(CANCEL) if END_STREAM has not arrived and the slot
// closed immediately, keeping the connection receive window accurate.
fn fail_mux_data_overflow(
    mux:      GrpcH2MuxState&,
    trans:    net::Transport&,
    slot_idx: i32,
    hdr:      const http2::FrameHeader&,
    msg:      const u8[:],
) -> bool {
    mux.pending_conn_wu = goose_core::add_sat_u32(mux.pending_conn_wu, hdr.length);
    let _ = flush_mux_window_updates(mux, trans);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let was_end_recv = mux.slots[slot_idx].end_stream_recv;
    mux.slots[slot_idx].end_stream_recv = true;
    let ok_fail = fail_mux_stream_status(mux, trans, slot_idx, grpc::StatusCode.ResourceExhausted, msg);
    if !was_end_recv && (hdr.flags & rfc::H2_FLAG_END_STREAM) == 0 &&
        slot_idx < mux.slots.len && !mux.slots[slot_idx].active {
        send_h2_rst_stream(mux, trans, hdr.stream_id, rfc::H2_ERR_CANCEL);
    }
    return ok_fail;
}

// Invariant(h2-conn-wu-refund): Refunds hdr.length to mux.pending_conn_wu and flushes on every
// non-fatal dropped DATA path (H2_ERR_STREAM_CLOSED, missing slot, stream overflow) and on normal
// ingest. Stream-level pending_wu is skipped once END_STREAM is set (RFC 9113 Section 6.9).
fn handle_mux_data_frame(
    mux:     GrpcH2MuxState&,
    d:       const grpc::ServerDispatcher&,
    trans:   net::Transport&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
) -> bool {
    let data_slice, d_err = http2::extract_padded_frame_payload(hdr, payload);
    guard d_err == rfc::H2_ERR_NO_ERROR else {
        return send_h2_goaway(mux, trans, d_err);
    }
    let fc_err = http2::on_data_frame_received(mux.conn, hdr, data_slice.len as u32);
    guard fc_err == rfc::H2_ERR_NO_ERROR else {
        if fc_err == rfc::H2_ERR_STREAM_CLOSED {
            send_h2_rst_stream(mux, trans, hdr.stream_id, rfc::H2_ERR_STREAM_CLOSED);
            mux.pending_conn_wu = goose_core::add_sat_u32(mux.pending_conn_wu, hdr.length);
            return flush_mux_window_updates(mux, trans);
        }
        return send_h2_goaway(mux, trans, fc_err);
    }
    let slot_idx = find_mux_slot(mux, hdr.stream_id);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else {
        send_h2_rst_stream(mux, trans, hdr.stream_id, rfc::H2_ERR_STREAM_CLOSED);
        mux.pending_conn_wu = goose_core::add_sat_u32(mux.pending_conn_wu, hdr.length);
        return flush_mux_window_updates(mux, trans);
    }
    let slot .= mux.slots[slot_idx];
    if slot.end_stream_sent {
        // Defense(grpc-mux-slot-drain): Response already ended before client END_STREAM; drop
        // post-response DATA, refund conn and stream WU, and release the slot on END_STREAM.
        mux.pending_conn_wu = goose_core::add_sat_u32(mux.pending_conn_wu, hdr.length);
        if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
            release_mux_slot(mux, slot_idx);
        } else {
            slot.pending_wu = goose_core::add_sat_u32(slot.pending_wu, hdr.length);
        }
        return flush_mux_window_updates(mux, trans);
    }

    let eff_max = if d.max_message_size > 0 { d.max_message_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    let max_body = goose_core::add_sat_u64(eff_max, rfc::GRPC_LPM_HEADER_LEN);
    let max_stream_buf = min(max(goose_core::mul_sat_u64(max_body, 16), 4194304), GRPC_H2_MAX_CONN_RX_BYTES as u64);
    let cur_rx_len = mux_slot_rx_len(mux, slot_idx);
    if goose_core::add_sat_u64(cur_rx_len as u64, data_slice.len as u64) > max_stream_buf {
        return fail_mux_data_overflow(mux, trans, slot_idx, hdr, "Stream buffer exceeded");
    }
    guard append_mux_stream_rx(mux, slot_idx, data_slice) else {
        return fail_mux_data_overflow(mux, trans, slot_idx, hdr, "Buffer exceeded");
    }
    mux.pending_conn_wu = goose_core::add_sat_u32(mux.pending_conn_wu, hdr.length);
    if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
        slot.end_stream_recv = true;
    } else {
        slot.pending_wu = goose_core::add_sat_u32(slot.pending_wu, hdr.length);
    }
    return flush_mux_window_updates(mux, trans);
}

fn handle_mux_control_frame(
    mux:     GrpcH2MuxState&,
    trans:   net::Transport&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
) -> bool {
    if hdr.frame_type == rfc::H2_FRAME_SETTINGS {
        if (hdr.flags & rfc::H2_FLAG_ACK) != 0 { return hdr.length == 0; }
        let s_err = apply_mux_client_settings(mux, trans, payload);
        guard s_err == rfc::H2_ERR_NO_ERROR else { return send_h2_goaway(mux, trans, s_err); }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_PING {
        if (hdr.flags & rfc::H2_FLAG_ACK) == 0 && payload.len == 8 {
            var pdata: u8[8] = [0; 8];
            for i in 8 { pdata[i] = payload[i]; }
            var pong: u8[..24] = [];
            let _ = wire::encode_ping_frame(pdata, true, pong);
            return send_transport_all(trans, pong[..]);
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
        guard payload.len == 4 else { return send_h2_goaway(mux, trans, rfc::H2_ERR_FRAME_SIZE_ERROR); }
        let inc = goose_core::read_be_u32(payload, 0) & 0x7FFFFFFF;
        let wu_err = http2::apply_window_update(mux.conn, hdr.stream_id, inc);
        if wu_err != rfc::H2_ERR_NO_ERROR {
            if hdr.stream_id != 0 && !http2::is_conn_error_on_window_update(mux.conn, hdr.stream_id) {
                send_h2_rst_stream(mux, trans, hdr.stream_id, wu_err);
                return true;
            }
            return send_h2_goaway(mux, trans, wu_err);
        }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_RST_STREAM {
        let idx = find_mux_slot(mux, hdr.stream_id);
        if idx >= 0 { release_mux_slot(mux, idx); }
        return true;
    }
    if hdr.frame_type == rfc::H2_FRAME_GOAWAY {
        guard payload.len >= 8 else { return send_h2_goaway(mux, trans, rfc::H2_ERR_FRAME_SIZE_ERROR); }
        let _ = http2::apply_goaway(mux.conn, goose_core::read_be_u32(payload, 0), goose_core::read_be_u32(payload, 4));
        return true;
    }
    return true;
}

// Defense(continuation-flood): While mux.await_cont is true, accepts only CONTINUATION frames
// for mux.cont_stream_id and caps mux.cont_buf at 64 KiB, sending GOAWAY(COMPRESSION_ERROR) if
// exceeded.
fn process_one_mux_frame(
    mux:     GrpcH2MuxState&,
    d:       const grpc::ServerDispatcher&,
    trans:   net::Transport&,
    hdr:     const http2::FrameHeader&,
    payload: const u8[:],
    now_ns:  u64,
) -> bool {
    let now_ms = now_ns / 1000000;
    let ing_err = http2::on_ingress_frame_header(mux.conn, hdr, now_ms);
    guard ing_err == rfc::H2_ERR_NO_ERROR else {
        return send_h2_goaway(mux, trans, ing_err);
    }

    if mux.await_cont {
        guard hdr.frame_type == rfc::H2_FRAME_CONTINUATION && hdr.stream_id == mux.cont_stream_id else {
            return send_h2_goaway(mux, trans, rfc::H2_ERR_PROTOCOL_ERROR);
        }
        guard goose_core::add_sat_i64(mux.cont_buf.len, payload.len) <= 65536
            && mux.cont_buf.try_append(payload) else {
            return send_h2_goaway(mux, trans, rfc::H2_ERR_COMPRESSION_ERROR);
        }
        if (hdr.flags & rfc::H2_FLAG_END_HEADERS) == 0 {
            return true;
        }
        mux.await_cont = false;
        return finish_mux_header_block(mux, d, trans, mux.cont_stream_id, mux.cont_kind, mux.cont_buf[..], now_ns);
    }

    if hdr.frame_type == rfc::H2_FRAME_HEADERS {
        return handle_mux_headers_frame(mux, d, trans, hdr, payload, now_ns);
    }
    if hdr.frame_type == rfc::H2_FRAME_DATA {
        return handle_mux_data_frame(mux, d, trans, hdr, payload);
    }
    return handle_mux_control_frame(mux, trans, hdr, payload);
}

fn drain_h2_mux_frames(
    mux:    GrpcH2MuxState&,
    d:      const grpc::ServerDispatcher&,
    trans:  net::Transport&,
    now_ns: u64,
) -> bool {
    var cursor: i64 = 0;
    let total = mux.in_buf.len;
    defer if cursor > 0 { mux.in_buf.compact_wire_buffer(cursor); };
    loop {
        let cur_len = mux.in_buf.len;
        let eff_total = min(total, cur_len);
        guard cursor >= 0 && cursor <= eff_total && eff_total - cursor >= 9 else { break; }
        let hdr, h_err = http2::parse_frame_header(mux.in_buf[cursor..eff_total], mux.conn.local_max_frame_size);
        guard h_err == rfc::H2_ERR_NO_ERROR else {
            return send_h2_goaway(mux, trans, h_err);
        }
        let frame_total = 9 + (hdr.length as i64);
        guard eff_total - cursor >= frame_total else { break; }
        let pay_start = cursor + 9;
        let pay_end = cursor + frame_total;
        guard pay_start >= 0 && pay_start <= pay_end && pay_end <= eff_total else { return false; }
        let payload = mux.in_buf[pay_start..pay_end];
        cursor = pay_end;
        guard process_one_mux_frame(mux, d, trans, hdr, payload, now_ns) else {
            return false;
        }
    }
    return true;
}

inline fn make_mux_stream_writer(
    d:    const grpc::ServerDispatcher&,
    slot: const GrpcH2StreamSlot&,
) -> grpc::ServerStreamWriter {
    let enc_name = if slot.headers_sent {
        slot.negotiated_encoding[..]
    } else {
        resolve_response_encoding(d.response_encoding[..], slot.ctx)
    };
    var writer = grpc::ServerStreamWriter {
        is_connect:      slot.ctx.is_connect_stream,
        is_connect_json: slot.ctx.is_connect_json,
        ..
    };
    if enc_name.len > 0 {
        let _ = writer.encoding.try_set(enc_name);
    }
    return writer;
}

inline fn mux_has_complete_lpm_message(mux: const GrpcH2MuxState&, slot_idx: i32) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    let total_len = mux_slot_rx_len(mux, slot_idx);
    let cur = slot.lpm_cursor;
    guard cur >= 0 && cur < total_len && total_len - cur >= 5 else { return false; }
    var hdr: u8[5] = [0; 5];
    guard peek_mux_rx_bytes(mux, slot_idx, cur, hdr[..]) else { return false; }
    let msg_len = goose_core::read_be_u32(hdr[..], 1) as i64;
    return msg_len >= 0 && total_len - cur >= 5 + msg_len;
}

// Defense(lpm-pre-decomp-check): Checks the 5-byte LPM length against max_message_size and
// validates compression headers before waiting for the remaining bytes or decompressing.
fn next_mux_lpm_message(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    slot_idx: i32,
    out_msg:  u8[>..]&,
) -> bool, grpc::StatusCode {
    out_msg.clear();
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false, grpc::StatusCode.Internal; }
    let slot .= mux.slots[slot_idx];
    let total_len = mux_slot_rx_len(mux, slot_idx);
    let cur = slot.lpm_cursor;
    guard cur >= 0 && cur < total_len && total_len - cur >= 5 else { return false, grpc::StatusCode.Ok; }
    var hdr: u8[5] = [0; 5];
    guard peek_mux_rx_bytes(mux, slot_idx, cur, hdr[..]) else { return false, grpc::StatusCode.Internal; }
    let flag = hdr[0];
    guard (flag & ~rfc::GRPC_FLAG_COMPRESSED) == 0 else {
        return true, grpc::StatusCode.InvalidArgument;
    }
    let msg_len = goose_core::read_be_u32(hdr[..], 1) as i64;
    let max_sz = if d.max_message_size > 0 { d.max_message_size } else { rfc::GRPC_DEFAULT_MAX_MESSAGE_SIZE };
    guard msg_len >= 0 && msg_len <= max_sz else { return true, grpc::StatusCode.ResourceExhausted; }
    guard total_len - cur >= 5 + msg_len else { return false, grpc::StatusCode.Ok; }

    let is_comp = (flag & rfc::GRPC_FLAG_COMPRESSED) != 0;
    let enc_hdr = if slot.ctx.is_connect_stream {
        slot.headers.get_header("connect-content-encoding").trim_lws()
    } else {
        slot.headers.get_header(rfc::HEADER_GRPC_ENCODING).trim_lws()
    };
    let c_st = grpc::validate_recv_compression(is_comp, enc_hdr, true);
    guard c_st == grpc::StatusCode.Ok else { return true, c_st; }

    let msg_start = cur + 5;
    let msg_end = msg_start + msg_len;
    guard msg_start >= 0 && msg_end >= msg_start && msg_end <= total_len else {
        return false, grpc::StatusCode.Internal;
    }
    slot.lpm_cursor = msg_end;
    if is_comp {
        var comp_buf: u8[>..] = [];
        guard append_mux_rx_range(mux, slot_idx, msg_start, msg_len, comp_buf) else {
            return false, grpc::StatusCode.Internal;
        }
        let eff_limit = calc_grpc_gzip_limit(comp_buf.len, max_sz);
        let ok_d, d_st = decompress_grpc_payload(comp_buf[..], enc_hdr, eff_limit, out_msg);
        guard ok_d else { return true, d_st; }
        return true, grpc::StatusCode.Ok;
    }
    guard append_mux_rx_range(mux, slot_idx, msg_start, msg_len, out_msg) else {
        return false, grpc::StatusCode.Internal;
    }
    return true, grpc::StatusCode.Ok;
}

// Invariant(grpc-lpm-truncation): When END_STREAM arrives with no complete LPM message and
// unread bytes remain (mux_slot_rx_len > 0), ends the stream with InvalidArgument instead of
// dropping the trailing fragment.
fn finalize_mux_bidi_turn(
    mux:           GrpcH2MuxState&,
    d:             const grpc::ServerDispatcher&,
    trans:         net::Transport&,
    slot_idx:      i32,
    hit_budget:    bool,
    end_cb_status: const grpc::Status&,
    writer_body:   const u8[:],
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if hit_budget || mux_has_complete_lpm_message(mux, slot_idx) {
        return append_mux_writer_body(mux, slot_idx, writer_body);
    }
    if slot.end_stream_recv && !slot.request_dispatched {
        if mux_slot_rx_len(mux, slot_idx) > 0 {
            let _ = append_mux_writer_body(mux, slot_idx, writer_body);
            let trunc_st = grpc::error(grpc::StatusCode.InvalidArgument, "Truncated gRPC message at end of stream");
            return queue_mux_stream_end(mux, d, trans, slot_idx, trunc_st);
        }
        guard append_mux_writer_body(mux, slot_idx, writer_body) else { return false; }
        return queue_mux_stream_end(mux, d, trans, slot_idx, end_cb_status);
    }
    return append_mux_writer_body(mux, slot_idx, writer_body);
}

// Defense(bidi-turn-budget): Caps per-turn bidi dispatch at 64 LPM messages before compacting
// consumed RX slabs (mirrored in step_mux_stream_bidi_stage).
fn step_mux_stream_bidi_fn(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    if !slot.is_builtin_reflection {
        return fail_mux_stream_status(
            mux, trans, slot_idx, grpc::StatusCode.Unimplemented, "Use Stage API for BidiStreaming",
        );
    }
    var msg: u8[>..] = [];
    var writer = make_mux_stream_writer(d, slot);
    var hit_budget = true;
    for _ in 64 {
        let has_msg, dec_st = next_mux_lpm_message(mux, d, slot_idx, msg);
        if dec_st != grpc::StatusCode.Ok {
            let _ = append_mux_writer_body(mux, slot_idx, writer.body[..]);
            let err_st = grpc::error(dec_st, "Invalid reflection frame");
            return queue_mux_stream_end(mux, d, trans, slot_idx, err_st);
        }
        if !has_msg {
            hit_budget = false;
            break;
        }
        let st = grpc::handle_builtin_reflection_message(d, msg[..], writer);
        if st.code != grpc::StatusCode.Ok {
            compact_mux_slot_rx_consumed(mux, slot_idx);
            let _ = append_mux_writer_body(mux, slot_idx, writer.body[..]);
            return queue_mux_stream_end(mux, d, trans, slot_idx, st);
        }
    }
    compact_mux_slot_rx_consumed(mux, slot_idx);
    let ok_st = grpc::ok();
    return finalize_mux_bidi_turn(mux, d, trans, slot_idx, hit_budget, ok_st, writer.body[..]);
}

fn step_mux_stream_bidi_stage<Stage>(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    stage:    Stage&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    var msg: u8[>..] = [];
    var writer = make_mux_stream_writer(d, slot);
    var hit_budget = true;
    for _ in 64 {
        let has_msg, dec_st = next_mux_lpm_message(mux, d, slot_idx, msg);
        if dec_st != grpc::StatusCode.Ok {
            let _ = append_mux_writer_body(mux, slot_idx, writer.body[..]);
            let err_st = grpc::error(dec_st, "Invalid bidi frame");
            return queue_mux_stream_end(mux, d, trans, slot_idx, err_st);
        }
        if !has_msg {
            hit_budget = false;
            break;
        }
        let st = if slot.is_builtin_reflection {
            grpc::handle_builtin_reflection_message(d, msg[..], writer)
        } else {
            grpc::on_bidi_message(stage, slot.handler_id, slot.ctx, msg[..], writer)
        };
        if st.code != grpc::StatusCode.Ok {
            compact_mux_slot_rx_consumed(mux, slot_idx);
            let _ = append_mux_writer_body(mux, slot_idx, writer.body[..]);
            return queue_mux_stream_end(mux, d, trans, slot_idx, st);
        }
    }
    compact_mux_slot_rx_consumed(mux, slot_idx);
    let should_end = !hit_budget && !mux_has_complete_lpm_message(mux, slot_idx)
        && slot.end_stream_recv && !slot.request_dispatched && mux_slot_rx_len(mux, slot_idx) == 0;
    if should_end {
        let end_st = if slot.is_builtin_reflection {
            grpc::ok()
        } else {
            grpc::on_bidi_end(stage, slot.handler_id, slot.ctx, writer)
        };
        return finalize_mux_bidi_turn(mux, d, trans, slot_idx, false, end_st, writer.body[..]);
    }
    let ok_st = grpc::ok();
    return finalize_mux_bidi_turn(mux, d, trans, slot_idx, hit_budget, ok_st, writer.body[..]);
}

fn complete_mux_builtin_unary(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    var req = http::new_request("POST", "");
    build_http_req_from_slot(mux, slot_idx, req);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    var res = http::Response { .. };
    if slot.is_builtin_health_check {
        let _ = grpc::handle_builtin_health_check(d, req, slot.ctx, res);
    } else if slot.is_builtin_health_list {
        let _ = grpc::handle_builtin_health_list(d, req, slot.ctx, res);
    }
    return queue_mux_unary_response(mux, trans, slot_idx, res);
}

fn complete_mux_health_watch(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    slot_idx: i32,
) -> bool {
    var req = http::new_request("POST", "");
    build_http_req_from_slot(mux, slot_idx, req);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    var req_pb: u8[>..] = [];
    var err_res = http::Response { .. };
    guard decode_and_validate_single_lpm(d, req, slot.ctx, err_res, req_pb) else {
        return queue_mux_unary_response(mux, trans, slot_idx, err_res);
    }
    var writer = make_mux_stream_writer(d, slot);
    let st = grpc::handle_builtin_health_watch(d, req_pb[..], writer);
    guard append_mux_writer_body(mux, slot_idx, writer.body[..]) else { return false; }
    return queue_mux_stream_end(mux, d, trans, slot_idx, st);
}

fn check_mux_builtin_pipeline_admission(
    mux:      GrpcH2MuxState&,
    server:   server::HttpServer&,
    trans:    net::Transport&,
    slot_idx: i32,
    req:      http::Request&,
    now_ns:   u64,
) -> bool, bool {
    build_http_req_from_slot(mux, slot_idx, req);
    var res = http::Response { .. };
    if run_server_pipeline_admission(server, mux.peer_ip[..], req, now_ns, res) {
        return true, true;
    }
    let ok_q = queue_mux_unary_response(mux, trans, slot_idx, res);
    return false, ok_q;
}

fn try_handle_mux_builtin_slot(
    mux:    GrpcH2MuxState&,
    server: server::HttpServer&,
    d:      const grpc::ServerDispatcher&,
    trans:  net::Transport&,
    idx:    i32,
    req:    http::Request&,
    now_ns: u64,
) -> bool, bool {
    guard idx >= 0 && idx < mux.slots.len else { return false, false; }
    let slot .= mux.slots[idx];
    if slot.is_builtin_health_check || slot.is_builtin_health_list {
        let allowed, ok_adm = check_mux_builtin_pipeline_admission(mux, server, trans, idx, req, now_ns);
        guard ok_adm else { return true, false; }
        if allowed {
            return true, complete_mux_builtin_unary(mux, d, trans, idx);
        }
        return true, true;
    }
    if slot.is_builtin_health_watch {
        let allowed, ok_adm = check_mux_builtin_pipeline_admission(mux, server, trans, idx, req, now_ns);
        guard ok_adm else { return true, false; }
        if allowed {
            return true, complete_mux_health_watch(mux, d, trans, idx);
        }
        return true, true;
    }
    return false, true;
}

fn admit_mux_bidi_slot(
    mux:    GrpcH2MuxState&,
    server: server::HttpServer&,
    d:      const grpc::ServerDispatcher&,
    trans:  net::Transport&,
    idx:    i32,
    req:    http::Request&,
    now_ns: u64,
) -> bool, bool {
    guard idx >= 0 && idx < mux.slots.len else { return false, false; }
    if mux.slots[idx].headers_sent { return true, true; }
    let allowed, ok_adm = check_mux_builtin_pipeline_admission(mux, server, trans, idx, req, now_ns);
    guard ok_adm else { return false, false; }
    guard allowed else { return false, true; }
    guard idx >= 0 && idx < mux.slots.len else { return false, false; }
    let enc_name = resolve_response_encoding(d.response_encoding[..], mux.slots[idx].ctx);
    guard emit_mux_stream_initial_headers(mux, trans, idx, enc_name) else { return false, false; }
    return true, true;
}

// Invariant(grpc-deadline-pre-dispatch): Checks slot.ctx.is_deadline_exceeded(now_ns) before
// invoking any bidi, built-in, or unary handler (mirrored in step_ready_mux_streams_stage).
fn step_ready_mux_streams_fn<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    mux:    GrpcH2MuxState&,
    server: server::HttpServer&,
    d:      const grpc::ServerDispatcher&,
    trans:  net::Transport&,
    now_ns: u64,
) -> bool {
    let cnt = mux.slots.len;
    var req = http::new_request("POST", "");
    for i in cnt {
        guard i < mux.slots.len else { break; }
        let idx = i as i32;
        let slot .= mux.slots[i];
        guard slot.active && !slot.request_dispatched else { continue; }
        if slot.ctx.is_deadline_exceeded(now_ns) {
            guard fail_mux_stream_status(mux, trans, idx, grpc::StatusCode.DeadlineExceeded, "Deadline exceeded") else {
                return false;
            }
            continue;
        }
        if slot.is_builtin_reflection {
            let allowed, ok_adm = admit_mux_bidi_slot(mux, server, d, trans, idx, req, now_ns);
            guard ok_adm else { return false; }
            if allowed {
                guard step_mux_stream_bidi_fn(mux, d, trans, idx) else { return false; }
            }
            continue;
        }
        if slot.method_type == grpc::MethodType.BidiStreaming {
            let allowed, ok_adm = check_mux_builtin_pipeline_admission(mux, server, trans, idx, req, now_ns);
            guard ok_adm else { return false; }
            if allowed {
                guard step_mux_stream_bidi_fn(mux, d, trans, idx) else { return false; }
            }
            continue;
        }
        guard slot.end_stream_recv else { continue; }
        let handled_bi, ok_bi = try_handle_mux_builtin_slot(mux, server, d, trans, idx, req, now_ns);
        if handled_bi {
            guard ok_bi else { return false; }
            continue;
        }
        build_http_req_from_slot(mux, idx, req);
        var res = http::Response { .. };
        execute_server_unary(server, d, mux.peer_ip[..], req, res, HandlerFn);
        guard queue_mux_unary_response(mux, trans, idx, res) else { return false; }
    }
    return true;
}

fn complete_mux_stage_stream<Stage>(
    mux:      GrpcH2MuxState&,
    d:        const grpc::ServerDispatcher&,
    stage:    Stage&,
    trans:    net::Transport&,
    slot_idx: i32,
    now_ns:   u64,
) -> bool {
    var req = http::new_request("POST", "");
    build_http_req_from_slot(mux, slot_idx, req);
    guard slot_idx >= 0 && slot_idx < mux.slots.len else { return false; }
    let slot .= mux.slots[slot_idx];
    var res = http::Response { .. };
    if slot.method_type == grpc::MethodType.Unary {
        let _ = grpc::dispatch_unary_stage(d, stage, req, now_ns, res, now_ns);
        return queue_mux_unary_response(mux, trans, slot_idx, res);
    }
    if slot.method_type == grpc::MethodType.ServerStreaming {
        var req_pb: u8[>..] = [];
        guard decode_and_validate_single_lpm(d, req, slot.ctx, res, req_pb) else {
            return queue_mux_unary_response(mux, trans, slot_idx, res);
        }
        var writer = make_mux_stream_writer(d, slot);
        let st_ss = grpc::on_server_stream(stage, slot.handler_id, slot.ctx, req_pb[..], writer);
        guard append_mux_writer_body(mux, slot_idx, writer.body[..]) else { return false; }
        return queue_mux_stream_end(mux, d, trans, slot_idx, st_ss);
    }
    var reader = grpc::ClientStreamReader { .. };
    if !grpc::parse_client_stream(req.body[..], slot.ctx.is_web_text, reader)
        || !validate_and_decompress_client_stream(reader, d.max_message_size, slot.ctx, res) {
        if res.headers.entries.len == 0 && res.body.len == 0 {
            build_trailers_only_response(grpc::StatusCode.InvalidArgument, "Invalid client stream", slot.ctx, res);
        }
        return queue_mux_unary_response(mux, trans, slot_idx, res);
    }
    var out_pb: u8[>..] = [];
    let st_cs = grpc::on_client_stream(stage, slot.handler_id, slot.ctx, reader, out_pb);
    finalize_unary_response_status(d, st_cs, out_pb[..], slot.ctx, res);
    return queue_mux_unary_response(mux, trans, slot_idx, res);
}

fn step_ready_mux_streams_stage<Stage>(
    mux:    GrpcH2MuxState&,
    server: server::HttpServer&,
    d:      const grpc::ServerDispatcher&,
    stage:  Stage&,
    trans:  net::Transport&,
    now_ns: u64,
) -> bool {
    let cnt = mux.slots.len;
    var req = http::new_request("POST", "");
    for i in cnt {
        guard i < mux.slots.len else { break; }
        let idx = i as i32;
        let slot .= mux.slots[i];
        guard slot.active && !slot.request_dispatched else { continue; }
        if slot.ctx.is_deadline_exceeded(now_ns) {
            guard fail_mux_stream_status(mux, trans, idx, grpc::StatusCode.DeadlineExceeded, "Deadline exceeded") else {
                return false;
            }
            continue;
        }
        if slot.method_type == grpc::MethodType.BidiStreaming || slot.is_builtin_reflection {
            let allowed, ok_adm = admit_mux_bidi_slot(mux, server, d, trans, idx, req, now_ns);
            guard ok_adm else { return false; }
            if allowed {
                guard step_mux_stream_bidi_stage(mux, d, stage, trans, idx) else { return false; }
            }
            continue;
        }
        guard slot.end_stream_recv else { continue; }
        let handled_bi, ok_bi = try_handle_mux_builtin_slot(mux, server, d, trans, idx, req, now_ns);
        if handled_bi {
            guard ok_bi else { return false; }
            continue;
        }
        let allowed, ok_adm = check_mux_builtin_pipeline_admission(mux, server, trans, idx, req, now_ns);
        guard ok_adm else { return false; }
        if !allowed { continue; }
        guard complete_mux_stage_stream(mux, d, stage, trans, idx, now_ns) else { return false; }
    }
    return true;
}

inline fn send_server_h2_initial_settings(trans: net::Transport&) -> bool {
    let srv_settings: wire::WireSetting[2] = [
        wire::WireSetting { id: rfc::H2_SETTING_MAX_CONCURRENT_STREAMS, val: GRPC_H2_MAX_STREAMS as u32 },
        wire::WireSetting { id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: rfc::H2_DEFAULT_WINDOW_SIZE },
    ];
    var wire_set: u8[..32] = [];
    guard wire::encode_settings_frame(srv_settings[..], wire_set) else { return false; }
    return send_transport_all(trans, wire_set[..]);
}

inline fn mux_has_pending_bidi_messages(mux: GrpcH2MuxState&) -> bool {
    let cnt = mux.slots.len;
    for i in cnt {
        guard i < mux.slots.len else { break; }
        let slot .= mux.slots[i];
        guard slot.active && !slot.request_dispatched else { continue; }
        if (slot.method_type == grpc::MethodType.BidiStreaming || slot.is_builtin_reflection)
            && mux_has_complete_lpm_message(mux, i as i32) {
            let can_tx = http2::compute_stream_send_quota(mux.conn, slot.stream_id) > 0 ||
                mux_slot_tx_len(mux, i as i32) < 65536;
            if can_tx {
                return true;
            }
        }
    }
    return false;
}

// Invariant(h2-preface-strip): Strips the 24-byte client connection preface from initial_buf
// before queuing frames and skips the 50 ms recv_slice wait whenever
// mux_has_pending_bidi_messages is true (mirrored in serve_h2_mux_transport_stage).
fn serve_h2_mux_transport_fn<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:      server::HttpServer&,
    d:           const grpc::ServerDispatcher&,
    trans:       net::Transport&,
    peer_ip:     const u8[:],
    initial_buf: const u8[:],
) {
    guard send_server_h2_initial_settings(trans) else { return; }
    let start_ns = core::as_nanos(core::monotonic_now());
    var mux = GrpcH2MuxState { .. };
    init_grpc_h2_mux(mux, peer_ip, start_ns / 1000000);
    if initial_buf.len > 24 {
        mux.in_buf.append(initial_buf[24..]);
    }

    var scratch:    u8[4096] = [0; 4096];
    var idle_ticks: i64      = 0;
    while server.is_running {
        let now_ns = core::as_nanos(core::monotonic_now());
        guard drain_h2_mux_frames(mux, d, trans, now_ns)
            && step_ready_mux_streams_fn(mux, server, d, trans, now_ns, HandlerFn)
            && flush_mux_outbound_streams(mux, trans) else {
            break;
        }
        if mux_has_pending_bidi_messages(mux) {
            continue;
        }
        let recvd = trans.recv_slice(scratch[..], 50);
        if recvd == -2 {
            idle_ticks += 1;
            if idle_ticks >= 200 { break; }
            continue;
        }
        guard recvd > 0 && recvd <= scratch.len else { break; }
        idle_ticks = 0;
        mux.in_buf.append(scratch[..recvd]);
    }
}

fn serve_h2_mux_transport_stage<Stage>(
    server:      server::HttpServer&,
    d:           const grpc::ServerDispatcher&,
    stage:       Stage&,
    trans:       net::Transport&,
    peer_ip:     const u8[:],
    initial_buf: const u8[:],
) {
    guard send_server_h2_initial_settings(trans) else { return; }
    let start_ns = core::as_nanos(core::monotonic_now());
    var mux = GrpcH2MuxState { .. };
    init_grpc_h2_mux(mux, peer_ip, start_ns / 1000000);
    if initial_buf.len > 24 {
        mux.in_buf.append(initial_buf[24..]);
    }

    var scratch:    u8[4096] = [0; 4096];
    var idle_ticks: i64      = 0;
    while server.is_running {
        let now_ns = core::as_nanos(core::monotonic_now());
        guard drain_h2_mux_frames(mux, d, trans, now_ns)
            && step_ready_mux_streams_stage(mux, server, d, stage, trans, now_ns)
            && flush_mux_outbound_streams(mux, trans) else {
            break;
        }
        if mux_has_pending_bidi_messages(mux) {
            continue;
        }
        let recvd = trans.recv_slice(scratch[..], 50);
        if recvd == -2 {
            idle_ticks += 1;
            if idle_ticks >= 200 { break; }
            continue;
        }
        guard recvd > 0 && recvd <= scratch.len else { break; }
        idle_ticks = 0;
        mux.in_buf.append(scratch[..recvd]);
    }
}

fn serve_web_http1_transport<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:  server::HttpServer&,
    d:       const grpc::ServerDispatcher&,
    trans:   net::Transport&,
    peer_ip: const u8[:],
    req_raw: const u8[:],
) {
    var out_wire: u8[>..] = [];
    var req = http::new_request("GET", "");
    let ok_parse, _ = server::parse_http1_wire_request(req_raw, req);
    guard ok_parse else {
        server::serialize_bad_request_error(server.server_name[..], out_wire);
        let _ = send_transport_all(trans, out_wire[..]);
        return;
    }

    var res = http::Response { .. };
    execute_server_unary(server, d, peer_ip, req, res, HandlerFn);
    if server_internal::try_serialize_http1_response(res, server.server_name[..], out_wire) {
        let _ = send_transport_all(trans, out_wire[..]);
    }
}

// Defense(grpc-stage-pipeline-admission): Match serve_web_http1_transport via
// execute_server_unary so Stage HTTP/1.1 gRPC/Connect requests cannot bypass pipeline middleware.
fn serve_web_http1_transport_stage<Stage>(
    server:  server::HttpServer&,
    d:       const grpc::ServerDispatcher&,
    stage:   Stage&,
    trans:   net::Transport&,
    peer_ip: const u8[:],
    req_raw: const u8[:],
) {
    var out_wire: u8[>..] = [];
    var req = http::new_request("GET", "");
    let ok_parse, _ = server::parse_http1_wire_request(req_raw, req);
    guard ok_parse else {
        server::serialize_bad_request_error(server.server_name[..], out_wire);
        let _ = send_transport_all(trans, out_wire[..]);
        return;
    }

    let now_ns = core::as_nanos(core::monotonic_now());
    var res = http::Response { .. };
    if run_server_pipeline_admission(server, peer_ip, req, now_ns, res) {
        let _ = grpc::dispatch_unary_stage(d, stage, req, now_ns, res, now_ns);
    }
    if server_internal::try_serialize_http1_response(res, server.server_name[..], out_wire) {
        let _ = send_transport_all(trans, out_wire[..]);
    }
}

fn serve_transport_fn<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:   server::HttpServer&,
    d:        const grpc::ServerDispatcher&,
    trans:    net::Transport&,
    peer_ip:  const u8[:],
    force_h2: bool = false,
) {
    var in_buf:  u8[..65536] = [];
    var scratch: u8[4096]    = [0; 4096];
    var ticks:   i64         = 0;

    while ticks < 20 {
        let recvd = trans.recv_slice(scratch[..], 100);
        if recvd == -2 {
            ticks += 1;
            continue;
        }
        guard recvd > 0 && recvd <= scratch.len && in_buf.try_append(scratch[..recvd]) else { break; }
        ticks = 0;

        if server::is_partial_h2_client_preface(in_buf[..]) {
            continue;
        }
        if force_h2 || server::is_h2_client_preface(in_buf[..]) {
            guard server::is_h2_client_preface(in_buf[..]) else { break; }
            serve_h2_mux_transport_fn(server, d, trans, peer_ip, in_buf[..], HandlerFn);
            return;
        }
        var hdr_scan_cursor: i64 = 0;
        guard server::has_ready_http1_request(in_buf[..], hdr_scan_cursor) else { continue; }
        serve_web_http1_transport(server, d, trans, peer_ip, in_buf[..], HandlerFn);
        return;
    }
}

fn serve_transport_stage<Stage>(
    server:   server::HttpServer&,
    d:        const grpc::ServerDispatcher&,
    stage:    Stage&,
    trans:    net::Transport&,
    peer_ip:  const u8[:],
    force_h2: bool = false,
) {
    var in_buf:  u8[..65536] = [];
    var scratch: u8[4096]    = [0; 4096];
    var ticks:   i64         = 0;

    while ticks < 20 {
        let recvd = trans.recv_slice(scratch[..], 100);
        if recvd == -2 {
            ticks += 1;
            continue;
        }
        guard recvd > 0 && recvd <= scratch.len && in_buf.try_append(scratch[..recvd]) else { break; }
        ticks = 0;

        if server::is_partial_h2_client_preface(in_buf[..]) {
            continue;
        }
        if force_h2 || server::is_h2_client_preface(in_buf[..]) {
            guard server::is_h2_client_preface(in_buf[..]) else { break; }
            serve_h2_mux_transport_stage(server, d, stage, trans, peer_ip, in_buf[..]);
            return;
        }
        var hdr_scan_cursor: i64 = 0;
        guard server::has_ready_http1_request(in_buf[..], hdr_scan_cursor) else { continue; }
        serve_web_http1_transport_stage(server, d, stage, trans, peer_ip, in_buf[..]);
        return;
    }
}

fn serve_h2_connection<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:      server::HttpServer&,
    d:           const grpc::ServerDispatcher&,
    conn_fd:     i64,
    initial_buf: const u8[:],
) {
    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(conn_fd, peer_ip);
    var trans: net::Transport = net::Transport.Tcp { fd: conn_fd };
    serve_h2_mux_transport_fn(server, d, trans, peer_ip[..], initial_buf, HandlerFn);
}

fn serve_web_http1<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:  server::HttpServer&,
    d:       const grpc::ServerDispatcher&,
    conn_fd: i64,
    req_raw: const u8[:],
) {
    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(conn_fd, peer_ip);
    var trans: net::Transport = net::Transport.Tcp { fd: conn_fd };
    serve_web_http1_transport(server, d, trans, peer_ip[..], req_raw, HandlerFn);
}

// Quirk(legacy-shutdown-route): Matches literal "GET /shutdown " on H1 input when
// server.allow_shutdown_route is enabled and sets server.is_running = false on HTTP 200 before
// falling through to serve_web_http1.
fn try_dispatch_connection_turn<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:  server::HttpServer&,
    d:       const grpc::ServerDispatcher&,
    conn_fd: i64,
    in_buf:  const u8[:],
) -> bool {
    guard !server::is_partial_h2_client_preface(in_buf) else {
        return false;
    }
    if server::is_h2_client_preface(in_buf) {
        serve_h2_connection(server, d, conn_fd, in_buf, HandlerFn);
        return true;
    }
    var hdr_scan_cursor: i64 = 0;
    guard server::has_ready_http1_request(in_buf, hdr_scan_cursor) else {
        return false;
    }
    if server.allow_shutdown_route && goose_core::starts_with(in_buf, "GET /shutdown ") {
        var peer_ip: u8[..64] = [];
        net::tcp_get_peer_ip(conn_fd, peer_ip);
        var out_wire: u8[..4096] = [];
        let _, _ = server::handle_connection_wire(server, peer_ip[..], in_buf, 0, out_wire);
        let _ = net::tcp_send(conn_fd, out_wire[..]);
        if goose_core::starts_with(out_wire[..], "HTTP/1.1 200 ") {
            server.is_running = false;
        }
        return true;
    }
    serve_web_http1(server, d, conn_fd, in_buf, HandlerFn);
    return true;
}

fn serve_connection<
    HandlerFn: fn(u16, grpc::ServerContext&, const u8[:], u8[>..]&) -> grpc::Status,
>(
    server:  server::HttpServer&,
    d:       const grpc::ServerDispatcher&,
    conn_fd: i64,
) {
    var peer_ip: u8[..64] = [];
    net::tcp_get_peer_ip(conn_fd, peer_ip);
    var trans: net::Transport = net::Transport.Tcp { fd: conn_fd };
    serve_transport_fn(server, d, trans, peer_ip[..], false, HandlerFn);
}

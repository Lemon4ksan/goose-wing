// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// === Compile-Time HTTP/1.1 Stage Pipeline ===
//
// Module map:
//   <Io> -> recv_into_ring / wire buffer -> parse_request_view
//        -> match_route -> <Stage>.on_ingress -> <Handler> -> <Stage>.on_egress
//        -> serialize_response -> send_all
//
// Usage:
//   var stage = wing_h1::NoOpStage {};
//   var wire_out: u8[..512] = [];
//   let _handled, _consumed, _ok, _close = wing_h1::serve_wire_pipelined(
//       router, wire_in, stage, handler, wire_out);

// Compile-time composable Vulkan HTTP/1.1 pipeline ("pay only for what you wire").
// Chains zero-copy Tcp/Memory -> RingBuffer -> RequestView -> <Stage> -> Router -> <Handler>.
namespace wing_h1;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import core.io.ring;
import .transport;
import .wire;
import .router;

namespace core = wing_core;

// Outcome returned by wing_h1 Stage.on_ingress hooks in dispatch_request.
// Distinct from wing_wire::StageVerdict (which has 5 variants including RetryAuth/FollowRedirect
// and carries status_code/err_code payloads).
enum StageVerdict {
    // Proceed to subsequent chained stages and (if a route matched) Handler.handle_route.
    Continue,
    // Stop running remaining ingress stages and skip Handler.handle_route; still runs on_egress
    // and sends whatever response is currently populated in res.
    ShortCircuit,
    // Stop remaining ingress stages, skip Handler.handle_route and on_egress, and make
    // dispatch_request return false so serve_wire_pipelined closes the connection.
    Abort,
}

// Per-request routing and parameter context (~800 B on stack, zero heap).
struct StageCtx {
    handler_id: i32         = -1,
    stage_mask: u64         = 0,
    params:     RouteParams = RouteParams { .. },
    canon_path: u8[..512]   = [],
}

// Looks up a captured route parameter by `name` as a zero-copy slice of `ctx.canon_path`.
fn route_param(ctx: const StageCtx&, name: const u8[:]) -> const u8[:], bool {
    return param_by_name(ctx.params, name, ctx.canon_path[..]);
}

// Zero-size no-op middleware stage when no custom stage is wired.
struct NoOpStage {}

// Compile-time monomorphized stage combinator chaining two stages without vtables or heap.
struct StageChain<First, Next> {
    first: First,
    next:  Next,
}

inline fn chain_stages<First, Next>(first: First, next: Next) -> StageChain<First, Next> {
    return StageChain<First, Next> {
        first: first,
        next:  next,
    };
}

inline fn on_ingress(
    _stage: NoOpStage&,
    _req:   const RequestView&,
    _ctx:   StageCtx&,
    _res:   ResponseView&,
) -> StageVerdict {
    return StageVerdict.Continue;
}

inline fn on_egress(
    _stage: NoOpStage&,
    _req:   const RequestView&,
    _ctx:   const StageCtx&,
    _res:   ResponseView&,
) {}

inline fn on_ingress<First, Next>(
    chain: StageChain<First, Next>&,
    req:   const RequestView&,
    ctx:   StageCtx&,
    res:   ResponseView&,
) -> StageVerdict {
    let v1 = chain.first.on_ingress(req, ctx, res);
    guard v1 == StageVerdict.Continue else { return v1; }
    return chain.next.on_ingress(req, ctx, res);
}

inline fn on_egress<First, Next>(
    chain: StageChain<First, Next>&,
    req:   const RequestView&,
    ctx:   const StageCtx&,
    res:   ResponseView&,
) {
    chain.next.on_egress(req, ctx, res);
    chain.first.on_egress(req, ctx, res);
}

// Routes and dispatches a zero-copy `RequestView` through `<Stage>` and `<Handler>` into `res`.
// Returns false only when `<Stage>` returns `StageVerdict.Abort`.
fn dispatch_request<Stage, Handler>(
    router:  const Router&,
    req:     const RequestView&,
    stage:   Stage&,
    handler: Handler&,
    res:     ResponseView&,
) -> bool {
    reset_response(res);
    var ctx = StageCtx { .. };
    let matched = match_route(router, req.method, req.path, ctx.params, ctx.canon_path);
    var route_found = false;
    match matched {
        Found f => {
            ctx.handler_id = f.handler_id;
            ctx.stage_mask = f.stage_mask;
            route_found = true;
        },
        MethodNotAllowed m => {
            set_text_view(res, 405, "Method Not Allowed");
            let _ = add_header(res, "Allow", m.allow[..]);
        },
        NotFound => {
            set_text_view(res, 404, "Not Found");
        },
    };

    let verdict = stage.on_ingress(req, ctx, res);
    if verdict == StageVerdict.Abort {
        return false;
    }
    if verdict == StageVerdict.Continue && route_found {
        handler.handle_route(req, ctx, res);
    }
    stage.on_egress(req, ctx, res);
    if wants_close(req) {
        res.close_conn = true;
    }
    return true;
}

inline fn write_parse_error_response<OutBuf>(status: ParseStatus, wire_out: OutBuf&) {
    var err_res = ResponseView { .. };
    err_res.close_conn = true;
    match status {
        HeadersTooLarge => {
            set_text_view(err_res, 431, "Request Header Fields Too Large");
        },
        PayloadTooLarge => {
            set_text_view(err_res, 413, "Content Too Large");
        },
        NotImplemented => {
            set_text_view(err_res, 501, "Not Implemented");
        },
        _ => {
            set_text_view(err_res, 400, "Bad Request");
        },
    };
    let _ = serialize_response(err_res, false, wire_out);
}

fn dispatch_one_wire_request<Stage, Handler, OutBuf>(
    router:       const Router&,
    req:          const RequestView&,
    stage:        Stage&,
    handler:      Handler&,
    wire_out:     OutBuf&,
    decoded_body: u8[>..]&,
) -> bool, bool {
    var eff_req = req;
    if (req.flags & H1_FLAG_HAS_TE) != 0 {
        // RFC 9112 Section 6.1: Reject unimplemented non-chunked transfer codings with 501.
        if (req.flags & H1_FLAG_TE_NON_CHUNKED) != 0 {
            var err_res = ResponseView { close_conn: true, .. };
            set_text_view(err_res, 501, "Not Implemented");
            let _ = serialize_response(err_res, false, wire_out);
            return false, true;
        }
        decoded_body.clear();
        let _, dec_st = decode_chunked_body(req.body, decoded_body);
        if dec_st != ParseStatus.Complete {
            write_parse_error_response(dec_st, wire_out);
            return false, true;
        }
        eff_req.body = decoded_body[..];
    }
    var res = ResponseView { .. };
    guard dispatch_request(router, eff_req, stage, handler, res) else {
        return false, true;
    }
    let is_head = eff_req.method == "HEAD";
    guard serialize_response(res, is_head, wire_out) else {
        return false, true;
    }
    return true, res.close_conn;
}

// Processes one or more pipelined HTTP/1.1 requests directly from borrowed `wire_in`.
// Returns `(requests_handled, bytes_consumed, ok, wants_close)`.
fn serve_wire_pipelined<Stage, Handler, OutBuf>(
    router:   const Router&,
    wire_in:  const u8[:],
    stage:    Stage&,
    handler:  Handler&,
    wire_out: OutBuf&,
) -> i64, i64, bool, bool {
    wire_out.clear();
    var handled:      i64     = 0;
    var consumed:     i64     = 0;
    var should_close: bool    = false;
    var decoded_body: u8[>..] = [];

    for _ in wire_in.len {
        guard consumed >= 0 && consumed < wire_in.len else { break; }
        let rem = wire_in.len - consumed;
        let req, step_len, st = parse_request_view(wire_in[consumed..]);
        if st == ParseStatus.Incomplete {
            break;
        }
        if st != ParseStatus.Complete || step_len <= 0 || step_len > rem {
            write_parse_error_response(st, wire_out);
            return handled, consumed, false, true;
        }
        let ok_disp, wants_end = dispatch_one_wire_request(
            router, req, stage, handler, wire_out, decoded_body,
        );
        guard ok_disp else {
            return handled, consumed, false, true;
        }
        consumed += step_len;
        handled += 1;
        if wants_end {
            should_close = true;
            break;
        }
    }
    return handled, consumed, true, should_close;
}

// Processes all complete pipelined HTTP/1.1 requests buffered inside `rx_ring` zero-copy.
// Discards consumed bytes from `rx_ring` and returns `(requests_handled, ok, wants_close)`.
fn serve_ring_pipelined<Stage, Handler, OutBuf>(
    router:   const Router&,
    rx_ring:  core::RingBuffer&,
    stage:    Stage&,
    handler:  Handler&,
    wire_out: OutBuf&,
) -> i64, bool, bool {
    let readable = core::contiguous_readable_slice(rx_ring);
    guard readable.len > 0 else {
        wire_out.clear();
        return 0, true, false;
    }
    let handled, consumed, ok, should_close = serve_wire_pipelined(
        router, readable, stage, handler, wire_out,
    );
    if consumed > 0 {
        let _ = core::discard(rx_ring, consumed);
    }
    return handled, ok, should_close;
}

inline fn compact_wire_buf(buf: u8[>..]&, consumed: i64) {
    guard consumed > 0 else { return; }
    if consumed >= buf.len {
        buf.clear();
        return;
    }
    let rem = buf.len - consumed;
    for i in rem {
        let src = consumed + i;
        guard i < src && src < buf.len else { break; }
        buf[i] = buf[src];
    }
    buf.resize(rem);
}

// Runs a full keep-alive and pipelined HTTP/1.1 connection over `<Io>` (`TcpStream` or `MemoryStream`).
// Supports request heads/bodies up to `MAX_H1_HEAD_BYTES + MAX_H1_BODY_BYTES` and dynamic responses.
fn serve_stream<Io, Stage, Handler>(
    io:         Io&,
    router:     const Router&,
    stage:      Stage&,
    handler:    Handler&,
    timeout_ms: u32 = 2000,
) -> i64 {
    var rx_buf:        u8[>..]  = [];
    var wire_out:      u8[>..]  = [];
    var chunk:         u8[4096] = [0; 4096];
    var total_handled: i64      = 0;
    let max_rx = goose_core::add_sat_i64(MAX_H1_HEAD_BYTES, MAX_H1_BODY_BYTES);

    loop {
        let recvd = io.recv_slice(chunk[..], timeout_ms);
        if recvd <= 0 {
            break;
        }
        let recvd_i = recvd as i64;
        guard recvd_i <= chunk.len && rx_buf.len <= max_rx && recvd_i <= max_rx - rx_buf.len else {
            break;
        }
        rx_buf.append(chunk[..recvd_i]);
        let handled, consumed, ok, should_close = serve_wire_pipelined(
            router, rx_buf[..], stage, handler, wire_out,
        );
        compact_wire_buf(rx_buf, consumed);
        if handled > 0 {
            total_handled = if total_handled <= goose_core::I64_MAX - handled {
                total_handled + handled
            } else {
                goose_core::I64_MAX
            };
        }
        if wire_out.len > 0 {
            guard send_all(io, wire_out[..]) else { break; }
        }
        if !ok || should_close {
            break;
        }
    }
    return total_handled;
}

// Accepts up to `max_conns` TCP connections on `lis` and serves each through `serve_stream`.
fn serve_tcp_listener<Stage, Handler>(
    lis:        const TcpListener&,
    router:     const Router&,
    stage:      Stage&,
    handler:    Handler&,
    max_conns:  i64 = 1,
    timeout_ms: u32 = 2000,
) -> i64 {
    guard lis.fd > 0 && max_conns > 0 else { return 0; }
    var total_reqs: i64 = 0;
    for _ in max_conns {
        var conn, ok = accept(lis, timeout_ms);
        if !ok { break; }
        defer close(conn);
        let n = serve_stream(conn, router, stage, handler, timeout_ms);
        if n > 0 && n <= 0x7FFFFFFFFFFFFFFF - total_reqs {
            total_reqs += n;
        }
    }
    return total_reqs;
}

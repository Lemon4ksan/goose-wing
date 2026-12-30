// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
namespace lit_cs_grpc_http;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";

namespace core = wing_core;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace wire = wing_wire;

struct CsGrpcStage {
    unary_calls: i64 = 0,
    bidi_calls:  i64 = 0,
}

fn wing_grpc::on_unary<B>(
    stage:      CsGrpcStage&,
    _hid:       u16,
    _ctx:       grpc::ServerContext&,
    _req_bytes: const u8[:],
    res_bytes:  B&,
) -> grpc::Status {
    stage.unary_calls += 1;
    let _ = res_bytes.try_append("ok");
    return grpc::ok();
}

fn wing_grpc::on_server_stream(
    _stage:     CsGrpcStage&,
    _hid:       u16,
    _ctx:       grpc::ServerContext&,
    _req_bytes: const u8[:],
    _writer:    grpc::ServerStreamWriter&,
) -> grpc::Status {
    return grpc::ok();
}

fn wing_grpc::on_client_stream<B>(
    _stage:     CsGrpcStage&,
    _hid:       u16,
    _ctx:       grpc::ServerContext&,
    _reader:    const grpc::ClientStreamReader&,
    _res_bytes: B&,
) -> grpc::Status {
    return grpc::ok();
}

fn wing_grpc::on_bidi_message<W>(
    stage:   CsGrpcStage&,
    _hid:    u16,
    _ctx:    grpc::ServerContext&,
    _msg:    const u8[:],
    _writer: W&,
) -> grpc::Status {
    stage.bidi_calls += 1;
    return grpc::ok();
}

fn wing_grpc::on_bidi_end<W>(
    _stage:  CsGrpcStage&,
    _hid:    u16,
    _ctx:    grpc::ServerContext&,
    _writer: W&,
) -> grpc::Status {
    return grpc::ok();
}

fn dummy_fn_handler<B>(
    _hid:       u16,
    _ctx:       grpc::ServerContext&,
    _req_bytes: const u8[:],
    res_bytes:  B&,
) -> grpc::Status {
    let _ = res_bytes.try_append("fn");
    return grpc::ok();
}

fn make_blocking_server() -> server::HttpServer {
    var srv = server::new_http_server("127.0.0.1", 0);
    srv.pipeline.edge_filter.enabled = true;
    assert(server::add_edge_filter_rule(
        srv.pipeline.edge_filter,
        server::make_edge_filter_rule("deny-echo", "/pkg.Echo/", server::EdgeFilterVerdict.BlockForbidden),
    ));
    assert(server::add_edge_filter_rule(
        srv.pipeline.edge_filter,
        server::make_edge_filter_rule(
            "deny-refl", "/grpc.reflection.v1.ServerReflection/", server::EdgeFilterVerdict.BlockForbidden,
        ),
    ));
    return srv;
}

fn test_cs728_and_cs729_pipeline_admission() {
    var srv = make_blocking_server();
    var d = grpc::ServerDispatcher { enable_web: true, enable_reflection: true, .. };
    assert(grpc::register_unary(d, "pkg.Echo", "Speak", 1));
    var stg = CsGrpcStage { .. };

    // #728: serve_web_http1_transport_stage must enforce HttpServer pipeline admission.
    var end_a, end_b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer end_a.close();
    defer end_b.close();
    var req_raw: u8[..256] = [];
    assert(req_raw.try_append("POST /pkg.Echo/Speak HTTP/1.1\r\nHost: 127.0.0.1\r\n"));
    assert(req_raw.try_append("Content-Type: application/grpc-web+proto\r\n"));
    assert(req_raw.try_append("Content-Length: 5\r\n\r\n\x00\x00\x00\x00\x00"));
    grpc_internal::serve_web_http1_transport_stage(srv, d, stg, end_a, "127.0.0.1", req_raw[..]);
    var wire_rx: u8[1024] = [0; 1024];
    let n_rx = end_b.recv_slice(wire_rx[..], 50);
    assert(n_rx > 0 && stg.unary_calls == 0);
    assert(wire_rx[..n_rx].find("403") >= 0);

    // #729: mux Stage Unary and both fn/Stage Reflection must enforce pipeline admission.
    var mux = grpc_internal::GrpcH2MuxState { .. };
    grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 100);
    var tx_a, tx_b, ok_tx = net::open_virtual_pipe_pair();
    assert(ok_tx);
    defer tx_a.close();
    defer tx_b.close();

    let s1 = grpc_internal::alloc_mux_slot(mux, 1);
    assert(s1 >= 0 && http2::try_open_stream(mux.conn, 1, true));
    mux.slots[s1].method_type = grpc::MethodType.Unary;
    mux.slots[s1].handler_id = 1;
    mux.slots[s1].end_stream_recv = true;
    assert(mux.slots[s1].url.try_set("/pkg.Echo/Speak"));
    assert(mux.slots[s1].headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO));

    let s3 = grpc_internal::alloc_mux_slot(mux, 3);
    assert(s3 >= 0 && http2::try_open_stream(mux.conn, 3, false));
    mux.slots[s3].is_builtin_reflection = true;
    mux.slots[s3].method_type = grpc::MethodType.BidiStreaming;
    assert(mux.slots[s3].url.try_set("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"));
    assert(mux.slots[s3].headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO));

    assert(grpc_internal::step_ready_mux_streams_stage(mux, srv, d, stg, tx_a, 1000));
    assert(stg.unary_calls == 0);
    assert(mux.slots[s3].headers_sent && mux.slots[s3].request_dispatched);

    let s5 = grpc_internal::alloc_mux_slot(mux, 5);
    assert(s5 >= 0 && http2::try_open_stream(mux.conn, 5, false));
    mux.slots[s5].is_builtin_reflection = true;
    mux.slots[s5].method_type = grpc::MethodType.BidiStreaming;
    assert(mux.slots[s5].url.try_set("/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"));
    assert(mux.slots[s5].headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO));
    assert(grpc_internal::step_ready_mux_streams_fn(mux, srv, d, tx_a, 1000, dummy_fn_handler));
    assert(mux.slots[s5].headers_sent && mux.slots[s5].request_dispatched);

    print("CS728_729_ADMISSION: OK");
}

fn test_cs730_mux_slot_release_after_end_stream_sent() {
    var mux = grpc_internal::GrpcH2MuxState { .. };
    grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 100);
    var d = grpc::ServerDispatcher { .. };
    var tx_a, tx_b, ok_tx = net::open_virtual_pipe_pair();
    assert(ok_tx);
    defer tx_a.close();
    defer tx_b.close();

    // Open 18 streams (> GRPC_H2_MAX_STREAMS = 16): respond early with trailers-only error,
    // send DATA without END_STREAM (must not buffer), then finish with DATA(END_STREAM) or trailers.
    for i in 18 {
        let sid = (i * 2 + 1) as u32;
        let idx = grpc_internal::alloc_mux_slot(mux, sid);
        assert(idx >= 0 && http2::try_open_stream(mux.conn, sid, false));
        assert(grpc_internal::fail_mux_stream_status(
            mux, tx_a, idx, grpc::StatusCode.Unimplemented, "Method not found",
        ));
        assert(mux.slots[idx].end_stream_sent && !mux.slots[idx].end_stream_recv);
        let d_hdr = http2::FrameHeader {
            length:     4,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      0,
            stream_id:  sid,
        };
        assert(grpc_internal::handle_mux_data_frame(mux, d, tx_a, d_hdr, "abcd"));
        assert(grpc_internal::mux_slot_rx_len(mux, idx) == 0);
        let s_idx, found_s = http2::find_stream_idx(mux.conn, sid);
        assert(found_s && s_idx >= 0 && s_idx < mux.conn.streams.len);
        let def_win = rfc::H2_DEFAULT_WINDOW_SIZE as i64;
        assert(mux.conn.streams[s_idx].recv_window == def_win);
        if (i & 1) == 0 {
            let e_hdr = http2::FrameHeader {
                length:     0,
                frame_type: rfc::H2_FRAME_DATA,
                flags:      rfc::H2_FLAG_END_STREAM,
                stream_id:  sid,
            };
            assert(grpc_internal::handle_mux_data_frame(mux, d, tx_a, e_hdr, ""));
        } else {
            assert(grpc_internal::finish_mux_header_block(
                mux, d, tx_a, sid, grpc_internal::MuxHeaderKind.Trailers, "", 1000,
            ));
        }
        assert(grpc_internal::find_mux_slot(mux, sid) < 0);
        var sink: u8[1024] = [0; 1024];
        let _ = tx_b.recv_slice(sink[..], 0);
    }
    print("CS730_MUX_RELEASE: OK");
}

fn test_cs731_connect_unary_max_msg() {
    var ctx = grpc::ServerContext { .. };
    var res = http::Response { .. };
    var out: u8[>..] = [];
    assert(!grpc_internal::decode_connect_unary_post_body("abcdef", "", 5, ctx, res, out));
    assert(grpc_internal::decode_connect_unary_post_body("abcde", "", 5, ctx, res, out));
    assert(out[..] == "abcde");
    print("CS731_CONNECT_LEN: OK");
}

fn test_cs732_streaming_multipart_closing_boundary() {
    var cur_part = http::MultipartPart { .. };
    var cur_chunk: u8[>..] = [];

    // (a)+(b) Bare "--b--" without EOF must yield NeedMore (not PartEnd), then "--b--smuggled"
    // is treated as body bytes until finish_multipart_stream triggers Error / PrematureEOF.
    var sp1, err1 = http::init_multipart_stream_parser("b");
    assert(err1 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp1, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--",
    ) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp1, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp1, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(cur_chunk[..] == "hi");
    assert(http::next_multipart_stream_event(sp1, cur_part, cur_chunk) == http::MultipartStreamEvent.NeedMore);
    assert(http::feed_multipart_stream(sp1, "smuggled") == http::MultipartError.None);
    var smuggled_body: u8[..64] = [];
    for _ in 4 {
        let ev = http::next_multipart_stream_event(sp1, cur_part, cur_chunk);
        if ev == http::MultipartStreamEvent.NeedMore { break; }
        assert(ev == http::MultipartStreamEvent.PartData);
        assert(smuggled_body.try_append(cur_chunk[..]));
    }
    assert(smuggled_body[..] == "\r\n--b--sm");
    assert(sp1.buf[..] == "uggled");
    assert(http::finish_multipart_stream(sp1) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp1, cur_part, cur_chunk) == http::MultipartStreamEvent.Error);
    assert(sp1.last_error == http::MultipartError.PrematureEOF);

    // (b2) Bare "--b--" followed by finish_multipart_stream yields PartEnd + Complete.
    var sp1b, err1b = http::init_multipart_stream_parser("b");
    assert(err1b == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp1b, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--",
    ) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp1b, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp1b, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(cur_chunk[..] == "hi");
    assert(http::next_multipart_stream_event(sp1b, cur_part, cur_chunk) == http::MultipartStreamEvent.NeedMore);
    assert(http::finish_multipart_stream(sp1b) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp1b, cur_part, cur_chunk) == http::MultipartStreamEvent.PartEnd);
    assert(http::next_multipart_stream_event(sp1b, cur_part, cur_chunk) == http::MultipartStreamEvent.Complete);

    // (c) Split closing boundary ending in "--b--  \r" must hold delimiter and finish on "\n".
    var sp2, err2 = http::init_multipart_stream_parser("b");
    assert(err2 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp2, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--  \r",
    ) == http::MultipartError.None);
    var got_data: u8[..32] = [];
    var saw_end = false;
    for _ in 8 {
        let ev = http::next_multipart_stream_event(sp2, cur_part, cur_chunk);
        if ev == http::MultipartStreamEvent.NeedMore { break; }
        assert(ev != http::MultipartStreamEvent.Complete && ev != http::MultipartStreamEvent.Error);
        if ev == http::MultipartStreamEvent.PartData {
            assert(got_data.try_append(cur_chunk[..]));
        } else if ev == http::MultipartStreamEvent.PartEnd {
            saw_end = true;
        }
    }
    assert(got_data[..] == "hi" && !saw_end);
    assert(http::feed_multipart_stream(sp2, "\n") == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp2, cur_part, cur_chunk) == http::MultipartStreamEvent.PartEnd);
    assert(http::next_multipart_stream_event(sp2, cur_part, cur_chunk) == http::MultipartStreamEvent.Complete);

    // (d) Oversized epilogue after "--b--\r\n" must fail ExceededMaxPayload.
    let opts = http::MultipartOptions { max_epilogue_bytes: 4, .. };
    var sp3, err3 = http::init_multipart_stream_parser("b", opts);
    assert(err3 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp3, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r\n12345",
    ) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp3, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp3, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(http::next_multipart_stream_event(sp3, cur_part, cur_chunk) == http::MultipartStreamEvent.PartEnd);
    assert(http::next_multipart_stream_event(sp3, cur_part, cur_chunk) == http::MultipartStreamEvent.Error);
    assert(sp3.last_error == http::MultipartError.ExceededMaxPayload);

    // (e) Explicit EOF completes bare "--b--" (RFC 2046 Section 5.1.1) and rejects dangling "\r".
    var sp4, err4 = http::init_multipart_stream_parser("b");
    assert(err4 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp4, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--",
    ) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp4, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp4, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(http::next_multipart_stream_event(sp4, cur_part, cur_chunk) == http::MultipartStreamEvent.NeedMore);
    assert(http::finish_multipart_stream(sp4) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp4, cur_part, cur_chunk) == http::MultipartStreamEvent.PartEnd);
    assert(http::next_multipart_stream_event(sp4, cur_part, cur_chunk) == http::MultipartStreamEvent.Complete);
    assert(http::feed_multipart_stream(sp4, "x") == http::MultipartError.PrematureEOF);

    var sp5, err5 = http::init_multipart_stream_parser("b");
    assert(err5 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp5, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--\r",
    ) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp5, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp5, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(http::next_multipart_stream_event(sp5, cur_part, cur_chunk) == http::MultipartStreamEvent.NeedMore);
    assert(http::finish_multipart_stream(sp5) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp5, cur_part, cur_chunk) == http::MultipartStreamEvent.Error);
    assert(sp5.last_error == http::MultipartError.PrematureEOF);

    // (f) Calling finish_multipart_stream before polling still parses a buffered complete body,
    // and fails PrematureEOF when the initial delimiter never arrived before EOF.
    var sp6, err6 = http::init_multipart_stream_parser("b");
    assert(err6 == http::MultipartError.None);
    assert(http::feed_multipart_stream(
        sp6, "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nhi\r\n--b--",
    ) == http::MultipartError.None);
    assert(http::finish_multipart_stream(sp6) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp6, cur_part, cur_chunk) == http::MultipartStreamEvent.PartHeader);
    assert(http::next_multipart_stream_event(sp6, cur_part, cur_chunk) == http::MultipartStreamEvent.PartData);
    assert(cur_chunk[..] == "hi");
    assert(http::next_multipart_stream_event(sp6, cur_part, cur_chunk) == http::MultipartStreamEvent.PartEnd);
    assert(http::next_multipart_stream_event(sp6, cur_part, cur_chunk) == http::MultipartStreamEvent.Complete);

    var sp7, err7 = http::init_multipart_stream_parser("b");
    assert(err7 == http::MultipartError.None);
    assert(http::feed_multipart_stream(sp7, "no delimiter here") == http::MultipartError.None);
    assert(http::finish_multipart_stream(sp7) == http::MultipartError.None);
    assert(http::next_multipart_stream_event(sp7, cur_part, cur_chunk) == http::MultipartStreamEvent.Error);
    assert(sp7.last_error == http::MultipartError.PrematureEOF);

    print("CS732_MULTIPART_CLOSE: OK");
}

fn fill_128_non_age_headers(hdrs: http::HeaderMap&) {
    hdrs.clear();
    assert(http::append_header(hdrs, "ETag", "\"v1\""));
    assert(http::append_header(hdrs, "Cache-Control", "max-age=60"));
    for _ in 126 {
        assert(http::append_header(hdrs, "X-Pad", "1"));
    }
    assert(hdrs.entries.len == 128);
}

fn test_cs733_cache_304_evict_lru_integrity() {
    let ts = http::new_cache_timestamps(100, 100, 101);
    var r304 = http::Response { status_code: 304, .. };
    assert(http::append_header(r304.headers, "Cache-Control", "no-store"));
    assert(http::append_header(r304.headers, "ETag", "\"v1\""));
    let empty_hdrs = http::HeaderMap { .. };

    // (a) http::Cache: failed entry_to_response (128 non-Age headers) + no-store eviction.
    var cache = http::Cache { .. };
    var e0 = http::CachedEntry {
        url_hash:    http_internal::hash_fnv1a("https://example.com/a"),
        status_code: 200,
        is_valid:    true,
        timestamps:  ts,
        ..
    };
    assert(e0.url.try_set("https://example.com/a"));
    fill_128_non_age_headers(e0.headers);
    let idx0 = http_internal::upsert_cache_entry(cache, e0, empty_hdrs);
    assert(idx0 == 0);
    var e1 = http::CachedEntry {
        url_hash:    http_internal::hash_fnv1a("https://example.com/b"),
        status_code: 200,
        is_valid:    true,
        timestamps:  ts,
        ..
    };
    assert(e1.url.try_set("https://example.com/b"));
    assert(http_internal::upsert_cache_entry(cache, e1, empty_hdrs) == 1);

    let dec1 = cache.freshen_cached_entry_304(0, r304, ts, empty_hdrs, "https://example.com/a");
    assert(dec1.kind == http::ResponseDecisionKind.PassThrough);
    assert(!cache.entries[0].is_valid);

    var e2 = http::CachedEntry {
        url_hash:    http_internal::hash_fnv1a("https://example.com/c"),
        status_code: 200,
        is_valid:    true,
        timestamps:  ts,
        ..
    };
    assert(e2.url.try_set("https://example.com/c"));
    assert(http_internal::upsert_cache_entry(cache, e2, empty_hdrs) == 0);
    var walk:  i32 = cache.lru_head;
    var steps: i64 = 0;
    while walk >= 0 && steps < 4 {
        guard walk < cache.entries.len else { assert(false); }
        let nxt = cache.entries[walk].next_lru;
        assert(nxt != walk);
        walk = nxt;
        steps += 1;
    }
    assert(walk < 0 && steps == 2);

    // (b) http::ScalableCache: invalidated slot is detached immediately on false return.
    var sc = http::ScalableCache { max_entries: 4, .. };
    var se0 = e0;
    se0.prev_lru = -1;
    se0.next_lru = -1;
    assert(http_internal::upsert_scalable_cache_entry(sc, se0, empty_hdrs) == 0);
    var se1 = e1;
    se1.prev_lru = -1;
    se1.next_lru = -1;
    assert(http_internal::upsert_scalable_cache_entry(sc, se1, empty_hdrs) == 1);
    let req_a = http::new_get("https://example.com/a");
    var sdec = http::ResponseDecision { .. };
    assert(!http_internal::freshen_scalable_304_entry(sc, req_a, r304, ts, 0, sdec));
    assert(!sc.entries[0].is_valid && sc.entries[0].prev_lru == -1 && sc.entries[0].next_lru == -1);
    assert(sc.lru_head == 1 && sc.lru_tail == 1);
    var se2 = e2;
    se2.prev_lru = -1;
    se2.next_lru = -1;
    assert(http_internal::upsert_scalable_cache_entry(sc, se2, empty_hdrs) == 0);
    assert(sc.lru_head == 0 && sc.entries[0].next_lru == 1 && sc.entries[1].next_lru == -1);

    print("CS733_CACHE_LRU: OK");
}

fn ::main() {
    lit_cs_grpc_http::test_cs728_and_cs729_pipeline_admission();
    lit_cs_grpc_http::test_cs730_mux_slot_release_after_end_stream_sent();
    lit_cs_grpc_http::test_cs731_connect_unary_max_msg();
    lit_cs_grpc_http::test_cs732_streaming_multipart_closing_boundary();
    lit_cs_grpc_http::test_cs733_cache_304_evict_lru_integrity();
}

// CHECK: CS728_729_ADMISSION: OK
// CHECK: CS730_MUX_RELEASE: OK
// CHECK: CS731_CONNECT_LEN: OK
// CHECK: CS732_MULTIPART_CLOSE: OK
// CHECK: CS733_CACHE_LRU: OK

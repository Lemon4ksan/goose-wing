// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for modular `wing_h1` (`h1/`):
//   - Wrapped `core::RingBuffer` realignment in `recv_into_ring`
//   - RFC 9112 chunked trailers in `parse_next_chunk_span`
//   - Chunked request decoding and >4 KiB request/response bodies in `pipeline` & `client`
//   - Interim `1xx` response skipping in `client::exchange_stream`
//   - `absolute-form`, `authority-form`, stacked TE, identical comma CL, `u8[..16]` method cap
//   - Duplicate framing header rejection in `add_header`
//

// Folded Wave-1A flight module from tests/regress_h1_uncut_test.goose.
namespace flight_regress_h1_uncut;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import wing.h1.transport;
import wing.h1.wire;
import wing.h1.router;
import wing.h1.pipeline;
import wing.h1.client;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace core = wing_core;
namespace h1 = wing_h1;

struct H1TestHandler {
    calls: i64 = 0,
}

fn handle_route(
    h:   H1TestHandler&,
    req: const h1::RequestView&,
    ctx: const h1::StageCtx&,
    res: h1::ResponseView&,
) {
    h.calls += 1;
    if ctx.handler_id == 1 {
        let _ = h1::set_body_buf(res, 200, "text/plain", req.body);
        return;
    }
    h1::set_text_view(res, 200, "ok");
}

fn test_h1_ring_and_wire_grammar(t: lit::T&) {
    t.run("recv_into_ring realigns wrapped RingBuffer and receives contiguous span") { sub =>
        var ms = h1::MemoryStream { .. };
        var rb = core::new_ring_buffer();
        rb.head = 2000;
        rb.tail = 2000;
        rb.count = 0;
        let _, _ = rb.write("HELLO");
        sub.assert_true(h1::feed_input(ms, "_WORLD"), "Feed MemoryStream rx");
        let recvd = h1::recv_into_ring(ms, rb, 1000);
        sub.assert_eq(recvd, 6, "recv_into_ring read 6 bytes");
        sub.assert_eq(rb.head, 0, "recv_into_ring realigned wrapped ring head to 0");
        sub.assert_bytes_eq(rb.contiguous_readable_slice(), "HELLO_WORLD", "Contiguous ring bytes");
    };

    t.run("parse_next_chunk_span accepts RFC 9112 chunked trailers and rejects malformed trailers") { sub =>
        let valid_wire = "5\r\nhello\r\n0\r\nX-Checksum: abc\r\n\r\n";
        var cur: i64 = 0;
        let s1, e1, st1 = h1::parse_next_chunk_span(valid_wire, cur);
        sub.assert_eq(st1, h1::ParseStatus.Complete, "First chunk parsed");
        sub.assert_bytes_eq(valid_wire[s1..e1], "hello", "Chunk payload slice");
        let s2, e2, st2 = h1::parse_next_chunk_span(valid_wire, cur);
        sub.assert_eq(st2, h1::ParseStatus.Complete, "Last chunk + trailer section parsed");
        sub.assert_true(s2 == 0 && e2 == 0 && cur == valid_wire.len, "Cursor consumed trailers");

        let bad_wire = "5\r\nhello\r\n0\r\nBad Trailer Name: v\r\n\r\n";
        var bad_cur: i64 = 0;
        let _, _, _ = h1::parse_next_chunk_span(bad_wire, bad_cur);
        let _, _, bad_st = h1::parse_next_chunk_span(bad_wire, bad_cur);
        sub.assert_eq(bad_st, h1::ParseStatus.BadRequest, "Malformed trailer header rejected");
    };

    t.run("absolute-form, authority-form, stacked TE, identical CL, >8B method, duplicate framing reject") { sub =>
        let abs_req = "GET http://ex.test/items?x=1 HTTP/1.1\r\nHost: ex.test\r\n\r\n";
        let r_abs, _, s_abs = h1::parse_request_view(abs_req);
        sub.assert_eq(s_abs, h1::ParseStatus.Complete, "absolute-form accepted");
        sub.assert_bytes_eq(r_abs.path, "/items", "absolute-form path extracted");

        let auth_req = "CONNECT ex.test:443 HTTP/1.1\r\nHost: ex.test:443\r\n\r\n";
        let r_auth, _, s_auth = h1::parse_request_view(auth_req);
        sub.assert_eq(s_auth, h1::ParseStatus.Complete, "authority-form CONNECT accepted");
        sub.assert_bytes_eq(r_auth.path, "ex.test:443", "authority-form target preserved");

        let te_req = "POST /up HTTP/1.1\r\nHost: ex.test\r\nTransfer-Encoding: gzip, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let _, _, s_te = h1::parse_request_view(te_req);
        sub.assert_eq(s_te, h1::ParseStatus.Complete, "Stacked gzip, chunked TE accepted");

        let cl_same = "POST /up HTTP/1.1\r\nHost: ex.test\r\nContent-Length: 5, 5\r\n\r\nhello";
        let r_cl, _, s_cl = h1::parse_request_view(cl_same);
        sub.assert_eq(s_cl, h1::ParseStatus.Complete, "Identical comma CL accepted");
        sub.assert_bytes_eq(r_cl.body, "hello", "CL body slice exact");

        let cl_diff = "POST /up HTTP/1.1\r\nHost: ex.test\r\nContent-Length: 5, 6\r\n\r\nhello!";
        let _, _, s_cl_bad = h1::parse_request_view(cl_diff);
        sub.assert_eq(s_cl_bad, h1::ParseStatus.BadRequest, "Mismatched comma CL rejected");

        let long_meth = "MKACTIVITY /room HTTP/1.1\r\nHost: ex.test\r\n\r\n";
        let r_lm, _, s_lm = h1::parse_request_view(long_meth);
        sub.assert_eq(s_lm, h1::ParseStatus.Complete, "10-byte method accepted (u8[..16])");
        sub.assert_bytes_eq(r_lm.method, "MKACTIVITY", "Method preserved");

        var rv = h1::ResponseView { .. };
        sub.assert_true(h1::add_header(rv, "Content-Length", "5"), "First CL header accepted");
        sub.assert_false(h1::add_header(rv, "content-length", "5"), "Duplicate CL header rejected");
        sub.assert_false(h1::add_header(rv, "Transfer-Encoding", "chunked"), "Mixed TE+CL header rejected");
    };
}

fn test_h1_pipeline_and_client(t: lit::T&) {
    t.run("pipeline decodes chunked body + >4KiB exchange; client skips 1xx and decodes chunked") { sub =>
        var router = h1::Router { .. };
        let _ = h1::add_route(router, "POST", "/echo", 1);
        var noop = h1::NoOpStage { .. };
        var handler = H1TestHandler { .. };
        var out_big: u8[>..] = [];

        var big_req: u8[>..] = [];
        big_req.append("POST /echo HTTP/1.1\r\nHost: ex.test\r\nContent-Length: 5000\r\n\r\n");
        for _ in 5000 { big_req.push('Z'); }
        let served, _, ok_big, _ = h1::serve_wire_pipelined(router, big_req[..], noop, handler, out_big);
        sub.assert_true(ok_big && served == 1, "Served >4KiB request cleanly");
        let p_big, _, s_big = h1::parse_response_view(out_big[..], false);
        sub.assert_eq(s_big, h1::ParseStatus.Complete, "Parsed >4KiB echoed response");
        sub.assert_eq(p_big.body.len, 5000, ">4KiB response body not truncated at 4KiB");

        var ms = h1::MemoryStream { .. };
        sub.assert_true(h1::feed_input(ms, "HTTP/1.1 100 Continue\r\n\r\n"), "Feed 100 Continue");
        sub.assert_true(
            h1::feed_input(ms, "HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n"),
            "Feed 103 Early Hints",
        );
        sub.assert_true(
            h1::feed_input(
                ms,
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-End: 1\r\n\r\n",
            ),
            "Feed final chunked 200 OK",
        );
        var rx_buf: u8[>..] = [];
        let c_res, c_ok = h1::exchange_stream(ms, "GET", "/echo", "ex.test", "", "", rx_buf);
        sub.assert_true(c_ok && c_res.status_code == 200, "exchange_stream skipped 1xx interim responses");
        sub.assert_bytes_eq(c_res.body, "hello", "exchange_stream decoded chunked response body");

        var rx_pipe: u8[>..] = [];
        rx_pipe.append("HTTP/1.1 200 OK\r\n\r\n5\r\nhello\r\n0\r\n\r\nTAIL");
        let bstart: i64 = 19;
        let bend:   i64 = rx_pipe.len - 4;
        let dec_end, st = h1::decode_chunked_in_place(rx_pipe, bstart, bend);
        sub.assert_eq(st, h1::ParseStatus.Complete, "#557 chunked decode Complete");
        sub.assert_eq(dec_end - bstart, 5, "#557 decoded body length == 5");
        sub.assert_bytes_eq(rx_pipe[bstart..dec_end], "hello", "#557 body payload matches");
        sub.assert_bytes_eq(rx_pipe[dec_end..], "TAIL", "#557 preserves pipelined tail");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("h1/ Uncut Corners Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. h1/ Ring, trailers & RFC 9112 grammar", test_h1_ring_and_wire_grammar);
    lit::run_case(runner, "2. h1/ Pipeline >4KiB & client 1xx/chunked", test_h1_pipeline_and_client);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

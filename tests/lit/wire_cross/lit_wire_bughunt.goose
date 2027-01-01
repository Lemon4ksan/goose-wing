// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
namespace lit_wire_bughunt;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";

namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http_internal = wing_http_internal;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

struct WireHuntMockIo {
    tx_captured: u8[..4096] = [],
    rx_canned:   u8[..4096] = [],
    rx_pos:      i64        = 0,
    closed:      bool       = false,
}

fn send(io: WireHuntMockIo&, data: const u8[:]) -> i32 {
    guard io.tx_captured.try_append(data) else { return -1; }
    return (data.len & 0x7FFFFFFF) as i32;
}

fn recv_slice(io: WireHuntMockIo&, dst: u8[:], _timeout_ms: u32 = 5000) -> i32 {
    let pos = io.rx_pos;
    guard pos >= 0 && pos <= io.rx_canned.len else { return 0; }
    let avail = io.rx_canned[pos..];
    guard avail.len > 0 else { return 0; }
    let take = min(avail.len, dst.len);
    guard take > 0 && take <= avail.len && take <= dst.len else { return 0; }
    core::ct_copy_bytes(dst[..take], avail[..take]);
    io.rx_pos = goose_core::add_sat_i64(pos, take);
    return (take & 0x7FFFFFFF) as i32;
}

fn close(io: WireHuntMockIo&) {
    io.closed = true;
}

fn test_hpack_encode_int_transactional() {
    var tiny: u8[..2] = [0xAA];
    assert(!wire::hpack_encode_int(tiny, 300, 5, 0x00));
    assert(tiny.len == 1 && tiny[0] == 0xAA);

    assert(!wire::hpack_encode_indexed(tiny, 130));
    assert(tiny.len == 1 && tiny[0] == 0xAA);

    var max_buf: u8[..16] = [];
    let max_u64: u64 = 0xFFFFFFFFFFFFFFFF;
    assert(wire::hpack_encode_int(max_buf, max_u64, 1, 0x00));
    assert(max_buf.len == 11);

    var rt_buf: u8[..16] = [];
    assert(wire::hpack_encode_int(rt_buf, 1337, 5, 0x20));
    var off: u64 = 0;
    let val, ok = wire::hpack_decode_int(rt_buf[..], off, 5);
    assert(ok && val == 1337 && off == (rt_buf.len as u64));

    print("WIRE_HPACK_ENCODE_INT_TX: OK");
}

fn test_pump_response_body_compound_te() {
    var conn = net::PooledConnection { .. };
    var req = http::Request { .. };
    let _ = req.method.try_set("GET");

    var resp = http::Response { status_code: 200, .. };
    let _ = resp.protocol.try_set("HTTP/1.1");
    http::set_header(resp.headers, "Transfer-Encoding", "gzip, chunked");
    resp.presence_mask = http::RES_PRESENCE_TRANSFER_ENCODING;
    let ok1, ka1 = wing::pump_response_body(conn, req, resp, "4\r\nWiki\r\n0\r\n\r\n", 100);
    assert(ok1 && ka1);
    assert(resp.body[..] == "Wiki");
    assert(http::get_header(resp.headers, "Transfer-Encoding") == "gzip");
    assert((resp.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0);

    var resp_id = http::Response { status_code: 200, .. };
    let _ = resp_id.protocol.try_set("HTTP/1.1");
    http::set_header(resp_id.headers, "Transfer-Encoding", "identity, chunked");
    resp_id.presence_mask = http::RES_PRESENCE_TRANSFER_ENCODING;
    let ok2, ka2 = wing::pump_response_body(conn, req, resp_id, "4\r\nWiki\r\n0\r\n\r\n", 100);
    assert(ok2 && ka2);
    assert(!http::has_header(resp_id.headers, "Transfer-Encoding"));
    assert((resp_id.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING) == 0);

    var resp_sp = http::Response { status_code: 200, .. };
    let _ = resp_sp.protocol.try_set("HTTP/1.1");
    var arena = http::OverflowArena { .. };
    let _ = http::append_header_spill(resp_sp.headers, arena, "Transfer-Encoding", "gzip, chunked");
    resp_sp.presence_mask = http::RES_PRESENCE_TRANSFER_ENCODING;
    let ok3, ka3 = wing::pump_response_body_spill(conn, req, resp_sp, "4\r\nWiki\r\n0\r\n\r\n", 100, 0, arena);
    assert(ok3 && ka3);
    assert(resp_sp.body[..] == "Wiki");
    assert(http::get_header_spill(resp_sp.headers, arena, "Transfer-Encoding") == "gzip");
    assert((resp_sp.presence_mask & http::RES_PRESENCE_TRANSFER_ENCODING) != 0);

    // CodeRabbit #5: failed set_or_replace_spill on a full OverflowArena must fail closed
    // instead of returning (true, true) with Transfer-Encoding: gzip, chunked still present.
    var resp_full = http::Response { status_code: 200, .. };
    let _ = resp_full.protocol.try_set("HTTP/1.1");
    var arena_full = http::OverflowArena { .. };
    assert(http::append_header_spill(resp_full.headers, arena_full, "Transfer-Encoding", "gzip, chunked"));
    resp_full.presence_mask = http::RES_PRESENCE_TRANSFER_ENCODING;
    var pad_val: u8[..2048] = [];
    for _ in 2000 {
        pad_val.push('a');
    }
    for _ in 127 {
        assert(http::append_header_spill(resp_full.headers, arena_full, "x", "1"));
    }
    assert(resp_full.headers.entries.len == 128);
    for _ in 32 {
        assert(http::append_header_spill(resp_full.headers, arena_full, "X-Pad", pad_val[..]));
    }
    let rem_raw = http::MAX_OVERFLOW_RAW_BYTES - arena_full.spill_raw.len;
    assert(rem_raw > 5 && rem_raw - 5 <= pad_val.len);
    assert(http::append_header_spill(resp_full.headers, arena_full, "X-End", pad_val[..(rem_raw - 5)]));
    assert(arena_full.spill_entries.len == 33 && arena_full.spill_raw.len == http::MAX_OVERFLOW_RAW_BYTES);
    let ok_full, ka_full = wing::pump_response_body_spill(
        conn, req, resp_full, "4\r\nWiki\r\n0\r\n\r\n", 100, 0, arena_full,
    );
    assert(!ok_full && !ka_full);
    assert(resp_full.body.len == 0 && resp_full.trailers.entries.len == 0);
    assert(http::get_header_spill(resp_full.headers, arena_full, "Transfer-Encoding") == "gzip, chunked");

    print("WIRE_COMPOUND_TE_PRESERVED: OK");
}

fn test_h1_body_pumps_clear_on_error() {
    var disc_conn = net::PooledConnection { .. };
    var resp_fixed = http::Response { .. };
    resp_fixed.body.append("abc");
    var bytes_left: u64 = 5;
    assert(!wing::pump_h1_fixed_body(disc_conn, bytes_left, resp_fixed, 100));
    assert(resp_fixed.body.len == 0);

    var dec1 = http_internal::new_chunk_fsm_decoder();
    var resp_feed = http::Response { .. };
    var trailer_buf: u8[..4096] = [];
    var cur_idx:     i64        = 0;
    let done1, ok1 = wing::feed_chunk_slice(
        dec1,
        "4\r\nWiki\r\n0\r\nContent-Length: 99\r\n\r\n",
        resp_feed,
        trailer_buf,
        cur_idx,
    );
    assert(done1 && !ok1);
    assert(resp_feed.body.len == 0 && resp_feed.trailers.entries.len == 0);

    var dec2 = http_internal::new_chunk_fsm_decoder();
    var resp_chunk = http::Response { .. };
    assert(!wing::pump_h1_chunked_body(disc_conn, dec2, "4\r\nWiki\r\n", resp_chunk, 100));
    assert(resp_chunk.body.len == 0 && resp_chunk.trailers.entries.len == 0);

    var err_conn = net::PooledConnection {
        transport: net::Transport.Tcp { fd: -1 },
        ..
    };
    var resp_eof = http::Response { .. };
    assert(!wing::pump_eof_response_body(err_conn, resp_eof, "partial", 100));
    assert(resp_eof.body.len == 0);

    print("WIRE_BODY_PUMPS_CLEAR_ON_ERR: OK");
}

fn test_stream_trace_and_alert_edges() {
    var io1 = WireHuntMockIo { .. };
    assert(io1.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    var t1 = wire::H1StreamTransport<WireHuntMockIo> { io: io1, .. };
    var trace_body = http::new_get("http://example.invalid/t");
    let _ = trace_body.method.try_set("TRACE");
    trace_body.body.append("x");
    var res1 = http::Response { .. };
    let v1 = wire::send_exchange(t1, trace_body, res1);
    assert(v1 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_ENCODE });
    assert(t1.io.tx_captured.len == 0);

    var io2 = WireHuntMockIo { .. };
    assert(io2.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    var t2 = wire::H1StreamTransport<WireHuntMockIo> { io: io2, .. };
    var trace_cl = http::new_get("http://example.invalid/t");
    let _ = trace_cl.method.try_set("TRACE");
    http::set_header(trace_cl.headers, "Content-Length", "0");
    var res2 = http::Response { .. };
    let v2 = wire::send_exchange(t2, trace_cl, res2);
    assert(v2 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_ENCODE });
    assert(t2.io.tx_captured.len == 0);

    var io3 = WireHuntMockIo { .. };
    assert(io3.rx_canned.try_set("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"));
    var t3 = wire::H1StreamTransport<WireHuntMockIo> { io: io3, .. };
    var trace_ok = http::new_get("http://example.invalid/t");
    let _ = trace_ok.method.try_set("TRACE");
    var res3 = http::Response { .. };
    let v3 = wire::send_exchange(t3, trace_ok, res3);
    assert(v3 == core::LayerVerdict.Continue && res3.status_code == 200);

    // #621 edge: 103 Early Hints with Transfer-Encoding MUST be rejected.
    var io4 = WireHuntMockIo { .. };
    assert(io4.rx_canned.try_set(
        "HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    ));
    var t4 = wire::H1StreamTransport<WireHuntMockIo> { io: io4, .. };
    var get_req = http::new_get("http://example.invalid/h");
    var res4 = http::Response { .. };
    let v4 = wire::send_exchange(t4, get_req, res4);
    assert(v4 == core::LayerVerdict.Abort { err_code: wire::H1_STREAM_ERR_BAD_HEAD });

    // #622 edge: oversized dynamic table size update (4096 > 1024) MUST return COMPRESSION_ERROR.
    var dt = http2::new_dynamic_table(4096);
    dt.max_allowed_size = 1024;
    dt.pending_min_table_size = 1024;
    dt.pending_size_update_req = true;
    let upd_oversize: u8[3] = [0x3F, 0xE1, 0x1F];
    var pseudo = http2::PseudoHeaders { is_trailer: true, .. };
    var hdrs = http::HeaderMap { .. };
    assert(wire::decode_hpack_to_map(dt, upd_oversize[..], pseudo, hdrs, 8192, true) == rfc::H2_ERR_COMPRESSION_ERROR);

    // ENHANCE_YOUR_CALM early abort before end of src: field 1 (3 + 50 + 32 = 85 > 80) trips calm
    // limit; field 2 MUST NOT be decoded or inserted into calm_dt, and RFC 9113 Section 4.3 requires
    // COMPRESSION_ERROR when aborting mid-block to avoid silent dynamic-table desynchronization.
    var calm_dt = http2::new_dynamic_table(4096);
    var calm_blk: u8[..256] = [];
    assert(calm_blk.try_push(0x40));
    assert(wire::hpack_encode_string(calm_blk, "x-a"));
    assert(wire::hpack_encode_string(calm_blk, "01234567890123456789012345678901234567890123456789"));
    assert(calm_blk.try_push(0x40));
    assert(wire::hpack_encode_string(calm_blk, "x-b"));
    assert(wire::hpack_encode_string(calm_blk, "val"));
    var calm_pseudo = http2::PseudoHeaders { .. };
    var calm_hdrs = http::HeaderMap { .. };
    let calm_err = wire::decode_hpack_to_map(calm_dt, calm_blk[..], calm_pseudo, calm_hdrs, 80, true);
    assert(calm_err == rfc::H2_ERR_COMPRESSION_ERROR);
    assert(calm_dt.count == 1);
    assert(calm_hdrs.entries.len == 0);

    print("WIRE_TRACE_AND_ALERT_EDGES: OK");
}

fn ::main() {
    lit_wire_bughunt::test_hpack_encode_int_transactional();
    lit_wire_bughunt::test_pump_response_body_compound_te();
    lit_wire_bughunt::test_h1_body_pumps_clear_on_error();
    lit_wire_bughunt::test_stream_trace_and_alert_edges();
}

// CHECK: WIRE_HPACK_ENCODE_INT_TX: OK
// CHECK: WIRE_COMPOUND_TE_PRESERVED: OK
// CHECK: WIRE_BODY_PUMPS_CLEAR_ON_ERR: OK
// CHECK: WIRE_TRACE_AND_ALERT_EDGES: OK

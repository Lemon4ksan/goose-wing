// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
namespace lit_grpc_hpack_retire;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";

namespace client = wing_client;
namespace grpc = wing_grpc;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn build_hpack_calm_wire(out: u8[..4096]&) {
    out.clear();
    // Frame 1: HEADERS on muxed stream 3 populates dynamic entry 62 (3900 + 5 + 32 = 3937 <= 4096).
    var f1: u8[..4096] = [];
    assert(f1.try_push(0x88));
    assert(f1.try_push(0x40));
    assert(wire::hpack_encode_string(f1, "x-big"));
    var big_val: u8[..3900] = [];
    for _ in 3900 {
        assert(big_val.try_push('a'));
    }
    assert(wire::hpack_encode_string(f1, big_val[..]));
    let h1 = wire::WireFrameHeader {
        length:     f1.len as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  3,
    };
    assert(wire::encode_frame_header(h1, out));
    assert(out.try_append(f1[..]));

    // Frame 2: complete DATA message on stream 1 buffered right before the calm-abort HEADERS.
    var d1: u8[..16] = [];
    assert(d1.try_push(0));
    d1.append_u32_be(2);
    assert(d1.try_append("hi"));
    let h2 = wire::WireFrameHeader {
        length:     d1.len as u32,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      0,
        stream_id:  1,
    };
    assert(wire::encode_frame_header(h2, out));
    assert(out.try_append(d1[..]));

    // Frame 3: 17 indexed references to entry 62 (17 * 3937 = 66929 > 65535) trip ENHANCE_YOUR_CALM.
    let h3 = wire::WireFrameHeader {
        length:     17,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  5,
    };
    assert(wire::encode_frame_header(h3, out));
    for _ in 17 {
        assert(out.try_push(0xBE));
    }
}

fn test_hpack_calm_retires_pooled_conn() {
    var wire_bytes: u8[..4096] = [];
    build_hpack_calm_wire(wire_bytes);
    assert(wire_bytes.len <= 4096);

    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();

    // Case 1: peer HPACK calm abort during recv_stream_message must not return true via buffered
    // DATA, and must set conn.no_new_exchanges so another muxed stream closing first closes cid.
    http2::reset_hpack_slot(0);
    var end_a1, end_b1, ok_p1 = net::open_virtual_pipe_pair();
    assert(ok_p1);
    defer end_b1.close();
    let pk1 = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9101), .. };
    let cid1 = sess.pool.register_transport(
        pk1,
        net::NegotiatedProtocol.Http2,
        end_a1,
        "127.0.0.1",
        100,
        100,
    );
    assert(cid1 >= 0);
    let cidx1 = sess.pool.find_connection_index(cid1);
    assert(cidx1 >= 0 && cidx1 < sess.pool.conns.len);
    sess.pool.conns[cidx1].h2_preface_sent = true;
    sess.pool.conns[cidx1].hpack_slot = 0;
    assert(end_b1.send(wire_bytes[..]) == wire_bytes.len as i32);

    var st1 = grpc::new_client_stream(1);
    st1.conn_id = cid1;
    st1.hpack_idx = 0;
    st1.got_headers = true;
    st1.send_closed = true;
    var msg1: u8[..64] = [];
    var comp1 = false;
    assert(!grpc::recv_stream_message(sess, st1, msg1, comp1));
    assert(st1.retire_conn);
    assert(sess.pool.conns[cidx1].no_new_exchanges);
    assert(!st1.is_active && st1.recv_closed && st1.status == grpc::StatusCode.Internal);

    // Valid LPM buffered before the failure stays deliverable, but frame decoding must not resume.
    msg1.clear();
    assert(grpc::recv_stream_message(sess, st1, msg1, comp1) && msg1[..] == "hi");
    var d_after: u8[..16] = [];
    assert(d_after.try_push(0));
    d_after.append_u32_be(2);
    assert(d_after.try_append("no"));
    let h_after = wire::WireFrameHeader {
        length:     d_after.len as u32,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      0,
        stream_id:  1,
    };
    assert(wire::encode_frame_header(h_after, st1.rx_buf));
    assert(st1.rx_buf.try_append(d_after[..]));
    let saved_rx_len = st1.rx_buf.len;
    msg1.clear();
    assert(!grpc::recv_stream_message(sess, st1, msg1, comp1));
    assert(st1.rx_buf.len == saved_rx_len);

    var st_other = grpc::new_client_stream(7);
    st_other.conn_id = cid1;
    st_other.hpack_idx = 0;
    st_other.recv_closed = true;
    st_other.send_closed = true;
    grpc::close_client_stream(sess, st_other);
    assert(sess.pool.find_connection_index(cid1) < 0);

    // Case 2: even when recv_closed, send_closed, and rst_sent are all true, retire_conn alone
    // forces close_client_stream to close cid2 instead of releasing it back to the pool.
    http2::reset_hpack_slot(1);
    var end_a2, end_b2, ok_p2 = net::open_virtual_pipe_pair();
    assert(ok_p2);
    defer end_b2.close();
    let pk2 = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9102), .. };
    let cid2 = sess.pool.register_transport(
        pk2,
        net::NegotiatedProtocol.Http2,
        end_a2,
        "127.0.0.1",
        100,
        100,
    );
    assert(cid2 >= 0);
    let cidx2 = sess.pool.find_connection_index(cid2);
    assert(cidx2 >= 0 && cidx2 < sess.pool.conns.len);
    sess.pool.conns[cidx2].h2_preface_sent = true;
    sess.pool.conns[cidx2].hpack_slot = 1;
    assert(end_b2.send(wire_bytes[..]) == wire_bytes.len as i32);

    var st2 = grpc::new_client_stream(1);
    st2.conn_id = cid2;
    st2.hpack_idx = 1;
    st2.got_headers = true;
    st2.send_closed = true;
    st2.rst_sent = true;
    var msg2: u8[..64] = [];
    var comp2 = false;
    assert(!grpc::recv_stream_message(sess, st2, msg2, comp2));
    assert(st2.retire_conn);
    assert(!st2.is_active && st2.recv_closed && st2.status == grpc::StatusCode.Internal);
    grpc::close_client_stream(sess, st2);
    assert(sess.pool.find_connection_index(cid2) < 0);

    // Case 3: non-HPACK receive failure (unexpected CONTINUATION) on a half-closed stream with
    // empty rx_buf must also retire and close cid3 instead of releasing it back to the pool.
    http2::reset_hpack_slot(2);
    var end_a3, end_b3, ok_p3 = net::open_virtual_pipe_pair();
    assert(ok_p3);
    defer end_b3.close();
    let pk3 = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9103), .. };
    let cid3 = sess.pool.register_transport(
        pk3,
        net::NegotiatedProtocol.Http2,
        end_a3,
        "127.0.0.1",
        100,
        100,
    );
    assert(cid3 >= 0);
    let cidx3 = sess.pool.find_connection_index(cid3);
    assert(cidx3 >= 0 && cidx3 < sess.pool.conns.len);
    sess.pool.conns[cidx3].h2_preface_sent = true;
    sess.pool.conns[cidx3].hpack_slot = 2;
    var bad_cont: u8[..16] = [];
    let hc = wire::WireFrameHeader {
        length:     1,
        frame_type: rfc::H2_FRAME_CONTINUATION,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  1,
    };
    assert(wire::encode_frame_header(hc, bad_cont));
    assert(bad_cont.try_push('x'));
    assert(end_b3.send(bad_cont[..]) == bad_cont.len as i32);

    var st3 = grpc::new_client_stream(1);
    st3.conn_id = cid3;
    st3.hpack_idx = 2;
    st3.got_headers = true;
    st3.send_closed = true;
    var msg3: u8[..64] = [];
    var comp3 = false;
    assert(!grpc::recv_stream_message(sess, st3, msg3, comp3));
    assert(st3.rx_buf.len == 0);
    assert(st3.retire_conn && sess.pool.conns[cidx3].no_new_exchanges);
    assert(!st3.is_active && st3.recv_closed && st3.status == grpc::StatusCode.Internal);
    grpc::close_client_stream(sess, st3);
    assert(sess.pool.find_connection_index(cid3) < 0);

    print("GRPC_HPACK_CALM_RETIRE: OK");
}

fn ::main() {
    lit_grpc_hpack_retire::test_hpack_calm_retires_pooled_conn();
}

// CHECK: GRPC_HPACK_CALM_RETIRE: OK

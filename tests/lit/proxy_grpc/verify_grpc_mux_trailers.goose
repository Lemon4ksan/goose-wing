// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
namespace lit_grpc_mux_trailers;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import wing from "../../..";

namespace client = wing_client;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn append_headers_frame(
    wire_bytes:  u8[..4096]&,
    hpack_block: const u8[:],
    flags:       u8,
    stream_id:   u32,
) {
    let hdr = wire::WireFrameHeader {
        length:     hpack_block.len as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      flags,
        stream_id:  stream_id,
    };
    assert(wire::encode_frame_header(hdr, wire_bytes));
    assert(wire_bytes.try_append(hpack_block));
}

fn test_sibling_trailer_headers_classified() {
    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();

    http2::reset_hpack_slot(0);
    var end_a, end_b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer end_b.close();
    let pk = net::PoolKey {
        origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9201),
        ..
    };
    let cid = sess.pool.register_transport(
        pk, net::NegotiatedProtocol.Http2, end_a, "127.0.0.1", 100, 100,
    );
    assert(cid >= 0);
    let cidx = sess.pool.find_connection_index(cid);
    assert(cidx >= 0 && cidx < sess.pool.conns.len);
    sess.pool.conns[cidx].h2_preface_sent = true;
    sess.pool.conns[cidx].hpack_slot = 0;

    var wire_bytes: u8[..4096] = [];
    let init3: u8[1] = [0x88];
    append_headers_frame(wire_bytes, init3[..], rfc::H2_FLAG_END_HEADERS, 3);
    var trail3: u8[..128] = [];
    assert(trail3.try_push(0x00));
    assert(wire::hpack_encode_string(trail3, "grpc-status"));
    assert(wire::hpack_encode_string(trail3, "0"));
    append_headers_frame(
        wire_bytes,
        trail3[..],
        rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
        3,
    );
    let end1 = wire::WireFrameHeader {
        length:     0,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      rfc::H2_FLAG_END_STREAM,
        stream_id:  1,
    };
    assert(wire::encode_frame_header(end1, wire_bytes));

    assert(end_b.send(wire_bytes[..]) == wire_bytes.len as i32);

    var st1 = grpc::new_client_stream(1);
    st1.conn_id = cid;
    st1.hpack_idx = 0;
    st1.got_headers = true;
    st1.send_closed = true;
    var msg: u8[..64] = [];
    var comp = false;
    assert(!grpc::recv_stream_message(sess, st1, msg, comp));
    assert(!st1.retire_conn && st1.status == grpc::StatusCode.Unknown);

    var st3 = grpc::new_client_stream(3);
    st3.conn_id = cid;
    st3.hpack_idx = 0;
    st3.send_closed = true;
    msg.clear();
    comp = false;
    assert(!grpc::recv_stream_message(sess, st3, msg, comp));
    assert(st3.got_headers && st3.got_wire_status && st3.recv_closed);
    assert(st3.status == grpc::StatusCode.Ok);

    print("GRPC_MUX_TRAILERS: OK");
}

fn test_sibling_trailer_headers_after_initial_consumed() {
    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();

    http2::reset_hpack_slot(1);
    var end_a, end_b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer end_b.close();
    let pk = net::PoolKey {
        origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9202),
        ..
    };
    let cid = sess.pool.register_transport(
        pk, net::NegotiatedProtocol.Http2, end_a, "127.0.0.1", 100, 100,
    );
    assert(cid >= 0);
    let cidx = sess.pool.find_connection_index(cid);
    assert(cidx >= 0 && cidx < sess.pool.conns.len);
    sess.pool.conns[cidx].h2_preface_sent = true;
    sess.pool.conns[cidx].hpack_slot = 1;

    var first_wire: u8[..4096] = [];
    let init3: u8[1] = [0x88];
    append_headers_frame(first_wire, init3[..], rfc::H2_FLAG_END_HEADERS, 3);
    let lpm_hi: u8[7] = [0x00, 0x00, 0x00, 0x00, 0x02, 'h', 'i'];
    assert(wire::encode_data_frame(3, lpm_hi[..], false, first_wire));
    assert(end_b.send(first_wire[..]) == first_wire.len as i32);

    var st3 = grpc::new_client_stream(3);
    st3.conn_id = cid;
    st3.hpack_idx = 1;
    st3.send_closed = true;
    var msg: u8[..64] = [];
    var comp = false;
    assert(grpc::recv_stream_message(sess, st3, msg, comp));
    assert(st3.got_headers && msg[..] == "hi" && !st3.recv_closed);

    var second_wire: u8[..4096] = [];
    var trail3:      u8[..128]  = [];
    assert(trail3.try_push(0x00));
    assert(wire::hpack_encode_string(trail3, "grpc-status"));
    assert(wire::hpack_encode_string(trail3, "0"));
    append_headers_frame(
        second_wire,
        trail3[..],
        rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
        3,
    );
    assert(wire::encode_data_frame(1, "", true, second_wire));
    assert(end_b.send(second_wire[..]) == second_wire.len as i32);

    var st1 = grpc::new_client_stream(1);
    st1.conn_id = cid;
    st1.hpack_idx = 1;
    st1.got_headers = true;
    st1.send_closed = true;
    msg.clear();
    comp = false;
    assert(!grpc::recv_stream_message(sess, st1, msg, comp));
    assert(!st1.retire_conn && st1.status == grpc::StatusCode.Unknown);

    msg.clear();
    comp = false;
    assert(!grpc::recv_stream_message(sess, st3, msg, comp));
    assert(st3.got_headers && st3.got_wire_status && st3.recv_closed);
    assert(st3.status == grpc::StatusCode.Ok);
    assert(http::get_header(st3.trailers, "grpc-status") == "0");

    print("GRPC_MUX_TRAILERS_PERSISTENT: OK");
}

fn ::main() {
    lit_grpc_mux_trailers::test_sibling_trailer_headers_classified();
    lit_grpc_mux_trailers::test_sibling_trailer_headers_after_initial_consumed();
}

// CHECK: GRPC_MUX_TRAILERS: OK

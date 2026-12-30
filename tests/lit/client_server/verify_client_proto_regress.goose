// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn append_h2_frame<B>(out: B&, ftype: u8, flags: u8, stream_id: u32, payload: const u8[:]) {
    let hdr = wire::WireFrameHeader {
        length:     payload.len as u32,
        frame_type: ftype,
        flags:      flags,
        stream_id:  stream_id,
    };
    assert(wire::encode_frame_header(hdr, out));
    assert(out.try_append(payload));
}

// #1437: pump_h2_flow_control_wait exits immediately on H2RecvStatus.Complete, and
// prepend_h2_buffered_rx keeps older buffered bytes ahead of newly read rx_accum bytes.
// CHECK: regress_1437_fc_early_end_and_rx_order: ok
fn test_1437_fc_early_end_and_rx_order() {
    let a, b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer a.close();
    defer b.close();

    var conn = net::PooledConnection {
        transport:                a,
        protocol:                 net::NegotiatedProtocol.Http2,
        hpack_slot:               0,
        h2_peer_conn_send_window: 0,
        next_h2_stream_id:        5,
        ..
    };
    http2::reset_hpack_slot(0);
    client_internal::mux_reset_slot(0);

    // Peer sends HEADERS (:status 200 = 0x88) + END_STREAM without any WINDOW_UPDATE.
    var early_resp: u8[..64] = [];
    let status_200: u8[1] = [0x88];
    append_h2_frame(early_resp, rfc::H2_FRAME_HEADERS, rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM, 3, status_200[..]);
    assert(b.send(early_resp[..]) == early_resp.len);

    var tx = client_internal::H2StreamTxCtx {
        hpack_idx:   0,
        stream_id:   3,
        eff_timeout: 1000,
        deadline_ns: wing::calc_body_deadline_ns(1000),
        ..
    };
    var rx_accum: u8[>..] = [];
    var resp = http::Response { .. };
    var arena = http::OverflowArena { .. };
    var state = client_internal::H2RecvState { hpack_idx: 0, .. };
    var stream_win: i64 = 0;
    let enc .= http2::hpack_enc_slot(0);
    let dec .= http2::hpack_dec_slot(0);
    assert(client_internal::pump_h2_flow_control_wait(
        conn, tx, rx_accum, enc, dec, resp, arena, state, stream_win,
    ));
    assert(state.resp_complete);
    assert(resp.status_code == 200);

    // Pre-buffered early END_STREAM in rx_accum returns immediately without blocking on recv_slice.
    http2::reset_hpack_slot(0);
    client_internal::mux_reset_slot(0);
    conn.h2_peer_conn_send_window = 0;
    var rx_pre: u8[>..] = [];
    append_h2_frame(rx_pre, rfc::H2_FRAME_HEADERS, rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM, 3, status_200[..]);
    var resp_pre = http::Response { .. };
    var arena_pre = http::OverflowArena { .. };
    var state_pre = client_internal::H2RecvState { hpack_idx: 0, .. };
    var swin_pre: i64 = 0;
    let tx_pre = client_internal::H2StreamTxCtx {
        hpack_idx:   0,
        stream_id:   3,
        eff_timeout: 50,
        deadline_ns: wing::calc_body_deadline_ns(50),
        ..
    };
    assert(client_internal::pump_h2_flow_control_wait(
        conn, tx_pre, rx_pre, enc, dec, resp_pre, arena_pre, state_pre, swin_pre,
    ));
    assert(state_pre.resp_complete && resp_pre.status_code == 200);

    // Verify prepend_h2_buffered_rx keeps queued -> raw -> conn.rx_buf ahead of existing rx_accum.
    client_internal::mux_reset_slot(0);
    let q_hdr = http2::FrameHeader {
        length:     4,
        frame_type: rfc::H2_FRAME_DATA,
        flags:      0,
        stream_id:  3,
    };
    assert(client_internal::mux_queue_other_stream_frame(0, q_hdr, "QQQQ"));
    assert(client_internal::mux_raw_rx_append(0, "RRRR"));
    assert(conn.rx_buf.try_set("CCCC"));
    var ordered: u8[>..] = [];
    ordered.append("NNNN");
    assert(client_internal::prepend_h2_buffered_rx(conn, 0, 3, ordered));
    var expected: u8[>..] = [];
    append_h2_frame(expected, rfc::H2_FRAME_DATA, 0, 3, "QQQQ");
    expected.append("RRRRCCCCNNNN");
    assert(ordered[..] == expected[..]);
    assert(conn.rx_buf.len == 0);
    print("regress_1437_fc_early_end_and_rx_order: ok\n");
}

// #1438: CONTINUATION frames for another active stream are queued before checking !state.await_cont.
// CHECK: regress_1438_mux_continuation_routing: ok
fn test_1438_mux_continuation_routing() {
    var conn = net::PooledConnection {
        protocol:          net::NegotiatedProtocol.Http2,
        hpack_slot:        0,
        next_h2_stream_id: 5,
        ..
    };
    client_internal::mux_reset_slot(0);
    let enc .= http2::hpack_enc_slot(0);
    let dec .= http2::hpack_dec_slot(0);
    var resp = http::Response { .. };
    var arena = http::OverflowArena { .. };
    var state = client_internal::H2RecvState { hpack_idx: 0, await_cont: false, .. };
    var ctrl: u8[..256] = [];

    // Multiplexed CONTINUATION for other active odd stream 1 must be queued (Continue).
    let other_cont = http2::FrameHeader {
        length:     1,
        frame_type: rfc::H2_FRAME_CONTINUATION,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  1,
    };
    let s1_pay: u8[1] = [0x88];
    assert(client_internal::process_h2_response_frame(
        other_cont, s1_pay[..], 3, false, conn, enc, dec, resp, arena, state, ctrl,
    ) == client_internal::H2RecvStatus.Continue);
    var popped: u8[>..] = [];
    assert(client_internal::mux_pop_frames_for_stream(0, 1, popped));
    assert(popped.len == 10);

    // CONTINUATION for active stream 3 while !state.await_cont must still fail (Error).
    let self_cont = http2::FrameHeader {
        length:     1,
        frame_type: rfc::H2_FRAME_CONTINUATION,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  3,
    };
    assert(client_internal::process_h2_response_frame(
        self_cont, s1_pay[..], 3, false, conn, enc, dec, resp, arena, state, ctrl,
    ) == client_internal::H2RecvStatus.Error);
    print("regress_1438_mux_continuation_routing: ok\n");
}

// #1439: Completed response must not roll back when a stream-0 frame precedes > 2 KiB of trailing frames.
// CHECK: regress_1439_residual_stream0_overflow: ok
fn test_1439_residual_stream0_overflow() {
    let a, b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer a.close();
    defer b.close();

    var conn = net::PooledConnection {
        transport:         a,
        protocol:          net::NegotiatedProtocol.Http2,
        hpack_slot:        0,
        next_h2_stream_id: 5,
        ..
    };
    http2::reset_hpack_slot(0);
    client_internal::mux_reset_slot(0);

    var rx_accum: u8[>..] = [];
    let status_200: u8[1] = [0x88];
    append_h2_frame(rx_accum, rfc::H2_FRAME_HEADERS, rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM, 3, status_200[..]);
    // Stream-0 SETTINGS ACK followed by 3000-byte DATA frame for stream 1 (> 2048 B conn.rx_buf.cap).
    append_h2_frame(rx_accum, rfc::H2_FRAME_SETTINGS, rfc::H2_FLAG_ACK, 0, "");
    var big_pay: u8[3000] = [0x58; 3000];
    append_h2_frame(rx_accum, rfc::H2_FRAME_DATA, 0, 1, big_pay[..]);

    var resp = http::Response { .. };
    var arena = http::OverflowArena { .. };
    var state = client_internal::H2RecvState { hpack_idx: 0, .. };
    assert(client_internal::recv_h2_response_loop_with_state(
        conn, 3, false, 1000, resp, arena, state, rx_accum,
    ));
    assert(resp.status_code == 200);
    assert(!conn.no_new_exchanges);
    var saved_raw: u8[>..] = [];
    assert(client_internal::mux_raw_rx_take_all(0, saved_raw));
    assert(saved_raw.len == 9 + 9 + 3000);
    print("regress_1439_residual_stream0_overflow: ok\n");
}

// #1440: mux_apply_decoded_initial_headers enforces informational 1xx count limit.
// CHECK: regress_1440_mux_1xx_limit: ok
fn test_1440_mux_1xx_limit() {
    var mux = client_internal::H2MuxBatchState { .. };
    mux.slots.push(client_internal::H2MuxStreamSlot { req_idx: 0, stream_id: 1, .. });
    var item = client::BatchResponse { .. };
    var pseudo = http2::PseudoHeaders { has_status: true, status: 103, .. };
    for _ in 5 {
        assert(client_internal::mux_apply_decoded_initial_headers(
            mux.slots[0], rfc::H2_FLAG_END_HEADERS, pseudo, 65536, item, mux, 0,
        ));
    }
    assert(!client_internal::mux_apply_decoded_initial_headers(
        mux.slots[0], rfc::H2_FLAG_END_HEADERS, pseudo, 65536, item, mux, 0,
    ));
    print("regress_1440_mux_1xx_limit: ok\n");
}

// #1442 & #1441: h3_ep_feed_chunk_bounded drains > 64 KiB body across slices without
// H3_ERR_EXCESSIVE_LOAD and enforces max_body.
// CHECK: regress_1441_1442_h3_bounded_drain: ok
fn test_1441_1442_h3_bounded_drain() {
    let h3_settings = rfc::H3Settings { .. };
    var slot = client_internal::H3PooledEndpointSlot {
        h3_conn: http3::new_client_connection(h3_settings),
        ..
    };
    slot.h3_conn.state = http3::ConnState.Active;
    let sid, ok_s = http3::open_request_stream(slot.h3_conn);
    assert(ok_s);

    var req_hdr_wire: u8[>..] = [];
    let empty_hdrs = http::HeaderMap { .. };
    assert(http3::send_request_headers(
        slot.h3_conn, sid, "GET", "https", "example.com", "/", empty_hdrs, true, req_hdr_wire,
    ));

    // Build response HEADERS (:status 200) + 70 KiB DATA (> 65536 B H3ConnLargeBuf.data).
    var srv_h3 = http3::new_server_connection(h3_settings);
    srv_h3.state = http3::ConnState.Active;
    assert(http3::handle_stream_data(srv_h3, sid, true, req_hdr_wire[..], true) == rfc::H3_ERR_NO_ERROR);
    var resp_hdrs = http::HeaderMap { .. };
    var resp_trailers = http::HeaderMap { .. };
    var body_70k: u8[>..] = [];
    body_70k.resize(70000, 0x41);
    var stream_bytes: u8[>..] = [];
    assert(http3::send_response_headers_body_and_trailers(
        srv_h3, sid, 200, resp_hdrs, body_70k[..], resp_trailers, stream_bytes,
    ));
    // Re-initialize client-side stream for receiving the server response bytes.
    slot.h3_conn = http3::new_client_connection(h3_settings);
    slot.h3_conn.state = http3::ConnState.Active;
    let rsid, ok_rs = http3::open_request_stream(slot.h3_conn);
    assert(ok_rs && rsid == sid);

    var out_body: u8[>..] = [];
    assert(client_internal::h3_ep_feed_chunk_bounded(
        slot, rsid, true, stream_bytes[..], true, rsid, true, out_body, 100000,
    ));
    assert(out_body.len == 70000);
    let sc, ok_sc = http3::get_status_code(slot.h3_conn, rsid);
    assert(ok_sc && sc == 200);

    // Enforces max_body limit during drain.
    slot.h3_conn = http3::new_client_connection(h3_settings);
    slot.h3_conn.state = http3::ConnState.Active;
    let rsid2, ok_rs2 = http3::open_request_stream(slot.h3_conn);
    assert(ok_rs2);
    out_body.clear();
    assert(!client_internal::h3_ep_feed_chunk_bounded(
        slot, rsid2, true, stream_bytes[..], true, rsid2, true, out_body, 32768,
    ));

    // Unidirectional stream (> 16 KiB) is passed un-sliced to http3::handle_stream_data.
    slot.h3_conn = http3::new_client_connection(h3_settings);
    slot.h3_conn.state = http3::ConnState.Active;
    var uni_big: u8[>..] = [];
    uni_big.push(0x02); // QPACK encoder stream type
    uni_big.resize(1 + 17000, 0xFF);
    out_body.clear();
    // An invalid/oversized un-sliced QPACK encoder payload fails directly inside QPACK decoder
    // without being artificially split at 16384 B; verify non-bidi unknown uni stream passes intact.
    var uni_unknown: u8[>..] = [];
    uni_unknown.push(0x21); // unknown non-critical uni stream type
    uni_unknown.resize(1 + 20000, 0x55);
    assert(client_internal::h3_ep_feed_chunk_bounded(
        slot, 3, false, uni_unknown[..], true, 0, false, out_body, 100000,
    ));
    print("regress_1441_1442_h3_bounded_drain: ok\n");
}

// #1443: h3_quic_record_uni_stream validates final_size immutability and offset bounds.
// CHECK: regress_1443_h3_uni_final_size: ok
fn test_1443_h3_uni_final_size() {
    let h3_settings = rfc::H3Settings { .. };
    var st = client_internal::H3QuicHopState {
        h3_conn:        http3::new_client_connection(h3_settings),
        rx_data_window: 65536,
        ..
    };
    st.h3_conn.state = http3::ConnState.Active;
    // Unknown/non-critical unidirectional stream (type 0x21, RFC 9114 §6.2.3) ending at offset 1.
    let uni_b: u8[1] = [0x21];
    client_internal::h3_quic_record_uni_stream(st, 3, 0, uni_b[..], true);
    assert(!st.protocol_error);

    // Exact retransmit at final_size = 1 is allowed.
    client_internal::h3_quic_record_uni_stream(st, 3, 0, uni_b[..], true);
    assert(!st.protocol_error);

    // Changing final_size (1 -> 2) must set protocol_error.
    client_internal::h3_quic_record_uni_stream(st, 3, 0, "ab", true);
    assert(st.protocol_error);

    // Data offset exceeding recorded final_size must set protocol_error.
    var st2 = client_internal::H3QuicHopState {
        h3_conn:        http3::new_client_connection(h3_settings),
        rx_data_window: 65536,
        ..
    };
    st2.h3_conn.state = http3::ConnState.Active;
    client_internal::h3_quic_record_uni_stream(st2, 3, 0, uni_b[..], true);
    assert(!st2.protocol_error);
    client_internal::h3_quic_record_uni_stream(st2, 3, 1, "x", false);
    assert(st2.protocol_error);

    // FIN below already-received bytes must set protocol_error.
    var st3 = client_internal::H3QuicHopState {
        h3_conn:        http3::new_client_connection(h3_settings),
        rx_data_window: 65536,
        ..
    };
    st3.h3_conn.state = http3::ConnState.Active;
    client_internal::h3_quic_record_uni_stream(st3, 7, 0, "hello", false);
    assert(!st3.protocol_error);
    client_internal::h3_quic_record_uni_stream(st3, 7, 0, "hi", true);
    assert(st3.protocol_error);
    print("regress_1443_h3_uni_final_size: ok\n");
}

// #1444: handle_h2_body_stream_frame decodes trailers with is_trailer=true and rejects :status.
// CHECK: regress_1444_h2_trailer_pseudo: ok
fn test_1444_h2_trailer_pseudo() {
    var conn = net::PooledConnection {
        protocol:   net::NegotiatedProtocol.Http2,
        hpack_slot: 0,
        ..
    };
    var dec = http2::new_dynamic_table();
    var enc = http2::new_dynamic_table();
    var sig = client::AbortSignal { .. };
    var dst: u8[64] = [0; 64];

    // Valid RFC 9113 trailer without :status.
    var tr_block: u8[..256] = [];
    assert(http2::encode_hpack_field(enc, tr_block, "grpc-status", "0"));
    var st_ok = client::ResponseStream { content_length: -1, h2_stream_id: 1, .. };
    let hdr_ok = http2::FrameHeader {
        length:     tr_block.len as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
        stream_id:  1,
    };
    let _, rstat_ok, done_ok = client_internal::handle_h2_body_stream_frame(
        conn, hdr_ok, tr_block[..], dec, st_ok, dst[..], sig,
    );
    assert(done_ok && rstat_ok == client::ResponseStreamReadStatus.Eof);
    assert(st_ok.completed);
    assert(http::get_header(st_ok.trailers, "grpc-status") == "0");

    // Invalid trailer containing :status 200 (0x88).
    let bad_tr: u8[1] = [0x88];
    var st_bad = client::ResponseStream { content_length: -1, h2_stream_id: 1, .. };
    let hdr_bad = http2::FrameHeader {
        length:     1,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM,
        stream_id:  1,
    };
    let _, rstat_bad, done_bad = client_internal::handle_h2_body_stream_frame(
        conn, hdr_bad, bad_tr[..], dec, st_bad, dst[..], sig,
    );
    assert(done_bad && rstat_bad == client::ResponseStreamReadStatus.Error);
    assert(st_bad.h2_retire_conn);
    print("regress_1444_h2_trailer_pseudo: ok\n");
}

// #1445: step_h2_realtime_frame propagates GOAWAY/error to conn.no_new_exchanges, and
// release_h2_realtime_stream flushes pending conn WINDOW_UPDATE and evicts retired conns.
// CHECK: regress_1445_rt_goaway_and_release: ok
fn test_1445_rt_goaway_and_release() {
    let a, b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer b.close();

    var sess = client::new_session();
    defer sess.close();
    sess.pool.conns.push(net::PooledConnection {
        conn_id:            42,
        transport:          a,
        protocol:           net::NegotiatedProtocol.Http2,
        hpack_slot:         0,
        active_allocations: 1,
        ..
    });
    http2::reset_hpack_slot(0);
    let enc .= http2::hpack_enc_slot(0);
    var tmp_s = client::ResponseStream { h2_stream_id: 1, .. };
    var p_conn: u32 = 0;
    var p_strm: u32 = 0;
    var swin:   i64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    var eof = false;
    var out_d: u8[>..] = [];

    // GOAWAY frame sets conn.no_new_exchanges = true.
    let goaway_pay: u8[8] = [0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    let ga_hdr = http2::FrameHeader {
        length:     8,
        frame_type: rfc::H2_FRAME_GOAWAY,
        flags:      0,
        stream_id:  0,
    };
    let rc_ga = client_internal::step_h2_realtime_frame(
        sess.pool.conns[0], 0, enc, 1, ga_hdr, goaway_pay[..], tmp_s,
        p_conn, p_strm, swin, eof, out_d,
    );
    assert(rc_ga < 0);
    assert(sess.pool.conns[0].no_new_exchanges);

    // release_h2_realtime_stream closes retired connection instead of returning it to pool.
    client_internal::release_h2_realtime_stream(sess, 42, 1, false, "", 0, 0);
    assert(sess.pool.find_connection_index(42) < 0);

    // release_h2_realtime_stream keeps a retired connection alive while sibling streams drain,
    // then closes it when the final allocation releases.
    let a_sib, b_sib, ok_sib = net::open_virtual_pipe_pair();
    assert(ok_sib);
    defer b_sib.close();
    sess.pool.conns.push(net::PooledConnection {
        conn_id:            44,
        transport:          a_sib,
        protocol:           net::NegotiatedProtocol.Http2,
        hpack_slot:         0,
        active_allocations: 2,
        no_new_exchanges:   true,
        ..
    });
    client_internal::release_h2_realtime_stream(sess, 44, 1, false, "", 0, 0);
    let sib_idx = sess.pool.find_connection_index(44);
    assert(sib_idx >= 0);
    assert(sess.pool.conns[sib_idx].no_new_exchanges);
    assert(sess.pool.conns[sib_idx].active_allocations == 1);
    client_internal::release_h2_realtime_stream(sess, 44, 3, false, "", 0, 0);
    assert(sess.pool.find_connection_index(44) < 0);

    // Healthy connection flushes pending_conn_wu on release.
    let a2, b2, ok_p2 = net::open_virtual_pipe_pair();
    assert(ok_p2);
    defer b2.close();
    sess.pool.conns.push(net::PooledConnection {
        conn_id:            43,
        transport:          a2,
        protocol:           net::NegotiatedProtocol.Http2,
        hpack_slot:         0,
        active_allocations: 1,
        ..
    });
    client_internal::release_h2_realtime_stream(sess, 43, 1, false, "", 1234, 567);
    var wu_rx: u8[64] = [0; 64];
    let got_wu = b2.recv_slice(wu_rx[..], 500);
    assert(got_wu == 13);
    let wu_hdr, wu_err = http2::parse_frame_header(wu_rx[..got_wu]);
    assert(wu_err == rfc::H2_ERR_NO_ERROR);
    assert(wu_hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && wu_hdr.stream_id == 0);
    assert(goose_core::read_be_u32(wu_rx[9..13], 0) == 1234);
    print("regress_1445_rt_goaway_and_release: ok\n");
}

// #1446: ws_live_send_op calls notify_drained after send_raw_on_live_ws succeeds.
// CHECK: regress_1446_ws_live_drain: ok
fn test_1446_ws_live_drain() {
    let a, b, ok_p = net::open_virtual_pipe_pair();
    assert(ok_p);
    defer a.close();
    defer b.close();

    var sess = client::new_session();
    defer sess.close();
    let ls_h, ok_ls = client_internal::alloc_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs,
    );
    assert(ok_ls);
    defer client_internal::release_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs, ls_h,
    );
    let hid = client_internal::pack_live_rt_handle(ls_h);
    var ws = realtime::new_websocket_session(true);
    ws.user_tag = hid;
    let idx = core::nest_lookup(client_internal::g_live_ws_slots[..], ls_h);
    assert(idx >= 0);
    client_internal::g_live_ws_slots[idx].value = client_internal::LiveWsSlot {
        mode: client_internal::LIVE_MODE_H1,
        tr:   a,
        ws:   ws,
        ..
    };

    var msg:       u8[2048] = [0x61; 2048];
    var drain_buf: u8[4096] = [0; 4096];
    // Send > 1 MiB in total (520 * 2056 B); without notify_drained this drops after 1 MiB.
    for _ in 520 {
        assert(client_internal::ws_live_send_op(sess, ws, rfc::WS_OPCODE_TEXT, msg[..]));
        assert(ws.buffered_amount == 0);
        let _ = b.recv_slice(drain_buf[..], 100);
    }

    // Failed send restores buffered_amount and is_backpressured verbatim (no leak or spurious flag).
    a.close();
    assert(!client_internal::ws_live_send_op(sess, ws, rfc::WS_OPCODE_TEXT, "fail-after-close"));
    assert(ws.buffered_amount == 0);
    assert(!ws.is_backpressured);
    client_internal::g_live_ws_slots[idx].value.ws.buffered_amount = 16;
    client_internal::g_live_ws_slots[idx].value.ws.is_backpressured = false;
    assert(!client_internal::ws_live_send_op(sess, ws, rfc::WS_OPCODE_TEXT, "fail-nonzero"));
    assert(ws.buffered_amount == 16);
    assert(!ws.is_backpressured);
    print("regress_1446_ws_live_drain: ok\n");
}

// #1447: validate_ws_101_response rejects unsolicited Sec-WebSocket-Extensions.
// CHECK: regress_1447_ws_unsolicited_ext: ok
fn test_1447_ws_unsolicited_ext() {
    var req = http::new_request("GET", "https://example.com/ws");
    let client_key = "dGhlIHNhbXBsZSBub25jZQ==";
    http::set_header(req, "Sec-WebSocket-Key", client_key);

    var resp = http::Response { status_code: 101, .. };
    http::set_header(resp, "Upgrade", "websocket");
    http::set_header(resp, "Connection", "Upgrade");
    http::set_header(resp, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    var ws = realtime::new_websocket_session(true);
    let ok_ws_err = client_internal::validate_ws_101_response(req, resp, client_key, ws);
    assert(http::ok(ok_ws_err));

    http::set_header(resp, "Sec-WebSocket-Extensions", "permessage-deflate");
    let err = client_internal::validate_ws_101_response(req, resp, client_key, ws);
    assert(!http::ok(err));
    print("regress_1447_ws_unsolicited_ext: ok\n");
}

// #1448: send_h2_realtime_data_frames enforces send windows atomically and fragments to peer max frame size.
// CHECK: regress_1448_h2_rt_window_and_frag: ok
fn test_1448_h2_rt_window_and_frag() {
    let lfd = net::tcp_listen("127.0.0.1", 0, 4);
    assert(lfd > 0);
    defer net::tcp_close(lfd);
    let port = net::tcp_getsockname_port(lfd);
    let cfd = net::tcp_connect("127.0.0.1", port, 2000);
    assert(cfd > 0);
    let a = net::Transport.Tcp { fd: cfd };
    defer a.close();
    let sfd = net::tcp_accept(lfd, 2000);
    assert(sfd > 0);
    var srv: net::Transport = net::Transport.Tcp { fd: sfd };
    defer srv.close();

    var conn = net::PooledConnection {
        conn_id:                  77,
        transport:                a,
        protocol:                 net::NegotiatedProtocol.Http2,
        hpack_slot:               0,
        next_h2_stream_id:        5,
        h2_peer_conn_send_window: 50000,
        ..
    };
    assert(client_internal::ensure_h2_mux_slot(0));
    client_internal::mux_reset_slot(0);
    client_internal::g_h2_mux_peer_max_frame[0] = 16384;

    var strm_win: i64         = 1000;
    var payload:  u8[40000]   = [0x42; 40000];
    var h2_rx:    u8[..65536] = [];
    var rx_out:   u8[..65536] = [];
    var p_conn:   u32         = 0;
    var p_strm:   u32         = 0;
    var eof = false;

    // SETTINGS_INITIAL_WINDOW_SIZE delta updates active stream once AND sibling WS/MASQUE slots.
    let ws_sib_h, ok_ws_sib = client_internal::alloc_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs,
    );
    assert(ok_ws_sib);
    defer client_internal::release_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs, ws_sib_h,
    );
    let m_sib_h, ok_m_sib = client_internal::alloc_live_rt_slot(
        client_internal::g_live_masque_slots, client_internal::g_live_masque_fs,
    );
    assert(ok_m_sib);
    defer client_internal::release_live_rt_slot(
        client_internal::g_live_masque_slots, client_internal::g_live_masque_fs, m_sib_h,
    );
    let ws_sib_i = core::nest_lookup(client_internal::g_live_ws_slots[..], ws_sib_h);
    let m_sib_i = core::nest_lookup(client_internal::g_live_masque_slots[..], m_sib_h);
    assert(ws_sib_i >= 0 && m_sib_i >= 0);
    client_internal::g_live_ws_slots[ws_sib_i].value = client_internal::LiveWsSlot {
        mode:               client_internal::LIVE_MODE_H2,
        conn_id:            77,
        h2_stream_id:       3,
        h2_peer_stream_win: 1000,
        h2_hpack_slot:      0,
        ..
    };
    client_internal::g_live_masque_slots[m_sib_i].value = client_internal::LiveMasqueSlot {
        mode:               client_internal::LIVE_MODE_H2,
        conn_id:            77,
        h2_stream_id:       5,
        h2_peer_stream_win: 2000,
        h2_hpack_slot:      0,
        ..
    };
    // Cross-session slot sharing conn_id == 77 but different h2_hpack_slot == 1 must NOT be touched.
    let ws_other_h, ok_ws_other = client_internal::alloc_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs,
    );
    assert(ok_ws_other);
    defer client_internal::release_live_rt_slot(
        client_internal::g_live_ws_slots, client_internal::g_live_ws_fs, ws_other_h,
    );
    let ws_other_i = core::nest_lookup(client_internal::g_live_ws_slots[..], ws_other_h);
    assert(ws_other_i >= 0);
    client_internal::g_live_ws_slots[ws_other_i].value = client_internal::LiveWsSlot {
        mode:               client_internal::LIVE_MODE_H2,
        conn_id:            77,
        h2_stream_id:       3,
        h2_peer_stream_win: 9000,
        h2_hpack_slot:      1,
        ..
    };
    // SETTINGS: INITIAL_WINDOW_SIZE (0x0004) = 66535 (+1000 over default 65535).
    let set_pay: u8[6] = [0x00, 0x04, 0x00, 0x01, 0x03, 0xE7];
    let set_hdr = http2::FrameHeader {
        length:     6,
        frame_type: rfc::H2_FRAME_SETTINGS,
        flags:      0,
        stream_id:  0,
    };
    let enc .= http2::hpack_enc_slot(0);
    var tmp_s = client::ResponseStream { h2_stream_id: 1, .. };
    var set_out_d: u8[>..] = [];
    assert(client_internal::step_h2_realtime_frame(
        conn, 0, enc, 1, set_hdr, set_pay[..], tmp_s, p_conn, p_strm, strm_win, eof, set_out_d,
    ) == 0);
    assert(strm_win == 2000);
    assert(client_internal::g_live_ws_slots[ws_sib_i].value.h2_peer_stream_win == 2000);
    assert(client_internal::g_live_masque_slots[m_sib_i].value.h2_peer_stream_win == 3000);
    assert(client_internal::g_live_ws_slots[ws_other_i].value.h2_peer_stream_win == 9000);

    // Sibling WINDOW_UPDATE (stream 3) received while stepping stream 1 is credited into mux table.
    let sib_wu_pay: u8[4] = [0x00, 0x00, 0x04, 0xD2]; // 1234
    let sib_wu_hdr = http2::FrameHeader {
        length:     4,
        frame_type: rfc::H2_FRAME_WINDOW_UPDATE,
        flags:      0,
        stream_id:  3,
    };
    assert(client_internal::step_h2_realtime_frame(
        conn, 0, enc, 1, sib_wu_hdr, sib_wu_pay[..], tmp_s, p_conn, p_strm, strm_win, eof, set_out_d,
    ) == 0);
    assert(client_internal::mux_take_stream_window(0, 3) == 1234);

    // Idle/unopened stream ID WINDOW_UPDATE (stream 9 when next_h2_stream_id == 5) fails & retires conn.
    let idle_wu_hdr = http2::FrameHeader {
        length:     4,
        frame_type: rfc::H2_FRAME_WINDOW_UPDATE,
        flags:      0,
        stream_id:  9,
    };
    assert(client_internal::step_h2_realtime_frame(
        conn, 0, enc, 1, idle_wu_hdr, sib_wu_pay[..], tmp_s, p_conn, p_strm, strm_win, eof, set_out_d,
    ) < 0);
    assert(conn.no_new_exchanges);
    conn.no_new_exchanges = false;

    // Pre-queue peer DATA ("PEER") + stream WINDOW_UPDATE (+48000 -> 50000) so sending 40000 B
    // pumps through flow control, preserves peer DATA in rx_out, and fragments into 2000 + 16384 + 16384 + 5232.
    var peer_frames: u8[..128] = [];
    append_h2_frame(peer_frames, rfc::H2_FRAME_DATA, 0, 1, "PEER");
    let wu_pay: u8[4] = [0x00, 0x00, 0xBB, 0x80]; // 48000
    append_h2_frame(peer_frames, rfc::H2_FRAME_WINDOW_UPDATE, 0, 1, wu_pay[..]);
    assert(h2_rx.try_set(peer_frames[..]));
    var tx_broken = false;
    // First send drains initial 2000 B window, then pumps h2_rx ("PEER" + WU +48000), then sends remaining 38000 B.
    assert(client_internal::send_h2_realtime_data_frames(
        conn, 1, 500, h2_rx, p_conn, p_strm, strm_win, eof, tx_broken, rx_out, payload[..],
    ));
    assert(!tx_broken);
    assert(rx_out[..] == "PEER");
    assert(conn.h2_peer_conn_send_window == 10000);
    assert(strm_win == 10000);
    // Drain the 4 client DATA frames (2000 + 16384 + 16384 + 5232 = 40000 B payload + 36 B headers) + SETTINGS ACK (9 B).
    var wire_rx:  u8[45000] = [0; 45000];
    var total_rx: i64       = 0;
    while total_rx < 40045 {
        let nr = srv.recv_slice(wire_rx[total_rx..], 2000);
        assert(nr > 0);
        total_rx += nr;
    }
    var off:    i64    = 0;
    var counts: u32[4] = [0, 0, 0, 0];
    var d_idx:  i64    = 0;
    while off < total_rx {
        let fh, ferr = http2::parse_frame_header(wire_rx[off..total_rx]);
        assert(ferr == rfc::H2_ERR_NO_ERROR);
        if fh.frame_type == rfc::H2_FRAME_DATA {
            assert(fh.stream_id == 1 && d_idx < 4);
            counts[d_idx] = fh.length;
            d_idx += 1;
        }
        off += 9 + (fh.length as i64);
    }
    assert(d_idx == 4);
    assert(counts[0] == 2000 && counts[1] == 16384 && counts[2] == 16384 && counts[3] == 5232);
    assert(off == total_rx);

    // Mid-send SETTINGS_MAX_FRAME_SIZE decrease is respected after window-wait pump.
    let lfd2 = net::tcp_listen("127.0.0.1", 0, 4);
    assert(lfd2 > 0);
    defer net::tcp_close(lfd2);
    let port2 = net::tcp_getsockname_port(lfd2);
    let cfd2 = net::tcp_connect("127.0.0.1", port2, 2000);
    assert(cfd2 > 0);
    let tcp_c2 = net::Transport.Tcp { fd: cfd2 };
    defer tcp_c2.close();
    let sfd2 = net::tcp_accept(lfd2, 2000);
    assert(sfd2 > 0);
    var tcp_s2: net::Transport = net::Transport.Tcp { fd: sfd2 };
    defer tcp_s2.close();
    assert(client_internal::ensure_h2_mux_slot(2));
    client_internal::mux_reset_slot(2);
    client_internal::g_h2_mux_peer_max_frame[2] = 32768;
    var mc2 = net::PooledConnection {
        conn_id:                  89,
        transport:                tcp_c2,
        protocol:                 net::NegotiatedProtocol.Http2,
        hpack_slot:               2,
        next_h2_stream_id:        3,
        h2_peer_conn_send_window: 65535,
        ..
    };
    var mf_swin:   i64         = 0;
    var mf_h2_rx:  u8[..65536] = [];
    var mf_rx_out: u8[..65536] = [];
    var mf_pc:     u32         = 0;
    var mf_ps:     u32         = 0;
    var mf_eof = false;
    var mf_broken = false;
    // Lower peer MAX_FRAME_SIZE to 16384 and grant 20000 B window during wait.
    let dec_set: u8[6] = [0x00, 0x05, 0x00, 0x00, 0x40, 0x00]; // MAX_FRAME_SIZE = 16384
    let wu_20k:  u8[4] = [0x00, 0x00, 0x4E, 0x20]; // 20000
    append_h2_frame(mf_h2_rx, rfc::H2_FRAME_SETTINGS, 0, 0, dec_set[..]);
    append_h2_frame(mf_h2_rx, rfc::H2_FRAME_WINDOW_UPDATE, 0, 1, wu_20k[..]);
    var p_20k: u8[20000] = [0x5A; 20000];
    assert(client_internal::send_h2_realtime_data_frames(
        mc2, 1, 200, mf_h2_rx, mf_pc, mf_ps, mf_swin, mf_eof, mf_broken, mf_rx_out, p_20k[..],
    ));
    assert(client_internal::g_h2_mux_peer_max_frame[2] == 16384);
    assert(!mf_broken && mf_swin == 0);
    // Drain SETTINGS ACK (9 B) + DATA frames (16384 + 3616 = 20000 B payload + 18 B headers = 20027 B).
    var mf_wire: u8[22000] = [0; 22000];
    var mf_tot:  i64       = 0;
    while mf_tot < 20027 {
        let nr = tcp_s2.recv_slice(mf_wire[mf_tot..], 2000);
        assert(nr > 0);
        mf_tot += nr;
    }
    var mf_off:      i64 = 0;
    var mf_data_sum: u32 = 0;
    var mf_max_len:  u32 = 0;
    while mf_off < mf_tot {
        let fh, ferr = http2::parse_frame_header(mf_wire[mf_off..mf_tot]);
        assert(ferr == rfc::H2_ERR_NO_ERROR);
        if fh.frame_type == rfc::H2_FRAME_DATA {
            assert(fh.stream_id == 1 && fh.length <= 16384);
            mf_data_sum += fh.length;
            if fh.length > mf_max_len { mf_max_len = fh.length; }
        }
        mf_off += 9 + (fh.length as i64);
    }
    assert(mf_data_sum == 20000 && mf_max_len == 16384 && mf_off == mf_tot);

    // off == 0 timeout stays retryable (tx_broken remains false).
    var vp_a, vp_b, ok_vp = net::open_virtual_pipe_pair();
    assert(ok_vp);
    defer vp_a.close();
    defer vp_b.close();
    var mc = net::PooledConnection {
        conn_id:                  88,
        transport:                vp_a,
        protocol:                 net::NegotiatedProtocol.Http2,
        hpack_slot:               2,
        next_h2_stream_id:        3,
        h2_peer_conn_send_window: 65535,
        ..
    };
    var empty_rx: u8[..65536] = [];
    assert(!client_internal::send_h2_realtime_data_frames(
        mc, 1, 30, empty_rx, mf_pc, mf_ps, mf_swin, mf_eof, mf_broken, mf_rx_out, "abc",
    ));
    assert(!mf_broken);

    // Partial write (off > 0) followed by window-wait timeout sets tx_broken, emits RST_STREAM,
    // and rejects subsequent sends even after credit is restored.
    mf_swin = 2;
    assert(!client_internal::send_h2_realtime_data_frames(
        mc, 1, 30, empty_rx, mf_pc, mf_ps, mf_swin, mf_eof, mf_broken, mf_rx_out, "abcd",
    ));
    assert(mf_broken);
    var rst_rx: u8[64] = [0; 64];
    let got_rst = vp_b.recv_slice(rst_rx[..], 200);
    assert(got_rst == 24); // DATA(9+2=11) + RST_STREAM(9+4=13)
    let df_h, df_e = http2::parse_frame_header(rst_rx[0..11]);
    let rf_h, rf_e = http2::parse_frame_header(rst_rx[11..24]);
    assert(df_e == rfc::H2_ERR_NO_ERROR && df_h.frame_type == rfc::H2_FRAME_DATA && df_h.length == 2);
    assert(rf_e == rfc::H2_ERR_NO_ERROR && rf_h.frame_type == rfc::H2_FRAME_RST_STREAM && rf_h.stream_id == 1);
    mf_swin = 65535;
    assert(!client_internal::send_h2_realtime_data_frames(
        mc, 1, 200, empty_rx, mf_pc, mf_ps, mf_swin, mf_eof, mf_broken, mf_rx_out, "after",
    ));

    print("regress_1448_h2_rt_window_and_frag: ok\n");
}

// #1449: open_stream_with_pipeline passes SSRF guard with loopback enabled, copies secret body
// into ctx, and runs defer zeroization on controlled dial failure.
// CHECK: regress_1449_secret_body_stream_defer: ok
fn test_1449_secret_body_stream_defer() {
    var sess = client::new_session();
    defer sess.close();
    client::set_allow_loopback_ssrf(sess, true);
    var req = http::new_request("POST", "https://127.0.0.1:1/secret");
    req.is_secret_body = true;
    req.body.append("super-secret-password");
    var sig = client::AbortSignal { aborted: false, .. };
    var out_s = client::ResponseStream { .. };
    let err = client_internal::open_stream_with_pipeline(sess, req, sig, out_s);
    assert(!http::ok(err));
    assert(err.stage[..] != "ssrf_guard" && err.stage[..] != "stream");
    print("regress_1449_secret_body_stream_defer: ok\n");
}

fn main() {
    test_1437_fc_early_end_and_rx_order();
    test_1438_mux_continuation_routing();
    test_1439_residual_stream0_overflow();
    test_1440_mux_1xx_limit();
    test_1441_1442_h3_bounded_drain();
    test_1443_h3_uni_final_size();
    test_1444_h2_trailer_pseudo();
    test_1445_rt_goaway_and_release();
    test_1446_ws_live_drain();
    test_1447_ws_unsolicited_ext();
    test_1448_h2_rt_window_and_frag();
    test_1449_secret_body_stream_defer();
}

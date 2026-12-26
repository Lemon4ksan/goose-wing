// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated Protocol Smuggler Regression Flight (Cycles 1 & 2).
// --- verify_regression_protocol_smuggler_c1.goose ---
// Protocol Smuggler Cycle 1 Regression Suite (HTTP/2, HTTP/3, QPACK, HPACK, Connect/gRPC)
// Folded Wave-1A flight module from tests/lit/verify_regression_protocol_smuggler_c1.goose.
// --- verify_regression_protocol_smuggler_c2.goose ---
//
// Protocol Smuggler — Cycle 2 Regression Suite
// Verifies fixes for 4 high-impact wire/protocol/parser/FSM bugs across:
//   - PS-C2-01 (grpc/client.goose, grpc/framing.goose, grpc/status.goose)
//   - PS-C2-02 (quic/stream.goose, quic/connection.goose, quic/AckFrame.goose)
//   - PS-C2-03 (http/sfv.goose, http/bhttp.goose, http/headers.goose)
//   - PS-C2-04 (core/url/path.goose, core/url/parser.goose)
// Folded Wave-1A flight module from tests/lit/verify_regression_protocol_smuggler_c2.goose.

namespace flight_protocol_smuggler;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace grpc = wing_grpc;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace quic = wing_quic;
namespace rfc = wing_rfc;

// =============================================================================
// cycle1
// =============================================================================

// Bug 1: HTTP/3 PUSH_PROMISE QPACK stream-ID confusion, response smuggling on unblock,
// missing promised push ID tracking, and non-transactional QPACK table/buffer operations.
fn test_bug1_h3_push_promise_and_qpack() {
    let settings = rfc::H3Settings {
        qpack_max_table_capacity: 4096,
        max_field_section_size:   65536,
        qpack_blocked_streams:    4,
        enable_connect_protocol:  0,
    };
    var cli = http3::new_client_connection(settings);
    assert(http3::qpack_set_capacity(cli.qpack_table, 4096));
    let sid0, ok0 = http3::open_request_stream(cli);
    let sid4, ok4 = http3::open_request_stream(cli);
    assert(ok0 && sid0 == 0 && ok4 && sid4 == 4);
    cli.max_push_id_sent = true;
    cli.max_push_id_advertised = 5;

    // 1A. Server sends QPACK-blocked PUSH_PROMISE on stream 4 with push_id = 0 containing
    // forbidden `:status: 200` + dynamic ref 0. Must block stream 4 (NOT stream 0), and
    // when unblocked must reject `:status` rather than smuggling it into stream 0's response!
    var smuggled_qpack: u8[..128] = [0x02, 0x00];
    http3::encode_qpack_field(smuggled_qpack, ":status", "200");
    smuggled_qpack.push(0x80);
    var bad_pp_wire: u8[..160] = [];
    assert(http3::encode_push_promise(bad_pp_wire, 0, smuggled_qpack[..]));

    let err_pp = http3::handle_stream_data(cli, sid4, true, bad_pp_wire[..], false);
    assert(err_pp == rfc::H3_ERR_NO_ERROR);
    assert(!http3::qpack_is_stream_blocked(cli.qpack_table, sid0));
    assert(http3::qpack_is_stream_blocked(cli.qpack_table, sid4));

    var peer_enc_tbl = http3::new_qpack_table(4096, 4);
    assert(http3::qpack_set_capacity(peer_enc_tbl, 4096));
    var enc_wire: u8[..64] = [];
    assert(rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, enc_wire));
    let _, ok_ins = http3::encode_qpack_dynamic_insert(peer_enc_tbl, "x-smuggled", "1", enc_wire, false);
    assert(ok_ins);

    let err_unblock = http3::handle_stream_data(cli, 7, false, enc_wire[..], false);
    assert(err_unblock == rfc::H3_ERR_GENERAL_PROTOCOL);
    assert(cli.streams[0].status_code == 0);

    // 1B. Valid QPACK-blocked PUSH_PROMISE updates max_promised_push_id and unblocks cleanly.
    var cli_ok = http3::new_client_connection(settings);
    assert(http3::qpack_set_capacity(cli_ok.qpack_table, 4096));
    let _, ok_s0 = http3::open_request_stream(cli_ok);
    let sid_req, ok_s4 = http3::open_request_stream(cli_ok);
    assert(ok_s0 && ok_s4 && sid_req == 4);
    cli_ok.max_push_id_sent = true;
    cli_ok.max_push_id_advertised = 5;

    var good_pp_qpack: u8[..128] = [0x02, 0x00];
    http3::encode_qpack_field(good_pp_qpack, ":method", "GET");
    http3::encode_qpack_field(good_pp_qpack, ":scheme", "https");
    http3::encode_qpack_field(good_pp_qpack, ":authority", "example.com");
    http3::encode_qpack_field(good_pp_qpack, ":path", "/app.js");
    good_pp_qpack.push(0x80);
    var good_pp_wire: u8[..160] = [];
    assert(http3::encode_push_promise(good_pp_wire, 2, good_pp_qpack[..]));

    assert(http3::handle_stream_data(cli_ok, sid_req, true, good_pp_wire[..], false) == rfc::H3_ERR_NO_ERROR);
    assert(cli_ok.has_promised_push_id && cli_ok.max_promised_push_id == 2);
    assert(http3::handle_stream_data(cli_ok, 7, false, enc_wire[..], false) == rfc::H3_ERR_NO_ERROR);

    // 1C. Transactional encode_qpack_set_capacity, decode_qpack_section, and qpack_decode_int.
    var tbl = http3::new_qpack_table(4096, 4);
    assert(http3::qpack_set_capacity(tbl, 4096));
    assert(http3::qpack_insert_literal(tbl, "x-keep", "value"));
    var tiny_enc: u8[..2] = [0xAA];
    assert(!http3::encode_qpack_set_capacity(tbl, 1024, tiny_enc));
    assert(tiny_enc.len == 1);
    assert(tbl.capacity_bytes == 4096 && tbl.entries.len == 1);

    var partial_sec: u8[..32]                = [0x00, 0x00, 0xD1, 0x27, 0x05];
    var out_fields:  http3::HeaderField[..8] = [];
    let q_err = http3::decode_qpack_section(tbl, partial_sec[..], out_fields, 16384);
    assert(q_err != http3::QpackError.None);
    assert(out_fields.len == 0);

    var q_pseudo = http3::PseudoHeaders {};
    var q_headers = http::HeaderMap {};
    let q_map_err = http3::decode_qpack_to_map(tbl, partial_sec[..], q_pseudo, q_headers, 16384);
    assert(q_map_err != http3::QpackError.None);
    assert(!q_pseudo.has_method && q_headers.entries.len == 0);

    print("BUG1_H3_PUSH_PROMISE_AND_QPACK: OK");
}

// Bug 2: HTTP/2 GOAWAY last_stream_id ratchet bypass (RFC 9113 Section 6.8),
// non-transactional SETTINGS_INITIAL_WINDOW_SIZE delta, and ORIGIN/ALTSVC framing bounds.
fn test_bug2_h2_goaway_and_transactional_frames() {
    // 2A. GOAWAY last_stream_id ratchet: peer MUST NOT increase last_stream_id on subsequent GOAWAY.
    var conn = http2::new_h2_connection(0);
    conn.is_server = false;
    assert(http2::apply_goaway(conn, 5, rfc::H2_ERR_NO_ERROR) == rfc::H2_ERR_NO_ERROR);
    assert(conn.goaway_last_stream_id == 5);
    assert(http2::apply_goaway(conn, 9, rfc::H2_ERR_NO_ERROR) == rfc::H2_ERR_PROTOCOL_ERROR);
    assert(conn.goaway_last_stream_id == 5);
    assert(http2::apply_goaway(conn, 3, rfc::H2_ERR_NO_ERROR) == rfc::H2_ERR_NO_ERROR);
    assert(conn.goaway_last_stream_id == 3);

    // 2B. Transactional apply_peer_initial_window_size_delta on stream overflow.
    var fc_conn = http2::new_h2_connection(0);
    http2::open_stream(fc_conn, 1, false);
    http2::open_stream(fc_conn, 3, false);
    fc_conn.streams[1].send_window = rfc::H2_MAX_WINDOW_SIZE - 10;
    let err_delta = http2::apply_peer_initial_window_size_delta(fc_conn, 65635);
    assert(err_delta == rfc::H2_ERR_FLOW_CONTROL_ERROR);
    assert(fc_conn.peer_initial_window_size == 65535);
    assert(fc_conn.streams[0].send_window == 65535);

    // 2C. Transactional parse_origin_frame & bounded encode_origin_frame / encode_altsvc_frame.
    let bad_origin_payload: u8[11] = [0x00, 0x06, 'e', 'x', '.', 'c', 'o', 'm', 0x00, 0x10, 'x'];
    var origins: const u8[:][..16] = [];
    let count, o_err = http2::parse_origin_frame(bad_origin_payload[..], 0, origins);
    assert(o_err == rfc::H2_ERR_FRAME_SIZE_ERROR && count == 0 && origins.len == 0);

    var valid_origins:  const u8[:][..16] = ["https://example.com"];
    var tiny_frame_buf: u8[..8]           = [0x01];
    assert(!http2::encode_origin_frame(tiny_frame_buf, valid_origins));
    assert(tiny_frame_buf.len == 1);
    assert(!http2::encode_altsvc_frame(tiny_frame_buf, "https://example.com", "h3=\":443\"", 0));
    assert(tiny_frame_buf.len == 1);

    print("BUG2_H2_GOAWAY_AND_FRAMES: OK");
}

// Bug 3: Connect Protocol EndStream error smuggling via metadata-first JSON key order
// and dirty out_trailers / out_payload on parse failure.
fn test_bug3_connect_end_stream_smuggling() {
    // 3A. JSON EndStream with "metadata" preceding "error" must not skip "error".
    let reordered_json = "{\"metadata\":{\"x-trace\":[\"req-99\"]},\"error\":{\"code\":\"permission_denied\",\"message\":\"blocked\"}}";
    var st = grpc::StatusCode.Ok;
    var msg: u8[..256] = [];
    var tr = http::HeaderMap { .. };
    assert(grpc::parse_connect_end_stream(reordered_json, st, msg, tr));
    assert(st == grpc::StatusCode.PermissionDenied);
    assert(msg[..] == "blocked");
    assert(http::get_header(tr, "x-trace") == "req-99");

    // 3B. Malformed EndStream after metadata entry must roll back out_trailers and reject unclosed brackets.
    var tr_bad = http::HeaderMap { .. };
    let truncated_meta = "{\"metadata\":{\"x-leak\":[\"1\"],\"x-broken\":[\"unclosed}}";
    assert(!grpc::parse_connect_end_stream(truncated_meta, st, msg, tr_bad));
    assert(tr_bad.entries.len == 0);

    // 3C. Unary GET query with unsupported compression clears out_payload on failure.
    var get_params = grpc::ConnectUnaryGetParams { .. };
    var get_payload: u8[>..] = [];
    let get_code = grpc::parse_connect_get_query(
        "connect=v1&encoding=proto&base64=1&compression=br&message=cGluZw",
        get_params,
        get_payload,
    );
    assert(get_code == grpc::StatusCode.Unimplemented);
    assert(get_payload.len == 0);

    print("BUG3_CONNECT_END_STREAM_SMUGGLING: OK");
}

// Bug 4: HPACK non-transactional out-buffer writes on bounded overflow & hpack_decode_int cursor rollback.
fn test_bug4_hpack_transactional_bounds() {
    var tiny_int_buf: u8[..2] = [0xAA];
    assert(!rfc::hpack_encode_int(tiny_int_buf, 300, 5, 0x00));
    assert(tiny_int_buf.len == 1);

    var tiny_huff_buf: u8[..4] = [0xBB];
    assert(!rfc::huff_encode_bytes("www.example.com", tiny_huff_buf));
    assert(tiny_huff_buf.len == 1);

    var tiny_str_buf: u8[..6] = [0xCC];
    assert(!rfc::encode_hpack_string_literal(tiny_str_buf, "www.example.com", true));
    assert(tiny_str_buf.len == 1);

    var tiny_raw_buf: u8[..4] = [0xDD];
    assert(!rfc::encode_hpack_string_literal(tiny_raw_buf, "abcdef", false));
    assert(tiny_raw_buf.len == 1);

    var dt = http2::new_dynamic_table(4096);
    var bad_h2_blk: u8[..16] = [0x82, 0x86, 0x84, 0x00, 0x05, 'x', '-', 'b'];
    var h2_pseudo = http2::PseudoHeaders {};
    var h2_headers = http::HeaderMap {};
    let h2_dec_err = http2::decode_hpack_to_map(dt, bad_h2_blk[..], h2_pseudo, h2_headers, 8192, true);
    assert(h2_dec_err == rfc::H2_ERR_COMPRESSION_ERROR);
    assert(!h2_pseudo.has_method && !h2_pseudo.has_scheme && !h2_pseudo.has_path && h2_headers.entries.len == 0);

    print("BUG4_HPACK_TRANSACTIONAL_BOUNDS: OK");
}

fn run_cycle1() -> i32 {
    test_bug1_h3_push_promise_and_qpack();
    test_bug2_h2_goaway_and_transactional_frames();
    test_bug3_connect_end_stream_smuggling();
    test_bug4_hpack_transactional_bounds();
    return 0;
}

// =============================================================================
// cycle2
// =============================================================================

// ---------------------------------------------------------------------------
// PS-C2-01: gRPC-Web Trailer/Data Frame Smuggling, Bounded LPM Truncation,
//           & 64-bit google.rpc.Status.code Truncation
// ---------------------------------------------------------------------------
fn test_ps_c2_01_grpc_smuggling_and_truncation() {
    var hdrs = http::HeaderMap { .. };
    let _ = http::append_header(hdrs, "content-type", rfc::GRPC_WEB_CONTENT_TYPE_PROTO);
    var trls = http::HeaderMap { .. };

    // 1a. Smuggled Data frame (0x00) AFTER a Trailer frame (0x80) must be rejected
    var smuggled_after_trailer: u8[>..] = [];
    grpc::encode_web_trailers(grpc::StatusCode.PermissionDenied, "denied", smuggled_after_trailer);
    grpc::encode_lpm("smuggled", smuggled_after_trailer, false);

    var resp1 = grpc::Response { .. };
    assert(!grpc::parse_unary_response(hdrs, trls, smuggled_after_trailer[..], true, resp1));
    assert(resp1.payload.len == 0);
    assert(!grpc::process_web_response(smuggled_after_trailer[..], rfc::GRPC_WEB_CONTENT_TYPE, resp1));

    // 1b. Duplicate Trailer frame (0x80) overwriting earlier error status with Ok must be rejected
    var dup_trailers: u8[>..] = [];
    grpc::encode_lpm("ok", dup_trailers, false);
    grpc::encode_web_trailers(grpc::StatusCode.PermissionDenied, "denied", dup_trailers);
    grpc::encode_web_trailers(grpc::StatusCode.Ok, "bypassed", dup_trailers);

    var resp2 = grpc::Response { .. };
    assert(!grpc::parse_unary_response(hdrs, trls, dup_trailers[..], true, resp2));
    assert(resp2.payload.len == 0);
    assert(!grpc::process_web_response(dup_trailers[..], rfc::GRPC_WEB_CONTENT_TYPE, resp2));

    // 1c. Multiple Data frames (0x00) in a unary gRPC-Web response must be rejected
    var multi_data: u8[>..] = [];
    grpc::encode_lpm("msg1", multi_data, false);
    grpc::encode_lpm("msg2", multi_data, false);
    grpc::encode_web_trailers(grpc::StatusCode.Ok, "", multi_data);

    var resp3 = grpc::Response { .. };
    assert(!grpc::parse_unary_response(hdrs, trls, multi_data[..], true, resp3));
    assert(resp3.payload.len == 0);
    assert(!grpc::process_web_response(multi_data[..], rfc::GRPC_WEB_CONTENT_TYPE, resp3));

    // 1d. Truncated gRPC-Web unary body (Data frame with no Trailer frame and no HTTP grpc-status) must fail
    var no_trailer_body: u8[>..] = [];
    grpc::encode_lpm("truncated_stream", no_trailer_body, false);
    var resp4 = grpc::Response { .. };
    assert(!grpc::parse_unary_response(hdrs, trls, no_trailer_body[..], true, resp4));
    assert(resp4.payload.len == 0);

    // 1e. Native gRPC unary response with trailing garbage after LPM frame must clear out_resp.payload on failure
    var native_hdrs = http::HeaderMap { .. };
    let _ = http::append_header(native_hdrs, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    let _ = http::append_header(native_hdrs, "grpc-status", "0");
    var body_with_extra: u8[>..] = [];
    grpc::encode_lpm("valid_msg", body_with_extra, false);
    body_with_extra.push(0xAA);
    var resp5 = grpc::Response { .. };
    assert(!grpc::parse_unary_response(native_hdrs, trls, body_with_extra[..], false, resp5));
    assert(resp5.payload.len == 0);

    // 1f. Bounded encode_grpc_lpm and encode_grpc_web_trailers must roll back 5-byte header if payload overflows cap
    var tiny_out: u8[..8] = [];
    grpc::encode_lpm("123456", tiny_out, false);
    assert(tiny_out.len == 0);
    grpc::encode_web_trailers(grpc::StatusCode.Ok, "ok", tiny_out);
    assert(tiny_out.len == 0);

    // 1g. Duplicate/conflicting grpc-status lines in gRPC-Web trailers must be rejected
    var st_dup = grpc::StatusCode.Unknown;
    var msg_dup: u8[..256] = [];
    assert(!grpc::parse_web_trailers("grpc-status: 7\r\ngrpc-status: 0\r\n", st_dup, msg_dup));
    assert(st_dup == grpc::StatusCode.Unknown);

    // 1h. 64-bit varint code (0x100000003) in google.rpc.Status must not truncate via `as u32` to 3
    // Field 1 (tag 0x08), varint 0x100000003 = [0x83, 0x80, 0x80, 0x80, 0x10]
    let spoofed_proto: u8[6] = [0x08, 0x83, 0x80, 0x80, 0x80, 0x10];
    var b64_buf: u8[..32] = [];
    core::base64_encode(spoofed_proto[..], b64_buf);
    var st_out = grpc::StatusCode.InvalidArgument;
    var msg_out:     u8[..256]              = [];
    var details_out: grpc::ErrorDetail[..4] = [];
    assert(!grpc::decode_status_details(
        b64_buf[..],
        grpc::StatusCode.InvalidArgument,
        st_out,
        msg_out,
        details_out,
    ));

    print("PS-C2-01: PASS");
}

// ---------------------------------------------------------------------------
// PS-C2-02: QUIC Evicted Closed-Stream Reopen, 1-RTT ImmediateAck/AckFrequency
//           Frame Dispatch, & Bounded Loss Detection Compaction
// ---------------------------------------------------------------------------
fn test_ps_c2_02_quic_stream_and_loss_integrity() {
    // 2a. Evicted closed stream must not be reopened by quic_table_get_or_open_stream (RFC 9000 Section 3.2)
    var tbl = quic::new_stream_table(quic::QuicRole.Server);
    tbl.max_streams_bidi = 300;
    let idx0, ok0 = quic::get_or_open_stream(tbl, 0, 65536);
    assert(ok0 && idx0 == 0);
    // Drive stream 0 (ClientBidi) to terminal state in both directions
    let _, ok_rx = quic::on_recv_stream_frame(tbl.streams[idx0], 0, 0, true);
    assert(ok_rx);
    let _ = quic::on_app_read(tbl.streams[idx0], 0);
    let _, ok_tx = quic::on_send_data(tbl.streams[idx0], 0, 0, true);
    assert(ok_tx);
    assert(quic::on_send_ack(tbl.streams[idx0], true));
    assert(quic::is_terminal(tbl.streams[idx0], quic::QuicRole.Server));

    // Fill remaining 127 slots and trigger eviction of stream 0 on the 129th stream
    var s_idx: u64 = 1;
    while s_idx <= 128 {
        let _, ok_s = quic::get_or_open_stream(tbl, s_idx * 4, 65536);
        assert(ok_s);
        s_idx += 1;
    }
    assert(quic::is_evicted_closed_stream(tbl, 0));
    let _, ok_reopen = quic::get_or_open_stream(tbl, 0, 65536);
    assert(!ok_reopen);

    // 2b. ImmediateAck (0x1f) and AckFrequency (0xaf) must be accepted in 1-RTT and rejected in 0-RTT
    var conn = quic::new_server_connection("server_cid");
    conn.state = quic::QuicConnState.Established;
    let imm_buf: u8[1] = [rfc::QUIC_FRAME_IMMEDIATE_ACK as u8];
    let _pr_ok_1rtt = quic::process_payload(
        conn,
        imm_buf[..],
        quic::QuicHeaderType.OneRtt,
        100000,
    );
    let ok_1rtt = _pr_ok_1rtt.handled;
    let ack_el_1rtt = _pr_ok_1rtt.needs_ack;
    assert(ok_1rtt && ack_el_1rtt);

    var conn_0rtt = quic::new_server_connection("server_cid");
    let _pr_ok_0rtt = quic::process_payload(
        conn_0rtt,
        imm_buf[..],
        quic::QuicHeaderType.ZeroRtt,
        100000,
    );
    let ok_0rtt = _pr_ok_0rtt.handled;
    assert(!ok_0rtt && conn_0rtt.close_code == rfc::QUIC_ERR_PROTOCOL_VIOLATION);

    // 2c. detect_lost_packets must preserve uncollected packets without duplication when out_lost is full
    var space = quic::PnSpaceState {
        has_acked_packets: true,
        largest_acked_pn:  10,
        ..
    };
    // p0 (lost), p1 (not lost, pn=9), p2 (lost), p3 (lost, overflows out_lost[..2])
    space.sent_packets.push(quic::SentPacketMeta { pn: 1, time_sent_us: 1000, size_bytes: 100, .. });
    space.sent_packets.push(quic::SentPacketMeta { pn: 9, time_sent_us: 90000, size_bytes: 100, .. });
    space.sent_packets.push(quic::SentPacketMeta { pn: 2, time_sent_us: 1000, size_bytes: 100, .. });
    space.sent_packets.push(quic::SentPacketMeta { pn: 3, time_sent_us: 1000, size_bytes: 100, .. });

    let rtt = quic::RttState { smoothed_rtt_us: 10000, latest_rtt_us: 10000, .. };
    var out_lost: quic::SentPacketMeta[..2] = [];
    let ok_loss = quic::detect_lost_packets(space, rtt, 95000, out_lost);
    assert(!ok_loss);
    assert(out_lost.len == 2);
    // Remaining in sent_packets must be strictly [pn=9, pn=3] (2 packets, no duplicate pn=9 or already-removed pn=2)
    assert(space.sent_packets.len == 2);
    assert(space.sent_packets[0].pn == 9);
    assert(space.sent_packets[1].pn == 3);

    print("PS-C2-02: PASS");
}

// ---------------------------------------------------------------------------
// PS-C2-03: RFC 8941 SFV Inner-List Parameter Desync, RFC 9292 Binary HTTP
//           Control-Data Smuggling, & HeaderMap Keep-Alive / Obs-Fold Hygiene
// ---------------------------------------------------------------------------
fn test_ps_c2_03_http_sfv_bhttp_headers() {
    // 3a. RFC 8941 inner list with OWS after ';' or spaces/')' inside quoted-string parameter values
    var dict_entries: http::SfDictEntry[..16] = [];
    let ok_dict = http::parse_sf_dict("sig=(\"a\"; k=\"x ) y\" \"b\"; p=1);created=100", dict_entries);
    assert(ok_dict && dict_entries.len == 1);
    assert(dict_entries[0].is_inner_list && dict_entries[0].inner_items.len == 2);
    assert(dict_entries[0].inner_items[0].str_val == "a");
    assert(dict_entries[0].inner_items[1].str_val == "b");

    // 3b. RFC 9292 Binary HTTP request must reject CRLF / spaces in method or target path
    // Framing=0x00, method="GET\r\n" (len 5), scheme="https" (len 5), authority="" (0), path="/a" (2), tail=0,0,0
    let bad_bhttp_method: u8[18] = [
        0x00,
        0x05, 'G', 'E', 'T', '\r', '\n',
        0x05, 'h', 't', 't', 'p', 's',
        0x00,
        0x02, '/', 'a',
        0x00,
    ];
    var bhttp_req = http::BhttpRequest { .. };
    assert(!http::bhttp_decode_request(bad_bhttp_method[..], bhttp_req));
    assert(bhttp_req.method.len == 0);

    // Framing=0x00, method="GET" (3), scheme="https" (5), authority="" (0), path="/a b\r\n" (6)
    let bad_bhttp_path: u8[19] = [
        0x00,
        0x03, 'G', 'E', 'T',
        0x05, 'h', 't', 't', 'p', 's',
        0x00,
        0x06, '/', 'a', ' ', 'b', '\r', '\n',
    ];
    assert(!http::bhttp_decode_request(bad_bhttp_path[..], bhttp_req));
    assert(bhttp_req.target.len == 0);

    // 3c. HeaderMap: parse_headers("", map) on reused keep-alive map must clear old headers and set valid = false
    var hmap = http::HeaderMap { .. };
    let err_ok = http::parse_headers("Host: example.com\r\n\r\n", hmap);
    assert(err_ok == http::HeaderParseError.None && hmap.valid && hmap.entries.len == 1);

    let err_empty = http::parse_headers("", hmap);
    assert(err_empty == http::HeaderParseError.EmptyInput);
    assert(!hmap.valid && hmap.entries.len == 0);

    let err_trunc_resp = http::parse_response_headers("HTTP/1.1 200 OK\r\n", hmap);
    assert(err_trunc_resp == http::HeaderParseError.EmptyInput);
    assert(!hmap.valid);

    // 3d. HeaderMap obs-fold: comma in folded continuation line must set HEADER_FLAG_CONTAINS_COMMA
    var fold_map = http::HeaderMap { .. };
    let err_fold = http::parse_headers("X-List: first\r\n , second\r\n\r\n", fold_map, true);
    assert(err_fold == http::HeaderParseError.None && fold_map.valid);
    assert(fold_map.header_contains_comma[0]);
    assert((fold_map.entries[0].flags & http::HEADER_FLAG_CONTAINS_COMMA) != 0);

    print("PS-C2-03: PASS");
}

// ---------------------------------------------------------------------------
// PS-C2-04: core/url parse_endpoint Malformed Scheme Fallback & parse_url_view
//           Unencoded Control/Space & file: Port/Userinfo Enforcement
// ---------------------------------------------------------------------------
fn test_ps_c2_04_url_endpoint_and_view() {
    // 4a. parse_endpoint with malformed explicit-scheme URL must fail rather than joining as relative path
    let base, _ = url::parse("https://api.internal.corp/v1");
    assert(base.valid);

    let bad_ep1, err_ep1 = url::parse_endpoint(base, "https://evil.com:99999/steal");
    assert(!bad_ep1.valid && err_ep1 == url::ParseError.InvalidPort);

    let bad_ep2, err_ep2 = url::parse_endpoint(base, "http:///missing-host");
    assert(!bad_ep2.valid && err_ep2 == url::ParseError.MissingHost);

    // 4b. parse_url_view must reject unencoded spaces and C0/DEL control bytes in path/userinfo
    let v_space_path, _ = url::parse_view("http://example.com/path with space");
    assert(!v_space_path.valid);

    let v_ctl_path, _ = url::parse_view("http://example.com/path\x07bell");
    assert(!v_ctl_path.valid);

    let v_space_user, _ = url::parse_view("http://bad user@example.com/path");
    assert(!v_space_user.valid);

    // 4c. parse_url_view must reject explicit port and userinfo on file: scheme (matching parse_url / WHATWG)
    let v_file_port, err_fp = url::parse_view("file://localhost:8080/etc/passwd");
    assert(!v_file_port.valid && err_fp == url::ParseError.InvalidPort);

    let v_file_user, _ = url::parse_view("file://root:toor@localhost/etc/passwd");
    assert(!v_file_user.valid);

    print("PS-C2-04: PASS");
}

fn run_cycle2() -> i32 {
    test_ps_c2_01_grpc_smuggling_and_truncation();
    test_ps_c2_02_quic_stream_and_loss_integrity();
    test_ps_c2_03_http_sfv_bhttp_headers();
    test_ps_c2_04_url_endpoint_and_view();
    return 0;
}

fn run() -> i32 {
    let rc1 = run_cycle1();
    if rc1 != 0 {
        return rc1;
    }
    return run_cycle2();
}

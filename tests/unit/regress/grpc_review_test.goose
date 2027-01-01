// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression verification suite for CodeRabbit PR #36 findings in grpc/, tools/, and tests/.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace wire = wing_wire;

struct CrGrpcTestStage {
    bidi_msgs:      i64  = 0,
    bidi_ended:     bool = false,
    mutate_enc:     bool = false,
    last_unary_id:  u16  = 0,
    last_unary_len: i64  = 0,
}

fn wing_grpc::on_unary<B>(
    stage:      CrGrpcTestStage&,
    handler_id: u16,
    _ctx:       grpc::ServerContext&,
    req_bytes:  const u8[:],
    res_bytes:  B&,
) -> grpc::Status {
    stage.last_unary_id = handler_id;
    stage.last_unary_len = req_bytes.len;
    let _ = res_bytes.try_append("OK:");
    let _ = res_bytes.try_append(req_bytes);
    return grpc::ok();
}

fn wing_grpc::on_server_stream(
    _stage:      CrGrpcTestStage&,
    _handler_id: u16,
    _ctx:        grpc::ServerContext&,
    req_bytes:   const u8[:],
    writer:      grpc::ServerStreamWriter&,
) -> grpc::Status {
    grpc::write_stream_message(writer, req_bytes, false);
    grpc::write_stream_message(writer, "two", false);
    return grpc::ok();
}

fn wing_grpc::on_client_stream<B>(
    _stage:      CrGrpcTestStage&,
    _handler_id: u16,
    _ctx:        grpc::ServerContext&,
    reader:      const grpc::ClientStreamReader&,
    res_bytes:   B&,
) -> grpc::Status {
    let cnt = reader.spans.len;
    var total: i64 = 0;
    for i in cnt {
        total += grpc::get_client_stream_message(reader, i).len;
    }
    (cnt as i64).format_i64_dec(res_bytes);
    let _ = res_bytes.try_push(':');
    total.format_i64_dec(res_bytes);
    return grpc::ok();
}

fn wing_grpc::on_bidi_message(
    stage:      CrGrpcTestStage&,
    handler_id: u16,
    ctx:        grpc::ServerContext&,
    req_msg:    const u8[:],
    writer:     grpc::ServerStreamWriter&,
) -> grpc::Status {
    stage.bidi_msgs += 1;
    if stage.mutate_enc {
        let _ = ctx.response_encoding.try_set("gzip");
    }
    if handler_id == 10 {
        var big: u8[>..] = [];
        if stage.bidi_msgs == 1 {
            big.resize(34000, 'B');
            grpc::write_stream_message(writer, big[..], false);
        } else {
            grpc::write_stream_message(writer, req_msg, false);
        }
        return grpc::ok();
    }
    grpc::write_stream_message(writer, req_msg, false);
    return grpc::ok();
}

fn wing_grpc::on_bidi_end(
    stage:       CrGrpcTestStage&,
    _handler_id: u16,
    _ctx:        grpc::ServerContext&,
    writer:      grpc::ServerStreamWriter&,
) -> grpc::Status {
    stage.bidi_ended = true;
    grpc::write_stream_message(writer, "END", false);
    return grpc::ok();
}

fn test_handler_unary(
    _hid: u16,
    ctx:  grpc::ServerContext&,
    req:  const u8[:],
    res:  u8[>..]&,
) -> grpc::Status {
    if ctx.response_encoding.len == 0 && req == "force-zstd" {
        let _ = ctx.response_encoding.try_set("zstd");
    }
    res.append("ECHO:");
    res.append(req);
    return grpc::ok();
}

fn test_cr_framing_web_and_connect(t: lit::T&) {
    // CR-039: 5 valid ErrorDetails preserve InvalidArgument status and first 4 details.
    var st_five = grpc::error(grpc::StatusCode.InvalidArgument, "five details");
    var raw_pb: u8[..4096] = [];
    let _ = grpc_internal::write_pb_varint_field_buf(1, 3, raw_pb);
    let _ = grpc_internal::write_pb_bytes_field_buf(2, "five details", raw_pb);
    for i in 5 {
        var any_pb: u8[..64] = [];
        let _ = grpc_internal::write_pb_bytes_field_buf(1, "type.googleapis.com/google.rpc.DebugInfo", any_pb);
        let _ = grpc_internal::write_pb_bytes_field_buf(2, "detail-item", any_pb);
        let _ = grpc_internal::write_pb_bytes_field_buf(3, any_pb[..], raw_pb);
    }
    var b64_five: u8[..6000] = [];
    core::base64_encode(raw_pb[..], b64_five);
    var tr_five: u8[..6200] = [];
    let _ = tr_five.try_append("grpc-status: 3\r\ngrpc-status-details-bin: ");
    let _ = tr_five.try_append(b64_five[..]);
    let _ = tr_five.try_append("\r\n");
    var out_st = grpc::StatusCode.Ok;
    var out_msg: u8[..256] = [];
    var out_tr = http::HeaderMap { .. };
    var out_det: grpc::ErrorDetail[..4] = [];
    t.assert_true(
        grpc::parse_web_trailers_full(tr_five[..], out_st, out_msg, out_tr, out_det),
        "CR-039: 5 valid details succeed without failing trailer parse",
    );
    t.assert_eq(out_st, grpc::StatusCode.InvalidArgument, "CR-039: preserves InvalidArgument status");
    t.assert_eq(out_det.len, 4, "CR-039: retains first 4 details within capacity");

    // CR-051: 129+ custom trailers preserve valid grpc-status rather than clobbering to Unknown.
    var tr_many: u8[..8192] = [];
    let _ = tr_many.try_append("grpc-status: 7\r\n");
    for idx in 130 {
        var line: u8[..48] = [];
        let _ = line.try_append("x-custom-");
        idx.format_i64_dec(line);
        let _ = line.try_append(": ok\r\n");
        let _ = tr_many.try_append(line[..]);
    }
    var st_many = grpc::StatusCode.Ok;
    var msg_many: u8[..256] = [];
    var hm_many = http::HeaderMap { .. };
    var det_many: grpc::ErrorDetail[..4] = [];
    t.assert_true(
        grpc::parse_web_trailers_full(tr_many[..], st_many, msg_many, hm_many, det_many),
        "CR-051: 130 optional trailers preserve valid trailer parse",
    );
    t.assert_eq(st_many, grpc::StatusCode.PermissionDenied, "CR-051: preserves PermissionDenied status");
    t.assert_false(
        grpc::parse_web_trailers_full("grpc-status: 0\r\nbad\x01name: v\r\n", st_many, msg_many, hm_many, det_many),
        "CR-051: malformed trailer line still rejected",
    );

    // CR-050: Connect error details emit short protobuf message name (not full type URL).
    var st_c = grpc::error(grpc::StatusCode.InvalidArgument, "bad req");
    var d1 = grpc::ErrorDetail { .. };
    let _ = d1.type_url.try_set("type.googleapis.com/google.rpc.BadRequest");
    let _ = d1.value.try_set("abc");
    let _ = st_c.details.try_push(d1);
    var d2 = grpc::ErrorDetail { .. };
    let _ = d2.type_url.try_set("google.rpc.DebugInfo");
    let _ = d2.value.try_set("def");
    let _ = st_c.details.try_push(d2);
    var unary_json: u8[..1024] = [];
    grpc_internal::encode_connect_unary_error_json(st_c, unary_json);
    t.assert_true(
        goose_core::contains(unary_json[..], "\"type\":\"google.rpc.BadRequest\""),
        "CR-050: unary Connect error emits message name after slash",
    );
    t.assert_true(
        goose_core::contains(unary_json[..], "\"type\":\"google.rpc.DebugInfo\""),
        "CR-050: preserves name without slash",
    );
    t.assert_false(
        goose_core::contains(unary_json[..], "type.googleapis.com/"),
        "CR-050: strips type.googleapis.com prefix",
    );
    var es_json: u8[..1024] = [];
    let empty_tr = http::HeaderMap { .. };
    t.assert_true(grpc::encode_connect_end_stream_with_status(st_c, empty_tr, es_json), "CR-050: end-stream encodes");
    t.assert_true(
        goose_core::contains(es_json[..], "\"type\":\"google.rpc.BadRequest\""),
        "CR-050: EndStream Connect error emits message name",
    );
    let _ = st_five;
}

fn test_cr_client_validation_and_headers(t: lit::T&) {
    // CR-043 & CR-045: unsupported encoding & gRPC-Web live stream rejection.
    var cfg_snappy = grpc::new_call_config("pkg.Echo", "Speak");
    cfg_snappy.use_compression = true;
    let _ = cfg_snappy.compression_encoding.try_set("snappy");

    var req = http::new_request("POST", "");
    t.assert_false(
        cfg_snappy.try_build_http_request("https://example.com/gateway", "hello", req),
        "CR-043: try_build_http_request fails on unsupported snappy encoding",
    );
    t.assert_eq(req.body.len, 0, "CR-043: failed request builder leaves body empty");

    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();
    var resp = grpc::Response { .. };
    t.assert_false(
        grpc::unary_call(sess, "https://example.com/gateway", cfg_snappy, "hello", resp),
        "CR-043: unary_call rejects unsupported snappy encoding before dispatch",
    );
    t.assert_eq(resp.status, grpc::StatusCode.Unimplemented, "CR-043: reports Unimplemented on encode error");

    var stream_dummy = grpc::new_client_stream(1, grpc::ClientStreamOptions {
        use_compression:      true,
        compression_encoding: "snappy",
        ..
    });
    var lpm_out: u8[..64] = [];
    t.assert_false(
        grpc::try_write_stream_message(stream_dummy, "hello", lpm_out),
        "CR-043: try_write_stream_message returns false for snappy",
    );
    t.assert_eq(lpm_out.len, 0, "CR-043: failed stream writer produces no frame");

    var out_stream = grpc::ClientStream { .. };
    t.assert_false(
        grpc::open_client_stream(sess, "http://127.0.0.1:1", cfg_snappy, out_stream),
        "CR-043: open_client_stream rejects snappy upfront",
    );

    var cfg_web = grpc::new_call_config("pkg.Echo", "Speak");
    cfg_web.is_web = true;
    t.assert_false(
        grpc::open_client_stream(sess, "http://127.0.0.1:1", cfg_web, out_stream),
        "CR-045: open_client_stream rejects gRPC-Web",
    );
    cfg_web.is_web = false;
    cfg_web.is_web_text = true;
    t.assert_false(
        grpc::open_client_stream(sess, "http://127.0.0.1:1", cfg_web, out_stream),
        "CR-045: open_client_stream rejects gRPC-Web-Text",
    );

    // CR-040: base URL path preservation in encode_client_stream_headers.
    var cfg_ok = grpc::new_call_config("pkg.Echo", "Speak");
    var probe_req = http::new_request("POST", "");
    t.assert_true(
        cfg_ok.try_build_http_request("https://example.com/gateway", "", probe_req),
        "CR-040: probe request built with gateway path",
    );
    let parsed_u, u_err = url::parse(probe_req.url[..]);
    t.assert_true(u_err == url::ParseError.None, "CR-040: URL parsed");
    var enc_dt = http2::new_dynamic_table(4096);
    var h2_hdr_wire: u8[..2048] = [];
    t.assert_true(
        grpc::encode_client_stream_headers(cfg_ok, parsed_u, true, enc_dt, 1, false, h2_hdr_wire),
        "CR-040: encode_client_stream_headers succeeds",
    );
    let wf, wf_err, ok_wf = wire::parse_frame_header(h2_hdr_wire[..]);
    t.assert_true(ok_wf && wf_err == 0 && wf.frame_type == rfc::H2_FRAME_HEADERS, "CR-040: encoded HEADERS frame");
    var dec_dt = http2::new_dynamic_table(4096);
    var dec_pseudo = http2::PseudoHeaders { .. };
    var dec_hdrs = http::HeaderMap { .. };
    let d_err = wire::decode_hpack_to_map(dec_dt, h2_hdr_wire[9..], dec_pseudo, dec_hdrs, 65535, true);
    t.assert_eq(d_err, rfc::H2_ERR_NO_ERROR, "CR-040: HPACK decode succeeds");
    t.assert_bytes_eq(dec_pseudo.path[..], "/gateway/pkg.Echo/Speak", "CR-040: preserves /gateway base path");
}

fn test_cr_client_stream_error_paths(t: lit::T&) {
    // CR-041: failed RST_STREAM write in cancel_stream retires pooled connection on close.
    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();
    var tr_t = net::Transport.Disconnected;
    let pk1 = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9001), .. };
    let cid = sess.pool.register_transport(
        pk1,
        net::NegotiatedProtocol.Http2,
        tr_t,
        "127.0.0.1",
        100,
        100,
    );
    t.assert_ge(cid, 0, "CR-041: pooled connection registered");
    let cidx1 = sess.pool.find_connection_index(cid);
    t.assert_ge(cidx1, 0, "CR-041: conn index valid");
    sess.pool.conns[cidx1].h2_preface_sent = true;
    var st = grpc::new_client_stream(1);
    st.conn_id = cid;
    st.hpack_idx = 0;
    t.assert_false(grpc::cancel_stream(sess, st, rfc::H2_ERR_CANCEL), "CR-041: cancel fails on Disconnected");
    t.assert_true(st.retire_conn, "CR-041: failed RST_STREAM marks retire_conn");
    t.assert_false(st.rst_sent, "CR-041: rst_sent remains false");
    grpc::close_client_stream(sess, st);
    t.assert_lt(sess.pool.find_connection_index(cid), 0, "CR-041: close_client_stream closes instead of releasing");

    // CR-046: close_send_stream failure retires connection.
    var tr_t2 = net::Transport.Disconnected;
    let pk2 = net::PoolKey { origin_endpoint: net::new_origin_endpoint("127.0.0.1", 9002), .. };
    let cid2 = sess.pool.register_transport(
        pk2,
        net::NegotiatedProtocol.Http2,
        tr_t2,
        "127.0.0.1",
        100,
        100,
    );
    t.assert_ge(cid2, 0, "CR-046: conn registered");
    let cidx2 = sess.pool.find_connection_index(cid2);
    t.assert_ge(cidx2, 0, "CR-046: conn index valid");
    sess.pool.conns[cidx2].h2_preface_sent = true;
    var st2 = grpc::new_client_stream(3);
    st2.conn_id = cid2;
    st2.hpack_idx = 0;
    t.assert_false(grpc::close_send_stream(sess, st2), "CR-046: close_send_stream fails on Disconnected");
    t.assert_true(st2.retire_conn, "CR-046: half-close write failure sets retire_conn");
    grpc::close_client_stream(sess, st2);
    t.assert_lt(sess.pool.find_connection_index(cid2), 0, "CR-046: failed half-close closes pooled conn");

    // CR-048: corrupt compressed LPM sets parser error and stops recv_stream_message.
    var st_bad = grpc::new_client_stream(5, grpc::ClientStreamOptions { recv_encoding: "gzip", .. });
    var lpm_bad: u8[..64] = [];
    lpm_bad.push(rfc::GRPC_FLAG_COMPRESSED);
    lpm_bad.append_u32_be(4);
    lpm_bad.append("BAD!");
    var lpm_good: u8[..64] = [];
    grpc::encode_lpm("after-bad", lpm_good, false);
    t.assert_true(grpc::feed_stream_chunk(st_bad, lpm_bad[..]), "CR-048: feed bad LPM");
    t.assert_true(grpc::feed_stream_chunk(st_bad, lpm_good[..]), "CR-048: feed second LPM");
    var msg_out: u8[>..] = [];
    var is_comp = false;
    t.assert_false(
        grpc::recv_stream_message(sess, st_bad, msg_out, is_comp),
        "CR-048: corrupt compressed message returns false",
    );
    t.assert_true(st_bad.parser.has_error, "CR-048: marks parser.has_error terminal");
    t.assert_ne(st_bad.status, grpc::StatusCode.Ok, "CR-048: preserves decoder error status");
    t.assert_false(
        grpc::recv_stream_message(sess, st_bad, msg_out, is_comp),
        "CR-048: refuses to return subsequent message after decode error",
    );

    // CR-049: DATA END_STREAM without trailers maps HTTP 200 to Unknown (not Ok).
    var st_eof = grpc::new_client_stream(7);
    var enc_dt = http2::new_dynamic_table(4096);
    var dec_dt = http2::new_dynamic_table(4096);
    var hdr_only: u8[..256] = [];
    let p200 = http2::PseudoHeaders { status: 200, has_status: true, .. };
    var r_hdrs = http::HeaderMap { .. };
    let _ = r_hdrs.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    t.assert_true(wire::encode_h2_headers_frame_from_map(enc_dt, 7, p200, r_hdrs, false, hdr_only, 16384), "CR-049: h200");
    var data_end: u8[..64] = [];
    var lpm_hi:   u8[..32] = [];
    grpc::encode_lpm("hi", lpm_hi, false);
    t.assert_true(wire::encode_data_frame(7, lpm_hi[..], true, data_end), "CR-049: DATA END_STREAM");
    t.assert_true(st_eof.rx_buf.try_append(hdr_only[..]) && st_eof.rx_buf.try_append(data_end[..]), "CR-049: rx");
    let lfd_eof = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd_eof, 0, "CR-049: listen");
    defer net::tcp_close(lfd_eof);
    let port_eof = net::tcp_getsockname_port(lfd_eof);
    let cfd_eof = net::tcp_connect("127.0.0.1", port_eof, 1000);
    let afd_eof = net::tcp_accept(lfd_eof, 1000);
    defer {
        net::tcp_close(cfd_eof);
        net::tcp_close(afd_eof);
    };
    var dummy_conn = net::PooledConnection { transport: net::Transport.Tcp { fd: cfd_eof }, .. };
    let ok_d, _ = grpc::drain_buffered_client_h2_frames(dummy_conn, enc_dt, dec_dt, st_eof);
    t.assert_true(ok_d, "CR-049: drained headers and DATA END_STREAM");
    t.assert_true(st_eof.recv_closed, "CR-049: stream closed");
    t.assert_eq(st_eof.status, grpc::StatusCode.Unknown, "CR-049: missing trailers on HTTP 200 maps to Unknown");
}

fn test_cr_client_multiplexed_continuation(t: lit::T&) {
    // CR-042: Stream 1 reads Stream 3's split HEADERS + CONTINUATION (updating HPACK dynamic table)
    // before Stream 1's own HEADERS referencing that dynamic table entry.
    var enc_dt = http2::new_dynamic_table(4096);
    var dec_dt = http2::new_dynamic_table(4096);
    http2::reset_hpack_slot(1);
    grpc::reset_cli_mux_hpack_headers(1);

    var hmap3 = http::HeaderMap { .. };
    let _ = hmap3.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    let _ = hmap3.append_header("x-shared-dyn", "dyn-value-12345");
    var blk3_frame: u8[..1024] = [];
    let p200 = http2::PseudoHeaders { status: 200, has_status: true, .. };
    t.assert_true(
        wire::encode_h2_headers_frame_from_map(enc_dt, 3, p200, hmap3, false, blk3_frame, 16384),
        "CR-042: encode stream 3 header block",
    );
    t.assert_gt(blk3_frame.len, 17, "CR-042: block split possible");
    let blk3 = blk3_frame[9..];
    let split_at = blk3.len / 2;

    var f_hdr3: u8[..512] = [];
    let wh3 = wire::WireFrameHeader {
        length:     split_at as u32,
        frame_type: rfc::H2_FRAME_HEADERS,
        flags:      0,
        stream_id:  3,
    };
    t.assert_true(wire::encode_frame_header(wh3, f_hdr3) && f_hdr3.try_append(blk3[..split_at]), "CR-042: HEADERS 3");

    var f_cont3: u8[..512] = [];
    let wc3 = wire::WireFrameHeader {
        length:     (blk3.len - split_at) as u32,
        frame_type: rfc::H2_FRAME_CONTINUATION,
        flags:      rfc::H2_FLAG_END_HEADERS,
        stream_id:  3,
    };
    t.assert_true(wire::encode_frame_header(wc3, f_cont3) && f_cont3.try_append(blk3[split_at..]), "CR-042: CONT 3");

    var f_data3: u8[..64] = [];
    var lpm3:    u8[..32] = [];
    grpc::encode_lpm("msg3", lpm3, false);
    t.assert_true(wire::encode_data_frame(3, lpm3[..], false, f_data3), "CR-042: DATA 3");

    var f_hdr1: u8[..512] = [];
    t.assert_true(
        wire::encode_h2_headers_frame_from_map(enc_dt, 1, p200, hmap3, false, f_hdr1, 16384),
        "CR-042: HEADERS 1 reusing dynamic table entry from stream 3",
    );

    var st1 = grpc::new_client_stream(1);
    st1.hpack_idx = 1;
    t.assert_true(
        st1.rx_buf.try_append(f_hdr3[..]) &&
        st1.rx_buf.try_append(f_cont3[..]) &&
        st1.rx_buf.try_append(f_data3[..]) &&
        st1.rx_buf.try_append(f_hdr1[..]),
        "CR-042: buffer interleaved frames into stream 1",
    );
    let lfd_c42 = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd_c42, 0, "CR-042: listen");
    defer net::tcp_close(lfd_c42);
    let port_c42 = net::tcp_getsockname_port(lfd_c42);
    let cfd_c42 = net::tcp_connect("127.0.0.1", port_c42, 1000);
    let afd_c42 = net::tcp_accept(lfd_c42, 1000);
    defer {
        net::tcp_close(cfd_c42);
        net::tcp_close(afd_c42);
    };
    var dummy_conn = net::PooledConnection { transport: net::Transport.Tcp { fd: cfd_c42 }, .. };
    let ok1, _ = grpc::drain_buffered_client_h2_frames(dummy_conn, enc_dt, dec_dt, st1);
    t.assert_true(ok1 && st1.got_headers, "CR-042: stream 1 decoded its headers after stream 3 continuation");
    t.assert_bytes_eq(
        st1.response_headers.get_header("x-shared-dyn"),
        "dyn-value-12345",
        "CR-042: stream 1 decoded dynamic-table header from stream 3",
    );

    var st3 = grpc::new_client_stream(3);
    st3.hpack_idx = 1;
    let ok3, _ = grpc::drain_buffered_client_h2_frames(dummy_conn, enc_dt, dec_dt, st3);
    t.assert_true(ok3 && st3.got_headers, "CR-042: stream 3 popped pre-decoded split headers");
    t.assert_bytes_eq(
        st3.response_headers.get_header("x-shared-dyn"),
        "dyn-value-12345",
        "CR-042: stream 3 retained dynamic-table header",
    );
    var out3: u8[>..] = [];
    var c3 = false;
    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();
    t.assert_true(grpc::recv_stream_message(sess, st3, out3, c3), "CR-042: stream 3 received queued DATA after headers");
    t.assert_bytes_eq(out3[..], "msg3", "CR-042: stream 3 payload intact");
    grpc::reset_cli_mux_hpack_headers(1);
}

struct CrSlowH2Cfg {
    lfd:       i64  = -1,
    delay_ms:  u32  = 0,
    send_pong: bool = false,
}

thread_fn cr_slow_h2_worker(cfg: CrSlowH2Cfg) {
    let cfd = net::tcp_accept(cfg.lfd, 2000);
    guard cfd > 0 else { return; }
    defer net::tcp_close(cfd);
    if cfg.delay_ms > 0 {
        sleep_ms(cfg.delay_ms);
    }
    var rx: u8[2048] = [0; 2048];
    let _ = net::tcp_recv_slice(cfd, rx[..], 500);
    if cfg.send_pong {
        var enc_dt = http2::new_dynamic_table(4096);
        var out: u8[..512] = [];
        let p200 = http2::PseudoHeaders { status: 200, has_status: true, .. };
        var hdrs = http::HeaderMap { .. };
        let _ = hdrs.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
        let _ = wire::encode_h2_headers_frame_from_map(enc_dt, 1, p200, hdrs, false, out, 16384);
        var lpm: u8[..32] = [];
        grpc::encode_lpm("delayed-ok", lpm, false);
        let _ = wire::encode_data_frame(1, lpm[..], false, out);
        var tr = http::HeaderMap { .. };
        let _ = tr.append_header("grpc-status", "0");
        let ptrail = http2::PseudoHeaders { is_trailer: true, .. };
        let _ = wire::encode_h2_headers_frame_from_map(enc_dt, 1, ptrail, tr, true, out, 16384);
        let _ = net::tcp_send(cfd, out[..]);
        sleep_ms(100);
    }
}

fn test_cr_client_deadlines_and_idle_read(t: lit::T&) {
    // CR-044: setup time consumes from the single RPC deadline.
    let lfd1 = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd1, 0, "CR-044: listen");
    defer net::tcp_close(lfd1);
    let port1 = net::tcp_getsockname_port(lfd1);
    let th1 = thread_spawn(cr_slow_h2_worker, CrSlowH2Cfg { lfd: lfd1, delay_ms: 140, send_pong: true });

    var sess = client::new_session(client::SessionConfig {
        allow_loopback_ssrf:   true,
        http2_prior_knowledge: true,
        ..
    });
    defer sess.close();
    var url1: u8[..64] = [];
    let _ = url1.try_append("http://127.0.0.1:");
    port1.format_i64_dec(url1);

    var cfg1 = grpc::new_call_config("pkg.Echo", "Speak");
    cfg1.timeout_ms = 60;
    var st1 = grpc::ClientStream { .. };
    if grpc::open_client_stream(sess, url1[..], cfg1, st1) {
        // Even if TCP connect beat the server delay, deadline_mono_ns was started before dial.
        var dummy_out: u8[>..] = [];
        var dc = false;
        t.assert_false(
            grpc::recv_stream_message(sess, st1, dummy_out, dc),
            "CR-044: slow response beyond 60ms setup+read budget times out",
        );
        t.assert_eq(st1.status, grpc::StatusCode.DeadlineExceeded, "CR-044: reports DeadlineExceeded");
        grpc::close_client_stream(sess, st1);
    }
    thread_wait(th1);

    // CR-047: idle read step timeout retries within remaining RPC deadline.
    let lfd2 = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd2, 0, "CR-047: listen");
    defer net::tcp_close(lfd2);
    let port2 = net::tcp_getsockname_port(lfd2);
    let th2 = thread_spawn(cr_slow_h2_worker, CrSlowH2Cfg { lfd: lfd2, delay_ms: 0, send_pong: false });

    let cfd = net::tcp_connect("127.0.0.1", port2, 1000);
    t.assert_gt(cfd, 0, "CR-047: connected");
    var st2 = grpc::new_client_stream(1);
    st2.deadline_mono_ns = goose_core::add_sat_u64(core::as_nanos(core::monotonic_now()), 400000000);
    var pconn = net::PooledConnection {
        transport: net::Transport.Tcp { fd: cfd },
        protocol:  net::NegotiatedProtocol.Http2,
        ..
    };
    var enc_dt = http2::new_dynamic_table(4096);
    var dec_dt = http2::new_dynamic_table(4096);
    let step = grpc::read_client_h2_step(pconn, enc_dt, dec_dt, st2, 30);
    t.assert_true(
        step == grpc::ClientReadStepStatus.IdleTimeout,
        "CR-047: short read-step timeout returns IdleTimeout without setting Unavailable",
    );
    t.assert_eq(st2.status, grpc::StatusCode.Ok, "CR-047: status remains Ok while deadline has budget");
    net::tcp_close(cfd);
    thread_wait(th2);
}

fn test_cr_health_reflection_and_compression(t: lit::T&) {
    // CR-052: ListServices > 4096 bytes.
    var svc_bufs:   u8[..80][..60]    = [];
    var svc_slices: const u8[:][..60] = [];
    for idx in 60 {
        var name: u8[..80] = [];
        let _ = name.try_append("pkg.longservice.");
        idx.format_i64_dec(name);
        let _ = name.try_push('.');
        for _ in 50 { let _ = name.try_push('s'); }
        if svc_bufs.try_push(name) {
            let i = svc_bufs.len - 1;
            let _ = svc_slices.try_push(svc_bufs[i][..]);
        }
    }
    var list_pb: u8[>..] = [];
    t.assert_true(
        grpc::encode_reflection_list_services("localhost", "", svc_slices[..], list_pb),
        "CR-052: encode_reflection_list_services serializes 60 x ~70B names (>4096B)",
    );
    t.assert_gt(list_pb.len, 4096, "CR-052: response exceeds legacy 4096B cap");

    // CR-053, CR-054, CR-070: Descriptor symbol resolution, transitive dependencies, no Empty lie.
    var d = grpc::new_server_dispatcher();
    t.assert_true(grpc::register_unary(d, "demo.Echo", "Speak", 1), "CR-053: register demo.Echo/Speak");

    // Unregistered descriptor -> NotFound (error_code = 5), NOT synthetic .google.protobuf.Empty.
    var ref_req_unreg: u8[..128] = [];
    let _ = grpc::pb_write_bytes_field(4, "demo.Echo", ref_req_unreg);
    var w_unreg = grpc::ServerStreamWriter { .. };
    let st_unreg = grpc::handle_builtin_reflection_message(d, ref_req_unreg[..], w_unreg);
    t.assert_eq(st_unreg.code, grpc::StatusCode.Ok, "CR-053: reflection message handled");
    t.assert_false(
        goose_core::contains(w_unreg.body[..], "google.protobuf.Empty"),
        "CR-053: never fabricates google.protobuf.Empty for unregistered schema",
    );
    let err_pay, is_err_comp, _, ok_unreg = grpc::decode_lpm_slice(w_unreg.body[..], 0);
    t.assert_true(ok_unreg && !is_err_comp, "CR-053: decoded reflection response frame");
    let err_blk, has_err_blk = grpc::pb_read_bytes_field(err_pay, 7);
    t.assert_true(has_err_blk, "CR-053: returns ErrorResponse (field 7)");
    let err_code, ok_ec = grpc::pb_read_varint_field(err_blk, 1);
    t.assert_true(ok_ec && err_code == 5, "CR-053: ErrorResponse code is NotFound (5)");

    // Register common.proto and service.proto (which imports common.proto and defines demo.Echo/Speak).
    var common_fd: u8[..256] = [];
    let _ = grpc::pb_write_bytes_field(1, "common.proto", common_fd);
    let _ = grpc::pb_write_bytes_field(2, "demo", common_fd);
    var msg_pb: u8[..64] = [];
    let _ = grpc::pb_write_bytes_field(1, "EchoReq", msg_pb);
    let _ = grpc::pb_write_bytes_field(4, msg_pb[..], common_fd);

    var service_fd: u8[..512] = [];
    let _ = grpc::pb_write_bytes_field(1, "service.proto", service_fd);
    let _ = grpc::pb_write_bytes_field(2, "demo", service_fd);
    let _ = grpc::pb_write_bytes_field(3, "common.proto", service_fd);
    var m_pb: u8[..128] = [];
    let _ = grpc::pb_write_bytes_field(1, "Speak", m_pb);
    let _ = grpc::pb_write_bytes_field(2, ".demo.EchoReq", m_pb);
    let _ = grpc::pb_write_bytes_field(3, ".demo.EchoReply", m_pb);
    var s_pb: u8[..256] = [];
    let _ = grpc::pb_write_bytes_field(1, "Echo", s_pb);
    let _ = grpc::pb_write_bytes_field(2, m_pb[..], s_pb);
    let _ = grpc::pb_write_bytes_field(6, s_pb[..], service_fd);

    t.assert_true(grpc::register_reflection_descriptor(d, "common.proto", common_fd[..]), "CR-054: reg common");
    t.assert_true(grpc::register_reflection_descriptor(d, "service.proto", service_fd[..]), "CR-054: reg service");

    var sym_req: u8[..128] = [];
    let _ = grpc::pb_write_bytes_field(4, "demo.Echo.Speak", sym_req);
    var w_sym = grpc::ServerStreamWriter { .. };
    let st_sym = grpc::handle_builtin_reflection_message(d, sym_req[..], w_sym);
    t.assert_eq(st_sym.code, grpc::StatusCode.Ok, "CR-070: FileContainingSymbol succeeds");
    let sym_pay, _, _, ok_sp = grpc::decode_lpm_slice(w_sym.body[..], 0);
    t.assert_true(ok_sp, "CR-070: decoded FileContainingSymbol LPM");
    let fd_resp, has_fd_resp = grpc::pb_read_bytes_field(sym_pay, 4);
    t.assert_true(has_fd_resp, "CR-070: returned FileDescriptorResponse (field 4)");
    t.assert_true(goose_core::contains(fd_resp, "service.proto"), "CR-070: resolved service.proto by symbol");
    t.assert_true(goose_core::contains(fd_resp, "common.proto"), "CR-054: included transitive dependency common.proto");

    // CR-071: Health/Watch returns Unimplemented cleanly.
    var hw_req = http::new_request("POST", "/grpc.health.v1.Health/Watch");
    http::set_header(hw_req, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    var hw_pb: u8[..32] = [];
    let _ = grpc::pb_write_bytes_field(1, "", hw_pb);
    grpc::encode_lpm(hw_pb[..], hw_req.body, false);
    var hw_res = http::Response { .. };
    var stg_hw = CrGrpcTestStage { .. };
    t.assert_true(
        grpc::dispatch_server_streaming_stage(d, stg_hw, hw_req, 1000, hw_res),
        "CR-071: Health/Watch dispatched",
    );
    t.assert_bytes_eq(hw_res.header("grpc-status"), "12", "CR-071: Health/Watch returns Unimplemented (12)");
    t.assert_eq(hw_res.body.len, 0, "CR-071: Health/Watch does not emit single Serving message and close Ok");

    // CR-068 & CR-069: exact compression token matching and Connect-Accept-Encoding.
    t.assert_true(grpc::set_response_compression(d, "gzip"), "CR-068: fixed gzip");
    var r_custom = http::new_request("POST", "/demo.Echo/Speak");
    http::set_header(r_custom, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    http::set_header(r_custom, "grpc-accept-encoding", "gzip-custom");
    grpc::encode_lpm("hello", r_custom.body, false);
    var res_custom = http::Response { .. };
    t.assert_true(grpc::dispatch_unary(d, r_custom, 1000, res_custom, test_handler_unary), "CR-068: custom");
    t.assert_bytes_eq(res_custom.header("grpc-encoding"), "", "CR-068: gzip-custom does not enable gzip");

    var r_absent = http::new_request("POST", "/demo.Echo/Speak");
    http::set_header(r_absent, "content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    grpc::encode_lpm("force-zstd", r_absent.body, false);
    var res_absent = http::Response { .. };
    t.assert_true(grpc::dispatch_unary(d, r_absent, 1000, res_absent, test_handler_unary), "CR-068: absent");
    t.assert_bytes_eq(
        res_absent.header("grpc-encoding"),
        "",
        "CR-068: absent accept-encoding blocks both server and handler compression",
    );

    t.assert_true(grpc::set_response_compression(d, "auto"), "CR-068: auto");
    t.assert_true(grpc::register_server_streaming(d, "demo.Echo", "Stream", 2), "CR-069: reg ss");
    var r_conn_ss = http::new_request("POST", "/demo.Echo/Stream");
    http::set_header(r_conn_ss, "content-type", "application/connect+proto");
    http::set_header(r_conn_ss, "accept-encoding", "zstd");
    http::set_header(r_conn_ss, "connect-accept-encoding", "gzip");
    grpc::encode_lpm("ping", r_conn_ss.body, false);
    var res_conn_ss = http::Response { .. };
    t.assert_true(
        grpc::dispatch_server_streaming_stage(d, stg_hw, r_conn_ss, 1000, res_conn_ss),
        "CR-069: Connect streaming dispatched",
    );
    t.assert_bytes_eq(
        res_conn_ss.header("connect-content-encoding"),
        "gzip",
        "CR-069: Connect streaming uses Connect-Accept-Encoding instead of Accept-Encoding",
    );
}

fn test_cr_mux_and_stage_regressions(t: lit::T&) {
    var d = grpc::new_server_dispatcher(1024);
    t.assert_true(grpc::register_unary(d, "demo.Echo", "Speak", 1, grpc::Idempotency.NoSideEffects), "reg unary");
    t.assert_true(grpc::register_unary(d, "demo.Echo", "Mutate", 2, grpc::Idempotency.Default), "reg mutate");
    t.assert_true(grpc::register_client_streaming(d, "demo.Echo", "Collect", 3), "reg cs");
    t.assert_true(grpc::register_server_streaming(d, "demo.Echo", "Stream", 4), "reg ss");
    t.assert_true(grpc::register_bidi_streaming(d, "demo.Echo", "Bidi", 5), "reg bidi");
    t.assert_true(grpc::register_bidi_streaming(d, "demo.Echo", "BigBidi", 10), "reg big bidi");
    var stg = CrGrpcTestStage { .. };

    // CR-066: Connect GET through dispatch_unary_stage.
    var get_req = http::new_request("GET", "/demo.Echo/Speak?connect=v1&encoding=json&message=abc");
    var get_res = http::Response { .. };
    t.assert_true(grpc::dispatch_unary_stage(d, stg, get_req, 1000, get_res), "CR-066: stage Connect GET");
    t.assert_eq(get_res.status_code, 200, "CR-066: Connect GET returns 200");
    t.assert_bytes_eq(get_res.body[..], "OK:abc", "CR-066: stage handler invoked for Connect GET");

    var mut_req = http::new_request("GET", "/demo.Echo/Mutate?connect=v1&encoding=json&message=abc");
    var mut_res = http::Response { .. };
    t.assert_true(grpc::dispatch_unary_stage(d, stg, mut_req, 1000, mut_res), "CR-066: stage mut GET");
    t.assert_eq(mut_res.status_code, 405, "CR-066: non-NoSideEffects Connect GET returns 405");

    // CR-057: Connect client-streaming with connect-content-encoding: gzip.
    var cs_req = http::new_request("POST", "/demo.Echo/Collect");
    http::set_header(cs_req, "content-type", "application/connect+proto");
    http::set_header(cs_req, "connect-content-encoding", "gzip");
    t.assert_true(grpc::try_encode_lpm("hello-connect-cs", cs_req.body, true, "gzip"), "CR-057: encode gzip");
    var cs_res = http::Response { .. };
    t.assert_true(grpc::dispatch_client_streaming_stage(d, stg, cs_req, 1000, cs_res), "CR-057: dispatch cs");
    t.assert_true(goose_core::contains(cs_res.body[..], "1:16"), "CR-057: decoded connect-content-encoding gzip");

    // CR-056 & CR-061: Two concurrent mux streams >32 KiB + multi-message > max_message_size cumulative.
    var mux = grpc_internal::GrpcH2MuxState { .. };
    grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 1000);
    var d_big = grpc::new_server_dispatcher(65536);
    let _ = grpc::register_bidi_streaming(d_big, "demo.Echo", "Bidi", 5);
    var tr_dis = net::Transport.Disconnected;

    let s1 = grpc_internal::alloc_mux_slot(mux, 1);
    let s3 = grpc_internal::alloc_mux_slot(mux, 3);
    t.assert_true(s1 >= 0 && s3 >= 0, "CR-056: allocated two slots");
    let _ = http2::try_open_stream(mux.conn, 1, false);
    let _ = http2::try_open_stream(mux.conn, 3, false);
    var pay40k: u8[>..] = [];
    pay40k.resize(40000, 'Z');
    t.assert_true(grpc_internal::append_mux_stream_rx(mux, s1, pay40k[..]), "CR-056: slot 1 buffers 40KB");
    t.assert_true(grpc_internal::append_mux_stream_rx(mux, s3, pay40k[..]), "CR-056: slot 3 buffers 40KB concurrently");
    t.assert_eq(grpc_internal::mux_slot_rx_len(mux, s1), 40000, "CR-056: slot 1 retained 40KB");
    t.assert_eq(grpc_internal::mux_slot_rx_len(mux, s3), 40000, "CR-056: slot 3 retained 40KB");

    // CR-061: two 600B messages under max_message_size = 1024 in handle_mux_data_frame.
    let s5 = grpc_internal::alloc_mux_slot(mux, 5);
    let _ = http2::try_open_stream(mux.conn, 5, false);
    var msg600: u8[>..] = [];
    msg600.resize(600, 'M');
    var lpm600: u8[>..] = [];
    grpc::encode_lpm(msg600[..], lpm600, false);
    let dh5 = http2::FrameHeader { length: lpm600.len as u32, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 5 };
    let _ = grpc_internal::handle_mux_data_frame(mux, d, tr_dis, dh5, lpm600[..]);
    let _ = grpc_internal::handle_mux_data_frame(mux, d, tr_dis, dh5, lpm600[..]);
    t.assert_eq(
        grpc_internal::mux_slot_rx_len(mux, s5),
        lpm600.len * 2,
        "CR-061: two 600B messages buffered under 1024B per-message limit",
    );

    // CR-059: drain_mux_outbound_data_chunks resets out_cursor when last TX slab drains.
    let lfd_tx = net::tcp_listen("127.0.0.1", 0, 4);
    t.assert_gt(lfd_tx, 0, "CR-059: listen");
    defer net::tcp_close(lfd_tx);
    let port_tx = net::tcp_getsockname_port(lfd_tx);
    let cfd_tx = net::tcp_connect("127.0.0.1", port_tx, 1000);
    let afd_tx = net::tcp_accept(lfd_tx, 1000);
    defer {
        net::tcp_close(cfd_tx);
        net::tcp_close(afd_tx);
    };
    var tr_tx: net::Transport = net::Transport.Tcp { fd: cfd_tx };
    let s7 = grpc_internal::alloc_mux_slot(mux, 7);
    let _ = http2::try_open_stream(mux.conn, 7, false);
    mux.slots[s7].headers_sent = true;
    var tx34k: u8[>..] = [];
    tx34k.resize(34000, 'T');
    t.assert_true(grpc_internal::append_mux_stream_tx(mux, s7, tx34k[..]), "CR-059: append 34KB slab TX");
    let ok_dr, _ = grpc_internal::drain_mux_outbound_data_chunks(mux, tr_tx, s7);
    t.assert_true(ok_dr, "CR-059: drained 34KB slabs");
    t.assert_eq(mux.slots[s7].tx_head_slab, -1, "CR-059: tx_head_slab returned to -1");
    t.assert_eq(mux.slots[s7].out_cursor, 0, "CR-059: out_cursor reset to 0 on last slab drain");
    t.assert_true(grpc_internal::append_mux_stream_tx(mux, s7, "small-followup"), "CR-059: small TX appended");
    var sink: u8[4096] = [0; 4096];
    for _ in 16 { let _ = net::tcp_recv_slice(afd_tx, sink[..], 10); }
    let ok_dr2, _ = grpc_internal::drain_mux_outbound_data_chunks(mux, tr_tx, s7);
    t.assert_true(ok_dr2 && mux.slots[s7].out_cursor == 14, "CR-059: small followup TX sent after slab drain");

    // CR-060 & CR-062 & CR-063: Truncated bidi LPM, >64 message budget, locked response encoding.
    let s9 = grpc_internal::alloc_mux_slot(mux, 9);
    let _ = http2::try_open_stream(mux.conn, 9, false);
    mux.slots[s9].method_type = grpc::MethodType.BidiStreaming;
    mux.slots[s9].handler_id = 5;
    mux.slots[s9].headers_sent = true;
    mux.slots[s9].end_stream_recv = true;
    var trunc_lpm: u8[3] = [0x00, 0x00, 0x00];
    t.assert_true(grpc_internal::append_mux_stream_rx(mux, s9, trunc_lpm[..]), "CR-060: append 3B truncated LPM");
    t.assert_true(grpc_internal::step_mux_stream_bidi_stage(mux, d_big, stg, tr_tx, s9), "CR-060: stepped trunc");
    t.assert_bytes_eq(
        mux.slots[s9].out_trailers.get_header("grpc-status"),
        "3",
        "CR-060: truncated bidi LPM at END_STREAM emits InvalidArgument (3)",
    );

    let s11 = grpc_internal::alloc_mux_slot(mux, 11);
    let _ = http2::try_open_stream(mux.conn, 11, false);
    mux.slots[s11].method_type = grpc::MethodType.BidiStreaming;
    mux.slots[s11].handler_id = 5;
    mux.slots[s11].headers_sent = true;
    mux.slots[s11].end_stream_recv = true;
    let _ = mux.slots[s11].ctx.accept_encoding.try_set("gzip");
    stg.bidi_msgs = 0;
    stg.bidi_ended = false;
    stg.mutate_enc = true;
    var lpm_one: u8[..16] = [];
    grpc::encode_lpm("x", lpm_one, false);
    for _ in 70 {
        let _ = grpc_internal::append_mux_stream_rx(mux, s11, lpm_one[..]);
    }
    t.assert_true(grpc_internal::step_mux_stream_bidi_stage(mux, d_big, stg, tr_tx, s11), "CR-062: turn 1 (64 msgs)");
    t.assert_eq(stg.bidi_msgs, 64, "CR-062: processed first 64 messages");
    t.assert_false(stg.bidi_ended, "CR-062: did not prematurely close stream after 64-message budget");
    t.assert_true(grpc_internal::step_mux_stream_bidi_stage(mux, d_big, stg, tr_tx, s11), "CR-062: turn 2 (remaining 6)");
    t.assert_eq(stg.bidi_msgs, 70, "CR-062: delivered all 70 messages");
    t.assert_true(stg.bidi_ended, "CR-062: finalized stream after all messages drained");
    let tx11 = mux.slots[s11].tx_body[..];
    t.assert_true(tx11.len > 0 && tx11[0] == 0x00, "CR-063: kept uncompressed framing matching initial headers");

    // CR-064: Handler-mode mux runs HttpServer EdgeFilter before Health/Check.
    var srv_ef = server::new_http_server("127.0.0.1", 0);
    srv_ef.pipeline.edge_filter.enabled = true;
    let _ = server::add_edge_filter_rule(
        srv_ef.pipeline.edge_filter,
        server::make_edge_filter_rule("deny-health", "/grpc.health.v1.Health/", server::EdgeFilterVerdict.BlockForbidden),
    );
    let s13 = grpc_internal::alloc_mux_slot(mux, 13);
    let _ = http2::try_open_stream(mux.conn, 13, true);
    mux.slots[s13].is_builtin_health_check = true;
    mux.slots[s13].end_stream_recv = true;
    let _ = mux.slots[s13].url.try_set("/grpc.health.v1.Health/Check");
    let _ = mux.slots[s13].headers.append_header("content-type", rfc::GRPC_CONTENT_TYPE_PROTO);
    let s13_req = http::new_request("POST", "");
    var s13_req_mut = s13_req;
    let allowed, ok_adm = grpc_internal::check_mux_builtin_pipeline_admission(mux, srv_ef, tr_tx, s13, s13_req_mut, 1000);
    t.assert_true(ok_adm && !allowed, "CR-064: EdgeFilter denied Health/Check in mux before dispatch");

    // CR-065: gRPC-Web-Text in mux encodes LPM + 0x80 body trailer as Base64.
    let s15 = grpc_internal::alloc_mux_slot(mux, 15);
    let _ = http2::try_open_stream(mux.conn, 15, true);
    mux.slots[s15].method_type = grpc::MethodType.ServerStreaming;
    mux.slots[s15].ctx.is_web = true;
    mux.slots[s15].ctx.is_web_text = true;
    mux.slots[s15].ctx.res_is_web_text = true;
    mux.slots[s15].headers_sent = true;
    var w15 = grpc_internal::make_mux_stream_writer(d_big, mux.slots[s15]);
    grpc::write_stream_message(w15, "web-msg", false);
    t.assert_true(grpc_internal::append_mux_writer_body(mux, s15, w15.body[..]), "CR-065: append web-text body");
    let ok_end_st = grpc::ok();
    t.assert_true(
        grpc_internal::queue_mux_stream_end(mux, d_big, tr_tx, s15, ok_end_st),
        "CR-065: queue web-text body trailer",
    );
    t.assert_false(mux.slots[s15].has_pending_trailers, "CR-065: gRPC-Web puts status in body trailer, not H2 trailers");
    var decoded_wt: u8[>..] = [];
    t.assert_true(grpc::decode_web_text(mux.slots[s15].tx_body[..], decoded_wt), "CR-065: valid Base64 gRPC-Web-Text");
    var resp_wt = grpc::Response { .. };
    t.assert_true(
        grpc::process_web_response(mux.slots[s15].tx_body[..], rfc::GRPC_WEB_TEXT_PROTO, resp_wt),
        "CR-065: client gRPC-Web-Text parser decodes mux output",
    );
    t.assert_bytes_eq(resp_wt.payload[..], "web-msg", "CR-065: decoded message payload matches");
    t.assert_eq(resp_wt.status, grpc::StatusCode.Ok, "CR-065: decoded status is Ok");

    // CR-058: Closed stream DATA restores connection window credit.
    t.assert_true(http2::try_open_stream(mux.conn, 17, true), "CR-058: open half-closed stream 17");
    let before_win = mux.conn.conn_recv_window;
    let dh_closed = http2::FrameHeader { length: 120, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 17 };
    var fake_pay: u8[120] = [0; 120];
    t.assert_true(
        grpc_internal::handle_mux_data_frame(mux, d, tr_tx, dh_closed, fake_pay[..]),
        "CR-058: closed stream DATA handled without dropping connection",
    );
    t.assert_eq(
        mux.conn.conn_recv_window,
        before_win,
        "CR-058: closed-stream DATA restores connection flow-control credit",
    );
    var wu_rx: u8[256] = [0; 256];
    let n_wu = net::tcp_recv_slice(afd_tx, wu_rx[..], 100);
    t.assert_ge(n_wu, 18, "CR-058: peer receives RST_STREAM + WINDOW_UPDATE");
}

fn main() {
    var runner = lit::new_runner("CodeRabbit PR #36 grpc/tools/tests Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. CR-039/050/051 gRPC-Web trailers, details & Connect error JSON", test_cr_framing_web_and_connect);
    lit::run_case(runner, "2. CR-040/043/045 Client validation, base path & gRPC-Web guard", test_cr_client_validation_and_headers);
    lit::run_case(runner, "3. CR-041/046/048/049 Client stream reset, partial-write, decode & EOF", test_cr_client_stream_error_paths);
    lit::run_case(runner, "4. CR-042 Client H2 multiplexed CONTINUATION & HPACK ordering", test_cr_client_multiplexed_continuation);
    lit::run_case(runner, "5. CR-044/047 Client setup+write deadline & idle step retry", test_cr_client_deadlines_and_idle_read);
    lit::run_case(runner, "6. CR-052/053/054/055/068/069/070/071 Health, Reflection & Compression", test_cr_health_reflection_and_compression);
    lit::run_case(runner, "7. CR-056..066 Server Mux Slabs, Flow Control, Stage, EdgeFilter & WebText", test_cr_mux_and_stage_regressions);
    let ok = lit::finish(runner);
    assert(ok);
}

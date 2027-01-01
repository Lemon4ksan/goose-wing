// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for verified CodeRabbit fixes across wire/, http/, and quic/.

// Folded Wave-1A flight module from tests/regress_cr_quic_http_test.goose.
namespace flight_quic_http_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace dns = wing_dns;
namespace grpc = wing_grpc;
namespace h2_internal = wing_h2_internal;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn test_wire_te_classification(t: lit::T&) {
    t.run("CR-235 wire classifies chunked and gzip, chunked codings accurately") { sub =>
        sub.assert_eq(wire::classify_stream_te_codings("chunked"), 1, "chunked alone -> mode 1");
        sub.assert_eq(wire::classify_stream_te_codings("gzip, chunked"), 1, "gzip, chunked -> mode 1");
        sub.assert_eq(wire::classify_stream_te_codings("gzip"), -1, "non-chunked gzip -> invalid (-1)");
    };
}

fn test_http_digest_and_negotiate_fixes(t: lit::T&) {
    t.run("CR-076 206 Partial Content guards Repr-Digest unless full representation provided") { sub =>
        var res206 = http::Response { status_code: 206, .. };
        let _ = res206.body.try_append("part");
        sub.assert_true(
            !http::set_response_repr_digest(res206, rfc::DIGEST_ALG_SHA256),
            "206 rejects auto Repr-Digest over partial slice",
        );
        sub.assert_true(
            http::set_response_repr_digest_for(res206, "full payload", rfc::DIGEST_ALG_SHA256),
            "206 allows explicit Repr-Digest over full representation",
        );
        sub.assert_true(res206.has_header(rfc::HEADER_REPR_DIGEST), "Repr-Digest header set");

        var res200 = http::Response { status_code: 200, .. };
        let _ = res200.body.try_append("full payload");
        sub.assert_true(
            http::set_response_repr_digest(res200, rfc::DIGEST_ALG_SHA256),
            "200 allows auto Repr-Digest",
        );
    };

    t.run("CR-083 score_accept_candidate specificity distinguishes >7 params") { sub =>
        let hdr = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9";
        let c8 = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8";
        let c9 = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9";
        let _, spec8 = http::score_accept_candidate(hdr, c8);
        let _, spec9 = http::score_accept_candidate(hdr, c9);
        sub.assert_true(spec9 > spec8, "9 matched parameters outscore 8 matched parameters");
    };

    t.run("RFC 8941 sfv_serialize_list and sfv_serialize_dict round-trip") { sub =>
        var sfv_l = http::SfvList { .. };
        sub.assert_true(http::parse_sfv_list("a, b;x=1", sfv_l), "parse_sfv_list succeeds");
        var out_l: u8[..256] = [];
        sub.assert_true(http::sfv_serialize_list(sfv_l, out_l), "sfv_serialize_list succeeds");
        sub.assert_eq(out_l[..], "a, b;x=1", "sfv_serialize_list round-trip");

        var sfv_d = http::SfvDict { .. };
        sub.assert_true(http::parse_sfv_dict("k1=1, k2=?0", sfv_d), "parse_sfv_dict succeeds");
        var out_d: u8[..256] = [];
        sub.assert_true(http::sfv_serialize_dict(sfv_d, out_d), "sfv_serialize_dict succeeds");
        sub.assert_eq(out_d[..], "k1=1, k2=?0", "sfv_serialize_dict round-trip");
    };
}

fn test_quic_cipher_and_endpoint_guards(t: lit::T&) {
    t.run("CR-127 QUIC 0-RTT cipher key length validation") { sub =>
        sub.assert_true(quic::is_valid_quic_cipher_key_lens(0x1301, 16, 16, 12), "AES-128-GCM valid");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1301, 16, 32, 12), "AES-128-GCM rejects 32B key");
        sub.assert_true(quic::is_valid_quic_cipher_key_lens(0x1302, 32, 32, 12), "AES-256-GCM valid");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1302, 16, 32, 12), "AES-256-GCM rejects 16B hp");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1301, 16, 16, 8), "rejects short 8B IV");
    };

    t.run("CR-125/CR-138/CR-142 QuicEndpoint key update and new_token guards") { sub =>
        let cfg = quic::QuicEndpointConfig { .. };
        var ep, ok_ep = quic::quic_endpoint_open(cfg);
        sub.assert_true(ok_ep, "endpoint opened");
        defer quic::quic_endpoint_close(ep);
        sub.assert_true(!quic::quic_endpoint_initiate_key_update(ep, 999), "missing conn key update rejected");
        sub.assert_true(!quic::quic_endpoint_issue_new_token(ep, 999, 1000), "missing conn issue_new_token rejected");
        var tok: u8[..128] = [];
        sub.assert_true(!quic::quic_endpoint_get_new_token(ep, 999, tok), "missing conn get_new_token rejected");
    };

    t.run("Batch 2-4 QUIC 0-RTT RetireConnectionId, Fixed-Bit=0 Stateless Reset guard, and probe deadline") { sub =>
        sub.assert_true(
            quic::is_frame_allowed_in_packet(quic::QuicFrameType.RetireConnectionId, quic::QuicHeaderType.ZeroRtt),
            "RFC 9000 Table 3 allows RetireConnectionId in 0-RTT",
        );

        var srv = quic::quic_server_open("\x02h3", 16, 30000, false);
        defer quic::quic_server_close(srv);
        var zero_pkt: u8[1200] = [0; 1200];
        var ntp_pkt:  u8[1200] = [0; 1200];
        ntp_pkt[0] = 0x1B;
        var valid_sr_pkt: u8[64] = [0; 64];
        valid_sr_pkt[0] = 0x40;

        var out_pkt: u8[..1500] = [];
        var out_ip:  u8[..64]   = [];
        var out_pt:  u16        = 0;
        sub.assert_false(
            quic::quic_server_feed_datagram(srv, zero_pkt[..], "127.0.0.1", 40001, 1000),
            "server drops unmatched Fixed-Bit=0 zeros packet",
        );
        sub.assert_false(
            quic::quic_server_feed_datagram(srv, ntp_pkt[..], "127.0.0.1", 40001, 2000),
            "server drops unmatched Fixed-Bit=0 NTP packet",
        );
        sub.assert_false(
            quic::quic_server_poll_transmit(srv, 2000, out_pkt, out_ip, out_pt),
            "server emits no Stateless Reset for Fixed-Bit=0 packets",
        );
        sub.assert_true(
            quic::quic_server_feed_datagram(srv, valid_sr_pkt[..], "127.0.0.1", 40001, 3000),
            "server queues Stateless Reset for unmatched Fixed-Bit=1 short packet",
        );
        sub.assert_true(
            quic::quic_server_poll_transmit(srv, 3000, out_pkt, out_ip, out_pt) && out_pkt.len > 0,
            "server transmits Stateless Reset for Fixed-Bit=1 packet",
        );

        let ep_cfg = quic::QuicEndpointConfig { .. };
        var ep2, ok_ep2 = quic::quic_endpoint_open(ep_cfg);
        sub.assert_true(ok_ep2, "bidirectional endpoint opened");
        defer quic::quic_endpoint_close(ep2);
        sub.assert_false(
            quic::quic_endpoint_feed_datagram(ep2, zero_pkt[..], "127.0.0.1", 40002, 1000),
            "endpoint drops unmatched Fixed-Bit=0 packet",
        );
        sub.assert_false(
            quic::quic_endpoint_poll_transmit(ep2, 1000, out_pkt, out_ip, out_pt),
            "endpoint emits no Stateless Reset for Fixed-Bit=0 packet",
        );
        sub.assert_true(
            quic::quic_endpoint_feed_datagram(ep2, valid_sr_pkt[..], "127.0.0.1", 40002, 2000),
            "endpoint queues Stateless Reset for Fixed-Bit=1 packet",
        );

        var cslot = quic::QuicSrvConnSlot {
            active:            true,
            idle_timeout_ms:   30000,
            last_activity_ns:  1000000000,
            probe_deadline_ns: 1050000000,
            ..
        };
        sub.assert_eq(
            quic::calc_single_conn_deadline_ns(cslot), 1050000000 as u64,
            "calc_single_conn_deadline_ns includes earlier probe_deadline_ns",
        );
    };
}

fn make_loopback_tcp_pair() -> i64, i64, bool {
    let _ = net::tcp_init();
    let lfd = net::tcp_listen("127.0.0.1", 0, 4);
    guard lfd > 0 else { return -1, -1, false; }
    defer net::tcp_close(lfd);
    let port = net::tcp_getsockname_port(lfd);
    let cfd = net::tcp_connect("127.0.0.1", port, 2000);
    guard cfd > 0 else { return -1, -1, false; }
    let sfd = net::tcp_accept(lfd, 2000);
    guard sfd > 0 else { net::tcp_close(cfd); return -1, -1, false; }
    return cfd, sfd, true;
}

fn test_net_pool_tls_idle_liveness(t: lit::T&) {
    t.run("Batch 2 #1 probe_idle_conn_liveness preserves HTTPS/1.1 TLS sockets with unread NST") { sub =>
        let cfd1, sfd1, ok1 = make_loopback_tcp_pair();
        sub.assert_true(ok1, "tcp pair 1 created");
        defer net::tcp_close(sfd1);
        sub.assert_eq(net::tcp_send(sfd1, "X"), 1, "peer sends 1B simulating TLS 1.3 NewSessionTicket");

        var tls_conn = net::PooledConnection {
            protocol: net::NegotiatedProtocol.Http11,
            transport: net::Transport.Tls {
                fd: cfd1, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 65535, cipher_gen: 0,
            },
            ..
        };
        sub.assert_true(
            net::probe_idle_conn_liveness(tls_conn),
            "idle HTTPS/1.1 Transport.Tls stays alive with unread TLS control bytes",
        );
        tls_conn.transport = net::Transport.Disconnected;

        var tcp_conn = net::PooledConnection {
            protocol:  net::NegotiatedProtocol.Http11,
            transport: net::Transport.Tcp { fd: cfd1 },
            ..
        };
        sub.assert_false(
            net::probe_idle_conn_liveness(tcp_conn),
            "idle plaintext HTTP/1.1 Transport.Tcp evicts unexpected unread bytes",
        );

        let cfd2, sfd2, ok2 = make_loopback_tcp_pair();
        sub.assert_true(ok2, "tcp pair 2 created");
        net::tcp_close(sfd2);
        var eof_tls = net::PooledConnection {
            protocol: net::NegotiatedProtocol.Http11,
            transport: net::Transport.Tls {
                fd: cfd2, record_seq_rx: 0, record_seq_tx: 0, cipher_slot: 65535, cipher_gen: 0,
            },
            ..
        };
        sub.assert_false(
            net::probe_idle_conn_liveness(eof_tls),
            "idle HTTPS/1.1 Transport.Tls evicts on peer TCP EOF",
        );
    };
}

fn test_h2_goaway_cont_and_slot_rollback(t: lit::T&) {
    t.run("Batch 2 #2 RFC 9113 GOAWAY sent/recv cutoff split") { sub =>
        var conn = http2::new_h2_connection(0, 8192, false);
        conn.is_server = true;
        sub.assert_eq(http2::apply_goaway(conn, 0, 0), rfc::H2_ERR_NO_ERROR, "accept client GOAWAY(0)");
        let h_s1 = http2::FrameHeader {
            length: 4, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
        };
        sub.assert_eq(
            h2_internal::handle_h2_headers_frame_header(conn, h_s1, 0), rfc::H2_ERR_NO_ERROR,
            "client GOAWAY(0) does not refuse client-initiated stream 1 before server GOAWAY",
        );

        conn.goaway_sent = true;
        conn.goaway_last_stream_id = 5;
        sub.assert_eq(
            http2::apply_goaway(conn, 2, 0), rfc::H2_ERR_PROTOCOL_ERROR,
            "increasing client GOAWAY(2) rejected after client GOAWAY(0) despite server GOAWAY(5)",
        );

        var conn2 = http2::new_h2_connection(0, 8192, false);
        conn2.is_server = true;
        sub.assert_eq(http2::apply_goaway(conn2, 4, 0), rfc::H2_ERR_NO_ERROR, "accept client GOAWAY(4)");
        conn2.goaway_sent = true;
        conn2.goaway_last_stream_id = 1;
        sub.assert_eq(
            http2::apply_goaway(conn2, 2, 0), rfc::H2_ERR_NO_ERROR,
            "decreasing client GOAWAY(2) accepted after client GOAWAY(4) despite server GOAWAY(1)",
        );
        sub.assert_eq(conn2.recv_goaway_last_stream_id, 2 as u32, "recv cutoff updated to 2");
        sub.assert_eq(conn2.sent_goaway_last_stream_id, 1 as u32, "sent cutoff preserved at 1");
        let h_s3 = http2::FrameHeader {
            length: 4, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
        };
        sub.assert_eq(
            h2_internal::handle_h2_headers_frame_header(conn2, h_s3, 0), rfc::H2_ERR_REFUSED_STREAM,
            "stream 3 > server sent cutoff 1 still refused",
        );
    };

    t.run("Batch 2 #4 apply_stream_end_remote waits for CONTINUATION & insert rollback") { sub =>
        var conn = http2::new_h2_connection(0, 8192, false);
        conn.is_server = false;
        sub.assert_true(http2::try_open_stream(conn, 1, false), "open stream 1");
        let s1_idx, found1 = http2::find_stream_idx(conn, 1);
        sub.assert_true(found1 && s1_idx >= 0, "stream 1 found");
        conn.streams[s1_idx].state = http2::StreamState.HalfClosedLocal;
        conn.streams[s1_idx].headers_received = false;

        let hdr_no_eh = http2::FrameHeader {
            length: 4, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_STREAM, stream_id: 1,
        };
        sub.assert_eq(
            h2_internal::handle_h2_headers_frame_header(conn, hdr_no_eh, 0), rfc::H2_ERR_NO_ERROR,
            "HEADERS(END_STREAM, !END_HEADERS) accepted",
        );
        let _, still_live = http2::find_stream_idx(conn, 1);
        sub.assert_true(still_live && conn.active_stream_count == 1, "slot kept active during CONTINUATION");

        let cont_eh = http2::FrameHeader {
            length: 2, frame_type: rfc::H2_FRAME_CONTINUATION, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
        };
        let c_err, handled = h2_internal::validate_h2_continuation_state(conn, cont_eh, 0);
        sub.assert_true(handled && c_err == rfc::H2_ERR_NO_ERROR, "CONTINUATION END_HEADERS succeeds");
        let _, gone = http2::find_stream_idx(conn, 1);
        sub.assert_true(!gone && conn.active_stream_count == 0, "slot released after CONTINUATION END_HEADERS");

        sub.assert_true(http2::try_open_stream(conn, 3, false), "open stream 3");
        let stale = core::swar_index_get_or_put(
            conn.stream_ctrl[..], conn.stream_keys[..], conn.stream_slots[..], conn.stream_gens[..], 5,
        );
        let _, _ = core::swar_index_commit_put(
            conn.stream_ctrl[..], conn.stream_keys[..], conn.stream_slots[..], conn.stream_gens[..],
            stale.bucket_idx, 5, 99,
        );
        let dup_stream = http2::Stream { stream_id: 5, active: true, .. };
        sub.assert_false(http2::insert_stream_descriptor(conn, dup_stream), "SWAR collision fails insert");
        sub.assert_eq(conn.active_stream_count, 1 as u32, "active_stream_count not under-counted on rollback");
        let check_swar = core::swar_index_get(
            conn.stream_ctrl[..], conn.stream_keys[..], conn.stream_slots[..], conn.stream_gens[..], 5,
        );
        sub.assert_true(check_swar.found, "existing SWAR key preserved on insert rollback");
    };
}

fn append_raw_h2_frame(out: u8[..65536]&, ftype: u8, flags: u8, sid: u32, pay: const u8[:]) {
    let hdr = wire::WireFrameHeader {
        length: pay.len as u32, frame_type: ftype, flags: flags, stream_id: sid,
    };
    assert(wire::encode_frame_header(hdr, out));
    assert(out.try_append(pay));
}

fn test_client_streaming_h1_h2_fixes(t: lit::T&) {
    t.run("Batch 2 #5 H1 Connection tokens, 101 keep_alive, 1xx cap, H2 WU & CONTINUATION cap") { sub =>
        var resp_close = http::Response { status_code: 200, .. };
        let _ = resp_close.protocol.try_set("HTTP/1.1");
        let _ = resp_close.headers.append_header("Connection", "keep-alive");
        let _ = resp_close.headers.append_header("Connection", "close");
        let _ = resp_close.headers.append_header("Content-Length", "0");
        var st_close = client::ResponseStream { .. };
        sub.assert_true(
            client_internal::classify_h1_stream_framing("GET", resp_close, st_close),
            "classify multi-line Connection: close",
        );
        sub.assert_false(st_close.keep_alive, "second Connection: close disables keep_alive");

        var resp_sub = http::Response { status_code: 200, .. };
        let _ = resp_sub.protocol.try_set("HTTP/1.1");
        let _ = resp_sub.headers.append_header("Connection", "x-close-custom");
        let _ = resp_sub.headers.append_header("Content-Length", "0");
        var st_sub = client::ResponseStream { .. };
        sub.assert_true(
            client_internal::classify_h1_stream_framing("GET", resp_sub, st_sub),
            "classify substring Connection token",
        );
        sub.assert_true(st_sub.keep_alive, "substring x-close-custom does not disable keep_alive");

        var resp_101 = http::Response { status_code: rfc::STATUS_SWITCHING_PROTOCOLS, .. };
        let _ = resp_101.protocol.try_set("HTTP/1.1");
        let _ = resp_101.headers.append_header("Connection", "Upgrade");
        var st_101 = client::ResponseStream { .. };
        sub.assert_true(
            client_internal::classify_h1_stream_framing("GET", resp_101, st_101),
            "classify 101 Switching Protocols",
        );
        sub.assert_false(st_101.keep_alive, "101 Switching Protocols sets keep_alive = false");

        var dummy_conn = net::PooledConnection { hpack_slot: -1, .. };
        var sig = client::AbortSignal { .. };
        var st_5 = client::ResponseStream { .. };
        for _ in 5 { let _ = st_5.rx_buf.try_append("HTTP/1.1 100 Continue\r\n\r\n"); }
        let _ = st_5.rx_buf.try_append("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let err_5 = client_internal::read_h1_response_head_abortable(dummy_conn, "GET", 1000, sig, st_5);
        sub.assert_true(http::ok(err_5) && st_5.status_code == 200, "5 interim 1xx + 200 accepted");

        var st_6 = client::ResponseStream { .. };
        for _ in 6 { let _ = st_6.rx_buf.try_append("HTTP/1.1 100 Continue\r\n\r\n"); }
        let _ = st_6.rx_buf.try_append("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let err_6 = client_internal::read_h1_response_head_abortable(dummy_conn, "GET", 1000, sig, st_6);
        sub.assert_false(http::ok(err_6), "6 consecutive 1xx interim responses rejected");

        var wu_conn = net::PooledConnection { h2_peer_conn_send_window: 65535, .. };
        var enc_dt = http2::new_dynamic_table(4096);
        var wu_stream = client::ResponseStream { .. };
        let wu_pay: u8[4] = [0x00, 0x00, 0x04, 0x00];
        let wu_s1 = http2::FrameHeader {
            length: 4, frame_type: rfc::H2_FRAME_WINDOW_UPDATE, flags: 0, stream_id: 1,
        };
        sub.assert_true(
            client_internal::handle_h2_stream_control_frame(wu_s1, wu_pay[..], wu_conn, enc_dt, wu_stream),
            "stream WINDOW_UPDATE accepted without inflating conn window",
        );
        sub.assert_eq(wu_conn.h2_peer_conn_send_window, 65535, "stream WINDOW_UPDATE does not inflate conn window");
        let wu_s0 = http2::FrameHeader {
            length: 4, frame_type: rfc::H2_FRAME_WINDOW_UPDATE, flags: 0, stream_id: 0,
        };
        sub.assert_true(
            client_internal::handle_h2_stream_control_frame(wu_s0, wu_pay[..], wu_conn, enc_dt, wu_stream),
            "conn WINDOW_UPDATE accepted",
        );
        sub.assert_eq(wu_conn.h2_peer_conn_send_window, 66559, "conn WINDOW_UPDATE updates conn window");

        var st_cont = client::ResponseStream { h2_stream_id: 1, .. };
        for i in 17 {
            let fl: u8 = if i == 16 { rfc::H2_FLAG_END_HEADERS } else { 0 };
            append_raw_h2_frame(st_cont.rx_buf, rfc::H2_FRAME_CONTINUATION, fl, 1, "a");
        }
        let first_hdr = http2::FrameHeader {
            length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: 0, stream_id: 1,
        };
        var frag: u8[..32768] = [];
        let ok_17, _ = client_internal::read_h2_header_block_abortable(
            dummy_conn, st_cont, first_hdr, "\x88", 1000, sig, frag,
        );
        sub.assert_false(ok_17, "17 CONTINUATION frames rejected by MAX_CONT_FRAMES_LIMIT");
    };
}

thread_fn sse_bad_chunk_server_worker(listen_fd: i64) {
    let cfd = net::tcp_accept(listen_fd, 3000);
    guard cfd > 0 else { return; }
    var tr = net::Transport.Tcp { fd: cfd };
    defer tr.close();
    var head:  u8[..8192] = [];
    var trail: u8[>..]    = [];
    guard realtime::read_http1_head(tr, head, trail, 2000) else { return; }
    let wire = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n 5\r\nhello\r\n";
    let _ = realtime::send_all_transport(tr, wire);
}

fn test_sse_chunked_and_rollback(t: lit::T&) {
    t.run("Batch 2 #6 SSE TE+CL, chunk-size LWS, chunk-ext, trailers, and dial_sse rollback") { sub =>
        let ok_te_cl, _ = client::validate_sse_response_head(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\nContent-Length: 5",
        );
        sub.assert_false(ok_te_cl, "SSE rejects Transfer-Encoding + Content-Length");

        let ok_nonfinal, _ = client::validate_sse_response_head(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked, gzip",
        );
        sub.assert_false(ok_nonfinal, "SSE rejects non-final chunked TE");

        let ok_h10, _ = client::validate_sse_response_head(
            "HTTP/1.0 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked",
        );
        sub.assert_false(ok_h10, "SSE rejects HTTP/1.0 Transfer-Encoding");

        let ok_good, is_ch = client::validate_sse_response_head(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked",
        );
        sub.assert_true(ok_good && is_ch, "SSE accepts valid HTTP/1.1 chunked head");

        var c_lws = client::SseConn { is_chunked: true, open: true, .. };
        sub.assert_false(client::sse_feed_decoded_bytes(c_lws, " 5\r\nhello\r\n"), "leading LWS before chunk size rejected");
        var c_ext = client::SseConn { is_chunked: true, open: true, .. };
        sub.assert_false(client::sse_feed_decoded_bytes(c_ext, "5;bad ext!\r\nhello\r\n"), "bad chunk extension rejected");
        var c_tr = client::SseConn { is_chunked: true, open: true, .. };
        sub.assert_true(client::sse_feed_decoded_bytes(c_tr, "0\r\n") && c_tr.open, "0-chunk waits for trailer CRLF");
        sub.assert_false(client::sse_feed_decoded_bytes(c_tr, "BadTrailer\r\n\r\n"), "malformed SSE trailer rejected");

        var c_ok = client::SseConn { is_chunked: true, open: true, .. };
        sub.assert_true(
            client::sse_feed_decoded_bytes(c_ok, "a;ext=1\r\ndata: hi\n\n\r\n0\r\n\r\n") && !c_ok.open && !c_ok.failed,
            "valid chunk extension and terminating CRLF accepted",
        );

        let _ = net::tcp_init();
        let lfd = net::tcp_listen("127.0.0.1", 0, 4);
        sub.assert_true(lfd > 0, "sse rollback listener");
        let port = net::tcp_getsockname_port(lfd);
        let th = thread_spawn(sse_bad_chunk_server_worker, lfd);
        var sess = client::new_session();
        sess.set_allow_loopback_ssrf(true);
        var url: u8[..64] = [];
        format(url, "http://127.0.0.1:", port, "/ev");
        var out_c = client::SseConn { .. };
        sub.assert_false(client::dial_sse(sess, url[..], out_c, "", "evt-99"), "dial_sse fails on bad leftover chunk");
        sub.assert_true(
            !out_c.open && !out_c.is_chunked && !out_c.failed &&
            out_c.chunk_buf.len == 0 && out_c.parser.last_event_id.len == 0,
            "dial_sse rolls back all out_conn fields on failure",
        );
        sub.assert_true(thread_wait(th), "sse server worker joined");
        net::tcp_close(lfd);
    };
}

fn test_client_auth_ech_coalesce_and_proxy_auth(t: lit::T&) {
    t.run("Batch 2 #8 & Batch 3 #5/#6/#8 Digest nc reset, WS nc isolation, ECH, H2 coalescing, proxy auth") { sub =>
        var sess = client::new_session();
        let _ = sess.creds.username.try_set("alice");
        let _ = sess.creds.password.try_set("wonderland");
        sess.creds.nonce_counter = 7;
        sess.creds.last_digest.valid = true;
        let _ = sess.creds.last_digest.nonce.try_set("old-nonce");
        var ctx = client_internal::RequestExecutionContext { .. };
        let _ = ctx.current_method.try_set("GET");
        let u_dig, _ = url::parse("https://api.example/v1");
        var auth_out: u8[..512] = [];
        let ok_d = client_internal::compute_401_digest_header(
            sess, ctx, u_dig,
            "Digest realm=\"api\", nonce=\"fresh-nonce\", qop=\"auth\", algorithm=SHA-256",
            auth_out,
        );
        sub.assert_true(ok_d && goose_core::contains(auth_out[..], "nc=00000001"), "fresh non-stale challenge resets nc to 1");
        sub.assert_eq(sess.creds.nonce_counter, 2 as u32, "nonce_counter increments from 1 to 2");

        sess.creds.nonce_counter = 0xFFFFFFFF;
        var ws_key: u8[..64] = [];
        let _, ok_ws = client_internal::prepare_ws_upgrade_request(sess, "wss://api.example/ws", ws_key);
        sub.assert_true(ok_ws, "WS upgrade request succeeds");
        sub.assert_eq(sess.creds.nonce_counter, 0xFFFFFFFF as u32, "WS upgrade does not pollute or wrap Digest nc");

        var ov_sess = client::new_session();
        ov_sess.auto_ech_discovery = true;
        var ov = client::ResolveOverride { port: 443, .. };
        let _ = ov.host.try_set("ech-ov.example");
        let _ = ov.ip.try_set("93.184.216.34");
        let _ = ov_sess.resolve_overrides.try_push(ov);
        var rec = dns::HttpsRecord { has_ech: true, .. };
        let _ = rec.ech_config_list.try_append("\x00\x04\xfe\x0d");
        var ent = dns::CacheEntry { qtype: rfc::DNS_QTYPE_HTTPS, inserted_at_sec: 1000, ttl_sec: 60, valid: true, .. };
        let _ = ent.domain.try_set("ech-ov.example");
        let _ = ent.https_records.try_push(rec);
        dns::insert(ov_sess.dns_cache, ent);
        var cands:   net::DnsCandidate[..32] = [];
        var ech_out: u8[..512]               = [];
        let ov_err = client_internal::resolve_and_validate_live_host(
            ov_sess, "ech-ov.example", 443, 1010, cands, ech_out,
        );
        sub.assert_true(
            http::ok(ov_err) && cands.len == 1 && ech_out[..] == "\x00\x04\xfe\x0d",
            "resolve_overrides hit still resolves cached ECH config",
        );

        var proxy_ech: u8[..512] = [];
        let p_err = client_internal::resolve_live_host_ech_only(ov_sess, "ech-ov.example", 1010, proxy_ech);
        sub.assert_true(http::ok(p_err) && proxy_ech[..] == "\x00\x04\xfe\x0d", "proxied HTTPS ECH lookup succeeds");
        ov_sess.enable_ech = true;
        let miss_err = client_internal::resolve_live_host_ech_only(ov_sess, "no-ech.example", 1010, proxy_ech);
        sub.assert_false(http::ok(miss_err), "enable_ech fails closed when ECH config missing");

        var coal_sess = client::new_session();
        let pol = net::TlsAndDnsPolicy { cert_valid: true, .. };
        let key_a = net::new_pool_key(
            net::PoolScheme.Https, "a.example", 443,
            net::new_direct_proxy_chain(), net::NetworkAnonymizationKey { .. }, pol,
        );
        let key_b = net::new_pool_key(
            net::PoolScheme.Https, "b.example", 443,
            net::new_direct_proxy_chain(), net::NetworkAnonymizationKey { .. }, pol,
        );
        let reg_cid = net::register_connection(
            coal_sess.pool, key_a, net::NegotiatedProtocol.Http2, "203.0.113.20", 100, 1000,
        );
        sub.assert_true(reg_cid > 0, "registered H2 pooled conn for a.example");
        let reg_idx = net::find_connection_index(coal_sess.pool, reg_cid);
        sub.assert_true(reg_idx >= 0, "found registered conn slot");
        var san_b: u8[..128] = [];
        let _ = san_b.try_set("b.example");
        let _ = coal_sess.pool.conns[reg_idx].san_hosts.try_push(san_b);
        var multi_cands: net::DnsCandidate[2] = [
            net::new_dns_candidate(net::AddressFamily.IPv6, "2001:db8::1", 443, net::L4Protocol.Tcp, 50),
            net::new_dns_candidate(net::AddressFamily.IPv4, "203.0.113.20", 443, net::L4Protocol.Tcp, 40),
        ];
        let got_cid, got_ok = client_internal::acquire_primary_pooled_connection(
            coal_sess, key_b, multi_cands[..], 2000,
        );
        sub.assert_true(got_ok && got_cid == reg_cid, "multi-IP H2 coalescing checks secondary DNS candidate");

        var pauth: u8[..256] = [];
        sub.assert_true(client_internal::build_proxy_basic_auth("", "secret", pauth), "empty-user proxy auth succeeds");
        sub.assert_eq(pauth[..], "Basic OnNlY3JldA==", "empty-user proxy Basic auth encodes :secret");
        sub.assert_true(client_internal::build_proxy_basic_auth("", "", pauth) && pauth.len == 0, "empty creds omit header");
    };
}

fn build_soa_nxdomain_wire(rr_ttl: u32, soa_min: u32, out: u8[..256]&) {
    out.clear();
    out.append_u16_be(0x1234);
    out.append_u16_be(0x8183); // QR=1, RD=1, RA=1, NXDOMAIN
    out.append_u16_be(1);      // QDCOUNT
    out.append_u16_be(0);      // ANCOUNT
    out.append_u16_be(1);      // NSCOUNT
    out.append_u16_be(0);      // ARCOUNT
    let _ = out.try_append("\x03foo\x04test\x00");
    out.append_u16_be(rfc::DNS_QTYPE_A);
    out.append_u16_be(rfc::DNS_QCLASS_IN);
    // Authority SOA RR for pointer 0xC00C
    out.append_u16_be(0xC00C);
    out.append_u16_be(dns::DNS_QTYPE_SOA);
    out.append_u16_be(rfc::DNS_QCLASS_IN);
    out.append_u32_be(rr_ttl);
    out.append_u16_be(22); // MNAME(1) + RNAME(1) + 5*u32(20)
    let _ = out.try_push(0);
    let _ = out.try_push(0);
    out.append_u32_be(1);
    out.append_u32_be(60);
    out.append_u32_be(60);
    out.append_u32_be(3600);
    out.append_u32_be(soa_min);
}

fn test_dns_grpc_and_ws_live_fixes(t: lit::T&) {
    t.run("Batch 3 #9 DNS RFC 2181 SOA MINIMUM MSB clamp") { sub =>
        var raw_msb: u8[..256] = [];
        build_soa_nxdomain_wire(300, 0x8000012C, raw_msb);
        let resp_msb, ok_msb = dns::parse_response(raw_msb[..]);
        sub.assert_true(ok_msb && resp_msb.has_negative_ttl, "parsed SOA with MSB set");
        sub.assert_eq(resp_msb.negative_ttl_sec, 0 as u32, "SOA MINIMUM with MSB set clamped to 0");

        var raw_norm: u8[..256] = [];
        build_soa_nxdomain_wire(300, 120, raw_norm);
        let resp_norm, ok_norm = dns::parse_response(raw_norm[..]);
        sub.assert_true(ok_norm && resp_norm.has_negative_ttl, "parsed normal SOA");
        sub.assert_eq(resp_norm.negative_ttl_sec, 120 as u32, "normal SOA MINIMUM takes min(rr_ttl, soa.minimum)");
    };

    t.run("Batch 5 #1/#2 gRPC URL truncation guard & GOAWAY(NO_ERROR) -> Unavailable") { sub =>
        var long_base: u8[..1030] = [];
        let _ = long_base.try_append("https://grpc.example/");
        for _ in 1005 { let _ = long_base.try_push('a'); }
        let gcfg = grpc::new_call_config("pkg.Service", "Call");
        var greq = http::Request { .. };
        let _ = greq.body.try_append("dirty");
        sub.assert_false(
            grpc::try_build_http_request(gcfg, long_base[..], "payload", greq),
            "oversize gRPC URL fails instead of silently truncating",
        );
        sub.assert_true(greq.url.len == 0 && greq.body.len == 0, "failed try_build_http_request clears url and body");

        var conn = net::PooledConnection { .. };
        var enc_dt = http2::new_dynamic_table(4096);
        var gst = grpc::ClientStream { stream_id: 3, is_active: true, .. };
        var go_ok: u8[8] = [0; 8];
        goose_core::write_be_u32_at(go_ok[..], 0, 1);
        goose_core::write_be_u32_at(go_ok[..], 4, rfc::H2_ERR_NO_ERROR);
        let go_hdr = http2::FrameHeader { length: 8, frame_type: rfc::H2_FRAME_GOAWAY, flags: 0, stream_id: 0 };
        sub.assert_false(
            grpc::handle_client_h2_ctrl_frame(go_hdr, go_ok[..], conn, enc_dt, gst),
            "GOAWAY(NO_ERROR) with last_sid < stream_id aborts unprocessed stream",
        );
        sub.assert_true(gst.status == grpc::StatusCode.Unavailable, "graceful GOAWAY(NO_ERROR) maps to Unavailable");

        var gst2 = grpc::ClientStream { stream_id: 3, is_active: true, .. };
        goose_core::write_be_u32_at(go_ok[..], 4, rfc::H2_ERR_PROTOCOL_ERROR);
        sub.assert_false(
            grpc::handle_client_h2_ctrl_frame(go_hdr, go_ok[..], conn, enc_dt, gst2),
            "GOAWAY(PROTOCOL_ERROR) aborts stream",
        );
        sub.assert_true(gst2.status == grpc::StatusCode.Internal, "GOAWAY(PROTOCOL_ERROR) maps to Internal");
    };

    t.run("Batch 5 #3/#4 ws_live unclean TCP EOF & multi-line subprotocol/extensions") { sub =>
        // Multi-line Sec-WebSocket-Protocol and Sec-WebSocket-Extensions on server accept
        let cfd_a, sfd_a, ok_a = make_loopback_tcp_pair();
        sub.assert_true(ok_a, "ws accept tcp pair");
        defer net::tcp_close(cfd_a);
        let req_multi = "GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: proto-a\r\nSec-WebSocket-Protocol: chat\r\nSec-WebSocket-Extensions: unknown-ext\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        var srv_ws = realtime::WsConn { .. };
        let tr_s = net::Transport.Tcp { fd: sfd_a };
        sub.assert_true(
            realtime::ws_accept_transport(srv_ws, tr_s, req_multi, "", "chat", "", true),
            "ws_accept_transport accepts multi-line protocol and extension headers",
        );
        sub.assert_eq(srv_ws.negotiated_subprotocol[..], "chat", "negotiated subprotocol from second header line");
        sub.assert_true(srv_ws.ws.permessage_deflate, "negotiated permessage-deflate from second header line");
        srv_ws.ws_close(1000, "", 0);

        // Partial frame TCP EOF -> -1
        let cfd_p, sfd_p, ok_p = make_loopback_tcp_pair();
        sub.assert_true(ok_p, "ws partial frame pair");
        let part_frame: u8[4] = [0x81, 0x05, 'a', 'b'];
        let _ = net::tcp_send(sfd_p, part_frame[..]);
        net::tcp_close(sfd_p);
        var w_part = realtime::WsConn {
            tr: net::Transport.Tcp { fd: cfd_p }, ws: realtime::new_websocket_session(true), open: true, ..
        };
        var op: u8      = 0;
        var pl: u8[>..] = [];
        sub.assert_eq(realtime::ws_recv_frame(w_part, op, pl, 1000), -1, "truncated WS frame EOF returns -1");
        w_part.ws_close(1000, "", 0);

        // Unclean raw TCP EOF without Close frame -> -1
        let cfd_u, sfd_u, ok_u = make_loopback_tcp_pair();
        sub.assert_true(ok_u, "ws unclean eof pair");
        net::tcp_close(sfd_u);
        var w_unc = realtime::WsConn {
            tr: net::Transport.Tcp { fd: cfd_u }, ws: realtime::new_websocket_session(true), open: true, ..
        };
        sub.assert_eq(realtime::ws_recv_frame(w_unc, op, pl, 1000), -1, "raw TCP EOF without Close frame returns -1");
        w_unc.ws_close(1000, "", 0);
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit QUIC/HTTP/Wire Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. wire/ TE classification", test_wire_te_classification);
    lit::run_case(runner, "2. http/ 206 Repr-Digest & Accept specificity", test_http_digest_and_negotiate_fixes);
    lit::run_case(runner, "3. quic/ 0-RTT, Fixed-Bit=0, probe deadline & guards", test_quic_cipher_and_endpoint_guards);
    lit::run_case(runner, "4. net/pool idle TLS liveness", test_net_pool_tls_idle_liveness);
    lit::run_case(runner, "5. http2/ GOAWAY split, CONTINUATION & rollback", test_h2_goaway_cont_and_slot_rollback);
    lit::run_case(runner, "6. client/ H1 & H2 streaming framing fixes", test_client_streaming_h1_h2_fixes);
    lit::run_case(runner, "7. client/ SSE chunked framing & dial rollback", test_sse_chunked_and_rollback);
    lit::run_case(runner, "8. client/ Digest, WS nc, ECH, H2 coalesce & proxy auth", test_client_auth_ech_coalesce_and_proxy_auth);
    lit::run_case(runner, "9. dns/, grpc/ & realtime/ws_live regressions", test_dns_grpc_and_ws_live_fixes);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

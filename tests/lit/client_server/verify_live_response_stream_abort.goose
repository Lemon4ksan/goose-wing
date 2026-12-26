// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live Loopback Verification: Incremental HTTP/1.1 & HTTP/2 ResponseStream + AbortSignal.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn format_url(scheme: const u8[:], host: const u8[:], port: u16, path: const u8[:], out: u8[..128]&) {
    out.clear();
    assert(out.try_append(scheme));
    assert(out.try_append("://"));
    assert(out.try_append(host));
    assert(out.try_append(":"));
    port.format_u64_dec(out);
    assert(out.try_append(path));
}

fn read_until_crlfcrlf(fd: i64, buf: u8[..4096]&) -> bool {
    buf.clear();
    var tmp: u8[512] = [0; 512];
    for _ in 64 {
        let n = net::fd_recv(fd, tmp[..], 3000);
        guard n > 0 && buf.try_append(tmp[..n]) else { return false; }
        if goose_core::fast_find_crlfcrlf(buf[..]) >= 0 { return true; }
    }
    return false;
}

thread_fn h1_stream_server_worker(listener_fd: i64) {
    // Connection 1: serves TWO keep-alive requests sequentially on the same TCP socket.
    let c1 = net::tcp_accept(listener_fd, 5000);
    guard c1 > 0 else { return; }
    var req_buf: u8[..4096] = [];
    if read_until_crlfcrlf(c1, req_buf) {
        let head1 = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nhello";
        let _ = net::fd_send(c1, head1);
        core::sleep(core::Duration { nanos: 30000000 });
        let _ = net::fd_send(c1, "world");
    }
    // Second request on the reused keep-alive connection: chunked with trailer + Connection: close
    if read_until_crlfcrlf(c1, req_buf) {
        let head2 = "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n";
        let _ = net::fd_send(c1, head2);
        core::sleep(core::Duration { nanos: 30000000 });
        let _ = net::fd_send(c1, "4\r\n_two\r\n0\r\nX-Checksum: ok\r\n\r\n");
    }
    net::tcp_close(c1);

    // Connection 2: mid-stream abort test (sends chunk 1 then stalls until client closes)
    let c2 = net::tcp_accept(listener_fd, 5000);
    guard c2 > 0 else { return; }
    if read_until_crlfcrlf(c2, req_buf) {
        let head3 = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhead\r\n";
        let _ = net::fd_send(c2, head3);
        var sink: u8[64] = [0; 64];
        let _ = net::fd_recv(c2, sink[..], 1500);
    }
    net::tcp_close(c2);
}

fn tls_read_exact(fd: i64, slot: u16, dst: u8[:]) -> bool {
    var got: i64 = 0;
    while got < dst.len {
        let n = tls::transport_recv_slice(fd, slot, dst[got..], 5000);
        guard n > 0 else { return false; }
        got = goose_core::add_sat_i64(got, n);
    }
    return true;
}

fn tls_read_h2_frame(fd: i64, slot: u16, out_hdr: http2::FrameHeader&, out_pay: u8[..4096]&) -> bool {
    var raw_hdr: u8[9] = [0; 9];
    guard tls_read_exact(fd, slot, raw_hdr[..]) else { return false; }
    let hdr, err = http2::parse_frame_header(raw_hdr[..], 16384);
    guard err == rfc::H2_ERR_NO_ERROR && hdr.length <= 4096 else { return false; }
    out_hdr = hdr;
    out_pay.clear();
    if hdr.length > 0 {
        out_pay.resize(hdr.length as i64, 0);
        guard tls_read_exact(fd, slot, out_pay[..]) else { return false; }
    }
    return true;
}

thread_fn h2_stream_server_worker(listener_fd: i64) {
    let seed: u8[32] = [0x51; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var tls_cfg = tls::ServerHandshakeConfig { priv_seed: seed, .. };
    assert(tls_cfg.cert_der.try_set(cert_der[..]));
    assert(tls_cfg.alpn.try_set("h2"));

    let cfd = net::tcp_accept(listener_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else {
        net::tcp_close(cfd);
        return;
    }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    guard tls_read_exact(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE else { return; }

    var empty_settings: wire::WireSetting[..1] = [];
    var srv_init:       u8[..32]               = [];
    assert(wire::encode_settings_frame(empty_settings[..], srv_init));
    let _ = tls::transport_send(cfd, slot, srv_init[..]);

    var hdr = http2::FrameHeader { .. };
    var pay: u8[..4096] = [];
    var saw_stream1 = false;
    var saw_stream3 = false;
    var saw_rst_cancel = false;
    for _ in 32 {
        guard tls_read_h2_frame(cfd, slot, hdr, pay) else { break; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack));
            let _ = tls::transport_send(cfd, slot, ack[..]);
            continue;
        }
        if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 && !saw_stream1 {
            saw_stream1 = true;
            // Send HEADERS(:status 200) -> 0x88, then DATA("alpha"), pause, DATA("beta", END_STREAM)
            var out1: u8[..64] = [];
            let hh = wire::WireFrameHeader {
                length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
            };
            assert(wire::encode_frame_header(hh, out1) && out1.try_push(0x88));
            assert(wire::encode_data_frame(1, "alpha", false, out1));
            let _ = tls::transport_send(cfd, slot, out1[..]);
            core::sleep(core::Duration { nanos: 30000000 });
            var out2: u8[..32] = [];
            assert(wire::encode_data_frame(1, "beta", true, out2));
            let _ = tls::transport_send(cfd, slot, out2[..]);
            continue;
        }
        if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 && !saw_stream3 {
            saw_stream3 = true;
            var out3: u8[..64] = [];
            let hh3 = wire::WireFrameHeader {
                length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
            };
            assert(wire::encode_frame_header(hh3, out3) && out3.try_push(0x88));
            assert(wire::encode_data_frame(3, "first", false, out3));
            let _ = tls::transport_send(cfd, slot, out3[..]);
            continue;
        }
        if hdr.frame_type == rfc::H2_FRAME_RST_STREAM && hdr.stream_id == 3 && pay.len == 4 {
            let code = goose_core::read_be_u32(pay[..], 0);
            if code == rfc::H2_ERR_CANCEL {
                saw_rst_cancel = true;
            }
            break;
        }
    }
    assert(saw_stream1 && saw_stream3 && saw_rst_cancel);
    print("H2_SERVER_OBSERVED_RST_CANCEL: OK");
}

fn test_preflight_abort() {
    var sess = client::new_session(client::Config { timeout_ms: 2000, .. });
    defer sess.close();
    var sig = client::AbortSignal { .. };
    client::trigger_abort(sig, "cancelled before dial");
    let req = http::new_get("http://127.0.0.1:1/never");
    var stream = client::ResponseStream { .. };
    let err = client::open_response_stream(sess, req, sig, stream);
    assert(err.code == client::STATUS_ABORTED && !stream.active);
    client::reset_abort(sig);
    assert(!sig.aborted && sig.reason.len == 0);
    print("PREFLIGHT_ABORT_SIGNAL: OK");
}

fn test_live_h1_streaming_and_abort() {
    let lst = net::tcp_listen("127.0.0.1", 0);
    assert(lst > 0);
    let port = net::tcp_getsockname_port(lst);
    assert(port > 0);

    let th = thread_spawn(h1_stream_server_worker, lst);
    var sess = client::new_session(client::Config { timeout_ms: 4000, .. });
    defer sess.close();
    sess.ssrf_guard.enabled = false;

    var url: u8[..128] = [];
    format_url("http", "127.0.0.1", port, "/stream1", url);
    let req = http::new_get(url[..]);
    var sig = client::AbortSignal { .. };

    // 1. Fixed Content-Length incremental read with unlimited_response_stream = true
    //    (must bypass max_response_body_bytes = 4 and set stream.max_body_bytes == 0)
    sess.max_response_body_bytes = 4;
    sess.unlimited_response_stream = true;
    var s1 = client::ResponseStream { .. };
    let err1 = client::open_response_stream(sess, req, sig, s1);
    assert(http::ok(err1) && s1.status_code == 200 && s1.content_length == 10 && s1.max_body_bytes == 0);
    var body1:  u8[..64] = [];
    var chunk:  u8[8]    = [0; 8];
    var reads1: i32      = 0;
    loop {
        let n, st = client::read_response_stream_chunk(sess, s1, chunk[..], sig);
        if st == client::ResponseStreamReadStatus.Data {
            assert(body1.try_append(chunk[..n]));
            reads1 += 1;
            continue;
        }
        assert(st == client::ResponseStreamReadStatus.Eof);
        break;
    }
    client::close_response_stream(sess, s1);
    assert(body1[..] == "helloworld" && reads1 >= 2);
    print("H1_CL_STREAM_INCREMENTAL: ", body1[..]);

    // 2. Chunked incremental read reusing the SAME warm keep-alive socket + trailer check
    //    (default unlimited_response_stream = false enforces DEFAULT_MAX_RESPONSE_BODY_BYTES)
    sess.unlimited_response_stream = false;
    sess.max_response_body_bytes = 0;
    var s2 = client::ResponseStream { .. };
    let err2 = client::open_response_stream(sess, req, sig, s2);
    assert(
        http::ok(err2)
            && s2.status_code == 200
            && s2.framing == client::ResponseBodyFraming.Chunked
            && s2.max_body_bytes == wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
    );
    var body2: u8[..64] = [];
    loop {
        let n, st = client::read_response_stream_chunk(sess, s2, chunk[..], sig);
        if st == client::ResponseStreamReadStatus.Data {
            assert(body2.try_append(chunk[..n]));
            continue;
        }
        assert(st == client::ResponseStreamReadStatus.Eof);
        break;
    }
    assert(body2[..] == "part_two");
    assert(http::find_header(s2.trailers, "X-Checksum") == "ok");
    client::close_response_stream(sess, s2);
    print("H1_CHUNKED_STREAM_TRAILERS: ", body2[..]);

    // 3. Mid-stream AbortSignal cancellation on chunked stream
    var s3 = client::ResponseStream { .. };
    let err3 = client::open_response_stream(sess, req, sig, s3);
    assert(http::ok(err3) && s3.status_code == 200);
    let n3, st3 = client::read_response_stream_chunk(sess, s3, chunk[..], sig);
    assert(st3 == client::ResponseStreamReadStatus.Data && chunk[..n3] == "head");
    client::trigger_abort(sig, "user cancelled mid-stream");
    let n3b, st3b = client::read_response_stream_chunk(sess, s3, chunk[..], sig);
    assert(n3b == 0 && st3b == client::ResponseStreamReadStatus.Aborted && !s3.active);
    client::close_response_stream(sess, s3);
    print("H1_MID_STREAM_ABORT: OK");

    assert(thread_wait(th));
    net::tcp_close(lst);
}

fn test_live_h2_streaming_and_rst_abort() {
    let lst = net::tcp_listen("127.0.0.1", 0);
    assert(lst > 0);
    let port = net::tcp_getsockname_port(lst);
    assert(port > 0);

    let seed: u8[32] = [0x51; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));

    let th = thread_spawn(h2_stream_server_worker, lst);
    var sess = client::new_session(client::Config {
        timeout_ms:  5000,
        tls_backend: tls::TlsBackendKind.PureGoose,
        ..
    });
    defer sess.close();
    sess.ssrf_guard.enabled = false;
    sess.insecure_skip_verify = false;
    assert(client::add_trust_anchor_cert_der(sess, cert_der[..]));

    var url: u8[..128] = [];
    format_url("https", "localhost", port, "/h2-stream", url);
    let req = http::new_get(url[..]);
    var sig = client::AbortSignal { .. };

    // Stream 1: full incremental DATA read + warm H2 connection release
    var s1 = client::ResponseStream { .. };
    let err1 = client::open_response_stream(sess, req, sig, s1);
    assert(http::ok(err1) && s1.status_code == 200 && s1.protocol[..] == "HTTP/2");
    var body1: u8[..64] = [];
    var buf:   u8[16]   = [0; 16];
    loop {
        let n, st = client::read_response_stream_chunk(sess, s1, buf[..], sig);
        if st == client::ResponseStreamReadStatus.Data {
            assert(body1.try_append(buf[..n]));
            continue;
        }
        assert(st == client::ResponseStreamReadStatus.Eof);
        break;
    }
    client::close_response_stream(sess, s1);
    assert(body1[..] == "alphabeta");
    print("H2_STREAM_INCREMENTAL: ", body1[..]);

    // Stream 3 on the SAME pooled H2 connection: read first chunk, then trigger AbortSignal -> RST_STREAM(CANCEL)
    var s2 = client::ResponseStream { .. };
    let err2 = client::open_response_stream(sess, req, sig, s2);
    assert(http::ok(err2) && s2.status_code == 200 && s2.h2_stream_id == 3);
    let n2, st2 = client::read_response_stream_chunk(sess, s2, buf[..], sig);
    assert(st2 == client::ResponseStreamReadStatus.Data && buf[..n2] == "first");
    client::trigger_abort(sig, "abort h2 stream");
    let n2b, st2b = client::read_response_stream_chunk(sess, s2, buf[..], sig);
    assert(n2b == 0 && st2b == client::ResponseStreamReadStatus.Aborted && !s2.active);
    client::close_response_stream(sess, s2);

    assert(thread_wait(th));
    print("H2_MID_STREAM_RST_ABORT: OK");
    net::tcp_close(lst);
}

fn test_unlimited_response_stream_config() {
    var c = client::new_client(client::Config {
        max_response_body_bytes:   4096,
        unlimited_response_stream: true,
        ..
    });
    defer c.close();
    assert(c.unlimited_response_stream && c.max_response_body_bytes == 4096);

    var s_unlim = client::ResponseStream { max_body_bytes: 0, bytes_read: 100000000000, .. };
    assert(client_internal::stream_record_body_bytes(s_unlim, 65536));
    assert(s_unlim.bytes_read == 100000065536);

    var s_cap = client::ResponseStream {
        max_body_bytes: wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
        bytes_read:     wing::DEFAULT_MAX_RESPONSE_BODY_BYTES,
        ..
    };
    assert(!client_internal::stream_record_body_bytes(s_cap, 1));
    print("UNLIMITED_RESPONSE_STREAM_CONFIG: OK");
}

fn main() {
    test_unlimited_response_stream_config();
    test_preflight_abort();
    test_live_h1_streaming_and_abort();
    test_live_h2_streaming_and_rst_abort();
}

// CHECK: UNLIMITED_RESPONSE_STREAM_CONFIG: OK
// CHECK: PREFLIGHT_ABORT_SIGNAL: OK
// CHECK: H1_CL_STREAM_INCREMENTAL: helloworld
// CHECK: H1_CHUNKED_STREAM_TRAILERS: part_two
// CHECK: H1_MID_STREAM_ABORT: OK
// CHECK: H2_STREAM_INCREMENTAL: alphabeta
// CHECK: H2_SERVER_OBSERVED_RST_CANCEL: OK
// CHECK: H2_MID_STREAM_RST_ABORT: OK

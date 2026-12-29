// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live loopback TLS/H2 verification suite for HTTP/2 client flow control,
// batched WINDOW_UPDATE, custom fingerprint preservation, and concurrent
// `client::send_batch` stream multiplexing (RST_STREAM isolation, GOAWAY retry, H1 fallback).
//
// RUN: goose build --cc gcc -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

const LARGE_BODY_LEN: i64 = 1572864; // 1.5 MiB (>= 1 MiB)

fn make_test_server_tls_cfg(seed_byte: u8, alpn: const u8[:]) -> tls::ServerHandshakeConfig, u8[..2048] {
    let seed: u8[32] = [seed_byte; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var cfg = tls::ServerHandshakeConfig { priv_seed: seed, .. };
    assert(cfg.cert_der.try_set(cert_der[..]));
    assert(cfg.alpn.try_set(alpn));
    return cfg, cert_der;
}

fn tls_read_exact_srv(fd: i64, slot: u16, dst: u8[:]) -> bool {
    var got: i64 = 0;
    while got < dst.len {
        let n = tls::transport_recv_slice(fd, slot, dst[got..], 5000);
        guard n > 0 else { return false; }
        got += n;
    }
    return true;
}

fn tls_read_h2_frame_srv(
    fd:      i64,
    slot:    u16,
    out_hdr: http2::FrameHeader&,
    out_pay: u8[>..]&,
) -> bool {
    var raw_hdr: u8[9] = [0; 9];
    guard tls_read_exact_srv(fd, slot, raw_hdr[..]) else { return false; }
    let hdr, err = http2::parse_frame_header(raw_hdr[..], 65536);
    guard err == rfc::H2_ERR_NO_ERROR else { return false; }
    out_hdr = hdr;
    out_pay.clear();
    if hdr.length > 0 {
        out_pay.resize(hdr.length as i64, 0);
        guard tls_read_exact_srv(fd, slot, out_pay[..]) else { return false; }
    }
    return true;
}

fn build_h2_resp_headers_frame<B>(stream_id: u32, status_code: i32, end_stream: bool, out: B&) -> bool {
    var hpack_enc = http2::new_dynamic_table(4096);
    var hdrs = http::HeaderMap { .. };
    var pseudo = http2::PseudoHeaders { has_status: true, status: status_code, .. };
    return wire::encode_h2_headers_frame_from_map(hpack_enc, stream_id, pseudo, hdrs, end_stream, out);
}

fn build_test_session(cert_der: const u8[:], profile: fingerprint::Profile) -> client::Session {
    var sess = client::new_session(client::Config {
        profile:     profile,
        timeout_ms:  10000,
        tls_backend: tls::TlsBackendKind.PureGoose,
        ..
    });
    sess.ssrf_guard.enabled = false;
    sess.insecure_skip_verify = false;
    assert(client::add_trust_anchor_cert_der(sess, cert_der));
    return sess;
}

// ---- Test 1: >= 1 MiB download with 4 MiB window & batched WINDOW_UPDATE ---

thread_fn srv_large_window_worker(lst_fd: i64) {
    let tls_cfg, _ = make_test_server_tls_cfg(0x51, "h2");
    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    assert(tls_read_exact_srv(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE);

    var srv_set: u8[..32] = [];
    let empty_s: wire::WireSetting[..1] = [];
    assert(wire::encode_settings_frame(empty_s[..], srv_set));
    assert(tls::transport_send(cfd, slot, srv_set[..]) == srv_set.len);

    var saw_push_zero = false;
    var saw_4m_win = false;
    var saw_32k_frame = false;
    var conn_wu_inc: u32 = 0;
    var req_sid:     u32 = 0;
    var hdr = http2::FrameHeader { .. };
    var pay: u8[>..] = [];
    while req_sid == 0 {
        assert(tls_read_h2_frame_srv(cfd, slot, hdr, pay));
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var off: i64 = 0;
            while off + 6 <= pay.len {
                let id = goose_core::read_be_u16(pay[..], off);
                let val = goose_core::read_be_u32(pay[..], off + 2);
                if id == rfc::H2_SETTING_ENABLE_PUSH && val == 0 { saw_push_zero = true; }
                if id == rfc::H2_SETTING_INITIAL_WINDOW_SIZE && val == 4194304 { saw_4m_win = true; }
                if id == rfc::H2_SETTING_MAX_FRAME_SIZE && val == 32768 { saw_32k_frame = true; }
                off += 6;
            }
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack));
            let _ = tls::transport_send(cfd, slot, ack[..]);
        } else if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == 0 {
            conn_wu_inc = goose_core::read_be_u32(pay[..], 0) & rfc::H2_MAX_STREAM_ID;
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS {
            req_sid = hdr.stream_id;
        }
    }
    assert(saw_push_zero && saw_4m_win && saw_32k_frame);
    assert(conn_wu_inc >= 4128769);

    var resp_hdr: u8[..128] = [];
    assert(build_h2_resp_headers_frame(req_sid, 200, false, resp_hdr));
    assert(tls::transport_send(cfd, slot, resp_hdr[..]) == resp_hdr.len);

    var frame_buf:     u8[..32800] = [];
    var payload_chunk: u8[32768]   = [0; 32768];
    var sent:          i64         = 0;
    while sent < LARGE_BODY_LEN {
        let take = min(LARGE_BODY_LEN - sent, 32768);
        for i in take {
            payload_chunk[i] = ((sent + i) % 251) as u8;
        }
        let is_last = sent + take >= LARGE_BODY_LEN;
        frame_buf.clear();
        assert(wire::encode_data_frame(req_sid, payload_chunk[..take], is_last, frame_buf));
        assert(tls::transport_send(cfd, slot, frame_buf[..]) == frame_buf.len);
        sent += take;
    }

    // Read any batched WINDOW_UPDATE frames until client closes; verify batching (<= 6 frames for 1.5 MiB).
    var wu_frames:     i64 = 0;
    var wu_bytes_conn: u64 = 0;
    loop {
        if !tls_read_h2_frame_srv(cfd, slot, hdr, pay) { break; }
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE {
            wu_frames += 1;
            if hdr.stream_id == 0 && pay.len == 4 {
                wu_bytes_conn += (goose_core::read_be_u32(pay[..], 0) & rfc::H2_MAX_STREAM_ID);
            }
        }
    }
    assert(wu_frames >= 2 && wu_frames <= 6);
    assert(wu_bytes_conn >= 1048576);
}

fn test_large_body_window_and_batched_wu(t: lit::T&) {
    t.run("Default H2 profile advertises 4 MiB window + 32 KiB frame + conn WU and downloads 1.5 MiB accurately") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen large h2");
        defer net::tcp_close(lst);
        let port = net::tcp_getsockname_port(lst);
        let _, cert_der = make_test_server_tls_cfg(0x51, "h2");
        let th = thread_spawn(srv_large_window_worker, lst);

        var sess = build_test_session(cert_der[..], fingerprint::Profile.None);
        var url: u8[..128] = "https://localhost:";
        port.format_i64_dec(url);
        let _ = url.try_append("/asset-1.5m");
        let resp, err = client::get(sess, url[..]);
        sub.assert_true(http::ok(err), "1.5 MiB H2 GET succeeded");
        sub.assert_eq(resp.status_code, 200, "status 200");
        sub.assert_eq(resp.body.len, LARGE_BODY_LEN, "exact 1.5 MiB body length");
        var bad_byte: i64 = -1;
        for i in resp.body.len {
            if resp.body[i] != ((i % 251) as u8) {
                bad_byte = i;
                break;
            }
        }
        sub.assert_eq(bad_byte, -1, "all 1,572,864 payload bytes match pattern");
        sess.close();
        sub.assert_true(thread_wait(th), "server verified 4 MiB window, 32 KiB frames, and batched WINDOW_UPDATE");
    };
}

// ---- Test 2: 16 concurrent streams via send_batch over 1 shared H2 socket --

fn decode_req_path_from_headers(
    dec_dt:  http2::DynamicTable&,
    hdr:     const http2::FrameHeader&,
    pay:     const u8[:],
    out_buf: u8[..256]&,
) -> bool {
    let frag, ferr = http2::extract_headers_frame_payload(hdr, pay);
    guard ferr == rfc::H2_ERR_NO_ERROR else { return false; }
    var pseudo = http2::PseudoHeaders { .. };
    var hmap = http::HeaderMap { .. };
    guard wire::decode_hpack_to_map(dec_dt, frag, pseudo, hmap, 65535, false) == rfc::H2_ERR_NO_ERROR else {
        return false;
    }
    return out_buf.try_set(pseudo.path[..]);
}

fn srv_send_interleaved_mux_batch(
    cfd:   i64,
    slot:  u16,
    sids:  const u32[:],
    paths: const u8[..64][:],
) {
    let n = sids.len;
    var wire_out: u8[>..] = [];
    // Send PING mid-flight to verify control-frame handling inside unified demux loop.
    let ping_opaque: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
    var ping_buf: u8[..32] = [];
    assert(wire::encode_ping_frame(ping_opaque, false, ping_buf));
    wire_out.append(ping_buf[..]);

    // Send HEADERS in reverse order, then 2 interleaved DATA chunks per stream.
    var h_buf: u8[..128] = [];
    for k in n {
        let idx = n - 1 - k;
        guard idx >= 0 && idx < sids.len else { break; }
        h_buf.clear();
        assert(build_h2_resp_headers_frame(sids[idx], 200, false, h_buf));
        wire_out.append(h_buf[..]);
    }
    var d_buf: u8[..256] = [];
    for k in n {
        guard k < sids.len && k < paths.len else { break; }
        d_buf.clear();
        assert(wire::encode_data_frame(sids[k], "mux:", false, d_buf));
        wire_out.append(d_buf[..]);
    }
    for k in n {
        let idx = n - 1 - k;
        guard idx >= 0 && idx < sids.len && idx < paths.len else { break; }
        d_buf.clear();
        assert(wire::encode_data_frame(sids[idx], paths[idx][..], true, d_buf));
        wire_out.append(d_buf[..]);
    }
    assert(tls::transport_send(cfd, slot, wire_out[..]) == wire_out.len);
}

thread_fn srv_mux_16_streams_worker(lst_fd: i64) {
    let tls_cfg, _ = make_test_server_tls_cfg(0x52, "h2");
    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    assert(tls_read_exact_srv(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE);
    let srv_s: wire::WireSetting[1] = [
        wire::WireSetting { id: rfc::H2_SETTING_MAX_CONCURRENT_STREAMS, val: 16 },
    ];
    var set_wire: u8[..64] = [];
    assert(wire::encode_settings_frame(srv_s[..], set_wire));
    assert(tls::transport_send(cfd, slot, set_wire[..]) == set_wire.len);

    var dec_dt = http2::new_dynamic_table(4096);
    var hdr = http2::FrameHeader { .. };
    var pay:      u8[>..]   = [];
    var path_tmp: u8[..256] = [];

    // Serve batch 1 (16 concurrent streams) then batch 2 (8 concurrent streams) on the SAME socket.
    let batch_sizes: i64[2] = [16, 8];
    var saw_ping_ack = false;
    for want in batch_sizes {
        var sids:  u32[..24]      = [];
        var paths: u8[..64][..24] = [];
        while sids.len < want {
            assert(tls_read_h2_frame_srv(cfd, slot, hdr, pay));
            if hdr.frame_type == rfc::H2_FRAME_PING && (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
                saw_ping_ack = true;
            } else if hdr.frame_type == rfc::H2_FRAME_HEADERS {
                assert(decode_req_path_from_headers(dec_dt, hdr, pay[..], path_tmp));
                var p64: u8[..64] = [];
                assert(p64.try_set(path_tmp[..]));
                assert(sids.try_push(hdr.stream_id) && paths.try_push(p64));
            }
        }
        srv_send_interleaved_mux_batch(cfd, slot, sids[..], paths[..]);
    }
    while !saw_ping_ack {
        if !tls_read_h2_frame_srv(cfd, slot, hdr, pay) { break; }
        if hdr.frame_type == rfc::H2_FRAME_PING && (hdr.flags & rfc::H2_FLAG_ACK) != 0 {
            saw_ping_ack = true;
        }
    }
    assert(saw_ping_ack);
}

fn test_send_batch_16_concurrent_single_socket(t: lit::T&) {
    t.run("16 concurrent requests via send_batch share conn_count == 1 and reuse pooled H2 socket") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen mux16");
        defer net::tcp_close(lst);
        let port = net::tcp_getsockname_port(lst);
        let _, cert_der = make_test_server_tls_cfg(0x52, "h2");
        let th = thread_spawn(srv_mux_16_streams_worker, lst);

        var sess = build_test_session(cert_der[..], fingerprint::Profile.None);
        defer sess.close();
        var reqs: client::BatchRequest[..16] = [];
        for i in 16 {
            var u: u8[..128] = "https://localhost:";
            port.format_i64_dec(u);
            let _ = u.try_append("/item/");
            i.format_i64_dec(u);
            sub.assert_true(reqs.try_push(client::new_batch_request("GET", u[..])), "push req");
        }
        var res = client::BatchResult { .. };
        let ok1 = client::send_batch(sess, reqs[..], res);
        sub.assert_true(ok1, "16-request send_batch succeeded");
        sub.assert_eq(res.conn_count, 1, "all 16 concurrent streams shared conn_count == 1");
        sub.assert_eq(res.stream_count, 16, "opened 16 H2 streams");
        sub.assert_eq(sess.pool.conns.len, 1, "pool holds 1 shared H2 socket");
        for i in 16 {
            sub.assert_eq(res.items[i].status_code, 200, "stream status 200");
            var expect_b: u8[..64] = "mux:/item/";
            i.format_i64_dec(expect_b);
            sub.assert_bytes_eq(client::batch_body(res, i), expect_b[..], "demuxed body matches stream");
        }

        // Second batch of 8 reuses the exact same pooled H2 socket.
        var res2 = client::BatchResult { .. };
        let ok2 = client::send_batch(sess, reqs[..8], res2);
        sub.assert_true(ok2, "second send_batch reused pooled H2 socket");
        sub.assert_eq(res2.conn_count, 1, "second batch used conn_count == 1");
        sub.assert_eq(sess.pool.conns.len, 1, "pool still holds 1 socket");
        sub.assert_true(thread_wait(th), "server handled both batches on 1 socket + PING ACK");
    };
}

// ---- Test 3: RST_STREAM isolation on one stream ----------------------------

thread_fn srv_rst_stream_isolation_worker(lst_fd: i64) {
    let tls_cfg, _ = make_test_server_tls_cfg(0x53, "h2");
    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    assert(tls_read_exact_srv(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE);
    var dec_dt = http2::new_dynamic_table(4096);
    var hdr = http2::FrameHeader { .. };
    var pay:      u8[>..]   = [];
    var sids:     u32[..8]  = [];
    var path_tmp: u8[..256] = [];
    while sids.len < 8 {
        assert(tls_read_h2_frame_srv(cfd, slot, hdr, pay));
        if hdr.frame_type == rfc::H2_FRAME_HEADERS {
            assert(decode_req_path_from_headers(dec_dt, hdr, pay[..], path_tmp));
            assert(sids.try_push(hdr.stream_id));
        }
    }

    var out: u8[>..]   = [];
    var tmp: u8[..128] = [];
    for sid, idx in sids {
        tmp.clear();
        if idx == 2 {
            assert(wire::encode_rst_stream_frame(sid, rfc::H2_ERR_CANCEL, tmp));
        } else {
            assert(build_h2_resp_headers_frame(sid, 200, false, tmp));
            var b: u8[..32] = "ok-";
            idx.format_i64_dec(b);
            assert(wire::encode_data_frame(sid, b[..], true, tmp));
        }
        out.append(tmp[..]);
    }
    assert(tls::transport_send(cfd, slot, out[..]) == out.len);
}

fn test_rst_stream_isolation(t: lit::T&) {
    t.run("RST_STREAM on stream 5 fails only that item while all 7 sibling streams succeed") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen rst");
        defer net::tcp_close(lst);
        let port = net::tcp_getsockname_port(lst);
        let _, cert_der = make_test_server_tls_cfg(0x53, "h2");
        let th = thread_spawn(srv_rst_stream_isolation_worker, lst);

        var sess = build_test_session(cert_der[..], fingerprint::Profile.None);
        defer sess.close();
        var reqs: client::BatchRequest[..8] = [];
        for i in 8 {
            var u: u8[..128] = "https://localhost:";
            port.format_i64_dec(u);
            let _ = u.try_append("/rst/");
            i.format_i64_dec(u);
            sub.assert_true(reqs.try_push(client::new_batch_request("GET", u[..])), "push req");
        }
        var res = client::BatchResult { .. };
        let all_ok = client::send_batch(sess, reqs[..], res);
        sub.assert_false(all_ok, "batch reports false because 1 stream was reset");
        sub.assert_eq(res.conn_count, 1, "still 1 shared connection");
        sub.assert_false(http::ok(res.items[2].err), "reset stream 5 carries error");
        sub.assert_bytes_eq(http::find_header(res.items[2].trailers, "x-wing-h2-rst-code"), "8", "RST CANCEL code recorded");
        for i in 8 {
            if i == 2 { continue; }
            sub.assert_true(http::ok(res.items[i].err), "sibling stream has no error");
            sub.assert_eq(res.items[i].status_code, 200, "sibling status 200");
            var expect_b: u8[..32] = "ok-";
            i.format_i64_dec(expect_b);
            sub.assert_bytes_eq(client::batch_body(res, i), expect_b[..], "sibling body intact");
        }
        sub.assert_true(thread_wait(th), "rst server worker finished");
    };
}

// ---- Test 4: GOAWAY clean retry for higher stream IDs ----------------------

fn srv_handle_goaway_conn(
    cfd:          i64,
    slot:         u16,
    want_streams: i64,
    send_goaway:  bool,
) {
    var preface: u8[24] = [0; 24];
    assert(tls_read_exact_srv(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE);
    var dec_dt = http2::new_dynamic_table(4096);
    var hdr = http2::FrameHeader { .. };
    var pay:   u8[>..]       = [];
    var sids:  u32[..8]      = [];
    var paths: u8[..64][..8] = [];
    var p_tmp: u8[..256]     = [];
    while sids.len < want_streams {
        assert(tls_read_h2_frame_srv(cfd, slot, hdr, pay));
        if hdr.frame_type == rfc::H2_FRAME_HEADERS {
            assert(decode_req_path_from_headers(dec_dt, hdr, pay[..], p_tmp));
            var p64: u8[..64] = [];
            assert(p64.try_set(p_tmp[..]));
            assert(sids.try_push(hdr.stream_id) && paths.try_push(p64));
        }
    }
    var out: u8[>..]   = [];
    var tmp: u8[..128] = [];
    let serve_n = if send_goaway { 4 } else { sids.len };
    if send_goaway {
        let ga_hdr = wire::WireFrameHeader {
            length:     8,
            frame_type: rfc::H2_FRAME_GOAWAY,
            flags:      rfc::H2_FLAG_NONE,
            stream_id:  0,
        };
        assert(wire::encode_frame_header(ga_hdr, tmp));
        tmp.append_u32_be(sids[3] & rfc::H2_MAX_STREAM_ID);
        tmp.append_u32_be(rfc::H2_ERR_NO_ERROR);
        out.append(tmp[..]);
    }
    for i in serve_n {
        guard i < sids.len && i < paths.len else { break; }
        tmp.clear();
        assert(build_h2_resp_headers_frame(sids[i], 200, false, tmp));
        assert(wire::encode_data_frame(sids[i], paths[i][..], true, tmp));
        out.append(tmp[..]);
    }
    assert(tls::transport_send(cfd, slot, out[..]) == out.len);
}

thread_fn srv_goaway_retry_worker(lst_fd: i64) {
    let tls_cfg, _ = make_test_server_tls_cfg(0x54, "h2");
    // Connection 1: serves streams 1..7 and sends GOAWAY(last_stream_id = 7) refusing 9..15.
    let c1 = net::tcp_accept(lst_fd, 5000);
    guard c1 > 0 else { return; }
    let s1, ok1 = tls::server_handshake(c1, tls_cfg);
    guard ok1 else { net::tcp_close(c1); return; }
    srv_handle_goaway_conn(c1, s1, 8, true);
    tls::transport_close(c1, s1);

    // Connection 2: serves the 4 retried streams cleanly.
    let c2 = net::tcp_accept(lst_fd, 5000);
    guard c2 > 0 else { return; }
    let s2, ok2 = tls::server_handshake(c2, tls_cfg);
    guard ok2 else { net::tcp_close(c2); return; }
    srv_handle_goaway_conn(c2, s2, 4, false);
    tls::transport_close(c2, s2);
}

fn test_goaway_retry_higher_stream_ids(t: lit::T&) {
    t.run("GOAWAY(last_stream_id=7) completes streams 1..7 and cleanly retries streams 9..15") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen goaway");
        defer net::tcp_close(lst);
        let port = net::tcp_getsockname_port(lst);
        let _, cert_der = make_test_server_tls_cfg(0x54, "h2");
        let th = thread_spawn(srv_goaway_retry_worker, lst);

        var sess = build_test_session(cert_der[..], fingerprint::Profile.None);
        defer sess.close();
        var reqs: client::BatchRequest[..8] = [];
        for i in 8 {
            var u: u8[..128] = "https://localhost:";
            port.format_i64_dec(u);
            let _ = u.try_append("/ga/");
            i.format_i64_dec(u);
            sub.assert_true(reqs.try_push(client::new_batch_request("GET", u[..])), "push req");
        }
        var res = client::BatchResult { .. };
        let ok = client::send_batch(sess, reqs[..], res);
        sub.assert_true(ok, "all 8 requests succeeded after GOAWAY retry");
        sub.assert_eq(res.goaway_retries, 4, "4 higher-ID streams retried on GOAWAY");
        sub.assert_eq(res.conn_count, 2, "opened 2nd H2 socket for GOAWAY retry");
        for i in 8 {
            sub.assert_eq(res.items[i].status_code, 200, "item status 200");
            var expect_b: u8[..32] = "/ga/";
            i.format_i64_dec(expect_b);
            sub.assert_bytes_eq(client::batch_body(res, i), expect_b[..], "item body matches path");
        }
        sub.assert_true(thread_wait(th), "goaway retry server worker finished");
    };
}

// ---- Test 5: Custom fingerprint h2_cfg preserved verbatim ------------------

fn test_custom_h2_fingerprint_preserved_verbatim(t: lit::T&) {
    t.run("Custom h2_cfg settings and window_update are emitted verbatim without default overrides") { sub =>
        // Profile A: custom settings + explicit window_update = 98304.
        var cfg_a = fingerprint::H2WireConfig { window_update: 98304, .. };
        sub.assert_true(cfg_a.settings.try_push(fingerprint::AkamaiSetting { id: 1, val: 8192 }), "s1");
        sub.assert_true(cfg_a.settings.try_push(fingerprint::AkamaiSetting { id: 2, val: 0 }), "s2");
        sub.assert_true(cfg_a.settings.try_push(fingerprint::AkamaiSetting { id: 4, val: 131072 }), "s4");
        sub.assert_true(cfg_a.settings.try_push(fingerprint::AkamaiSetting { id: 5, val: 16384 }), "s5");
        var wire_a: u8[..256] = [];
        sub.assert_true(client_internal::encode_h2_preface_shaping(cfg_a, wire_a), "encode custom A");

        // 24 (preface) + 9 + 4*6 (SETTINGS) + 9 + 4 (WINDOW_UPDATE) = 70 bytes exact.
        sub.assert_eq(wire_a.len, 70, "exact custom preface wire length");
        let sh, err_s = http2::parse_frame_header(wire_a[24..], 16384);
        sub.assert_eq(err_s, rfc::H2_ERR_NO_ERROR, "parse custom SETTINGS hdr");
        sub.assert_eq(sh.length, 24, "exact 4 settings emitted (no default overrides)");
        sub.assert_eq(goose_core::read_be_u16(wire_a[..], 33), 1, "setting 0 id == 1");
        sub.assert_eq(goose_core::read_be_u32(wire_a[..], 35), 8192, "setting 0 val == 8192");
        sub.assert_eq(goose_core::read_be_u16(wire_a[..], 45), 4, "setting 2 id == 4");
        sub.assert_eq(goose_core::read_be_u32(wire_a[..], 47), 131072, "setting 2 val == 131072 (not 4 MiB)");
        sub.assert_eq(goose_core::read_be_u16(wire_a[..], 51), 5, "setting 3 id == 5");
        sub.assert_eq(goose_core::read_be_u32(wire_a[..], 53), 16384, "setting 3 val == 16384 (not 32 KiB)");
        let wh, err_w = http2::parse_frame_header(wire_a[57..], 16384);
        sub.assert_eq(err_w, rfc::H2_ERR_NO_ERROR, "parse custom WU hdr");
        sub.assert_eq(wh.frame_type, rfc::H2_FRAME_WINDOW_UPDATE, "WINDOW_UPDATE present");
        sub.assert_eq(goose_core::read_be_u32(wire_a[..], 66), 98304, "exact custom window_update == 98304");

        // Profile B: custom settings + window_update = 0 -> MUST NOT inject stream-0 WINDOW_UPDATE.
        var cfg_b = fingerprint::H2WireConfig { window_update: 0, .. };
        sub.assert_true(cfg_b.settings.try_push(fingerprint::AkamaiSetting { id: 2, val: 0 }), "b_s2");
        var wire_b: u8[..256] = [];
        sub.assert_true(client_internal::encode_h2_preface_shaping(cfg_b, wire_b), "encode custom B");
        sub.assert_eq(wire_b.len, 39, "custom profile with window_update=0 emits no extra WINDOW_UPDATE");
    };
}

// ---- Test 6: Clean HTTP/1.1 fallback in send_batch -------------------------

thread_fn srv_h1_fallback_worker(lst_fd: i64) {
    let tls_cfg, _ = make_test_server_tls_cfg(0x55, "http/1.1");
    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var rx:      u8[>..]  = [];
    var scratch: u8[4096] = [0; 4096];
    for i in 4 {
        while goose_core::fast_find_crlfcrlf(rx[..]) < 0 {
            let n = tls::transport_recv_slice(cfd, slot, scratch[..], 5000);
            guard n > 0 && n <= scratch.len else { return; }
            rx.append(scratch[..n]);
        }
        let sep = goose_core::fast_find_crlfcrlf(rx[..]);
        rx.compact_wire_buffer(sep + 4);
        var resp: u8[..256] = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nh1-";
        i.format_i64_dec(resp);
        assert(tls::transport_send(cfd, slot, resp[..]) == resp.len);
    }
}

fn test_send_batch_h1_fallback(t: lit::T&) {
    t.run("send_batch falls back cleanly to keep-alive HTTP/1.1 when server negotiates http/1.1") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen h1");
        defer net::tcp_close(lst);
        let port = net::tcp_getsockname_port(lst);
        let _, cert_der = make_test_server_tls_cfg(0x55, "http/1.1");
        let th = thread_spawn(srv_h1_fallback_worker, lst);

        var sess = build_test_session(cert_der[..], fingerprint::Profile.None);
        defer sess.close();
        var reqs: client::BatchRequest[..4] = [];
        for i in 4 {
            var u: u8[..128] = "https://localhost:";
            port.format_i64_dec(u);
            let _ = u.try_append("/h1/");
            i.format_i64_dec(u);
            sub.assert_true(reqs.try_push(client::new_batch_request("GET", u[..])), "push h1 req");
        }
        var res = client::BatchResult { .. };
        let ok = client::send_batch(sess, reqs[..], res);
        sub.assert_true(ok, "H1.1 fallback batch succeeded");
        sub.assert_eq(res.conn_count, 1, "reused 1 keep-alive H1.1 socket");
        for i in 4 {
            sub.assert_eq(res.items[i].status_code, 200, "h1 status 200");
            sub.assert_bytes_eq(res.items[i].protocol[..], "HTTP/1.1", "h1 protocol recorded");
            var expect_b: u8[..16] = "h1-";
            i.format_i64_dec(expect_b);
            sub.assert_bytes_eq(client::batch_body(res, i), expect_b[..], "h1 body matches");
        }
        sub.assert_true(thread_wait(th), "h1 fallback server finished");
    };
}

fn main() {
    var runner = lit::new_runner("HTTP/2 Client Flow Control & Concurrent Multiplexing Suite");
    lit::run_case(runner, "1. 1.5 MiB Download with 4 MiB Window & Batched WINDOW_UPDATE", test_large_body_window_and_batched_wu);
    lit::run_case(runner, "2. 16 Concurrent Requests via send_batch Over 1 H2 Socket", test_send_batch_16_concurrent_single_socket);
    lit::run_case(runner, "3. Per-Stream RST_STREAM Isolation", test_rst_stream_isolation);
    lit::run_case(runner, "4. GOAWAY Clean Retry for Unprocessed Stream IDs", test_goaway_retry_higher_stream_ids);
    lit::run_case(runner, "5. Custom Fingerprint h2_cfg Preserved Verbatim", test_custom_h2_fingerprint_preserved_verbatim);
    lit::run_case(runner, "6. Clean HTTP/1.1 Fallback in send_batch", test_send_batch_h1_fallback);
    let ok = lit::finish(runner);
    assert(ok);
}

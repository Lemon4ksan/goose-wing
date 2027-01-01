// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression Suite: HTTP/2 Large Initial Window, Batched Flow-Control,
// Multi-MB / >4096-Frame Recv Loop, Pipelined Stream Multiplexing, and PR #37 Hardening.
//

// Folded Wave-1A flight module from tests/regress_h2_window_recv_test.goose.
namespace flight_h2_window_recv;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace fp = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn h2_tls_read_exact(cfd: i64, slot: u16, dst: u8[:]) -> bool {
    var off: i64 = 0;
    while off < dst.len {
        let n = tls::transport_recv_slice(cfd, slot, dst[off..], 5000);
        guard n > 0 && n <= dst.len - off else { return false; }
        off += n;
    }
    return true;
}

fn h2_tls_read_frame(cfd: i64, slot: u16, out_hdr: http2::FrameHeader&, out_pay: u8[>..]&) -> bool {
    var raw_hdr: u8[9] = [0; 9];
    guard h2_tls_read_exact(cfd, slot, raw_hdr[..]) else { return false; }
    let hdr, h_err = http2::parse_frame_header(raw_hdr[..], 32768);
    guard h_err == rfc::H2_ERR_NO_ERROR else { return false; }
    out_pay.clear();
    if hdr.length > 0 {
        out_pay.resize(hdr.length as i64, 0);
        guard h2_tls_read_exact(cfd, slot, out_pay[..]) else { return false; }
    }
    out_hdr = hdr;
    return true;
}

fn h2_tls_send_all(cfd: i64, slot: u16, data: const u8[:]) -> bool {
    var off: i64 = 0;
    while off < data.len {
        let n = tls::transport_send(cfd, slot, data[off..]);
        guard n > 0 && n <= data.len - off else { return false; }
        off += n;
    }
    return true;
}

thread_fn h2_large_window_multi_mb_worker(lst_fd: i64) {
    let seed: u8[32] = [0x71; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var tls_cfg = tls::ServerHandshakeConfig { priv_seed: seed, .. };
    assert(tls_cfg.cert_der.try_set(cert_der[..]));
    assert(tls_cfg.alpn.try_set("h2"));

    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    guard h2_tls_read_exact(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE else { return; }

    var srv_settings: wire::WireSetting[1] = [
        wire::WireSetting { id: rfc::H2_SETTING_MAX_FRAME_SIZE, val: 16384 },
    ];
    var srv_init: u8[..64] = [];
    assert(wire::encode_settings_frame(srv_settings[..], srv_init));
    guard h2_tls_send_all(cfd, slot, srv_init[..]) else { return; }

    var peer_conn_win:        i64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    var peer_init_stream_win: i64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    var saw_client_init_win = false;
    var saw_client_conn_wu = false;
    var hdr = http2::FrameHeader { .. };
    var pay: u8[>..] = [];

    var s1_opened = false;
    while !s1_opened {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var off: i64 = 0;
            while off + 6 <= pay.len {
                let sid = goose_core::read_be_u16(pay[..], off);
                let sval = goose_core::read_be_u32(pay[..], off + 2) as i64;
                if sid == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
                    peer_init_stream_win = sval;
                    saw_client_init_win = true;
                }
                off += 6;
            }
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack));
            guard h2_tls_send_all(cfd, slot, ack[..]) else { return; }
        } else if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == 0 && pay.len == 4 {
            let inc = (goose_core::read_be_u32(pay[..], 0) & 0x7FFFFFFF) as i64;
            peer_conn_win += inc;
            if inc == client_internal::H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE {
                saw_client_conn_wu = true;
            }
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 {
            s1_opened = true;
        }
    }
    assert(saw_client_init_win && peer_init_stream_win == 4194304);
    assert(saw_client_conn_wu && peer_conn_win == client_internal::H2_DEFAULT_CLIENT_CONN_WINDOW_TOTAL);

    // Send 2.5 MiB (160 x 16384 = 2,621,440 bytes) without waiting for WINDOW_UPDATEs.
    var rsp1: u8[>..] = [];
    let hh1 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
    };
    assert(wire::encode_frame_header(hh1, rsp1) && rsp1.try_push(0x88));
    var blk16k: u8[>..] = [];
    blk16k.resize(16384, 'M');
    var s1_win = peer_init_stream_win;
    for i in 160 {
        assert(peer_conn_win >= 16384 && s1_win >= 16384);
        peer_conn_win -= 16384;
        s1_win -= 16384;
        assert(wire::encode_data_frame(1, blk16k[..], i == 159, rsp1));
    }
    guard h2_tls_send_all(cfd, slot, rsp1[..]) else { return; }

    var s3_opened = false;
    while !s3_opened {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && pay.len == 4 {
            let inc = (goose_core::read_be_u32(pay[..], 0) & 0x7FFFFFFF) as i64;
            if hdr.stream_id == 0 {
                peer_conn_win += inc;
            }
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 {
            s3_opened = true;
        }
    }
    assert(peer_conn_win > 2150400);

    // Send 4,200 x 512-byte DATA frames (= 2,150,400 bytes, exceeding 4096-iteration cap) on stream 3.
    var rsp3: u8[>..] = [];
    let hh3 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
    };
    assert(wire::encode_frame_header(hh3, rsp3) && rsp3.try_push(0x88));
    var blk512: u8[>..] = [];
    blk512.resize(512, 'S');
    for i in 4200 {
        assert(wire::encode_data_frame(3, blk512[..], i == 4199, rsp3));
        if rsp3.len >= 65536 || i == 4199 {
            guard h2_tls_send_all(cfd, slot, rsp3[..]) else { return; }
            rsp3.clear();
        }
    }
}

thread_fn h2_pipelined_mux_worker(lst_fd: i64) {
    let seed: u8[32] = [0x72; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var tls_cfg = tls::ServerHandshakeConfig { priv_seed: seed, .. };
    assert(tls_cfg.cert_der.try_set(cert_der[..]));
    assert(tls_cfg.alpn.try_set("h2"));

    let cfd = net::tcp_accept(lst_fd, 5000);
    guard cfd > 0 else { return; }
    let slot, ok_hs = tls::server_handshake(cfd, tls_cfg);
    guard ok_hs else { net::tcp_close(cfd); return; }
    defer tls::transport_close(cfd, slot);

    var preface: u8[24] = [0; 24];
    guard h2_tls_read_exact(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE else { return; }

    var hdr = http2::FrameHeader { .. };
    var pay: u8[>..] = [];
    loop {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack));
            guard h2_tls_send_all(cfd, slot, ack[..]) else { return; }
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 {
            break;
        }
    }

    var chunk_a: u8[>..] = [];
    chunk_a.resize(16384, 'A');
    var part1: u8[>..] = [];
    let hh1 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
    };
    assert(wire::encode_frame_header(hh1, part1) && part1.try_push(0x88));
    var d1: u8[>..] = [];
    assert(wire::encode_data_frame(1, chunk_a[..], false, d1));
    part1.append(d1[..8000]);
    guard h2_tls_send_all(cfd, slot, part1[..]) else { return; }

    loop {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 {
            break;
        }
    }

    var chunk_b: u8[>..] = [];
    chunk_b.resize(16384, 'B');
    let hh3 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
    };
    var out2: u8[>..] = [];
    out2.append(d1[8000..]);
    assert(wire::encode_frame_header(hh3, out2) && out2.try_push(0x88));
    for i in 12 {
        assert(wire::encode_data_frame(1, chunk_a[..], i == 11, out2));
        assert(wire::encode_data_frame(3, chunk_b[..], i == 11, out2));
    }
    guard h2_tls_send_all(cfd, slot, out2[..]) else { return; }

    loop {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 5 {
            break;
        }
    }
    var rsp5: u8[..64] = [];
    let hh5 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 5,
    };
    assert(wire::encode_frame_header(hh5, rsp5) && rsp5.try_push(0x88));
    assert(wire::encode_data_frame(5, "stream5_reused", true, rsp5));
    let _ = h2_tls_send_all(cfd, slot, rsp5[..]);
}

fn test_h2_default_preface_large_window(t: lit::T&) {
    t.run("Default H2 preface advertises 4 MiB INITIAL_WINDOW_SIZE, 32 KiB MAX_FRAME_SIZE, and conn WINDOW_UPDATE") { sub =>
        var out: u8[..256] = [];
        let empty_cfg = fp::H2WireConfig { .. };
        sub.assert_true(
            client_internal::encode_h2_preface_shaping(empty_cfg, out),
            "encode_h2_preface_shaping succeeds for empty config",
        );
        sub.assert_true(
            goose_core::starts_with(out[..], rfc::H2_CLIENT_PREFACE[..]),
            "starts with H2_CLIENT_PREFACE",
        );
        var reader = wire::new_wire_h2_frame_reader(out[rfc::H2_CLIENT_PREFACE.len..]);
        sub.assert_true(wire::has_next(reader), "has initial SETTINGS frame");
        let f_set, p_set, ok_set = wire::next_frame(reader);
        sub.assert_true(
            ok_set && f_set.frame_type == rfc::H2_FRAME_SETTINGS && f_set.stream_id == 0,
            "first frame is SETTINGS on stream 0",
        );
        var saw_push_0 = false;
        var saw_win_4m = false;
        var saw_mf_32k = false;
        var off: i64 = 0;
        while off + 6 <= p_set.len {
            let sid = goose_core::read_be_u16(p_set, off);
            let sval = goose_core::read_be_u32(p_set, off + 2);
            if sid == rfc::H2_SETTING_ENABLE_PUSH && sval == 0 { saw_push_0 = true; }
            if sid == rfc::H2_SETTING_INITIAL_WINDOW_SIZE && sval == 4194304 { saw_win_4m = true; }
            if sid == rfc::H2_SETTING_MAX_FRAME_SIZE && sval == 32768 { saw_mf_32k = true; }
            off += 6;
        }
        sub.assert_true(
            saw_push_0 && saw_win_4m && saw_mf_32k,
            "SETTINGS advertises ENABLE_PUSH=0, INITIAL_WINDOW_SIZE=4MiB, MAX_FRAME_SIZE=32KiB",
        );

        sub.assert_true(wire::has_next(reader), "has immediate connection WINDOW_UPDATE");
        let f_wu, p_wu, ok_wu = wire::next_frame(reader);
        sub.assert_true(
            ok_wu && f_wu.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && f_wu.stream_id == 0 && p_wu.len == 4,
            "second frame is stream-0 WINDOW_UPDATE",
        );
        let inc = goose_core::read_be_u32(p_wu, 0) & 0x7FFFFFFF;
        sub.assert_eq(
            inc as i64,
            client_internal::H2_DEFAULT_CLIENT_CONN_WINDOW_UPDATE as i64,
            "connection WINDOW_UPDATE bumps conn window to 15 MiB",
        );
    };
}

fn test_h2_flow_control_batching_and_overflow(t: lit::T&) {
    t.run("credit_h2_data_window handles small windows, overflow bounds, and stream_ended conn WU flush") { sub =>
        // 1. CodeRabbit #2: custom small INITIAL_WINDOW_SIZE=16384 flushes immediately on 16384B DATA!
        let test_slot: i32 = 62;
        client_internal::mux_reset_slot(test_slot);
        defer client_internal::mux_reset_slot(test_slot);
        client_internal::g_h2_mux_local_init_win[test_slot] = 16384;
        client_internal::g_h2_mux_local_conn_win[test_slot] = 65535;
        var small_st = client_internal::H2RecvState { hpack_idx: test_slot, got_hdrs: true, .. };
        var small_ctrl: u8[..256] = [];
        sub.assert_true(
            client_internal::credit_h2_data_window(1, 16384, false, small_st, small_ctrl),
            "small-window 16384B DATA credit succeeds",
        );
        sub.assert_eq(small_ctrl.len, 13, "small 16384B window flushes stream WU immediately (threshold=8192)");
        sub.assert_eq(goose_core::read_be_u32(small_ctrl[..], 5) as i64, 1, "flushed WU targets stream 1");
        sub.assert_eq(goose_core::read_be_u32(small_ctrl[..], 9) as i64, 16384, "flushed stream WU = 16384");
        sub.assert_eq(small_st.pending_stream_wu as i64, 0, "pending_stream_wu cleared after flush");

        // 2. Overflow protection near H2_MAX_WINDOW_SIZE (0x7FFFFFFF) with end_d=true.
        var ov_state = client_internal::H2RecvState {
            defer_window_updates: true,
            pending_conn_wu:      rfc::H2_MAX_WINDOW_SIZE - 10,
            pending_stream_wu:    rfc::H2_MAX_WINDOW_SIZE - 10,
            ..
        };
        var ov_ctrl: u8[..256] = [];
        sub.assert_true(
            client_internal::credit_h2_data_window(1, 100, true, ov_state, ov_ctrl),
            "credit near H2_MAX_WINDOW_SIZE succeeds without overflow",
        );
        sub.assert_eq(ov_ctrl.len, 13, "only conn WU flushed on end_d=true (no closed-stream WU)");
        sub.assert_eq(
            goose_core::read_be_u32(ov_ctrl[..], 9) as i64,
            (rfc::H2_MAX_WINDOW_SIZE - 10) as i64,
            "flushed conn WU stays <= H2_MAX_WINDOW_SIZE",
        );
        sub.assert_eq(ov_state.pending_conn_wu as i64, 100, "remainder 100 queued in pending_conn_wu");
        sub.assert_eq(ov_state.pending_stream_wu as i64, 0, "pending_stream_wu stays 0 on end_d");

        // 3. flush_h2_realtime_window_updates flushes pending_conn and clears pending_strm on stream_ended=true.
        let vslot, ok_vp = net::alloc_virtual_pipe_slot();
        sub.require_true(ok_vp);
        let fd_cli = net::virtual_pipe_to_fd(vslot, false);
        let fd_srv = net::virtual_pipe_to_fd(vslot, true);
        defer net::fd_close(fd_cli);
        defer net::fd_close(fd_srv);
        var vp_conn = net::PooledConnection {
            transport:  net::Transport.Tcp { fd: fd_cli },
            hpack_slot: test_slot as i16,
            ..
        };
        var p_conn: u32 = 4096;
        var p_strm: u32 = 4096;
        sub.assert_true(
            client_internal::flush_h2_realtime_window_updates(vp_conn, 1, p_conn, p_strm, true),
            "flush_h2_realtime_window_updates succeeds on stream_ended=true",
        );
        sub.assert_eq(p_conn as i64, 0, "pending_conn flushed on stream_ended");
        sub.assert_eq(p_strm as i64, 0, "pending_strm cleared on stream_ended");
        var wu_wire: u8[32] = [0; 32];
        let wn = net::fd_recv(fd_srv, wu_wire[..], 500);
        sub.assert_eq(wn, 13, "emitted exactly 1 connection WINDOW_UPDATE frame on stream_ended");
        sub.assert_eq(goose_core::read_be_u32(wu_wire[..], 5) as i64, 0, "WU targets stream 0");
        sub.assert_eq(goose_core::read_be_u32(wu_wire[..], 9) as i64, 4096, "WU increments by 4096");
    };
}

fn test_live_h2_multi_mb_and_over_4096_frames(t: lit::T&) {
    t.run("Live TLS+H2 downloads 2.5 MiB without window stall and >4096 frames on reused conn") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x71; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_large_window_multi_mb_worker, lst);

        var sess = client::new_session(client::Config {
            profile:                fp::Profile.None,
            tls_backend:            tls::TlsBackendKind.PureGoose,
            enable_protocol_racing: false,
            enable_altsvc:          false,
            timeout_ms:             10000,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sub.assert_true(client::add_trust_anchor_cert_der(sess, cert_der[..]), "trust");

        var url1: u8[..128] = "https://localhost:";
        port.format_i64_dec(url1);
        let _ = url1.try_append("/asset-25mb.js");
        let r1, e1 = sess.get(url1[..]);
        sub.assert_true(http::ok(e1) && r1.status_code == 200, "2.5 MiB H2 GET ok");
        sub.assert_eq(r1.protocol[..], "HTTP/2", "negotiated HTTP/2");
        sub.assert_eq(r1.body.len, 2621440, "received full 2.5 MiB body");

        var url2: u8[..128] = "https://localhost:";
        port.format_i64_dec(url2);
        let _ = url2.try_append("/many-frames.css");
        let r2, e2 = sess.get(url2[..]);
        sub.assert_true(http::ok(e2) && r2.status_code == 200, "4200-frame H2 GET on reused conn ok");
        sub.assert_eq(r2.body.len, 2150400, "received all 4200 x 512B frames");
        sub.assert_eq(sess.pool.conns.len, 1, "reused single pooled H2 connection");
        sub.assert_eq(sess.pool.conns[0].use_count, 2, "pooled H2 connection use_count == 2");

        sub.assert_true(thread_wait(th), "server worker verified 4 MiB preface + window updates");
        net::tcp_close(lst);
    };
}

fn drain_h2_stream(
    sess:     client::Session&,
    s:        client::ResponseStream&,
    sig:      const client::AbortSignal&,
    exp_byte: u8,
) -> i64, bool {
    var total: i64       = 0;
    var buf:   u8[32768] = [0; 32768];
    var all_match = true;
    loop {
        let n, st = client::read_response_stream_chunk(sess, s, buf[..], sig);
        if st == client::ResponseStreamReadStatus.Data {
            for idx in n {
                if buf[idx] != exp_byte { all_match = false; break; }
            }
            total += n;
            continue;
        }
        let ok = st == client::ResponseStreamReadStatus.Eof && all_match;
        client::close_response_stream(sess, s);
        return total, ok;
    }
}

fn test_live_h2_pipelined_mux_streams(t: lit::T&) {
    t.run("Pipelined open_response_stream multiplexes split/interleaved frames then reuses conn") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x72; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_pipelined_mux_worker, lst);

        var sess = client::new_session(client::Config {
            profile:                fp::Profile.None,
            tls_backend:            tls::TlsBackendKind.PureGoose,
            enable_protocol_racing: false,
            enable_altsvc:          false,
            timeout_ms:             5000,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sub.assert_true(client::add_trust_anchor_cert_der(sess, cert_der[..]), "trust");

        var base: u8[..128] = "https://localhost:";
        port.format_i64_dec(base);
        var u1: u8[..160] = [];
        let _ = u1.try_append(base[..]);
        let _ = u1.try_append("/s1");
        var u2: u8[..160] = [];
        let _ = u2.try_append(base[..]);
        let _ = u2.try_append("/s3");
        var u3: u8[..160] = [];
        let _ = u3.try_append(base[..]);
        let _ = u3.try_append("/s5");

        let sig = client::AbortSignal { .. };
        var s1 = client::ResponseStream { .. };
        var s2 = client::ResponseStream { .. };
        let req1 = http::new_get(u1[..]);
        let req2 = http::new_get(u2[..]);
        let e1 = client::open_response_stream(sess, req1, sig, s1);
        sub.assert_true(http::ok(e1) && s1.h2_stream_id == 1, "stream 1 opened");
        let e2 = client::open_response_stream(sess, req2, sig, s2);
        sub.assert_true(http::ok(e2) && s2.h2_stream_id == 3, "stream 3 opened while stream 1 open with split frame");

        let b1, ok1 = drain_h2_stream(sess, s1, sig, 'A');
        let b2, ok2 = drain_h2_stream(sess, s2, sig, 'B');
        sub.assert_true(ok1 && b1 == 13 * 16384, "stream 1 received all 13x16KiB 'A' frames");
        sub.assert_true(ok2 && b2 == 12 * 16384, "stream 3 received all 12x16KiB 'B' frames");

        let r5, e5 = sess.get(u3[..]);
        sub.assert_true(http::ok(e5) && r5.status_code == 200, "stream 5 GET on reused conn ok");
        sub.assert_bytes_eq(r5.body[..], "stream5_reused", "stream 5 body ok");
        sub.assert_eq(sess.pool.conns.len, 1, "all 3 streams shared 1 pooled connection");

        sub.assert_true(thread_wait(th), "mux worker finished cleanly");
        net::tcp_close(lst);
    };
}

fn test_pr37_coderabbit_mux_capacity_and_raw_only_mode(t: lit::T&) {
    t.run("CodeRabbit #1/#5: 5 MiB mux queue capacity and MuxRawOnly skips deferred response HEADERS") { sub =>
        let slot_i: i32 = 63;
        client_internal::mux_reset_slot(slot_i);
        defer client_internal::mux_reset_slot(slot_i);

        // CodeRabbit #1: queueing 70 x 16 KiB (~1.12 MiB > old 1 MiB cap) succeeds without mux overflow.
        var blk16k: u8[16384] = ['Z'; 16384];
        let dh = http2::FrameHeader {
            length:     16384,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      0,
            stream_id:  1,
        };
        for _ in 70 {
            sub.require_true(client_internal::mux_queue_other_stream_frame(slot_i, dh, blk16k[..]));
        }
        sub.assert_true(
            client_internal::mux_slot_queued_bytes(slot_i) == 70 * (16384 + 9),
            "mux queue retains >1 MiB (70 x 16 KiB DATA + headers) cleanly",
        );
        client_internal::mux_reset_slot(slot_i);

        // CodeRabbit #5: MuxRawOnly skips deferred stream-1 HEADERS and reads WINDOW_UPDATE from shared raw buf.
        let hdr_deferred = http2::FrameHeader {
            length:     1,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      rfc::H2_FLAG_END_HEADERS,
            stream_id:  1,
        };
        let hdr_pay: u8[1] = [0x88];
        sub.require_true(client_internal::mux_queue_other_stream_frame(slot_i, hdr_deferred, hdr_pay[..]));

        var wu_frame: u8[..32] = [];
        sub.require_true(wire::encode_window_update_frame(0, 65536, wu_frame));
        sub.require_true(client_internal::mux_raw_rx_append(slot_i, wu_frame[..]));

        var dummy_conn = net::PooledConnection { hpack_slot: slot_i as i16, .. };
        var dummy_stream = client::ResponseStream { h2_stream_id: 1, .. };
        let sig = client::AbortSignal { .. };
        var got_hdr = http2::FrameHeader { .. };
        var got_pay: u8[..32768] = [];
        let ok_raw, ab_raw = client_internal::read_h2_frame_abortable(
            dummy_conn, dummy_stream, 1000, sig, got_hdr, got_pay, 0, client_internal::H2FrameReadMode.MuxRawOnly,
        );
        sub.assert_true(ok_raw && !ab_raw, "MuxRawOnly reads from shared raw buffer");
        sub.assert_eq(got_hdr.frame_type as i64, rfc::H2_FRAME_WINDOW_UPDATE as i64, "MuxRawOnly popped WINDOW_UPDATE");
        sub.assert_eq(got_hdr.stream_id as i64, 0, "MuxRawOnly WINDOW_UPDATE is stream 0");

        let ok_q, ab_q = client_internal::read_h2_frame_abortable(
            dummy_conn, dummy_stream, 1000, sig, got_hdr, got_pay, 0, client_internal::H2FrameReadMode.MuxWithQueued,
        );
        sub.assert_true(ok_q && !ab_q, "MuxWithQueued pops deferred stream-1 HEADERS afterwards");
        sub.assert_eq(got_hdr.frame_type as i64, rfc::H2_FRAME_HEADERS as i64, "deferred HEADERS preserved");
        sub.assert_eq(got_hdr.stream_id as i64, 1, "deferred HEADERS is stream 1");
    };
}

fn run() -> i32 {
    let _ = net::tcp_init();
    var runner = lit::new_runner("HTTP/2 Large Window, Recv Loop & Pipelined Mux Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. H2 Default Preface 4 MiB Window", test_h2_default_preface_large_window);
    lit::run_case(runner, "2. H2 Flow Control Batching, Small-Window Flush & Overflow", test_h2_flow_control_batching_and_overflow);
    lit::run_case(runner, "3. Live H2 2.5 MiB & >4096-Frame Recv", test_live_h2_multi_mb_and_over_4096_frames);
    lit::run_case(runner, "4. Live H2 Pipelined Mux Streams", test_live_h2_pipelined_mux_streams);
    lit::run_case(runner, "5. CodeRabbit #1/#5 Mux Capacity & MuxRawOnly Mode", test_pr37_coderabbit_mux_capacity_and_raw_only_mode);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

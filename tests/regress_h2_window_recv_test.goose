// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression Suite: HTTP/2 Large Initial Window, Batched Flow-Control,
// Multi-MB / >4096-Frame Recv Loop, and Pipelined Stream Multiplexing.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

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
    let hdr, h_err = http2::parse_frame_header(raw_hdr[..], 16384);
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

    // Read client SETTINGS, initial WINDOW_UPDATE(0), and stream 1 HEADERS.
    var s1_opened = false;
    while !s1_opened {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var off: i64 = 0;
            while off + 6 <= pay.len {
                let sid = core::read_be_u16(pay[..], off);
                let sval = core::read_be_u32(pay[..], off + 2) as i64;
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
            let inc = (core::read_be_u32(pay[..], 0) & 0x7FFFFFFF) as i64;
            peer_conn_win += inc;
            if inc == 4194304 - 65535 {
                saw_client_conn_wu = true;
            }
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 {
            s1_opened = true;
        }
    }
    assert(saw_client_init_win && peer_init_stream_win == 4194304);
    assert(saw_client_conn_wu && peer_conn_win == 4194304);

    // Send 2.5 MiB (160 x 16384 = 2,621,440 bytes) WITHOUT reading any WINDOW_UPDATEs until
    // all 2.5 MiB is in flight — succeeds ONLY because both conn & stream windows are 4 MiB!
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

    // Wait for stream 3 HEADERS while ingesting client WINDOW_UPDATEs so peer_conn_win stays open.
    var s3_opened = false;
    while !s3_opened {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && pay.len == 4 {
            let inc = (core::read_be_u32(pay[..], 0) & 0x7FFFFFFF) as i64;
            if hdr.stream_id == 0 {
                peer_conn_win += inc;
            }
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 {
            s3_opened = true;
        }
    }
    assert(peer_conn_win == 4194304);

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
    // Wait for stream 1 HEADERS, reply with HEADERS(1) + partial split first DATA frame of stream 1.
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
    // Encode a 16 KiB DATA frame for stream 1, but flush only half of it before stream 3 opens!
    var d1: u8[>..] = [];
    assert(wire::encode_data_frame(1, chunk_a[..], false, d1));
    part1.append(d1[..8000]);
    guard h2_tls_send_all(cfd, slot, part1[..]) else { return; }

    // Wait for stream 3 HEADERS.
    loop {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 {
            break;
        }
    }

    // Finish stream 1's split frame, send more interleaved stream 1 + stream 3 frames!
    var out: u8[>..] = [];
    out.append(d1[8000..]);
    var chunk_b: u8[>..] = [];
    chunk_b.resize(16384, 'B');
    for i in 12 {
        assert(wire::encode_data_frame(1, chunk_a[..], i == 11, out));
        assert(wire::encode_data_frame(3, chunk_b[..], false, out));
    }
    let hh3 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
    };
    // Put HEADERS(3) before the interleaved stream 3 DATA frames!
    var out2: u8[>..] = [];
    out2.append(d1[8000..]);
    assert(wire::encode_frame_header(hh3, out2) && out2.try_push(0x88));
    for i in 12 {
        assert(wire::encode_data_frame(1, chunk_a[..], i == 11, out2));
        assert(wire::encode_data_frame(3, chunk_b[..], i == 11, out2));
    }
    guard h2_tls_send_all(cfd, slot, out2[..]) else { return; }

    // Wait for stream 5 HEADERS on the same pooled connection.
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

thread_fn h2_small_window_worker(lst_fd: i64) {
    let seed: u8[32] = [0x73; 32];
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

    var peer_init_win: i64 = rfc::H2_DEFAULT_WINDOW_SIZE;
    var hdr = http2::FrameHeader { .. };
    var pay: u8[>..] = [];
    var s1_opened = false;
    while !s1_opened {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var off: i64 = 0;
            while off + 6 <= pay.len {
                if core::read_be_u16(pay[..], off) == rfc::H2_SETTING_INITIAL_WINDOW_SIZE {
                    peer_init_win = core::read_be_u32(pay[..], off + 2);
                }
                off += 6;
            }
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack) && h2_tls_send_all(cfd, slot, ack[..]));
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 {
            s1_opened = true;
        }
    }
    assert(peer_init_win == 16384);

    var rsp_h: u8[..32] = [];
    let hh1 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
    };
    assert(wire::encode_frame_header(hh1, rsp_h) && rsp_h.try_push(0x88));
    guard h2_tls_send_all(cfd, slot, rsp_h[..]) else { return; }

    var blk16k: u8[>..] = [];
    blk16k.resize(16384, 'W');
    var stream_win = peer_init_win;
    for i in 4 {
        while stream_win < 16384 {
            guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
            if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == 1 && pay.len == 4 {
                stream_win += core::read_be_u32(pay[..], 0) & 0x7FFFFFFF;
            }
        }
        stream_win -= 16384;
        var df: u8[>..] = [];
        assert(wire::encode_data_frame(1, blk16k[..], i == 3, df));
        guard h2_tls_send_all(cfd, slot, df[..]) else { return; }
    }
}

thread_fn h2_ext_connect_worker(lst_fd: i64) {
    let seed: u8[32] = [0x74; 32];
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

    // Wait for stream 1 HEADERS, send stream 1 HEADERS (body deferred), wait for stream 3 CONNECT.
    var hdr = http2::FrameHeader { .. };
    var pay: u8[>..] = [];
    var s1_sent = false;
    loop {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack) && h2_tls_send_all(cfd, slot, ack[..]));
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 1 && !s1_sent {
            var rsp1: u8[..32] = [];
            let hh1 = wire::WireFrameHeader {
                length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
            };
            assert(wire::encode_frame_header(hh1, rsp1) && rsp1.try_push(0x88));
            guard h2_tls_send_all(cfd, slot, rsp1[..]) else { return; }
            s1_sent = true;
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS && hdr.stream_id == 3 {
            break;
        }
    }

    // Coalesce Extended CONNECT 200 OK (stream 3), a stream-1 DATA frame, AND a stream-3 DATA
    // frame on the wire so trailing bytes stay shared in mux_raw_rx across both streams.
    var wire_out: u8[..256] = [];
    let hh3 = wire::WireFrameHeader {
        length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
    };
    assert(wire::encode_frame_header(hh3, wire_out) && wire_out.try_push(0x88));
    assert(wire::encode_data_frame(1, "RRRRRRRR", true, wire_out));
    assert(wire::encode_data_frame(3, "rt_from_mux", false, wire_out));
    guard h2_tls_send_all(cfd, slot, wire_out[..]) else { return; }

    var saw_rst3 = false;
    var saw_wu0 = false;
    while !saw_rst3 || !saw_wu0 {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { break; }
        if hdr.frame_type == rfc::H2_FRAME_RST_STREAM && hdr.stream_id == 3 {
            saw_rst3 = true;
        } else if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == 0 {
            saw_wu0 = true;
        }
    }
    assert(saw_rst3 && saw_wu0);
}

thread_fn h2_paused_streams_conn_credit_worker(lst_fd: i64) {
    let seed: u8[32] = [0x75; 32];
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

    var blk16k: u8[>..] = [];
    blk16k.resize(16000, 'P');
    var blk16384: u8[>..] = [];
    blk16384.resize(16384, 'Q');

    var hdr = http2::FrameHeader { .. };
    var pay:           u8[>..] = [];
    var peer_conn_win: i64     = rfc::H2_DEFAULT_WINDOW_SIZE;
    var opened:        i64     = 0;
    while opened < 3 {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack) && h2_tls_send_all(cfd, slot, ack[..]));
        } else if hdr.frame_type == rfc::H2_FRAME_HEADERS {
            opened += 1;
            var rsp: u8[>..] = [];
            let hh = wire::WireFrameHeader {
                length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: hdr.stream_id,
            };
            assert(wire::encode_frame_header(hh, rsp) && rsp.try_push(0x88));
            if hdr.stream_id == 5 {
                peer_conn_win -= blk16384.len;
                assert(wire::encode_data_frame(hdr.stream_id, blk16384[..], false, rsp));
            } else {
                peer_conn_win -= blk16k.len;
                assert(wire::encode_data_frame(hdr.stream_id, blk16k[..], false, rsp));
            }
            guard h2_tls_send_all(cfd, slot, rsp[..]) else { return; }
        }
    }
    assert(peer_conn_win == 65535 - 48384);

    // Wait for stream-0 WINDOW_UPDATE flushing combined credit from paused s1 + s3 + s5 (>= 48384).
    var conn_credited: i64 = 0;
    while conn_credited < 48384 {
        guard h2_tls_read_frame(cfd, slot, hdr, pay) else { return; }
        if hdr.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && hdr.stream_id == 0 && pay.len == 4 {
            conn_credited += core::read_be_u32(pay[..], 0) & 0x7FFFFFFF;
        }
    }
    peer_conn_win += conn_credited;
    assert(peer_conn_win >= 65535);

    var fin: u8[..128] = [];
    assert(wire::encode_data_frame(1, "", true, fin));
    assert(wire::encode_data_frame(3, "", true, fin));
    assert(wire::encode_data_frame(5, "done", true, fin));
    let _ = h2_tls_send_all(cfd, slot, fin[..]);
}

fn test_h2_default_preface_large_window(t: lit::T&) {
    t.run("Default H2 preface advertises 4 MiB INITIAL_WINDOW_SIZE and stream-0 WINDOW_UPDATE") { sub =>
        var out: u8[..256] = [];
        let empty_cfg = fp::H2WireConfig { .. };
        sub.assert_true(
            client_internal::encode_h2_preface_shaping(empty_cfg, out),
            "encode_h2_preface_shaping succeeds for empty config",
        );
        sub.assert_true(
            core::starts_with(out[..], rfc::H2_CLIENT_PREFACE[..]),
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
        var off: i64 = 0;
        while off + 6 <= p_set.len {
            let sid = core::read_be_u16(p_set, off);
            let sval = core::read_be_u32(p_set, off + 2);
            if sid == rfc::H2_SETTING_ENABLE_PUSH && sval == 0 { saw_push_0 = true; }
            if sid == rfc::H2_SETTING_INITIAL_WINDOW_SIZE && sval == 4194304 { saw_win_4m = true; }
            off += 6;
        }
        sub.assert_true(saw_push_0 && saw_win_4m, "SETTINGS advertises ENABLE_PUSH=0 and INITIAL_WINDOW_SIZE=4MiB");

        sub.assert_true(wire::has_next(reader), "has immediate connection WINDOW_UPDATE");
        let f_wu, p_wu, ok_wu = wire::next_frame(reader);
        sub.assert_true(
            ok_wu && f_wu.frame_type == rfc::H2_FRAME_WINDOW_UPDATE && f_wu.stream_id == 0 && p_wu.len == 4,
            "second frame is stream-0 WINDOW_UPDATE",
        );
        let inc = core::read_be_u32(p_wu, 0) & 0x7FFFFFFF;
        sub.assert_eq(inc as i64, 4194304 - 65535, "connection WINDOW_UPDATE bumps 65535 -> 4 MiB");
    };
}

fn test_h2_flow_control_batching_and_overflow(t: lit::T&) {
    t.run("credit_h2_data_window and drain_h2_response_frames batch cleanly and prevent H2_MAX_WINDOW_SIZE overflow") { sub =>
        var dummy_conn = net::PooledConnection { .. };
        var enc_dt = http2::new_dynamic_table(4096);
        var dec_dt = http2::new_dynamic_table(4096);
        var resp = http::Response { .. };
        var arena = http::OverflowArena { .. };
        var state = client_internal::H2RecvState { got_hdrs: true, .. };
        var ctrl_out: u8[..4096] = [];

        // 1. Below 32 KiB threshold with END_STREAM=false: deferred in pending_*_wu, no wire WU emitted yet.
        var rx1:   u8[>..] = [];
        var blk8k: u8[>..] = [];
        blk8k.resize(8192, 'a');
        sub.assert_true(wire::encode_data_frame(1, blk8k[..], false, rx1), "encode 8 KiB DATA");
        let st1 = client_internal::drain_h2_response_frames(
            rx1, 1, false, dummy_conn, enc_dt, dec_dt, resp, arena, state, ctrl_out,
        );
        sub.assert_true(st1 == client_internal::H2RecvStatus.Continue, "drain 8 KiB continues");
        sub.assert_eq(ctrl_out.len, 0, "below 32 KiB threshold emits 0 WINDOW_UPDATEs");
        sub.assert_eq(state.pending_conn_wu as i64, 8192, "pending_conn_wu accumulated 8192");
        sub.assert_eq(state.pending_stream_wu as i64, 8192, "pending_stream_wu accumulated 8192");

        // 2. Crossing 32 KiB threshold (3 * 16 KiB = 49152 -> total 57344): flushes 1 conn WU + 1 stream WU.
        var blk16k: u8[>..] = [];
        blk16k.resize(16384, 'b');
        var rx2: u8[>..] = [];
        for _ in 3 {
            sub.assert_true(wire::encode_data_frame(1, blk16k[..], false, rx2), "encode 16 KiB DATA");
        }
        ctrl_out.clear();
        let st2 = client_internal::drain_h2_response_frames(
            rx2, 1, false, dummy_conn, enc_dt, dec_dt, resp, arena, state, ctrl_out,
        );
        sub.assert_true(st2 == client_internal::H2RecvStatus.Continue, "drain 48 KiB continues");
        sub.assert_eq(ctrl_out.len, 26, "flushes exactly 2 coalesced WINDOW_UPDATE frames (conn + stream)");
        sub.assert_eq(core::read_be_u32(ctrl_out[..], 9) as i64, 57344, "coalesced conn WU = 57344");
        sub.assert_eq(core::read_be_u32(ctrl_out[..], 22) as i64, 57344, "coalesced stream WU = 57344");
        sub.assert_eq(state.pending_conn_wu as i64, 0, "pending_conn_wu cleared");
        sub.assert_eq(state.pending_stream_wu as i64, 0, "pending_stream_wu cleared");

        // 3. Overflow protection near H2_MAX_WINDOW_SIZE (0x7FFFFFFF) with end_d=true.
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
            core::read_be_u32(ov_ctrl[..], 9) as i64,
            (rfc::H2_MAX_WINDOW_SIZE - 10) as i64,
            "flushed conn WU stays <= H2_MAX_WINDOW_SIZE",
        );
        sub.assert_eq(ov_state.pending_conn_wu as i64, 100, "remainder 100 queued in pending_conn_wu");
        sub.assert_eq(ov_state.pending_stream_wu as i64, 0, "pending_stream_wu stays 0 on end_d");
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

        // Use Profile.None to explicitly exercise the fallback preface path!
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
        sub.assert_true(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der[..]), "trust");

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
        sub.assert_true(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der[..]), "trust");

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

fn test_h2_mux_4mib_slot_and_small_window(t: lit::T&) {
    t.run("Mux slot queues full 4 MiB + headers, and small INITIAL_WINDOW_SIZE=16384 flushes") { sub =>
        // 1. Align per-slot mux queue with 4 MiB advertised window (256 x 16 KiB + 9B headers = 4,196,608 B).
        client_internal::mux_reset_slot(3);
        var blk16k: u8[>..] = [];
        blk16k.resize(16384, 'Q');
        let fh_s1 = http2::FrameHeader {
            length: 16384, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 1,
        };
        var queued_ok: i64 = 0;
        for _ in 256 {
            if client_internal::mux_queue_other_stream_frame(3, fh_s1, blk16k[..]) {
                queued_ok += 1;
            }
        }
        sub.assert_eq(queued_ok, 256, "per-slot H2 mux queues full 4 MiB + frame headers (exceeds old 1 MiB cap)");
        var drained: u8[>..] = [];
        sub.assert_true(
            client_internal::mux_pop_frames_for_stream(3, 1, drained),
            "pop all 256 queued frames",
        );
        sub.assert_eq(drained.len, 256 * 16393, "popped exact 4 MiB + 256*9 frame bytes");
        client_internal::mux_reset_slot(3);

        // 2. Threshold adapts to custom INITIAL_WINDOW_SIZE (16384 -> 8192) instead of stalling at 32768.
        var small_cfg = fp::H2WireConfig { window_update: 0, .. };
        let _ = small_cfg.settings.try_push(fp::AkamaiSetting {
            id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: 16384,
        });
        sub.assert_eq(
            client_internal::calc_h2_recv_wu_threshold(small_cfg) as i64,
            8192,
            "INITIAL_WINDOW_SIZE=16384 sets recv WU threshold to 8192",
        );
        var std_cfg = fp::H2WireConfig { window_update: 0, .. };
        let _ = std_cfg.settings.try_push(fp::AkamaiSetting {
            id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: 65535,
        });
        sub.assert_eq(
            client_internal::calc_h2_recv_wu_threshold(std_cfg) as i64,
            32767,
            "INITIAL_WINDOW_SIZE=65535 sets recv WU threshold to 32767",
        );

        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x73; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_small_window_worker, lst);

        var sess = client::new_session(client::Config {
            profile:                fp::Profile.Custom,
            tls_backend:            tls::TlsBackendKind.PureGoose,
            enable_protocol_racing: false,
            enable_altsvc:          false,
            timeout_ms:             5000,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sess.profile_spec.kind = fp::Profile.Custom;
        sess.profile_spec.akamai.settings.clear();
        sess.profile_spec.akamai.window_update = 0;
        let _ = sess.profile_spec.akamai.settings.try_push(fp::AkamaiSetting {
            id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: 16384,
        });
        sub.assert_true(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der[..]), "trust");

        var u: u8[..128] = "https://localhost:";
        port.format_i64_dec(u);
        let _ = u.try_append("/small-win");
        let resp, err = sess.get(u[..]);
        sub.assert_true(http::ok(err) && resp.status_code == 200, "64 KiB GET with INITIAL_WINDOW_SIZE=16384 succeeds");
        sub.assert_eq(resp.body.len, 65536, "received full 64 KiB body without WU deadlock");
        sub.assert_true(thread_wait(th), "small window worker ok");
        net::tcp_close(lst);
    };
}

fn test_h2_realtime_mux_raw_and_send_window_pump(t: lit::T&) {
    t.run("Realtime H2 shares mux_raw_rx and pump_h2_stream_send_window preserves deferred HEADERS") { sub =>
        // 1. Live Extended CONNECT leaves trailing bytes in mux_raw_rx and realtime reads from mux_raw_rx.
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x74; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_ext_connect_worker, lst);

        var sess = client::new_session(client::Config {
            profile:                fp::Profile.None,
            tls_backend:            tls::TlsBackendKind.PureGoose,
            enable_protocol_racing: false,
            enable_altsvc:          false,
            timeout_ms:             3000,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sub.assert_true(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der[..]), "trust");

        var u1: u8[..128] = "https://localhost:";
        port.format_i64_dec(u1);
        let _ = u1.try_append("/s1");
        let sig1 = client::AbortSignal { .. };
        var s1 = client::ResponseStream { .. };
        let req1 = http::new_get(u1[..]);
        let e1 = client::open_response_stream(sess, req1, sig1, s1);
        sub.assert_true(http::ok(e1) && s1.h2_stream_id == 1, "stream 1 ResponseStream opened");

        var u: u8[..128] = "https://localhost:";
        port.format_i64_dec(u);
        let _ = u.try_append("/ws");
        let parsed, ok_u = core::parse_url(u[..]);
        sub.assert_true(ok_u == core::UrlParseError.None && parsed.valid, "parse url");
        var cid: i32 = -1;
        var sid: u32 = 0;
        var c_resp = http::Response { .. };
        var out_rx: u8[..65536] = [];
        let req_h = http::HeaderMap { .. };
        let c_err = client_internal::open_h2_extended_connect_stream(
            sess, parsed, req_h, "websocket", cid, sid, c_resp, out_rx,
        );
        sub.assert_true(http::ok(c_err) && cid >= 0 && sid == 3, "open_h2_extended_connect_stream ok");
        sub.assert_eq(out_rx.len, 0, "trailing connection bytes stay in shared mux_raw_rx, not out_rx");

        var rt_buf: u8[>..]     = [];
        var h2_rx:  u8[..65536] = [];
        var p_conn: u32         = 0;
        var p_strm: u32         = 0;
        var peer_eof = false;
        sub.assert_true(
            client_internal::recv_h2_realtime_chunk(
                sess, cid, sid, 1000, h2_rx, p_conn, p_strm, peer_eof, rt_buf,
            ),
            "recv_h2_realtime_chunk reads coalesced DATA from mux_raw_rx",
        );
        sub.assert_bytes_eq(rt_buf[..], "rt_from_mux", "realtime payload read from shared mux_raw_rx");
        client_internal::release_h2_realtime_stream(sess, cid, sid, true, h2_rx[..]);
        let b1, ok1 = drain_h2_stream(sess, s1, sig1, 'R');
        sub.assert_true(ok1 && b1 == 8, "concurrent stream 1 body drained intact via mux after Extended CONNECT");
        sub.assert_true(thread_wait(th), "ext connect worker ok");
        net::tcp_close(lst);

        // 2. pump_h2_stream_send_window_abortable must not pop+requeue deferred HEADERS in a spin loop.
        client_internal::mux_reset_slot(4);
        let dh = http2::FrameHeader {
            length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 5,
        };
        let d_pay: u8[1] = [0x88];
        sub.assert_true(client_internal::mux_queue_other_stream_frame(4, dh, d_pay[..]), "queue deferred HEADERS(5)");
        var wu_wire: u8[..32] = [];
        sub.assert_true(wire::encode_window_update_frame(5, 16384, wu_wire), "encode WINDOW_UPDATE(5)");
        sub.assert_true(client_internal::mux_raw_rx_append(4, wu_wire[..]), "append WINDOW_UPDATE(5) to mux_raw_rx");

        var p_conn_obj = net::PooledConnection {
            hpack_slot:               4,
            next_h2_stream_id:        7,
            h2_peer_conn_send_window: 16384,
            ..
        };
        var s5 = client::ResponseStream { h2_stream_id: 5, read_timeout_ms: 500, .. };
        let sig5 = client::AbortSignal { .. };
        var swin: i64 = 0;
        let w_err = client_internal::pump_h2_stream_send_window_abortable(
            p_conn_obj, 4, 500, sig5, s5, swin,
        );
        sub.assert_true(http::ok(w_err), "pump_h2_stream_send_window_abortable consumes WINDOW_UPDATE without spinning");
        sub.assert_eq(swin, 16384, "stream send window updated to 16384");
        var pop_h = http2::FrameHeader { .. };
        var pop_p: u8[..16384] = [];
        let still_there, pop_ok = client_internal::mux_pop_next_frame_for_stream(4, 5, pop_h, pop_p);
        sub.assert_true(pop_ok && still_there && pop_h.frame_type == rfc::H2_FRAME_HEADERS, "deferred HEADERS(5) preserved");
        client_internal::mux_reset_slot(4);
    };
}

fn read_exact_stream_bytes(
    sess:   client::Session&,
    s:      client::ResponseStream&,
    sig:    const client::AbortSignal&,
    target: i64,
) -> i64 {
    var total: i64       = 0;
    var buf:   u8[16384] = [0; 16384];
    while total < target {
        let want = min(buf.len, target - total);
        let n, st = client::read_response_stream_chunk(sess, s, buf[..want], sig);
        guard st == client::ResponseStreamReadStatus.Data && n > 0 else { break; }
        total += n;
    }
    return total;
}

fn test_h2_paused_streams_shared_conn_credit(t: lit::T&) {
    t.run("Paused streams holding <threshold credit share conn WINDOW_UPDATE flush on 3rd stream") { sub =>
        // 1. Unit check: drain_h2_response_frames combines pre-existing slot conn credit.
        client_internal::mux_reset_slot(5);
        client_internal::g_h2_mux_pending_conn_wu[5] = 20000;
        var dummy_conn = net::PooledConnection { hpack_slot: 5, .. };
        var enc_dt = http2::new_dynamic_table(4096);
        var dec_dt = http2::new_dynamic_table(4096);
        var resp = http::Response { .. };
        var arena = http::OverflowArena { .. };
        var state = client_internal::H2RecvState { got_hdrs: true, hpack_idx: 5, .. };
        var rx:     u8[>..] = [];
        var blk16k: u8[>..] = [];
        blk16k.resize(16384, 'c');
        sub.assert_true(wire::encode_data_frame(3, blk16k[..], false, rx), "encode 16 KiB DATA");
        var ctrl: u8[..256] = [];
        let st = client_internal::drain_h2_response_frames(
            rx, 3, false, dummy_conn, enc_dt, dec_dt, resp, arena, state, ctrl,
        );
        sub.assert_true(st == client_internal::H2RecvStatus.Continue, "drain succeeds");
        sub.assert_eq(ctrl.len, 26, "flushed conn WU + stream WU using combined slot credit");
        sub.assert_eq(core::read_be_u32(ctrl[..], 9) as i64, 36384, "conn WU = 20000 + 16384");
        sub.assert_eq(client_internal::g_h2_mux_pending_conn_wu[5] as i64, 0, "slot conn credit cleared");
        client_internal::mux_reset_slot(5);

        // 2. Live TLS+H2: 2 paused ResponseStreams + 3rd stream flush shared conn credit on 65535 window.
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x75; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_paused_streams_conn_credit_worker, lst);

        var sess = client::new_session(client::Config {
            profile:                fp::Profile.Custom,
            tls_backend:            tls::TlsBackendKind.PureGoose,
            enable_protocol_racing: false,
            enable_altsvc:          false,
            timeout_ms:             5000,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sess.profile_spec.kind = fp::Profile.Custom;
        sess.profile_spec.akamai.settings.clear();
        sess.profile_spec.akamai.window_update = 0;
        let _ = sess.profile_spec.akamai.settings.try_push(fp::AkamaiSetting {
            id: rfc::H2_SETTING_INITIAL_WINDOW_SIZE, val: 65535,
        });
        sub.assert_true(tls::add_trust_anchor_cert_der(sess.trust_store, cert_der[..]), "trust");

        var base: u8[..128] = "https://localhost:";
        port.format_i64_dec(base);
        var u1: u8[..160] = [];
        let _ = u1.try_append(base[..]);
        let _ = u1.try_append("/p1");
        var u3: u8[..160] = [];
        let _ = u3.try_append(base[..]);
        let _ = u3.try_append("/p3");
        var u5: u8[..160] = [];
        let _ = u5.try_append(base[..]);
        let _ = u5.try_append("/p5");

        let sig = client::AbortSignal { .. };
        var s1 = client::ResponseStream { .. };
        var s3 = client::ResponseStream { .. };
        var s5 = client::ResponseStream { .. };
        let req1 = http::new_get(u1[..]);
        let req3 = http::new_get(u3[..]);
        let req5 = http::new_get(u5[..]);

        let oe1 = client::open_response_stream(sess, req1, sig, s1);
        sub.assert_true(http::ok(oe1), "open s1");
        sub.assert_eq(read_exact_stream_bytes(sess, s1, sig, 16000), 16000, "pause s1 after 16000B");

        let oe3 = client::open_response_stream(sess, req3, sig, s3);
        sub.assert_true(http::ok(oe3), "open s3");
        sub.assert_eq(read_exact_stream_bytes(sess, s3, sig, 16000), 16000, "pause s3 after 16000B");

        let oe5 = client::open_response_stream(sess, req5, sig, s5);
        sub.assert_true(http::ok(oe5), "open s5");
        let n5 = read_exact_stream_bytes(sess, s5, sig, 16388);
        sub.assert_eq(n5, 16388, "s5 received 16384+done after shared conn WU flushed");

        var eof_buf: u8[64] = [0; 64];
        let _, st1 = client::read_response_stream_chunk(sess, s1, eof_buf[..], sig);
        let _, st3 = client::read_response_stream_chunk(sess, s3, eof_buf[..], sig);
        let _, st5 = client::read_response_stream_chunk(sess, s5, eof_buf[..], sig);
        sub.assert_true(
            st1 == client::ResponseStreamReadStatus.Eof &&
            st3 == client::ResponseStreamReadStatus.Eof &&
            st5 == client::ResponseStreamReadStatus.Eof,
            "all 3 streams reached EOF cleanly",
        );
        client::close_response_stream(sess, s5);
        client::close_response_stream(sess, s3);
        client::close_response_stream(sess, s1);
        sub.assert_true(thread_wait(th), "paused streams worker verified >= 48384 conn WINDOW_UPDATE");
        net::tcp_close(lst);
    };
}

fn test_h2_large_partial_tail_and_mux_o1_pop(t: lit::T&) {
    t.run("Retain >2048B partial tail in mux_raw_rx and pop queued mux frames in O(1)") { sub =>
        // 1. Completed stream followed by >2048B partial frame of stream 3 succeeds and resumes cleanly.
        client_internal::mux_reset_slot(6);
        var conn = net::PooledConnection {
            hpack_slot:               6,
            next_h2_stream_id:        5,
            h2_peer_conn_send_window: 65535,
            ..
        };
        var s3_pay: u8[>..] = [];
        s3_pay.resize(16384, 'T');
        var s3_frame: u8[>..] = [];
        let hh3 = wire::WireFrameHeader {
            length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
        };
        sub.assert_true(wire::encode_frame_header(hh3, s3_frame) && s3_frame.try_push(0x88), "encode HEADERS(3)");
        sub.assert_true(wire::encode_data_frame(3, s3_pay[..], true, s3_frame), "encode 16KiB DATA(3)");

        var rx_accum: u8[>..] = [];
        let hh1 = wire::WireFrameHeader {
            length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
        };
        sub.assert_true(wire::encode_frame_header(hh1, rx_accum) && rx_accum.try_push(0x88), "encode HEADERS(1)");
        sub.assert_true(wire::encode_data_frame(1, "ok1", true, rx_accum), "encode DATA(1)");
        // Append HEADERS(3) + 4096-byte partial prefix (> conn.rx_buf.cap=2048) of DATA(3)!
        let split_at = 10 + 4096;
        rx_accum.append(s3_frame[..split_at]);

        var resp1 = http::Response { .. };
        var arena1 = http::OverflowArena { .. };
        var st1 = client_internal::H2RecvState { hpack_idx: 6, .. };
        sub.assert_true(
            client_internal::recv_h2_response_loop_with_state(
                conn, 1, false, 1000, resp1, arena1, st1, rx_accum,
            ),
            "stream 1 succeeds even with >2048B partial tail",
        );
        sub.assert_bytes_eq(resp1.body[..], "ok1", "stream 1 body ok");
        sub.assert_eq(conn.rx_buf.len, 0, "conn.rx_buf not overflowed");

        // Append rest of partial DATA(3) into mux_raw_rx and decode stream 3!
        sub.assert_true(
            client_internal::mux_raw_rx_append(6, s3_frame[split_at..]),
            "append remaining partial tail to mux_raw_rx",
        );
        var resp3 = http::Response { .. };
        var arena3 = http::OverflowArena { .. };
        var st3 = client_internal::H2RecvState { hpack_idx: 6, .. };
        var rx3: u8[>..] = [];
        sub.assert_true(
            client_internal::recv_h2_response_loop_with_state(
                conn, 3, false, 1000, resp3, arena3, st3, rx3,
            ),
            "stream 3 resumes and decodes full >2048B partial frame from mux_raw_rx",
        );
        sub.assert_eq(resp3.body.len, 16384, "stream 3 received complete 16384B payload");
        client_internal::mux_reset_slot(6);

        // 2. O(1) amortized head/live tracking in mux_pop_next_frame_for_stream across interleaved pops.
        client_internal::mux_reset_slot(7);
        let h1 = http2::FrameHeader { length: 1, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 1 };
        let h3 = http2::FrameHeader { length: 1, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 3 };
        let p1: u8[1] = ['1'];
        let p3: u8[1] = ['3'];
        for _ in 150 {
            sub.assert_true(client_internal::mux_queue_other_stream_frame(7, h1, p1[..]), "queue s1");
            sub.assert_true(client_internal::mux_queue_other_stream_frame(7, h3, p3[..]), "queue s3");
        }
        sub.assert_eq(client_internal::g_h2_mux_slot_live[7], 300, "live count == 300");

        var pop_h = http2::FrameHeader { .. };
        var pop_p: u8[..16384] = [];
        for _ in 150 {
            let r3, ok3 = client_internal::mux_pop_next_frame_for_stream(7, 3, pop_h, pop_p);
            sub.assert_true(ok3 && r3 && pop_p[..] == "3", "pop s3");
        }
        for _ in 150 {
            let r1, ok1 = client_internal::mux_pop_next_frame_for_stream(7, 1, pop_h, pop_p);
            sub.assert_true(ok1 && r1 && pop_p[..] == "1", "pop s1");
        }
        sub.assert_eq(client_internal::g_h2_mux_slot_live[7], 0, "live count == 0");
        sub.assert_eq(client_internal::g_h2_mux_frames.len, 0, "mux frame queue cleaned completely");
        client_internal::mux_reset_slot(7);
    };
}

fn main() {
    let _ = net::tcp_init();
    var runner = lit::new_runner("HTTP/2 Large Window, Recv Loop & Pipelined Mux Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. H2 Default Preface 4 MiB Window", test_h2_default_preface_large_window);
    lit::run_case(runner, "2. H2 Flow Control Batching & Overflow", test_h2_flow_control_batching_and_overflow);
    lit::run_case(runner, "3. Live H2 2.5 MiB & >4096-Frame Recv", test_live_h2_multi_mb_and_over_4096_frames);
    lit::run_case(runner, "4. Live H2 Pipelined Mux Streams", test_live_h2_pipelined_mux_streams);
    lit::run_case(runner, "5. H2 4 MiB Mux Slot & Small Window WU", test_h2_mux_4mib_slot_and_small_window);
    lit::run_case(runner, "6. H2 Realtime Mux & Send Window Pump", test_h2_realtime_mux_raw_and_send_window_pump);
    lit::run_case(runner, "7. Paused Streams Shared Conn Credit", test_h2_paused_streams_shared_conn_credit);
    lit::run_case(runner, "8. Large Partial Tail & O(1) Mux Pop", test_h2_large_partial_tail_and_mux_o1_pop);
    let ok = lit::finish(runner);
    assert(ok);
}

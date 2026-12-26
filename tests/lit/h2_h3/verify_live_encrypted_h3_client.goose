// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live end-to-end verification of encrypted HTTP/3 over QUIC v1 + TLS 1.3 in `client::Session`:
//   1. Encrypted H3 GET round-trip over live UDP loopback (`resp.protocol == "HTTP/3"`).
//   2. Encrypted H3 POST (multi-packet 1-RTT STREAM) + >4 KiB (10 KiB) single H3 DATA response.
//   3. Untrusted server certificate rejected during QUIC TLS 1.3 handshake (no cleartext fallback).
//   4. Blackholed UDP Alt-Svc fails gracefully, marks Alt-Svc broken, and falls back to TCP HTTPS.
//
// RUN: goose build -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace http = wing_http;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

// ---- Test Certificate & PEM Helpers ----------------------------------------

fn append_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    var pos: i64 = 0;
    while pos < b64.len {
        let end = min(pos + 64, b64.len);
        out.append(b64[pos..end]);
        out.push('\n');
        pos = end;
    }
    out.append("-----END ");
    out.append(label);
    out.append("-----\n");
}

fn build_ed25519_pkcs8_pem(seed: const u8[32]&, out_pem: u8[>..]&) {
    out_pem.clear();
    var der: u8[..64] = [];
    assert(der.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(der.try_append(seed[..]));
    append_pem_block("PRIVATE KEY", der[..], out_pem);
}

// ---- Live UDP QUIC + HTTP/3 Loopback Server Thread -------------------------

struct H3LoopbackSrvCfg {
    udp_fd: i64    = -1,
    seed:   u8[32] = [0; 32],
}

struct ActiveH3Conn {
    conn_id:      u64                  = 0,
    h3_sess:      http3::H3EdgeSession = http3::H3EdgeSession { .. },
    pre_sent:     bool                 = false,
    req_path:     u8[..128]            = [],
    req_method:   u8[..16]             = [],
    req_body_len: i64                  = 0,
    req_sid:      u64                  = 0,
    has_req:      bool                 = false,
}

fn srv_flush_tx(ep: quic::QuicServerEndpoint&, udp_fd: i64, now_ns: u64) {
    var out_pkt: u8[..1500] = [];
    var out_ip:  u8[..64]   = [];
    var out_p:   u16        = 0;
    for _ in 64 {
        if !quic::quic_server_poll_transmit(ep, now_ns, out_pkt, out_ip, out_p) {
            break;
        }
        let _ = net::udp_sendto_dual(udp_fd, out_pkt[..], out_ip[..], out_p);
    }
}

fn srv_send_h3_response(
    ep:   quic::QuicServerEndpoint&,
    slot: ActiveH3Conn&,
) {
    var resp_hdrs = http::HeaderMap { .. };
    assert(http::append_header(resp_hdrs, "content-type", "text/plain"));
    assert(http::append_header(resp_hdrs, "x-transport", "quic-v1"));
    var resp_wire: u8[>..] = [];

    if slot.req_path[..] == "/echo" {
        var len_s: u8[..32] = [];
        slot.req_body_len.format_i64_dec(len_s);
        assert(http::append_header(resp_hdrs, "x-req-bytes", len_s[..]));
        assert(http::append_header(resp_hdrs, "content-length", "10240"));
        assert(http3::h3_edge_encode_response_headers(slot.h3_sess, 200, resp_hdrs, resp_wire));
        var big_body: u8[>..] = [];
        for i in 10240 {
            big_body.push('A' + ((i % 26) as u8));
        }
        assert(http3::h3_edge_encode_data_frame(big_body[..], resp_wire));
    } else {
        assert(http::append_header(resp_hdrs, "content-length", "18"));
        assert(http3::h3_edge_encode_response_headers(slot.h3_sess, 200, resp_hdrs, resp_wire));
        assert(http3::h3_edge_encode_data_frame("hello-encrypted-h3", resp_wire));
    }

    let _, _ = quic::quic_server_stream_write(ep, slot.conn_id, slot.req_sid, resp_wire[..], true);
}

fn srv_drain_h3_events(ep: quic::QuicServerEndpoint&, slot: ActiveH3Conn&) {
    var hev = http3::H3EdgeEvent { .. };
    while http3::h3_edge_poll_event(slot.h3_sess, hev) {
        if hev.kind == http3::H3EdgeEventKind.RequestHead {
            slot.req_sid = hev.stream_id;
            slot.has_req = true;
            slot.req_body_len = 0;
            let _ = slot.req_path.try_set(http::get_header(hev.headers, ":path"));
            let _ = slot.req_method.try_set(http::get_header(hev.headers, ":method"));
            if hev.end_stream {
                srv_send_h3_response(ep, slot);
            }
        } else if hev.kind == http3::H3EdgeEventKind.RequestData {
            slot.req_body_len += hev.data.len;
            if hev.end_stream && slot.has_req {
                srv_send_h3_response(ep, slot);
            }
        } else if hev.kind == http3::H3EdgeEventKind.RequestEnd && slot.has_req {
            srv_send_h3_response(ep, slot);
        }
    }
}

fn srv_find_or_alloc_conn(conns: ActiveH3Conn[..8]&, conn_id: u64) -> i64 {
    for i in conns.len {
        if conns[i].conn_id == conn_id { return i; }
    }
    guard conns.try_push(ActiveH3Conn { conn_id: conn_id, h3_sess: http3::h3_edge_open(), .. }) else {
        return -1;
    }
    return conns.len - 1;
}

fn srv_handle_quic_event(
    ep:        quic::QuicServerEndpoint&,
    conns:     ActiveH3Conn[..8]&,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    qev:       const quic::QuicServerEvent&,
    stream_rx: u8[>..]&,
) {
    if qev.kind == quic::QuicServerEventKind.NeedSniCredentials {
        let _ = quic::quic_server_set_credentials_pem(ep, qev.conn_id, cert_pem, key_pem);
        return;
    }
    let idx = srv_find_or_alloc_conn(conns, qev.conn_id);
    guard idx >= 0 else { return; }
    let slot .= conns[idx];
    if qev.kind == quic::QuicServerEventKind.HandshakeComplete && !slot.pre_sent {
        slot.pre_sent = true;
        let srv_settings = rfc::H3Settings { .. };
        let srv_h3_cfg = http3::new_server_connection(srv_settings);
        var c_pre: u8[..128] = [];
        var e_pre: u8[..16]  = [];
        var d_pre: u8[..16]  = [];
        if http3::encode_server_preambles(srv_h3_cfg, c_pre, e_pre, d_pre) {
            let _, _ = quic::quic_server_stream_write(ep, qev.conn_id, 3, c_pre[..], false);
            let _, _ = quic::quic_server_stream_write(ep, qev.conn_id, 7, e_pre[..], false);
            let _, _ = quic::quic_server_stream_write(ep, qev.conn_id, 11, d_pre[..], false);
        }
        return;
    }
    if qev.kind == quic::QuicServerEventKind.StreamReadable {
        stream_rx.clear();
        var fin = false;
        let nr = quic::quic_server_stream_read(ep, qev.conn_id, qev.stream_id, stream_rx, fin);
        if nr >= 0 {
            if (qev.stream_id & 0x03) == 2 {
                let _ = http3::h3_edge_feed_uni_stream(slot.h3_sess, qev.stream_id, stream_rx[..], fin);
            } else if (qev.stream_id & 0x03) == 0 {
                let _ = http3::h3_edge_feed_bidi_stream(slot.h3_sess, qev.stream_id, stream_rx[..], fin);
                srv_drain_h3_events(ep, slot);
            }
        }
    }
}

thread_fn h3_udp_server_worker(cfg: H3LoopbackSrvCfg) {
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(cfg.seed, "localhost", "localhost", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    append_pem_block("CERTIFICATE", cert_der[..], cert_pem);
    var key_pem: u8[>..] = [];
    build_ed25519_pkcs8_pem(cfg.seed, key_pem);

    var ep = quic::quic_server_open("\x02h3", 16, 30000);
    defer quic::quic_server_close(ep);
    var conns: ActiveH3Conn[..8] = [];
    defer {
        for i in conns.len { http3::h3_edge_close(conns[i].h3_sess); }
    };

    var rx_buf:    u8[2048] = [0; 2048];
    var rip:       u8[64]   = [0; 64];
    var ripl:      i32      = 0;
    var rp:        u16      = 0;
    var stream_rx: u8[>..]  = [];
    var qev = quic::QuicServerEvent { .. };

    var running = true;
    while running {
        let now_ns = clock_ns() as u64;
        var got_any = false;
        for _ in 32 {
            let nr = net::udp_recvfrom_dual(cfg.udp_fd, rx_buf[..], rip[..], ripl, rp);
            if nr <= 0 { break; }
            got_any = true;
            if nr == 4 && rx_buf[..4] == "STOP" {
                running = false;
                break;
            }
            let _ = quic::quic_server_feed_datagram(ep, rx_buf[..nr], rip[..ripl], rp, now_ns);
        }
        if !running { break; }
        while quic::quic_server_poll_event(ep, qev) {
            srv_handle_quic_event(ep, conns, cert_pem[..], key_pem[..], qev, stream_rx);
        }
        srv_flush_tx(ep, cfg.udp_fd, now_ns);
        if !got_any {
            core::sleep(core::Duration { nanos: 2000000 });
        }
    }
}

// ---- Live TCP TLS 1.3 Fallback Server Thread -------------------------------

struct TcpFallbackCfg {
    listen_fd: i64    = -1,
    seed:      u8[32] = [0; 32],
}

thread_fn tcp_tls_fallback_worker(cfg: TcpFallbackCfg) {
    let cli_fd = net::tcp_accept(cfg.listen_fd, 5000);
    guard cli_fd > 0 else { return; }
    defer net::tcp_close(cli_fd);

    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(cfg.seed, "localhost", "localhost", "127.0.0.1", cert_der));

    var scfg = tls::ServerHandshakeConfig {
        priv_seed: cfg.seed,
        ..
    };
    assert(scfg.cert_der.try_set(cert_der[..]));
    assert(scfg.alpn.try_set("http/1.1"));

    let slot_idx, ok_hs = tls::server_handshake(cli_fd, scfg);
    guard ok_hs else { return; }
    defer tls::free_cipher_slot(slot_idx);

    var req_buf: u8[2048] = [0; 2048];
    let n = tls::transport_recv_slice(cli_fd, slot_idx, req_buf[..], 3000);
    guard n > 0 else { return; }
    let resp_wire = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nConnection: close\r\n\r\ntcp-fallback-ok";
    let _ = tls::transport_send(cli_fd, slot_idx, resp_wire);
}

// ---- Main Verification Entry -----------------------------------------------

fn build_origin_url(port: u16, path: const u8[:], out: u8[..128]&) {
    out.clear();
    assert(out.try_append("https://127.0.0.1:"));
    var pbuf: u8[..16] = [];
    port.format_u64_dec(pbuf);
    assert(out.try_append(pbuf[..]));
    assert(out.try_append(path));
}

fn main() {
    var seed: u8[32] = [0; 32];
    for i in 32 { seed[i] = (0x30 + i) as u8; }

    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der));

    let udp_fd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(udp_fd > 0);
    let udp_port = net::tcp_getsockname_port(udp_fd);
    assert(udp_port > 0);

    let h3_tid = thread_spawn(h3_udp_server_worker, H3LoopbackSrvCfg { udp_fd: udp_fd, seed: seed });

    var origin_buf: u8[..128] = [];
    build_origin_url(udp_port, "", origin_buf);
    var alt_hdr: u8[..64] = [];
    http::format_altsvc_header(alt_hdr, "h3", udp_port, 3600, false);

    // 1. Live Encrypted HTTP/3 GET over QUIC v1 + TLS 1.3
    var sess = client::new_session(client::Config {
        timeout_ms:             5000,
        allow_loopback_ssrf:    true,
        tls_use_system_roots:   false,
        enable_altsvc:          true,
        enable_protocol_racing: true,
        ..
    });
    assert(client::add_trust_anchor_cert_der(sess, cert_der[..]));
    let now_sec = div_euclid(client::effective_clock_us(sess), 1000000);
    sess.altsvc.update(origin_buf[..], alt_hdr[..], now_sec);

    var url_get: u8[..128] = [];
    build_origin_url(udp_port, "/hello", url_get);
    let resp1, err1 = client::get(sess, url_get[..]);
    assert(http::ok(err1));
    assert(resp1.status_code == 200);
    assert(resp1.protocol[..] == "HTTP/3");
    assert(resp1.header("x-transport") == "quic-v1");
    assert(resp1.body[..] == "hello-encrypted-h3");
    // CHECK: h3_get: 200 HTTP/3 hello-encrypted-h3
    print("h3_get: ", resp1.status_code, " ", resp1.protocol[..], " ", resp1.body[..]);

    // 2. Live Encrypted HTTP/3 POST (3 KiB body) + >4 KiB (10 KiB) single H3 DATA response
    var url_post: u8[..128] = [];
    build_origin_url(udp_port, "/echo", url_post);
    var post_body: u8[>..] = [];
    for i in 3072 { post_body.push('a' + ((i % 26) as u8)); }
    var post_req = http::new_post(url_post[..]);
    post_req.body.append(post_body[..]);
    post_req.set_header("Content-Type", "application/octet-stream");
    let resp2, err2 = client::do(sess, post_req);
    assert(http::ok(err2));
    assert(resp2.status_code == 200);
    assert(resp2.protocol[..] == "HTTP/3");
    assert(resp2.header("x-req-bytes") == "3072");
    assert(resp2.body.len == 10240);
    for i in 10240 {
        assert(resp2.body[i] == ('A' + ((i % 26) as u8)));
    }
    // CHECK-NEXT: h3_post_large: 200 HTTP/3 req=3072 resp=10240
    print(
        "h3_post_large: ", resp2.status_code, " ", resp2.protocol[..],
        " req=", resp2.header("x-req-bytes"), " resp=", resp2.body.len,
    );

    // 3. Untrusted server certificate MUST fail QUIC TLS 1.3 verification (no cleartext fallback)
    var untrusted = client::new_session(client::Config {
        timeout_ms:             2000,
        allow_loopback_ssrf:    true,
        tls_use_system_roots:   false,
        insecure_skip_verify:   false,
        enable_altsvc:          true,
        enable_protocol_racing: true,
        ..
    });
    untrusted.altsvc.update(origin_buf[..], alt_hdr[..], now_sec);
    let _, err3 = client::get(untrusted, url_get[..]);
    assert(!http::ok(err3));
    // CHECK-NEXT: h3_untrusted_rejected: true
    print("h3_untrusted_rejected: ", !http::ok(err3));

    let stop_fd = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(stop_fd > 0);
    let _ = net::udp_sendto_dual(stop_fd, "STOP", "127.0.0.1", udp_port);
    net::tcp_close(stop_fd);
    thread_wait(h3_tid);
    net::tcp_close(udp_fd);

    // 4. Blackholed UDP Alt-Svc marks Alt-Svc broken and transparently falls back to TCP HTTPS
    let tcp_listen = net::tcp_listen("127.0.0.1", 0);
    assert(tcp_listen > 0);
    defer net::tcp_close(tcp_listen);
    let tcp_port = net::tcp_getsockname_port(tcp_listen);
    assert(tcp_port > 0);

    let blackhole_udp = net::udp_open_dual("127.0.0.1", 0, 0);
    assert(blackhole_udp > 0);
    defer net::tcp_close(blackhole_udp);
    let bh_port = net::tcp_getsockname_port(blackhole_udp);
    assert(bh_port > 0);

    let tcp_tid = thread_spawn(tcp_tls_fallback_worker, TcpFallbackCfg { listen_fd: tcp_listen, seed: seed });

    var fb_sess = client::new_session(client::Config {
        timeout_ms:               800,
        tls_handshake_timeout_ms: 450,
        allow_loopback_ssrf:      true,
        tls_use_system_roots:     false,
        tls_backend:              tls::TlsBackendKind.PureGoose,
        enable_altsvc:            true,
        enable_protocol_racing:   true,
        ..
    });
    assert(client::add_trust_anchor_cert_der(fb_sess, cert_der[..]));

    var fb_origin: u8[..128] = [];
    build_origin_url(tcp_port, "", fb_origin);
    var bh_alt: u8[..64] = [];
    http::format_altsvc_header(bh_alt, "h3", bh_port, 3600, false);
    fb_sess.altsvc.update(fb_origin[..], bh_alt[..], now_sec);

    var fb_url: u8[..128] = [];
    build_origin_url(tcp_port, "/fallback", fb_url);
    let resp4, err4 = client::get(fb_sess, fb_url[..]);
    thread_wait(tcp_tid);
    assert(http::ok(err4));
    assert(resp4.status_code == 200);
    assert(resp4.protocol[..] == "HTTP/1.1");
    assert(resp4.body[..] == "tcp-fallback-ok");
    let now_sec_after = div_euclid(client::effective_clock_us(fb_sess), 1000000);
    assert(fb_sess.altsvc.is_broken(fb_origin[..], now_sec_after));
    // CHECK-NEXT: h3_blackhole_tcp_fallback: 200 HTTP/1.1 tcp-fallback-ok
    print("h3_blackhole_tcp_fallback: ", resp4.status_code, " ", resp4.protocol[..], " ", resp4.body[..]);
}

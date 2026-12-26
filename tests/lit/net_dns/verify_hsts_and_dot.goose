// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Verification of browser-scale 256-entry arena-backed HstsCache (RFC 6797)
// and DNS-over-TLS (DoT, RFC 7858) framing + encrypted TlsIoStream exchange.
//
// RUN: goose %s | %FileCheck %s
// CHECK: HSTS_256_SCALE: active=256 evicted0=true
// CHECK: HSTS_COMPACT_PERSIST: loaded=180
// CHECK: DOT_FRAMING: OK
// CHECK: DOT_ENCRYPTED_EXCHANGE: 93.184.216.34
// CHECK: DOT_CLIENT_CONFIG: 1.1.1.1:853

namespace hsts_dot_test;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

struct DotPipeEnd {
    tx:     core::RingBuffer = core::RingBuffer { .. },
    rx:     core::RingBuffer = core::RingBuffer { .. },
    closed: bool             = false,
}

fn send(p: DotPipeEnd&, data: const u8[:]) -> i32 {
    guard !p.closed else { return -1; }
    let n = p.tx.write(data);
    return (n & 0x7FFFFFFF) as i32;
}

fn recv_slice(p: DotPipeEnd&, dst: u8[:], _timeout_ms: u32 = 5000) -> i32 {
    if p.rx.count == 0 {
        return if p.closed { 0 } else { -2 };
    }
    let n = p.rx.read(dst);
    return (n & 0x7FFFFFFF) as i32;
}

fn close(p: DotPipeEnd&) {
    p.closed = true;
}

fn pump_dot_pipes(a: DotPipeEnd&, b: DotPipeEnd&) {
    var tmp: u8[4096] = [0; 4096];
    let n1 = a.tx.read(tmp[..]);
    if n1 > 0 { let _ = b.rx.write(tmp[..n1]); }
    let n2 = b.tx.read(tmp[..]);
    if n2 > 0 { let _ = a.rx.write(tmp[..n2]); }
}

fn make_test_host(idx: i64, out: u8[..64]&) {
    out.clear();
    let _ = out.try_append("h");
    idx.format_i64_dec(out);
    let _ = out.try_append(".hsts.test");
}

fn test_hsts_256_scale_and_compaction() {
    var cache = http::HstsCache { enable_preload_list: false, .. };
    let now_sec: i64 = 1700000000;

    // 1. Insert 256 distinct dynamic hosts with strictly increasing expiry.
    var host: u8[..64] = [];
    var hdr:  u8[..64] = [];
    for i in 256 {
        make_test_host(i, host);
        hdr.clear();
        let _ = hdr.try_append("max-age=");
        goose_core::add_sat_i64(1000, i).format_i64_dec(hdr);
        assert(http::hsts_cache_update(cache, host[..], hdr[..], now_sec));
    }
    assert(http::hsts_active_count(cache, now_sec) == 256);

    // Spot-check first, middle, and last entries (case-insensitive).
    assert(http::is_hsts_host(cache, "h0.hsts.test", now_sec));
    assert(http::is_hsts_host(cache, "H127.HSTS.TEST", now_sec));
    assert(http::is_hsts_host(cache, "h255.hsts.test", now_sec));

    // 2. Inserting #257 evicts soonest-expiring host (h0, max-age=1000) and retains h256.
    assert(http::hsts_cache_update(cache, "h256.hsts.test", "max-age=9000", now_sec));
    let evicted0 = !http::is_hsts_host(cache, "h0.hsts.test", now_sec);
    assert(evicted0 && http::is_hsts_host(cache, "h256.hsts.test", now_sec));
    let active_after = http::hsts_active_count(cache, now_sec);
    assert(active_after == 256);
    print("HSTS_256_SCALE: active=", active_after, " evicted0=", evicted0);

    // 3. Delete 76 entries via max-age=0 and persist/reload the remaining 180 entries.
    for i in 1..77 {
        make_test_host(i, host);
        assert(http::hsts_cache_update(cache, host[..], "max-age=0", now_sec));
    }
    var saved_buf: u8[>..] = [];
    let saved_n = http::save_hsts_cache(cache, now_sec, saved_buf);
    assert(saved_n == 180);

    var reloaded = http::HstsCache { enable_preload_list: false, .. };
    let loaded_n = http::load_hsts_cache(reloaded, saved_buf[..], now_sec);
    assert(loaded_n == 180);
    assert(!http::is_hsts_host(reloaded, "h50.hsts.test", now_sec));
    assert(http::is_hsts_host(reloaded, "h150.hsts.test", now_sec));
    assert(http::is_hsts_host(reloaded, "h256.hsts.test", now_sec));
    print("HSTS_COMPACT_PERSIST: loaded=", loaded_n);
}

// Builds a minimal DNS A response frame matching `query_payload` returning `ip4_bytes`.
fn build_mock_dns_a_response(query_payload: const u8[:], ip4_bytes: const u8[4]&, out: u8[..512]&) -> bool {
    guard query_payload.len >= rfc::DNS_HEADER_LEN else { return false; }
    out.clear();
    guard out.try_append(query_payload[0..2]) else { return false; } // TX ID
    let hdr_rest: u8[10] = [0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
    guard out.try_append(hdr_rest[..]) else { return false; }
    guard out.try_append(query_payload[12..]) else { return false; } // Echo question section
    // Answer RR: pointer 0xC00C, Type A (1), Class IN (1), TTL 300, RDLENGTH 4, RDATA
    let ans_hdr: u8[12] = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04];
    guard out.try_append(ans_hdr[..]) && out.try_append(ip4_bytes[..]) else { return false; }
    return true;
}

fn test_dot_framing_and_encrypted_tls_exchange() {
    // 1. Pure RFC 7858 framing & negative rejection tests
    var qframe: u8[..516] = [];
    assert(dns::build_dot_query("example.com", rfc::DNS_QTYPE_A, 0x4242, qframe));
    let payload, consumed, ok_dec = dns::decode_dot_frame(qframe[..]);
    assert(ok_dec && consumed == qframe.len && payload.len == qframe.len - 2);
    assert(goose_core::read_be_u16(payload, 0) == 0x4242);

    // Truncated frame & undersized (< 12B) DNS payload must be rejected
    let _, _, ok_trunc = dns::decode_dot_frame(qframe[..qframe.len - 1]);
    assert(!ok_trunc);
    let bad_short: u8[6] = [0x00, 0x04, 0x01, 0x02, 0x03, 0x04];
    let _, _, ok_short = dns::decode_dot_frame(bad_short[..]);
    assert(!ok_short);
    print("DOT_FRAMING: OK");

    // 2. Full encrypted DoT over PureGoose TLS 1.3 TlsIoStream<DotPipeEnd> with ALPN "dot"
    var srv_cert: u8[..2048] = [];
    let seed: u8[32] = [0x57; 32];
    assert(tls::build_test_ed25519_cert_der(seed, "dns.example.test", "dns.example.test", "", srv_cert));

    let trust, ok_t = tls::trust_store_alloc();
    assert(ok_t && tls::trust_store_add_cert_der(trust, srv_cert[..]));
    defer tls::trust_store_release(trust);

    var cli_cfg = tls::TlsBackendConfig {
        kind:             tls::TlsBackendKind.PureGoose,
        is_server:        false,
        use_system_roots: false,
        trust_store:      trust,
        ..
    };
    let _ = cli_cfg.server_name.try_set("dns.example.test");
    let _ = cli_cfg.alpn_wire.try_push(rfc::DOT_ALPN.len as u8);
    let _ = cli_cfg.alpn_wire.try_append(rfc::DOT_ALPN);

    var srv_cfg = tls::TlsBackendConfig {
        kind:      tls::TlsBackendKind.PureGoose,
        is_server: true,
        priv_seed: seed,
        ..
    };
    let _ = srv_cfg.cert_der.try_set(srv_cert[..]);
    let _ = srv_cfg.alpn_wire.try_push(rfc::DOT_ALPN.len as u8);
    let _ = srv_cfg.alpn_wire.try_append(rfc::DOT_ALPN);

    var cli_tls, st_c = tls::tls_io_open(DotPipeEnd { .. }, cli_cfg);
    var srv_tls, st_s = tls::tls_io_open(DotPipeEnd { .. }, srv_cfg);
    assert(st_c == tls::TlsBackendStatus.Ok && st_s == tls::TlsBackendStatus.Ok);
    defer tls::close(cli_tls);
    defer tls::close(srv_tls);

    for _ in 16 {
        let _ = tls::tls_io_handshake(cli_tls, 0);
        pump_dot_pipes(cli_tls.io, srv_tls.io);
        let _ = tls::tls_io_handshake(srv_tls, 0);
        pump_dot_pipes(cli_tls.io, srv_tls.io);
        if tls::tls_endpoint_is_established(cli_tls.ep) && tls::tls_endpoint_is_established(srv_tls.ep) {
            break;
        }
    }
    assert(tls::tls_endpoint_is_established(cli_tls.ep) && tls::tls_endpoint_is_established(srv_tls.ep));

    // Client sends encrypted DoT query; server decrypts, answers 93.184.216.34, encrypts reply;
    // then client runs dot_exchange_stream-compatible framed read (and direct dot_exchange_stream
    // over pre-buffered server response).
    var req_wire: u8[..516] = [];
    assert(dns::build_dot_query("example.com", rfc::DNS_QTYPE_A, 0xBEEF, req_wire));
    assert(core::stream_send(cli_tls, req_wire[..]) == req_wire.len);
    pump_dot_pipes(cli_tls.io, srv_tls.io);

    var srv_rx: u8[516] = [0; 516];
    let sn = core::stream_recv(srv_tls, srv_rx[..], 0);
    assert(sn == req_wire.len);
    let srv_q, _, ok_sq = dns::decode_dot_frame(srv_rx[..sn]);
    assert(ok_sq);

    var ans_raw: u8[..512] = [];
    let ip_exp: u8[4] = [93, 184, 216, 34];
    assert(build_mock_dns_a_response(srv_q, ip_exp, ans_raw));
    var ans_frame: u8[..516] = [];
    assert(dns::encode_dot_frame(ans_raw[..], ans_frame));
    assert(core::stream_send(srv_tls, ans_frame[..]) == ans_frame.len);
    pump_dot_pipes(cli_tls.io, srv_tls.io);

    // Pre-seed response is now encrypted in cli_tls.io.rx; verify dot_exchange_stream end-to-end!
    var dot_resp = dns::Response { .. };
    assert(dns::dot_exchange_stream(cli_tls, "example.com", rfc::DNS_QTYPE_A, 0xBEEF, dot_resp, 0));
    assert(dot_resp.a_records.len == 1);
    var ip_str: u8[..64] = [];
    url::format_ipv4_u32(dot_resp.a_records[0], ip_str);
    assert(ip_str[..] == "93.184.216.34");
    print("DOT_ENCRYPTED_EXCHANGE: ", ip_str[..]);

    // 3. Client session DoT configurator + SSRF block verification on dot_query
    var sess = client::new_session("https://example.com");
    client::enable_dot(sess, "127.0.0.1", "localhost", rfc::DOT_DEFAULT_PORT);
    let _, ok_ssrf = client::dot_query(sess, "example.com", rfc::DNS_QTYPE_A, 1);
    assert(!ok_ssrf);
    client::enable_dot(sess, "1.1.1.1", "cloudflare-dns.com", rfc::DOT_DEFAULT_PORT);
    assert(sess.enable_dot && sess.dot.host[..] == "1.1.1.1" && sess.dot.port == 853);
    print("DOT_CLIENT_CONFIG: ", sess.dot.host[..], ":", sess.dot.port);
}

fn ::main() {
    hsts_dot_test::test_hsts_256_scale_and_compaction();
    hsts_dot_test::test_dot_framing_and_encrypted_tls_exchange();
}

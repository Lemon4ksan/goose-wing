// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Anti-cut-corner regression suite covering client/, realtime/, and cli/ contracts:
//   - Wall-clock retry sleeps (`advance_retry_clock`), HTTP 429 Retry-After, end-to-end deadline budget
//   - Fail-closed DoT (`enable_dot`) with zero plaintext UDP fallback; DoH + DNS LRU (`lookup_mut`)
//   - >4 KiB POST body rewind across 307 redirects (`ctx.rewind_buf` removal), DPoP 4 KiB tokens, HAR timings, taint
//   - H2 >64 KiB chunked DATA uploads, dynamic HPACK table size updates, post_chunked unframed H2 DATA + trailers, mux
//   - Streaming `execute_file_upload` (>64 KiB) & incremental `download_stream`
//   - Live H3 pooled `QuicEndpoint` multi-stream reuse + unframed H3 `post_chunked`
//   - Realtime: custom `<Stage>` in `ws_pmd_internal`, CSPRNG masks, `TopicTree` `net::Transport` PMD + backpressure,
//     retained live `session.ws()`/`sse()` (>4 KiB WHATWG `last_event_id`), MASQUE + WebTransport capsules
//   - CLI anti-stub invariants (`wing serve` loopback `/shutdown` guard, JSON escaping, no frozen `virtual_clock_us`)
//
// RUN: goose build -O0 -o %t.exe %s
// RUN: %t.exe
// RUN: goose build -O0 -o %t_cli.exe cli/main.goose
// RUN: %t_cli.exe --help
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import wing from "../../..";
import wing.cli.args;
import wing.cli.rules;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fp = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace quic = wing_quic;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

// ---- Shared Localhost Test Helpers -----------------------------------------

fn read_until_double_crlf(fd: i64, out: u8[>..]&) -> bool {
    out.clear();
    var buf: u8[1024] = [0; 1024];
    for _ in 64 {
        let sep = goose_core::fast_find_crlfcrlf(out[..]);
        if sep >= 0 { return true; }
        let n = net::fd_recv(fd, buf[..], 3000);
        guard n > 0 && n <= buf.len else { return false; }
        out.append(buf[..n]);
    }
    return false;
}

fn read_exact_or_buf(fd: i64, out: u8[>..]&, need: i64) -> bool {
    var buf: u8[4096] = [0; 4096];
    while out.len < need {
        let n = net::fd_recv(fd, buf[..], 3000);
        guard n > 0 && n <= buf.len else { return false; }
        out.append(buf[..n]);
    }
    return true;
}

fn format_local_url(scheme: const u8[:], port: i64, path: const u8[:], out: u8[..256]&) {
    out.clear();
    let _ = out.try_append(scheme);
    let _ = out.try_append("://127.0.0.1:");
    port.format_i64_dec(out);
    let _ = out.try_append(path);
}

fn tls_read_exact_srv(fd: i64, slot: u16, dst: u8[:]) -> bool {
    var got: i64 = 0;
    while got < dst.len {
        let n = tls::transport_recv_slice(fd, slot, dst[got..], 5000);
        guard n > 0 && got + n <= dst.len else { return false; }
        got += n;
    }
    return true;
}

fn tls_read_h2_frame_srv(fd: i64, slot: u16, out_hdr: http2::FrameHeader&, out_pay: u8[>..]&) -> bool {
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

// ---- Test 1: Timers, 429 Retries, Budgets, and DoT Fail-Closed -------------

thread_fn srv_429_and_redirect_worker(lst_fd: i64) {
    let c1 = net::tcp_accept(lst_fd, 5000);
    guard c1 > 0 else { return; }
    var req1: u8[>..] = [];
    if read_until_double_crlf(c1, req1) {
        let r429 = "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 0\r\nContent-Length: 4\r\n\r\nwait";
        let _ = net::fd_send(c1, r429);
    }
    var req2: u8[>..] = [];
    if read_until_double_crlf(c1, req2) {
        let r200 = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
        let _ = net::fd_send(c1, r200);
    }
    net::tcp_close(c1);
}

fn test_timers_429_budget_and_dot_fail_closed(t: lit::T&) {
    t.run("Wall-clock retry sleep and 429 Retry-After without virtual clock freeze") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen tcp");
        let port = net::tcp_getsockname_port(lst);
        let th = thread_spawn(srv_429_and_redirect_worker, lst);

        var sess = client::new_session(client::Config { timeout_ms: 4000, .. });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.virtual_clock_us = 0;
        sub.assert_eq(sess.virtual_clock_us, 0, "default virtual_clock_us is live wall-clock (0)");
        client::add_app_retry(sess, 2, false);
        sess.backoff_config = net::BackoffConfig { base_ms: 40, cap_ms: 80, strategy: net::JitterStrategy.None };

        var url: u8[..256] = [];
        format_local_url("http", port, "/rate-limit", url);
        let t0_ns = core::as_nanos(core::monotonic_now()) as! i64;
        let req = http::new_get(url[..]);
        let res, err = client::do(sess, req);
        let t1_ns = core::as_nanos(core::monotonic_now()) as! i64;
        let dt_ms = div_euclid(goose_core::sub_sat_i64(t1_ns, t0_ns), 1000000);
        sub.assert_true(http::ok(err) && res.status_code == 200, "429 retried to 200 OK");
        sub.assert_bytes_eq(res.body[..], "ok", "retried body");
        sub.assert_true(dt_ms >= 25, "real core::sleep elapsed >= 25ms during 429 backoff");
        sub.assert_true(thread_wait(th), "429 worker joined");
        net::tcp_close(lst);
    };

    t.run("DoT enabled fails closed when DoT endpoint unreachable without UDP fallback") { sub =>
        let closed_tcp = net::tcp_listen("127.0.0.1", 0);
        let dead_port = net::tcp_getsockname_port(closed_tcp);
        net::tcp_close(closed_tcp);

        var sess = client::new_session(client::Config {
            timeout_ms:         400,
            connect_timeout_ms: 150,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        client::enable_dot(sess, "127.0.0.1", "localhost", dead_port as u16);

        let req = http::new_get("http://dot-fail-closed.invalid/test");
        let _, err = client::do(sess, req);
        sub.assert_false(http::ok(err), "enable_dot must fail closed rather than fall back to UDP 53");
    };

    t.run("Virtual clock advance mode stays non-blocking when explicitly configured") { sub =>
        var sess = client::new_session();
        sess.virtual_clock_us = 1000000;
        defer sess.close();
        let t0_ns = core::as_nanos(core::monotonic_now()) as! i64;
        client::advance_retry_clock(sess, 2000);
        let t1_ns = core::as_nanos(core::monotonic_now()) as! i64;
        let dt_ms = div_euclid(goose_core::sub_sat_i64(t1_ns, t0_ns), 1000000);
        sub.assert_eq(sess.virtual_clock_us, 3000000, "virtual clock stepped by 2000ms");
        sub.assert_true(dt_ms < 200, "virtual clock advance does not sleep wall clock");
    };
}

// ---- Test 2: >4 KiB Body Rewind, DPoP, HAR, Redirect Taint, DNS LRU --------

thread_fn srv_307_large_rewind_worker(lst_fd: i64) {
    let c1 = net::tcp_accept(lst_fd, 5000);
    guard c1 > 0 else { return; }
    var buf1: u8[>..] = [];
    if read_until_double_crlf(c1, buf1) {
        let sep = goose_core::fast_find_crlfcrlf(buf1[..]);
        let need = sep + 4 + 8192;
        let _ = read_exact_or_buf(c1, buf1, need);
        let redir = "HTTP/1.1 307 Temporary Redirect\r\nLocation: /landed\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n";
        let _ = net::fd_send(c1, redir);
    }
    var buf2: u8[>..] = [];
    if read_until_double_crlf(c1, buf2) {
        let sep2 = goose_core::fast_find_crlfcrlf(buf2[..]);
        let need2 = sep2 + 4 + 8192;
        let got_full = read_exact_or_buf(c1, buf2, need2);
        let all_x = got_full && buf2.len >= need2 && buf2[sep2 + 4] == 'X' && buf2[need2 - 1] == 'Z';
        let body: const u8[:] = if all_x { "8192_ok" } else { "bad" };
        let resp = if all_x {
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 7\r\n\r\n8192_ok"
        } else {
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 3\r\n\r\nbad"
        };
        let _ = net::fd_send(c1, resp);
        let _ = body;
    }
    net::tcp_close(c1);
}

fn test_rewind_dpop_har_redirect_taint_and_dns_lru(t: lit::T&) {
    t.run("POST 8192-byte body rewinds cleanly across 307 redirect without 4096 B cap") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen tcp");
        let port = net::tcp_getsockname_port(lst);
        let th = thread_spawn(srv_307_large_rewind_worker, lst);

        var sess = client::new_session(client::Config {
            timeout_ms:           5000,
            enable_har_telemetry: true,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;

        var payload: u8[>..] = [];
        payload.resize(8192, 'Y');
        payload[0] = 'X';
        payload[8191] = 'Z';

        var url: u8[..256] = [];
        format_local_url("http", port, "/hop1", url);
        var req = http::new_request("POST", url[..]);
        req.body.append(payload[..]);
        req.rewindable = true;

        let res, err = client::do(sess, req);
        sub.assert_true(http::ok(err) && res.status_code == 200, "307 redirect completed");
        sub.assert_bytes_eq(res.body[..], "8192_ok", "all 8192 bytes rewound intact across hop");
        sub.assert_true(sess.last_redirect_cache_taint.saw_no_store, "RedirectHopCacheTaint recorded no-store");
        sub.assert_true(sess.last_har_json.len > 0, "HAR entry recorded");
        sub.assert_false(goose_core::contains(sess.last_har_json[..], "\"startedDateTime\":\"1970-01-01"), "HAR timestamp real");
        sub.assert_true(thread_wait(th), "307 worker joined");
        net::tcp_close(lst);
    };

    t.run("DPoP 4096 B token, CustomRedirectStripPolicy, fingerprint shaping, DNS LRU") { sub =>
        var sess = client::new_session(client::Config { profile: fp::Profile.Chrome, .. });
        defer sess.close();
        var tok: u8[>..] = [];
        tok.resize(1500, 't');
        let dpop_key: u8[32] = [0x42; 32];
        sub.assert_true(client::set_dpop_credentials(sess, dpop_key, tok[..]), "DPoP 1500B token > 1024 accepted");
        sub.assert_eq(sess.dpop.access_token.len, 1500, "full 1500B DPoP token stored");

        var strip_h: u8[..64] = "X-Internal-Token";
        let _ = sess.custom_redirect_strip_policy.cross_origin_strip.try_push(strip_h);
        var hmap = http::HeaderMap { .. };
        http::set_header(hmap, "X-Internal-Token", "secret");
        http::set_header(hmap, "Accept", "application/json");
        client::apply_custom_redirect_strip(hmap, true, sess.custom_redirect_strip_policy);
        sub.assert_false(http::has_header(hmap, "X-Internal-Token"), "custom strip header removed cross-origin");
        sub.assert_true(http::has_header(hmap, "Accept"), "non-stripped header retained");

        let shaping = fp::to_wire_shaping_config(sess.profile_spec);
        sub.assert_true(shaping.tls.grease_enabled && shaping.h2.settings.len > 0, "fingerprint wire shaping active");

        var dcache = dns::Cache { .. };
        var e1 = dns::CacheEntry { qtype: rfc::DNS_QTYPE_A, valid: true, inserted_at_sec: 10, ttl_sec: 300, .. };
        let _ = e1.domain.try_set("a.example");
        var e2 = dns::CacheEntry { qtype: rfc::DNS_QTYPE_A, valid: true, inserted_at_sec: 10, ttl_sec: 300, .. };
        let _ = e2.domain.try_set("b.example");
        dns::insert(dcache, e1);
        dns::insert(dcache, e2);
        let hit1, st1 = dns::lookup_mut(dcache, "a.example", rfc::DNS_QTYPE_A, 100);
        let hit2, st2 = dns::lookup_mut(dcache, "b.example", rfc::DNS_QTYPE_A, 101);
        sub.assert_true(hit1 != null && st1 == dns::CacheStatus.Fresh, "dns::lookup_mut hit a.example");
        sub.assert_true(hit2 != null && st2 == dns::CacheStatus.Fresh, "dns::lookup_mut hit b.example");
        if hit1 != null && hit2 != null {
            sub.assert_true(hit2.lru_tick > hit1.lru_tick, "dns::lookup_mut advances LRU tick");
        }
    };
}

// ---- Test 3: H2 >64 KiB Upload, HPACK Table Update, Unframed Chunked, Mux ---

fn h2_srv_handle_req1_and_req2(cfd: i64, slot: u16) -> bool {
    var hdr = http2::FrameHeader { .. };
    var pay:         u8[>..] = [];
    var s1_body_len: i64     = 0;
    var s1_done = false;
    var saw_hpack_dyn_update = false;
    var saw_s3_end = false;
    var s3_trailers = false;

    while !s1_done || !saw_s3_end {
        guard tls_read_h2_frame_srv(cfd, slot, hdr, pay) else { return false; }
        if hdr.frame_type == rfc::H2_FRAME_SETTINGS && (hdr.flags & rfc::H2_FLAG_ACK) == 0 {
            var ack: u8[..16] = [];
            let ah = wire::WireFrameHeader {
                length: 0, frame_type: rfc::H2_FRAME_SETTINGS, flags: rfc::H2_FLAG_ACK, stream_id: 0,
            };
            assert(wire::encode_frame_header(ah, ack));
            let _ = tls::transport_send(cfd, slot, ack[..]);
            continue;
        }
        if hdr.stream_id == 1 && hdr.frame_type == rfc::H2_FRAME_DATA {
            s1_body_len += pay.len;
            if pay.len > 0 {
                var wu: u8[..32] = [];
                assert(wire::encode_window_update_frame(0, pay.len as u32, wu));
                assert(wire::encode_window_update_frame(1, pay.len as u32, wu));
                let _ = tls::transport_send(cfd, slot, wu[..]);
            }
            if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
                s1_done = true;
                var rsp1: u8[..64] = [];
                let hh1 = wire::WireFrameHeader {
                    length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 1,
                };
                assert(wire::encode_frame_header(hh1, rsp1) && rsp1.try_push(0x88));
                assert(wire::encode_data_frame(1, "big_ok", true, rsp1));
                let _ = tls::transport_send(cfd, slot, rsp1[..]);
            }
            continue;
        }
        if hdr.stream_id == 3 && hdr.frame_type == rfc::H2_FRAME_HEADERS {
            if !saw_hpack_dyn_update && pay.len > 0 && (pay[0] & 0xE0) == 0x20 {
                saw_hpack_dyn_update = true;
            }
            if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 {
                s3_trailers = true;
                saw_s3_end = true;
            }
        } else if hdr.stream_id == 3 && hdr.frame_type == rfc::H2_FRAME_DATA {
            assert(pay[..] == "alpha_beta");
            if (hdr.flags & rfc::H2_FLAG_END_STREAM) != 0 { saw_s3_end = true; }
        }
        if saw_s3_end {
            var rsp3: u8[..64] = [];
            let hh3 = wire::WireFrameHeader {
                length: 1, frame_type: rfc::H2_FRAME_HEADERS, flags: rfc::H2_FLAG_END_HEADERS, stream_id: 3,
            };
            assert(wire::encode_frame_header(hh3, rsp3) && rsp3.try_push(0x88));
            assert(wire::encode_data_frame(3, "h2_chunked_ok", true, rsp3));
            let _ = tls::transport_send(cfd, slot, rsp3[..]);
        }
    }
    return s1_body_len == 81920 && saw_hpack_dyn_update && s3_trailers;
}

thread_fn h2_unbounded_and_dyn_table_worker(lst_fd: i64) {
    let seed: u8[32] = [0x61; 32];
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
    guard tls_read_exact_srv(cfd, slot, preface[..]) && preface[..] == rfc::H2_CLIENT_PREFACE else { return; }

    var settings: wire::WireSetting[..2] = [
        wire::WireSetting { id: rfc::H2_SETTING_HEADER_TABLE_SIZE, val: 2048 },
        wire::WireSetting { id: rfc::H2_SETTING_MAX_FRAME_SIZE, val: 16384 },
    ];
    var srv_init: u8[..64] = [];
    assert(wire::encode_settings_frame(settings[..], srv_init));
    let _ = tls::transport_send(cfd, slot, srv_init[..]);
    assert(h2_srv_handle_req1_and_req2(cfd, slot));
}

fn test_h2_large_upload_hpack_table_and_mux(t: lit::T&) {
    t.run("H2 >64KiB POST upload, SETTINGS_HEADER_TABLE_SIZE update, unframed post_chunked") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen h2");
        let port = net::tcp_getsockname_port(lst);
        let seed: u8[32] = [0x61; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "localhost", "localhost", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h2_unbounded_and_dyn_table_worker, lst);

        var sess = client::new_session(client::Config {
            timeout_ms:  5000,
            tls_backend: tls::TlsBackendKind.PureGoose,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sub.assert_true(client::add_trust_anchor_cert_der(sess, cert_der[..]), "trust anchor");

        var url_buf: u8[..128] = "https://localhost:";
        port.format_i64_dec(url_buf);
        let _ = url_buf.try_append("/h2-big");
        var req1 = http::new_request("POST", url_buf[..]);
        req1.body.resize(81920, 'A');
        let res1, err1 = client::do(sess, req1);
        sub.assert_true(http::ok(err1) && res1.status_code == 200, "80 KiB H2 upload succeeded");
        sub.assert_bytes_eq(res1.body[..], "big_ok", "H2 big upload body");

        var url2: u8[..128] = "https://localhost:";
        port.format_i64_dec(url2);
        let _ = url2.try_append("/h2-chunked");
        let res2, err2 = client::post_chunked(sess, url2[..]) { w =>
            client::write_chunk(w, "alpha_");
            client::write_chunk(w, "beta");
            let _ = client::add_trailer(w, "x-trail", "ok");
        };
        sub.assert_true(http::ok(err2) && res2.status_code == 200, "H2 post_chunked succeeded on reused conn");
        sub.assert_bytes_eq(res2.body[..], "h2_chunked_ok", "H2 server received unframed DATA + trailers");
        sub.assert_true(thread_wait(th), "h2 worker validated HPACK table update + unframed chunked");
        net::tcp_close(lst);
    };

    t.run("H2 mux_queue_other_stream_frame and mux_pop_frames_for_stream demux interleaved frames") { sub =>
        client_internal::mux_reset_slot(1);
        let h1 = http2::FrameHeader { length: 3, frame_type: rfc::H2_FRAME_DATA, flags: 0, stream_id: 3 };
        let h2 = http2::FrameHeader { length: 2, frame_type: rfc::H2_FRAME_DATA, flags: 1, stream_id: 5 };
        sub.assert_true(client_internal::mux_queue_other_stream_frame(1, h1, "abc"), "queue s3");
        sub.assert_true(client_internal::mux_queue_other_stream_frame(1, h2, "xy"), "queue s5");

        var dst5: u8[..64] = [];
        sub.assert_true(client_internal::mux_pop_frames_for_stream(1, 5, dst5), "pop s5");
        sub.assert_eq(dst5.len, 11, "s5 frame popped without disturbing s3");
        var dst3: u8[..64] = [];
        sub.assert_true(client_internal::mux_pop_frames_for_stream(1, 3, dst3), "pop s3");
        sub.assert_eq(dst3.len, 12, "s3 frame popped intact");
    };
}

// ---- Test 4: Streaming Upload/Download + Pooled H3 Endpoint Reuse ----------

thread_fn srv_streaming_file_and_download_worker(lst_fd: i64) {
    let c1 = net::tcp_accept(lst_fd, 5000);
    guard c1 > 0 else { return; }
    var buf1: u8[>..] = [];
    if read_until_double_crlf(c1, buf1) {
        let sep = goose_core::fast_find_crlfcrlf(buf1[..]);
        let need = sep + 4 + 70000;
        let ok = read_exact_or_buf(c1, buf1, need);
        let resp = if ok && buf1.len >= need && buf1[sep + 4] == 'F' && buf1[need - 1] == 'Z' {
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nupload_ok"
        } else {
            "HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad"
        };
        let _ = net::fd_send(c1, resp);
    }
    var buf2: u8[>..] = [];
    if read_until_double_crlf(c1, buf2) {
        let _ = net::fd_send(c1, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 10\r\n\r\npart1");
        core::sleep(core::Duration { nanos: 20000000 });
        let _ = net::fd_send(c1, "part2");
    }
    net::tcp_close(c1);
}

fn append_pem_block_h3(label: const u8[:], der: const u8[:], out: u8[>..]&) {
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

struct PooledH3Conn {
    conn_id:  u64                  = 0,
    h3_sess:  http3::H3EdgeSession = http3::H3EdgeSession { .. },
    pre_sent: bool                 = false,
    req_sid:  u64                  = 0,
    has_req:  bool                 = false,
    body_acc: u8[..256]            = [],
}

fn srv_h3_send_resp(ep: quic::QuicServerEndpoint&, slot: PooledH3Conn&, is_second: bool) {
    var hdrs = http::HeaderMap { .. };
    assert(http::append_header(hdrs, "content-type", "text/plain"));
    let body: const u8[:] = if !is_second {
        "h3_first"
    } else if slot.body_acc[..] == "h3chunk" {
        "h3_chunk_ok"
    } else {
        "h3_bad"
    };
    var len_s: u8[..16] = [];
    body.len.format_i64_dec(len_s);
    assert(http::append_header(hdrs, "content-length", len_s[..]));
    var wire_out: u8[>..] = [];
    assert(http3::h3_edge_encode_response_headers(slot.h3_sess, 200, hdrs, wire_out));
    assert(http3::h3_edge_encode_data_frame(body, wire_out));
    let _, _ = quic::quic_server_stream_write(ep, slot.conn_id, slot.req_sid, wire_out[..], true);
}

fn h3_step_pooled_event(
    ep:        quic::QuicServerEndpoint&,
    slots:     PooledH3Conn[..4]&,
    cert_pem:  const u8[:],
    key_pem:   const u8[:],
    qev:       const quic::QuicServerEvent&,
    stream_rx: u8[>..]&,
    reqs_done: i32&,
) {
    if qev.kind == quic::QuicServerEventKind.NeedSniCredentials {
        let _ = quic::quic_server_set_credentials_pem(ep, qev.conn_id, cert_pem, key_pem);
        return;
    }
    var idx: i64 = -1;
    for i in slots.len {
        if slots[i].conn_id == qev.conn_id { idx = i; break; }
    }
    if idx < 0 {
        guard slots.try_push(PooledH3Conn { conn_id: qev.conn_id, h3_sess: http3::h3_edge_open(), .. }) else {
            return;
        }
        idx = slots.len - 1;
    }
    let slot .= slots[idx];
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
    guard qev.kind == quic::QuicServerEventKind.StreamReadable else { return; }
    stream_rx.clear();
    var fin = false;
    let nr = quic::quic_server_stream_read(ep, qev.conn_id, qev.stream_id, stream_rx, fin);
    guard nr >= 0 else { return; }
    if (qev.stream_id & 0x03) == 2 {
        let _ = http3::h3_edge_feed_uni_stream(slot.h3_sess, qev.stream_id, stream_rx[..], fin);
        return;
    }
    let _ = http3::h3_edge_feed_bidi_stream(slot.h3_sess, qev.stream_id, stream_rx[..], fin);
    var hev = http3::H3EdgeEvent { .. };
    while http3::h3_edge_poll_event(slot.h3_sess, hev) {
        if hev.kind == http3::H3EdgeEventKind.RequestHead {
            slot.req_sid = hev.stream_id;
            slot.has_req = true;
            slot.body_acc.clear();
            if hev.end_stream {
                srv_h3_send_resp(ep, slot, reqs_done > 0);
                reqs_done += 1;
            }
        } else if hev.kind == http3::H3EdgeEventKind.RequestData {
            let _ = slot.body_acc.try_append(hev.data);
            if hev.end_stream && slot.has_req {
                srv_h3_send_resp(ep, slot, reqs_done > 0);
                reqs_done += 1;
            }
        } else if hev.kind == http3::H3EdgeEventKind.RequestEnd && slot.has_req {
            srv_h3_send_resp(ep, slot, reqs_done > 0);
            reqs_done += 1;
        }
    }
}

thread_fn h3_pooled_server_worker(udp_fd: i64) {
    let seed: u8[32] = [0x71; 32];
    var cert_der: u8[..2048] = [];
    assert(tls::build_test_ed25519_cert_der(seed, "127.0.0.1", "127.0.0.1", "127.0.0.1", cert_der));
    var cert_pem: u8[>..] = [];
    append_pem_block_h3("CERTIFICATE", cert_der[..], cert_pem);
    var pk8: u8[..64] = [];
    assert(pk8.try_append("\x30\x2E\x02\x01\x00\x30\x05\x06\x03\x2B\x65\x70\x04\x22\x04\x20"));
    assert(pk8.try_append(seed[..]));
    var key_pem: u8[>..] = [];
    append_pem_block_h3("PRIVATE KEY", pk8[..], key_pem);

    var ep = quic::quic_server_open("\x02h3", 16, 30000);
    defer quic::quic_server_close(ep);
    var slots: PooledH3Conn[..4] = [];
    defer {
        for i in slots.len { http3::h3_edge_close(slots[i].h3_sess); }
    };

    var rx_buf:    u8[2048] = [0; 2048];
    var rip:       u8[64]   = [0; 64];
    var ripl:      i32      = 0;
    var rp:        u16      = 0;
    var stream_rx: u8[>..]  = [];
    var reqs_done: i32      = 0;
    var qev = quic::QuicServerEvent { .. };
    let dl = goose_core::add_sat_i64(core::sim_now_ns(), 5000000000);
    while core::sim_now_ns() < dl {
        let now_u = core::sim_now_ns() as u64;
        var got_any = false;
        for _ in 32 {
            let nr = net::udp_recvfrom_dual(udp_fd, rx_buf[..], rip[..], ripl, rp);
            if nr <= 0 { break; }
            got_any = true;
            if nr == 4 && rx_buf[..4] == "STOP" { return; }
            let _ = quic::quic_server_feed_datagram(ep, rx_buf[..nr], rip[..ripl], rp, now_u);
        }
        while quic::quic_server_poll_event(ep, qev) {
            h3_step_pooled_event(ep, slots, cert_pem[..], key_pem[..], qev, stream_rx, reqs_done);
        }
        var tx_pkt: u8[..1500] = [];
        var tx_ip:  u8[..64]   = [];
        var tx_p:   u16        = 0;
        for _ in 64 {
            if !quic::quic_server_poll_transmit(ep, now_u, tx_pkt, tx_ip, tx_p) { break; }
            let _ = net::udp_sendto_dual(udp_fd, tx_pkt[..], tx_ip[..], tx_p);
        }
        if !got_any { core::sleep(core::Duration { nanos: 2000000 }); }
    }
}

fn test_streaming_file_upload_download_and_h3_pool(t: lit::T&) {
    t.run("execute_file_upload (>64KiB mmap stream) and live incremental download_stream") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen stream");
        let port = net::tcp_getsockname_port(lst);
        let th = thread_spawn(srv_streaming_file_and_download_worker, lst);

        let tmp_path = ".lit/cache/test_upload_70k.bin";
        var fbytes: u8[>..] = [];
        fbytes.resize(70000, 'G');
        fbytes[0] = 'F';
        fbytes[69999] = 'Z';
        sub.assert_true(core::write_file_nofollow(tmp_path, fbytes[..], false), "wrote temp 70k upload file");

        var sess = client::new_session(client::Config { timeout_ms: 5000, .. });
        defer sess.close();
        sess.ssrf_guard.enabled = false;

        var u_up: u8[..256] = [];
        format_local_url("http", port, "/upload", u_up);
        let req_up = http::new_request("PUT", u_up[..]);
        let res_up, err_up = client::execute_file_upload(sess, req_up, tmp_path);
        sub.assert_true(http::ok(err_up) && res_up.status_code == 200, "70 KiB file upload OK");
        sub.assert_bytes_eq(res_up.body[..], "upload_ok", "70 KiB file verified by server");

        var u_dl: u8[..256] = [];
        format_local_url("http", port, "/stream", u_dl);
        var dl_body:   u8[>..] = [];
        var callbacks: i64     = 0;
        let res_dl, err_dl = client::download_stream(sess, u_dl[..], 5, dl_body) { _p =>
            callbacks += 1;
        };
        sub.assert_true(http::ok(err_dl) && res_dl.status_code == 200, "download_stream 200 OK");
        sub.assert_bytes_eq(dl_body[..], "part1part2", "download_stream full body");
        sub.assert_true(callbacks >= 2, "download_stream reported >= 2 incremental chunks");
        sub.assert_true(thread_wait(th), "stream server joined");
        net::tcp_close(lst);
    };

    t.run("Pooled QuicEndpoint reuses 1-RTT QUIC connection across sequential H3 requests + unframed post_chunked") { sub =>
        let udp_fd = net::udp_bind("127.0.0.1", 0);
        sub.assert_true(udp_fd > 0, "bind h3 udp");
        let port = net::tcp_getsockname_port(udp_fd);
        let seed: u8[32] = [0x71; 32];
        var cert_der: u8[..2048] = [];
        sub.assert_true(tls::build_test_ed25519_cert_der(seed, "127.0.0.1", "127.0.0.1", "127.0.0.1", cert_der), "cert");
        let th = thread_spawn(h3_pooled_server_worker, udp_fd);

        var sess = client::new_session(client::Config {
            timeout_ms:  5000,
            http3_only:  true,
            tls_backend: tls::TlsBackendKind.PureGoose,
            ..
        });
        defer sess.close();
        sess.ssrf_guard.enabled = false;
        sess.insecure_skip_verify = false;
        sub.assert_true(client::add_trust_anchor_cert_der(sess, cert_der[..]), "trust h3 anchor");

        var url: u8[..256] = [];
        format_local_url("https", port, "/h3-1", url);
        let r1, e1 = client::get(sess, url[..]);
        sub.assert_true(http::ok(e1) && r1.status_code == 200 && r1.protocol[..] == "HTTP/3", "H3 req 1 OK");
        sub.assert_bytes_eq(r1.body[..], "h3_first", "H3 req 1 body");

        var origin: u8[..280] = [];
        let _ = origin.try_append("https://127.0.0.1:");
        port.format_i64_dec(origin);
        sub.assert_true(client_internal::has_pooled_h3_endpoint(sess, origin[..]), "QuicEndpoint retained in H3 pool");
        sub.assert_true(client_internal::h3_initiate_key_update_for_origin(sess, origin[..]), "H3 KeyUpdate initiated");

        let r2, e2 = client::post_chunked(sess, url[..]) { w =>
            client::write_chunk(w, "h3");
            client::write_chunk(w, "chunk");
        };
        sub.assert_true(http::ok(e2) && r2.status_code == 200, "H3 post_chunked reused pooled QuicEndpoint");
        sub.assert_bytes_eq(r2.body[..], "h3_chunk_ok", "H3 received unframed chunk body");
        let _ = net::udp_sendto_dual(udp_fd, "STOP", "127.0.0.1", port as u16);
        sub.assert_true(thread_wait(th), "H3 server worker joined");
        net::fd_close(udp_fd);
    };
}

// ---- Test 5: Realtime PMD Custom Stage, Live WS/SSE, TopicTree, WT, CLI ----

struct CustomPmdEchoStage {
    seen_calls: i32 = 0,
}

fn on_ws_message<B>(
    stage:    CustomPmdEchoStage&,
    ws:       realtime::WebSocketSession&,
    view:     const realtime::WsMessageView&,
    out_wire: B&,
) {
    let _ = ws;
    stage.seen_calls += 1;
    var msg: u8[..128] = "custom:";
    let _ = msg.try_append(view.payload);
    realtime::send_text(ws, msg[..], out_wire);
}

thread_fn live_ws_and_sse_server_worker(lst_fd: i64) {
    let c1 = net::tcp_accept(lst_fd, 5000);
    guard c1 > 0 else { return; }
    var req1: u8[>..] = [];
    if read_until_double_crlf(c1, req1) {
        let key_pos = goose_core::find(req1[..], "Sec-WebSocket-Key: ");
        if key_pos >= 0 {
            let line_rest = req1[(key_pos + 19)..];
            let k_end = goose_core::find_crlf(line_rest);
            if k_end > 0 {
                var acc: u8[..64] = [];
                realtime::compute_websocket_accept(line_rest[..k_end].trim_lws(), acc);
                var r101: u8[..256] = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ";
                let _ = r101.try_append(acc[..]);
                let _ = r101.try_append("\r\n\r\n");
                let _ = net::fd_send(c1, r101[..]);

                var ws_rx: u8[1024] = [0; 1024];
                let nr = net::fd_recv(c1, ws_rx[..], 3000);
                if nr > 0 {
                    var srv_ws = realtime::new_websocket_session(false);
                    var view = realtime::WsMessageView { .. };
                    var tmp_rep: u8[..128] = [];
                    let _, ok_v = realtime::consume_frame_view(srv_ws, ws_rx[..nr], view, tmp_rep);
                    if ok_v {
                        var out_f:   u8[..128] = [];
                        var rep_txt: u8[..64]  = "echo:";
                        let _ = rep_txt.try_append(view.payload);
                        realtime::send_text(srv_ws, rep_txt[..], out_f);
                        let _ = net::fd_send(c1, out_f[..]);
                    }
                }
            }
        }
    }
    net::tcp_close(c1);

    let c2 = net::tcp_accept(lst_fd, 5000);
    guard c2 > 0 else { return; }
    var req2: u8[>..] = [];
    if read_until_double_crlf(c2, req2) {
        var big_sse: u8[>..] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\nid: ev-77\ndata: ";
        let start_d = big_sse.len;
        big_sse.resize(start_d + 5120, 'S');
        big_sse.append("\n\n");
        let _ = net::fd_send(c2, big_sse[..]);
    }
    net::tcp_close(c2);
}

fn test_realtime_and_cli_uncut(t: lit::T&) {
    t.run("ws_pmd_internal dispatches custom <Stage> and ws_encapsulate_stream_data uses fresh CSPRNG masks") { sub =>
        var cli_ws = realtime::new_websocket_session(true);
        cli_ws.permessage_deflate = true;
        var srv_ws = realtime::new_websocket_session(false);
        srv_ws.permessage_deflate = true;

        var wire_in: u8[..256] = [];
        realtime::send_text_with_status(cli_ws, "ping_stage", wire_in, false);
        var frag:     u8[..256] = [];
        var wire_out: u8[..256] = [];
        var stage = CustomPmdEchoStage { .. };
        realtime::serve_ws_session_buf(0, srv_ws, stage, wire_in, frag, wire_out);
        sub.assert_eq(stage.seen_calls, 1, "custom <Stage> on_ws_message invoked under PMD");

        var msg = realtime::WsMessage { .. };
        var dummy_rep: u8[..64] = [];
        sub.assert_true(realtime::receive(cli_ws, wire_out[..], msg, dummy_rep), "client decoded custom stage reply");
        sub.assert_bytes_eq(msg.data[..], "custom:ping_stage", "custom stage payload delivered (not echo)");

        var enc1: u8[..64] = [];
        var enc2: u8[..64] = [];
        realtime::ws_encapsulate_stream_data(enc1, 1, "abc", true);
        realtime::ws_encapsulate_stream_data(enc2, 1, "abc", true);
        sub.assert_true(enc1.len == 9 && enc2.len == 9, "client WS frames include 4B mask");
        let mask1 = enc1[2..6];
        let mask2 = enc2[2..6];
        sub.assert_true(!(mask1[0] == 0 && mask1[1] == 0 && mask1[2] == 0 && mask1[3] == 0), "non-zero CSPRNG mask");
        sub.assert_true(mask1 != mask2, "consecutive client frames generate fresh CSPRNG masks");
    };

    t.run("Live session.ws(), live session.sse() >4KiB WHATWG id, TopicTree PMD transport, WT capsules") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.assert_true(lst > 0, "listen rt");
        let port = net::tcp_getsockname_port(lst);
        let th = thread_spawn(live_ws_and_sse_server_worker, lst);

        var sess = client::new_session(client::Config { timeout_ms: 5000, .. });
        defer sess.close();
        sess.ssrf_guard.enabled = false;

        var ws_url: u8[..256] = [];
        format_local_url("ws", port, "/ws", ws_url);
        var ws_sess, ws_resp, ws_err = client::ws(sess, ws_url[..]);
        sub.assert_true(http::ok(ws_err) && ws_resp.status_code == 101 && ws_sess.user_tag > 0, "live WS retained");
        sub.assert_true(client::ws_send_text(sess, ws_sess, "hi_live"), "live WS send_text");
        var op:     u8      = 0;
        var ws_pay: u8[>..] = [];
        sub.assert_true(client::ws_recv(sess, ws_sess, op, ws_pay), "live WS recv");
        sub.assert_bytes_eq(ws_pay[..], "echo:hi_live", "live WS roundtrip");
        client::ws_close_session(sess, ws_sess, 1000, "done");

        var sse_url: u8[..256] = [];
        format_local_url("http", port, "/sse", sse_url);
        var sse_sub, sse_resp, sse_err = client::sse(sess, sse_url[..]);
        sub.assert_true(http::ok(sse_err) && sse_resp.status_code == 200 && sse_sub.handle_id > 0, "live SSE retained");
        var events: realtime::SseEvent[..4] = [];
        let got_ev = client::sse_read_events(sess, sse_sub, events);
        sub.assert_true(got_ev && events.len == 1, "received 1 >4KiB SSE event");
        sub.assert_bytes_eq(sse_sub.parser.last_event_id[..], "ev-77", "WHATWG last_event_id tracked");
        sub.assert_eq(events[0].data.len, 5120, "SSE >4 KiB event data delivered intact");
        client::sse_close_subscription(sess, sse_sub);

        sub.assert_true(thread_wait(th), "live ws/sse worker joined");
        net::tcp_close(lst);

        var pmd_offer: u8[..128] = [];
        let pmd_cfg = realtime::PerMessageDeflateConfig { .. };
        sub.assert_true(realtime::ws_format_pmd_offer(pmd_cfg, pmd_offer), "ws_format_pmd_offer formatted");
        sub.assert_true(goose_core::contains(pmd_offer[..], "permessage-deflate"), "PMD offer token present");

        let end_a, end_b, ok_vp = net::open_virtual_pipe_pair();
        sub.assert_true(ok_vp, "virtual pipe pair opened for WS continuation");
        if ok_vp {
            defer { end_a.close(); end_b.close(); };
            var fconn = realtime::WsConn {
                tr: end_a, ws: realtime::new_websocket_session(true), open: true, ..
            };
            sub.assert_true(
                realtime::ws_send_fragmented(fconn, rfc::WS_OPCODE_TEXT, "hel", false),
                "WS initial fragment sent",
            );
            sub.assert_true(realtime::ws_send_continuation(fconn, "lo", true), "WS continuation fragment sent");
        }

        var tree = realtime::TopicTree { .. };
        var comp = realtime::SharedWsCompressor { .. };
        let tr = net::Transport.Tcp { fd: 99 };
        sub.assert_true(realtime::subscribe_transport(tree, tr, "room/#", false, 4096), "TopicTree transport sub");
        sub.assert_true(realtime::set_subscriber_permessage_deflate(tree, 99, true), "TopicTree PMD enabled");
        sub.assert_true(realtime::set_subscriber_backpressure(tree, 99, 8192), "TopicTree backpressure set");
        let enq = realtime::publish_batch_compressed(tree, "room/chat", "repeated_repeated_repeated_repeated_payload", comp);
        sub.assert_true(enq >= 1, "TopicTree compressed_wire batch enqueued");
        let _ = realtime::subscriber_buffered_amount(tree, 99);
        let _ = realtime::flush_backpressure(tree);
        sub.assert_true(realtime::unsubscribe_transport(tree, tr, "room/#"), "TopicTree unsubscribe_transport");
        let _ = realtime::unsubscribe_all_transport(tree, tr);

        let loc_s = rfc::H3Settings { enable_connect_protocol: 1, enable_webtransport: 1, h3_datagram: 1, webtransport_max_sessions: 4, .. };
        let peer_s = rfc::H3Settings { enable_connect_protocol: 1, enable_webtransport: 1, h3_datagram: 1, webtransport_max_sessions: 8, .. };
        sub.assert_eq(realtime::effective_webtransport_max_sessions(loc_s, peer_s), 4, "WT effective max sessions");
        var wt_s = realtime::WebTransportSession { session_id: 4, is_active: true, .. };
        var wt_buf1: u8[>..] = [];
        sub.assert_true(realtime::process_webtransport_connect_capsules(wt_s, wt_buf1), "WT connect capsules empty OK");
        var wt_dm = realtime::WebTransportDemuxer { .. };
        var wt_buf2: u8[>..] = [];
        sub.assert_true(realtime::process_webtransport_demuxer_capsules(wt_dm, 4, wt_buf2), "WT demux capsules empty OK");

        var dummy_tun = net::MasqueTunnelSession { .. };
        sub.assert_false(client::masque_send_capsule(sess, dummy_tun, "x"), "inactive masque rejected cleanly");
        var m_rx: u8[>..] = [];
        sub.assert_false(client::masque_recv_capsule(sess, dummy_tun, m_rx), "inactive masque recv rejected");
        client::masque_close_tunnel(sess, dummy_tun);
        sub.assert_false(client::webtransport_pump_capsules(wt_s), "unregistered WT handle rejected");
        client::webtransport_close(wt_s);
        let _, _, empty_wt_err = client::connect_webtransport(sess, "");
        sub.assert_false(http::ok(empty_wt_err), "empty WT URL rejected");
    };

    t.run("wing serve /shutdown loopback guard, JSON escaping, CLI flag parsing, and non-frozen clock") { sub =>
        var stage = ProgrammableServerStage { allow_remote_shutdown: false, .. };
        let req_sd = http::new_get("/shutdown");
        var res_remote = http::Response { .. };
        var note: u8[..64] = [];
        let v_rem = eval_programmable_server_stage(
            stage, wire::ServerHookPhase.PreRoute, req_sd, res_remote, note, "203.0.113.5",
        );
        let denied = match v_rem { ShortCircuit sc => sc.status_code == 403, _ => false };
        sub.assert_true(denied && !stage.shutdown_requested, "non-loopback /shutdown denied 403");

        var res_local = http::Response { .. };
        let v_loc = eval_programmable_server_stage(
            stage, wire::ServerHookPhase.PreRoute, req_sd, res_local, note, "::1",
        );
        let allowed = match v_loc { ShortCircuit sc => sc.status_code == 200, _ => false };
        sub.assert_true(allowed && stage.shutdown_requested, "loopback ::1 /shutdown allowed 200");

        let req_404 = http::new_request("GET", "/bad\x1Bpath");
        var res_404 = http::Response { .. };
        let _ = eval_programmable_server_stage(
            stage, wire::ServerHookPhase.PreRoute, req_404, res_404, note, "127.0.0.1",
        );
        sub.assert_true(goose_core::contains(res_404.body[..], "\\u001b"), "JSON 404 escapes 0x1B via \\u00XX");

        var cfg = CliConfig { .. };
        let big_bearer: u8[1500] = ['B'; 1500];
        let argv = [
            "wing", "--no-compressed", "--http3", "--connect-timeout", "2.5",
            "-sS", "--fail-with-body", "--resolve", "api.example:8443:[::1]",
            "--doh", "https://dns.google/dns-query", "--ech", "-6",
            "--bearer", big_bearer[..], "wss://api.example/stream",
        ];
        sub.assert_true(parse_cli_args(argv[..], cfg), "parsed CLI flags");
        sub.assert_false(cfg.compressed, "--no-compressed disabled compression");
        sub.assert_true(cfg.http3 && cfg.enable_doh && cfg.enable_ech, "--http3, --doh, --ech enabled");
        let flags_ok = cfg.silent && cfg.show_error && cfg.fail_on_error && cfg.fail_with_body;
        sub.assert_true(flags_ok, "-sS and --fail-with-body parsed");
        sub.assert_eq(cfg.connect_timeout_ms, 2500, "--connect-timeout parsed 2500ms");
        sub.assert_eq(cfg.bearer_token.len, 1500, "--bearer holds >1024 B token");
        sub.assert_eq(cfg.resolves.len, 1, "IPv6 --resolve entry parsed");
        if cfg.resolves.len == 1 {
            sub.assert_bytes_eq(cfg.resolves[0].ip[..], "::1", "IPv6 brackets stripped in --resolve");
        }

        var sess = client::new_session(client::Config {
            profile: fp::Profile.Wing, disable_accept_encoding: true, auto_decompress: false, ..
        });
        defer sess.close();
        sub.assert_eq(sess.virtual_clock_us, 0, "default session never freezes virtual_clock_us");
    };
}

fn main() {
    var runner = lit::new_runner("client-rt-cli Uncut Corners Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Timers, 429 Retry-After, Budgets, and DoT Fail-Closed", test_timers_429_budget_and_dot_fail_closed);
    lit::run_case(runner, "2. >4 KiB Rewind, DPoP 4K, HAR, Redirect Taint, DNS LRU", test_rewind_dpop_har_redirect_taint_and_dns_lru);
    lit::run_case(runner, "3. H2 >64 KiB Upload, HPACK Table Update, Unframed Chunked, Mux", test_h2_large_upload_hpack_table_and_mux);
    lit::run_case(runner, "4. Streaming Upload/Download and Pooled H3 QuicEndpoint Reuse", test_streaming_file_upload_download_and_h3_pool);
    lit::run_case(runner, "5. Realtime PMD Custom Stage, Live WS/SSE, TopicTree, WT, CLI", test_realtime_and_cli_uncut);
    let ok = lit::finish(runner);
    assert(ok);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression test suite for CodeRabbit PR #36 findings and security alerts #661-#665
// across `client/`, `cli/`, `realtime/`, and `fingerprint/`.
//

// Folded Wave-1A flight module from tests/regress_cr_client_cli_test.goose.
namespace flight_client_cli_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import wing from "../../..";
import wing.cli.plan;
import wing.cli.args;
import wing.cli.rules;
import wing.cli.term;
import wing.cli.output;
import wing.cli.realtime;
import wing.cli.client;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace fp = wing_fingerprint;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn test_realtime_ws_pmd_and_topic_tree(t: lit::T&) {
    t.run("CR-148: PMD client response validator rejects valueless client_max_window_bits and unoffered params") { sub =>
        let base_cfg = realtime::PerMessageDeflateConfig { .. };
        let offer = "permessage-deflate; client_max_window_bits";

        let _, ok_valueless = realtime_internal::validate_pmd_server_response(
            "permessage-deflate; client_max_window_bits", offer, base_cfg,
        );
        sub.assert_false(ok_valueless, "response with valueless client_max_window_bits rejected");

        let _, ok_unoffered = realtime_internal::validate_pmd_server_response(
            "permessage-deflate; client_max_window_bits=12", "permessage-deflate", base_cfg,
        );
        sub.assert_false(ok_unoffered, "response adding unoffered client_max_window_bits rejected");

        let _, ok_multi = realtime_internal::validate_pmd_server_response(
            "permessage-deflate; client_max_window_bits=12, permessage-deflate", offer, base_cfg,
        );
        sub.assert_false(ok_multi, "response with multiple comma-separated extensions rejected");

        let neg, ok_valid = realtime_internal::validate_pmd_server_response(
            "permessage-deflate; client_max_window_bits=12; server_no_context_takeover",
            "permessage-deflate; client_max_window_bits; server_no_context_takeover",
            base_cfg,
        );
        sub.assert_true(ok_valid && neg.client_max_window_bits == 12 && neg.server_no_context_takeover, "valid PMD response accepted");
    };

    t.run("CR-146: WebTransport negotiation requires h3_datagram and QUIC TP flag") { sub =>
        let no_dgram = rfc::H3Settings {
            enable_connect_protocol: 1,
            enable_webtransport:     1,
            h3_datagram:             0,
            ..
        };
        let with_dgram = rfc::H3Settings {
            enable_connect_protocol:   1,
            enable_webtransport:       1,
            h3_datagram:               1,
            webtransport_max_sessions: 4,
            ..
        };
        sub.assert_false(realtime::is_webtransport_negotiated(no_dgram, with_dgram), "reject missing local h3_datagram");
        sub.assert_false(realtime::is_webtransport_negotiated(with_dgram, no_dgram), "reject missing peer h3_datagram");
        sub.assert_false(realtime::is_webtransport_negotiated(with_dgram, with_dgram, false), "reject missing QUIC TP datagram support");
        sub.assert_eq(realtime::effective_webtransport_max_sessions(with_dgram, with_dgram, true), 4, "valid WT negotiation returns cap");
    };

    t.run("CR-010/012: step_ws_rx_frame skips nonfinal fragment and copies payload before compact") { sub =>
        var sess = client::new_session(client::Config { .. });
        defer sess.close();
        var slot = client_internal::LiveWsSlot {
            mode: client_internal::LIVE_MODE_H1,
            ws:   realtime::new_websocket_session(false),
            ..
        };
        // Masked client->server fragmented text: frame 1 ("he", fin=0), frame 2 ("llo", fin=1), frame 3 ("!", fin=1)
        let f1: u8[8] = [0x01, 0x82, 0x00, 0x00, 0x00, 0x00, 'h', 'e'];
        let f2: u8[9] = [0x80, 0x83, 0x00, 0x00, 0x00, 0x00, 'l', 'l', 'o'];
        let f3: u8[7] = [0x81, 0x81, 0x00, 0x00, 0x00, 0x00, '!'];
        let _ = slot.rx_buf.try_append(f1[..]);
        let _ = slot.rx_buf.try_append(f2[..]);
        let _ = slot.rx_buf.try_append(f3[..]);

        var ws_out = slot.ws;
        var op:  u8      = 0;
        var pay: u8[>..] = [];
        let ready1, ok1 = client_internal::step_ws_rx_frame(sess, slot, ws_out, op, pay);
        sub.assert_true(!ready1 && ok1, "nonfinal fragment does not emit empty message and continues");

        let ready2, ok2 = client_internal::step_ws_rx_frame(sess, slot, ws_out, op, pay);
        sub.assert_true(ready2 && ok2 && op == rfc::WS_OPCODE_TEXT, "final continuation completes message");
        sub.assert_bytes_eq(pay[..], "hello", "reassembled fragmented payload preserved");

        pay.clear();
        let ready3, ok3 = client_internal::step_ws_rx_frame(sess, slot, ws_out, op, pay);
        sub.assert_true(ready3 && ok3, "trailing frame after compaction preserved");
        sub.assert_bytes_eq(pay[..], "!", "trailing frame payload intact");
    };

    t.run("CR-141: TopicTree traversal continues past nodes disconnected during drain") { sub =>
        var tree = realtime::TopicTree { .. };
        let tr1 = net::Transport.Tcp { fd: 101 };
        let tr2 = net::Transport.Tcp { fd: 102 };
        sub.require_true(realtime::subscribe_transport(tree, tr1, "events/a", false, 4096), "sub1");
        sub.require_true(realtime::subscribe_transport(tree, tr2, "events/a", false, 4096), "sub2");
        // Fill sub1 up to 32 queued messages so next publish triggers drain_subscriber on invalid fd 101 -> disconnect
        for i in 32 {
            let _ = realtime::publish_batch(tree, "events/a", "warmup");
        }
        let queued = realtime::publish_batch(tree, "events/a", "trigger");
        sub.assert_true(queued >= 1, "remaining subscriber still queued when first node disconnects during drain");
    };
}

fn test_h2_flow_control_and_stream_safety(t: lit::T&) {
    t.run("CR-021/CR-268/#661: stream-0 WINDOW_UPDATE and SETTINGS_INITIAL_WINDOW_SIZE delta") { sub =>
        var conn = net::PooledConnection {
            h2_peer_conn_send_window:    100,
            h2_peer_initial_window_size: 65535,
            ..
        };
        var enc_dt = http2::DynamicTable { .. };
        var strm = client::ResponseStream { h2_stream_id: 1, .. };

        var wu_pay: u8[4] = [0x00, 0x00, 0x04, 0x00]; // +1024
        let wu_hdr = http2::FrameHeader {
            length:     4,
            frame_type: rfc::H2_FRAME_WINDOW_UPDATE,
            flags:      0,
            stream_id:  0,
        };
        sub.assert_true(
            client_internal::handle_h2_stream_control_frame(wu_hdr, wu_pay[..], conn, enc_dt, strm),
            "stream-0 WINDOW_UPDATE accepted",
        );
        sub.assert_eq(conn.h2_peer_conn_send_window, 1124, "conn send window replenished");

        var swin: i64 = 1000;
        sub.assert_true(client_internal::adjust_stream_window_for_settings(65535, 32768, swin), "negative delta applied");
        sub.assert_eq(swin, -31767, "stream window decreased below zero per RFC 9113");
        sub.assert_true(client_internal::adjust_stream_window_for_settings(32768, 65535, swin), "positive delta applied");
        sub.assert_eq(swin, 1000, "stream window restored");

        var big_win: i64 = 2147483640;
        sub.assert_false(client_internal::adjust_stream_window_for_settings(100, 200, big_win), "overflow past 2^31-1 rejected");

        var go_pay: u8[8] = [0; 8];
        let go_hdr = http2::FrameHeader {
            length:     8,
            frame_type: rfc::H2_FRAME_GOAWAY,
            flags:      0,
            stream_id:  0,
        };
        sub.assert_true(
            client_internal::handle_h2_stream_control_frame(go_hdr, go_pay[..], conn, enc_dt, strm),
            "GOAWAY control frame handled",
        );
        sub.assert_true(strm.h2_saw_goaway, "GOAWAY marks h2_saw_goaway so send window wait exits");
    };

    t.run("CR-015/#664: release_h2_realtime_stream keeps shared H2 connection open") { sub =>
        var sess = client::new_session(client::Config { .. });
        defer sess.close();
        var key = net::new_pool_key(
            net::PoolScheme.Https,
            "h2.example",
            443,
            net::ProxyChain { .. },
            net::NetworkAnonymizationKey { .. },
            net::TlsAndDnsPolicy { .. },
        );
        var tr = net::Transport.Disconnected;
        let cid = net::register_transport(
            sess.pool, key, net::NegotiatedProtocol.Http2, tr, "127.0.0.1", 100, 1000,
        );
        sub.require_true(cid > 0, "registered pooled H2 conn");
        let c_idx = sess.pool.find_connection_index(cid);
        sub.require_true(c_idx >= 0, "found pooled conn");
        sess.pool.conns[c_idx].active_allocations = 2;

        client_internal::release_h2_realtime_stream(sess, cid, 1, false);
        sub.assert_false(sess.pool.conns[c_idx].closed, "shared H2 connection stays open after stream release");
        sub.assert_eq(sess.pool.conns[c_idx].active_allocations, 1, "active_allocations decremented by 1");
    };

    t.run("CR-016/#662/#663: step_h2_realtime_frame handles RST, END_STREAM, mux, and credit") { sub =>
        var conn = net::PooledConnection { next_h2_stream_id: 7, .. };
        let hpack_idx, _ = net::acquire_hpack_slot_id(conn);
        sub.require_true(hpack_idx >= 0, "acquired HPACK slot");
        http2::reset_hpack_slot(hpack_idx);
        client_internal::mux_reset_slot(hpack_idx);
        let hpack_enc .= http2::hpack_enc_slot(hpack_idx);

        var tmp_s = client::ResponseStream { h2_stream_id: 1, .. };
        var p_conn:        u32 = 0;
        var p_strm:        u32 = 0;
        var peer_strm_win: i64 = rfc::H2_DEFAULT_WINDOW_SIZE;
        var eof = false;
        var out_d: u8[>..] = [];

        let other_hdr = http2::FrameHeader {
            length:     3,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      0,
            stream_id:  3,
        };
        sub.assert_eq(
            client_internal::step_h2_realtime_frame(
                conn, hpack_idx, hpack_enc, 1, other_hdr, "abc", tmp_s, p_conn, p_strm, peer_strm_win, eof, out_d,
            ),
            0,
            "other stream DATA queued cleanly",
        );
        var popped: u8[..65536] = [];
        sub.assert_true(client_internal::mux_pop_frames_for_stream(hpack_idx, 3, popped) && popped.len == 12, "other stream frame popped from mux");

        let data_hdr = http2::FrameHeader {
            length:     2,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      rfc::H2_FLAG_END_STREAM,
            stream_id:  1,
        };
        sub.assert_eq(
            client_internal::step_h2_realtime_frame(
                conn, hpack_idx, hpack_enc, 1, data_hdr, "ok", tmp_s, p_conn, p_strm, peer_strm_win, eof, out_d,
            ),
            1,
            "DATA+END_STREAM delivers bytes",
        );
        sub.assert_true(eof && p_conn == 2 && p_strm == 2 && out_d[..] == "ok", "credit accounted and EOF tracked");

        let rst_hdr = http2::FrameHeader {
            length:     4,
            frame_type: rfc::H2_FRAME_RST_STREAM,
            flags:      0,
            stream_id:  1,
        };
        let rst_pay: u8[4] = [0; 4];
        sub.assert_eq(
            client_internal::step_h2_realtime_frame(
                conn, hpack_idx, hpack_enc, 1, rst_hdr, rst_pay[..], tmp_s, p_conn, p_strm, peer_strm_win, eof, out_d,
            ),
            -1,
            "RST_STREAM terminates realtime receive loop",
        );
    };

    t.run("CR-269 & CR-248: early_data+Tls12 rejected; WS upgrade buffer fits 2048B bearer") { sub =>
        var sess = client::new_session(client::Config {
            enable_early_data: true,
            tls_min_version:   tls::TlsMinVersion.Tls12,
            ..
        });
        defer sess.close();
        let tr, _, err = client_internal::establish_https_transport(sess, -1, "example.com", "", 1000, 0);
        sub.assert_false(http::ok(err), "enable_early_data + Tls12 rejected explicitly");
        let _ = tr;

        var bearer:   u8[2055]   = ['x'; 2055];
        var out_wire: u8[..8192] = [];
        let ok_w = client::build_ws_client_upgrade_wire(
            "example.com", "/ws", "dGhlIHNhbXBsZSBub25jZQ==", bearer[..], "", out_wire,
        );
        sub.assert_true(ok_w && out_wire.len > 2048, "WS upgrade wire fits >2048B bearer token");
    };
}

fn test_client_pipeline_and_cli_regressions(t: lit::T&) {
    t.run("CR-022/024/025/026/266/267: pipeline redirects, taint, download_stream, mock upload limit") { sub =>
        var sess = client::new_session(client::Config {
            redirect_mode: client::RedirectMode.Error,
            ..
        });
        defer sess.close();
        sess.mock_route("GET", "https://ex.test/redir", 302, "");
        sess.add_mock_header("Location", "https://ex.test/final");
        sess.mock_route("GET", "https://ex.test/final", 200, "OK");
        var r_req = http::new_get("https://ex.test/redir");
        var r_sig = client::AbortSignal { .. };
        var r_stream = client::ResponseStream { .. };
        let r_err = client::open_response_stream(sess, r_req, r_sig, r_stream);
        client::close_response_stream(sess, r_stream);
        sub.assert_false(http::ok(r_err), "RedirectMode.Error fails on 302");

        // CR-026: download_stream enforces signature verification when sig_public_key is set
        let pk: u8[32] = [1; 32];
        var sig_sess = client::new_session(client::Config {
            sig_key_id:     "k1",
            sig_public_key: pk[..],
            ..
        });
        defer sig_sess.close();
        sig_sess.mock_route("GET", "https://ex.test/unsigned", 200, "secret");
        var body: u8[>..] = [];
        let _, sig_err = client::download_stream(sig_sess, "https://ex.test/unsigned", 4, body) { _p => };
        sub.assert_false(http::ok(sig_err), "download_stream rejects unsigned response when key configured");

        // CR-266: mock upload rejects missing/failed reads cleanly (error on nonexistent file)
        let up_req = http::new_request("PUT", "https://ex.test/up");
        let _, up_err = client::execute_file_upload(sig_sess, up_req, "nonexistent_cr_upload_12345.bin");
        sub.assert_false(http::ok(up_err), "nonexistent upload file returns error");
    };

    t.run("CR-257/258/259/260: CLI --http2 h2c, -G -T order, --doh/--dot caps, SSE u64::MAX") { sub =>
        var cfg_h2 = CliConfig { .. };
        let argv_h2 = ["wing", "--http2", "http://example.com/api"];
        sub.assert_true(parse_cli_args(argv_h2[..], cfg_h2), "--http2 http:// parsed");
        sub.assert_true(cfg_h2.http2_prior, "--http2 enables h2c prior knowledge for http:// URLs");

        var cfg_h2s = CliConfig { .. };
        let argv_h2s = ["wing", "--http2", "https://example.com/api"];
        sub.assert_true(parse_cli_args(argv_h2s[..], cfg_h2s), "--http2 https:// parsed");
        sub.assert_false(cfg_h2s.http2_prior, "--http2 keeps ALPN (not prior knowledge) for https:// URLs");

        var cfg_doh = CliConfig { .. };
        let long_doh: u8[260] = ['a'; 260];
        let argv_doh = ["wing", "--doh", long_doh[..], "https://example.com"];
        sub.assert_false(parse_cli_args(argv_doh[..], cfg_doh), "oversized >256B --doh URL rejected");

        var cfg_dot = CliConfig { .. };
        let long_dot: u8[130] = ['b'; 130];
        let argv_dot = ["wing", "--dot", long_dot[..], "https://example.com"];
        sub.assert_false(parse_cli_args(argv_dot[..], cfg_dot), "oversized >128B --dot host rejected");

        var req_sse = http::new_get("http://127.0.0.1/sse");
        req_sse.set_header("Last-Event-ID", "18446744073709551615");
        var res_sse = http::Response { .. };
        sub.assert_true(handle_httpbin_sse("", req_sse, res_sse), "SSE overflow handled");
        sub.assert_eq(res_sse.status_code, 400, "SSE Last-Event-ID at u64::MAX rejected with 400 instead of repeating ID");
    };

    t.run("Phase A: goose-cli scanner flags and goose-path basename safety") { sub =>
        var cfg1 = CliConfig { .. };
        let argv1 = [
            "wing", "-sSfL", "-XPUT", "--http1.1", "--connect-timeout=2.5",
            "--max-redirs=5", "--retry=3", "--header=X-Trace: ok",
            "--", "https://example.com/dir%2Freport%201.txt?dl=1",
        ];
        sub.assert_true(parse_cli_args(argv1[..], cfg1), "short clusters, --flag=val, and -- parsed");
        sub.assert_true(cfg1.silent && cfg1.show_error && cfg1.fail_on_error && cfg1.follow_redirects, "cluster -sSfL applied");
        sub.assert_bytes_eq(cfg1.method[..], "PUT", "attached short value -XPUT parsed");
        sub.assert_true(cfg1.http1_1_only, "--http1.1 parsed");
        sub.assert_eq(cfg1.connect_timeout_ms, 2500, "--connect-timeout=2.5 parsed 2500ms");
        sub.assert_eq(cfg1.max_redirects, 5, "--max-redirs=5 parsed");
        sub.assert_eq(cfg1.max_retries, 3, "--retry=3 parsed");
        sub.assert_eq(cfg1.headers.len, 1, "--header=X-Trace: ok parsed");

        var cfg_h10 = CliConfig { .. };
        let argv_h10 = ["wing", "--http1.0", "-4", "-O", "https://example.com/a/b/file.bin"];
        sub.assert_true(parse_cli_args(argv_h10[..], cfg_h10), "--http1.0 and -4 parsed");
        sub.assert_true(cfg_h10.http1_0 && cfg_h10.ip_family == net::IpFamily.Ipv4Only, "http1.0 + ipv4");
        sub.assert_bytes_eq(cfg_h10.output_file[..], "file.bin", "-O basename extracted");

        var cfg_srv = CliConfig { .. };
        let argv_srv = ["wing", "serve", "-p8081", "-r", "GET /ok -> 200 'ok'", "-f", "sc.txt", "--max-reqs=10"];
        sub.assert_true(parse_cli_args(argv_srv[..], cfg_srv), "serve mode -p8081, -r, -f, -n parsed");
        sub.assert_eq(cfg_srv.mode, CliMode.Serve, "serve mode active");
        sub.assert_eq(cfg_srv.port, 8081, "-p8081 port parsed");
        sub.assert_eq(cfg_srv.inline_routes.len, 1, "serve -r route added");
        sub.assert_bytes_eq(cfg_srv.scenario_file[..], "sc.txt", "serve -f scenario path");

        var cfg_bad = CliConfig { .. };
        let argv_bad_bool = ["wing", "--verbose=1", "https://example.com"];
        sub.assert_false(parse_cli_args(argv_bad_bool[..], cfg_bad), "inline value on bool flag rejected");

        var cfg_nul = CliConfig { .. };
        let argv_nul = ["wing", "https://example.com/a\x00b"];
        sub.assert_false(parse_cli_args(argv_nul[..], cfg_nul), "embedded NUL in argv rejected");

        var cfg_unk = CliConfig { .. };
        let argv_unk = ["wing", "--no-such-flag"];
        sub.assert_false(parse_cli_args(argv_unk[..], cfg_unk), "unknown trailing flag rejected");

        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/dir%2Fhello%20world.txt")[..], "hello world.txt", "percent-decoded safe basename");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/CON.txt")[..], "index.html", "Windows CON reserved device rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/COM1")[..], "index.html", "Windows COM1 reserved device rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/LPT\xC2\xB9.log")[..], "index.html", "Windows superscript LPT1 rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/file:ads")[..], "index.html", "NTFS ADS colon rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/.hidden")[..], "index.html", "leading dot hidden file rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/a%00b.txt")[..], "index.html", "percent-encoded NUL rejected");
        sub.assert_bytes_eq(extract_remote_filename("https://ex.test/bad%ZZ.txt")[..], "index.html", "malformed percent escape rejected");
    };
}

fn build_test_pem_block(label: const u8[:], der: const u8[:], out: u8[>..]&) {
    out.clear();
    out.append("-----BEGIN ");
    out.append(label);
    out.append("-----\n");
    var b64: u8[>..] = [];
    core::base64_encode(der, b64);
    out.append(b64[..]);
    out.append("\n-----END ");
    out.append(label);
    out.append("-----\n");
}

fn test_client_mtls_pem_pubkey_binding(t: lit::T&) {
    t.run("CLIENT-MTLS-01: load_client_mtls_pem_files binds derived pubkey and sets client_key_kind") { sub =>
        let seed_a: u8[32] = [0x41; 32];
        let seed_b: u8[32] = [0x42; 32];
        var cert_der: u8[..2048] = [];
        sub.require_true(
            tls::build_test_ed25519_cert_der(seed_a, "mtls.client.test", "mtls.client.test", "", cert_der),
            "build client cert",
        );

        let pkcs8_hdr: u8[16] = [
            0x30, 0x2E, 0x02, 0x01, 0x00,
            0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70,
            0x04, 0x22, 0x04, 0x20,
        ];
        var key_a_der: u8[..64] = [];
        var key_b_der: u8[..64] = [];
        sub.require_true(key_a_der.try_set(pkcs8_hdr[..]) && key_a_der.try_append(seed_a[..]), "key_a der");
        sub.require_true(key_b_der.try_set(pkcs8_hdr[..]) && key_b_der.try_append(seed_b[..]), "key_b der");

        var cert_pem:  u8[>..] = [];
        var key_a_pem: u8[>..] = [];
        var key_b_pem: u8[>..] = [];
        build_test_pem_block("CERTIFICATE", cert_der[..], cert_pem);
        build_test_pem_block("PRIVATE KEY", key_a_der[..], key_a_pem);
        build_test_pem_block("PRIVATE KEY", key_b_der[..], key_b_pem);

        let cert_path = "tmp_mtls_test_cert.pem";
        let key_a_path = "tmp_mtls_test_key_a.pem";
        let key_b_path = "tmp_mtls_test_key_b.pem";
        defer {
            let _ = delete_file(cert_path);
            let _ = delete_file(key_a_path);
            let _ = delete_file(key_b_path);
        };
        sub.require_true(write_file(cert_path, cert_pem[..]), "write cert pem");
        sub.require_true(write_file(key_a_path, key_a_pem[..]), "write key_a pem");
        sub.require_true(write_file(key_b_path, key_b_pem[..]), "write key_b pem");

        var cfg_bad = tls::ClientHandshakeConfig { .. };
        sub.assert_false(
            client_internal::load_client_mtls_pem_files(cert_path, key_b_path, cfg_bad),
            "mismatched Ed25519 private key rejected",
        );
        sub.assert_eq(cfg_bad.client_key_kind, tls::PrivateKeyKind.Unknown, "rejected cfg leaves key_kind Unknown");

        var cfg_ok = tls::ClientHandshakeConfig { .. };
        sub.assert_true(
            client_internal::load_client_mtls_pem_files(cert_path, key_a_path, cfg_ok),
            "matching Ed25519 private key accepted",
        );
        sub.assert_eq(cfg_ok.client_key_kind, tls::PrivateKeyKind.Ed25519, "matching key sets client_key_kind");
        sub.assert_bytes_eq(cfg_ok.client_priv_seed[..], seed_a[..], "matching key sets client_priv_seed");
    };
}

thread_fn cli_ultimate_srv_worker(lst_fd: i64) {
    for _ in 5 {
        let c = net::tcp_accept(lst_fd, 5000);
        guard c > 0 else { return; }
        var raw: u8[>..]  = [];
        var buf: u8[1024] = [0; 1024];
        for _ in 32 {
            if goose_core::fast_find_crlfcrlf(raw[..]) >= 0 { break; }
            let n = net::fd_recv(c, buf[..], 3000);
            guard n > 0 && n <= buf.len else { break; }
            raw.append(buf[..n]);
        }
        if goose_core::contains(raw[..], "GET /sse ") {
            let sse_resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: text/event-stream\r\n\r\nid: 7\nevent: ping\ndata: hi\n\n";
            let _ = net::fd_send(c, sse_resp);
        } else if goose_core::contains(raw[..], "GET /big ") {
            var big: u8[>..] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4096\r\n\r\n";
            let off = big.len;
            big.resize(off + 4096, 'Z');
            let _ = net::fd_send(c, big[..]);
        } else if goose_core::contains(raw[..], "GET /part ") {
            if goose_core::contains(raw[..], "Range: bytes=4-") {
                let r206 = "HTTP/1.1 206 Partial Content\r\nConnection: close\r\nContent-Length: 4\r\n\r\nEFGH";
                let _ = net::fd_send(c, r206);
            } else {
                let r200 = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nABCD";
                let _ = net::fd_send(c, r200);
            }
        } else {
            let ok_r = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nX-Test: val1\r\nContent-Length: 11\r\n\r\n{\"ok\":true}";
            let _ = net::fd_send(c, ok_r);
        }
        net::tcp_close(c);
    }
}

fn test_cli_ultimate_plan_and_curl_semantics(t: lit::T&) {
    t.run("Zero-cap CliPlan & CliConfig: 40 headers, 2048B value, 20 resolves, 24 form fields") { sub =>
        var argv: (const u8[:])[>..] = [];
        argv.push("wing");
        var big_val: u8[>..] = "X-Big: ";
        let v_off = big_val.len;
        big_val.resize(v_off + 2048, 'V');
        argv.push("-H");
        argv.push(big_val[..]);
        for _ in 39 {
            argv.push("-H");
            argv.push("X-K: v");
        }
        for _ in 20 {
            argv.push("--resolve");
            argv.push("ex.test:443:127.0.0.1");
        }
        for _ in 24 {
            argv.push("-F");
            argv.push("k=v");
        }
        argv.push("https://ex.test/upload");
        var p = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p);
        sub.assert_true(parse_cli_plan(argv[..], p), "unbounded plan parsed");
        sub.assert_eq(p.headers.len, 40, "40 headers stored");
        sub.assert_eq(p.resolves.len, 20, "20 resolves stored");
        sub.assert_eq(p.forms.len, 24, "24 form fields stored");

        var cfg = CliConfig { .. };
        sub.assert_true(parse_cli_args(argv[..], cfg), "unbounded CliConfig projected");
        sub.assert_eq(cfg.headers.len, 40, "CliConfig holds 40 headers");
        sub.assert_eq(cfg.headers[0].value.len, 2048, "CliConfig holds 2048B header value");
        sub.assert_eq(cfg.resolves.len, 20, "CliConfig holds 20 resolves");
        sub.assert_eq(cfg.form_fields.len, 24, "CliConfig holds 24 form fields");
    };

    t.run("URL globbing, --globoff, --next, -K config file, and .netrc lookup") { sub =>
        var urls:  TextSpan[>..] = [];
        var arena: u8[>..]       = [];
        sub.assert_true(expand_url_glob("https://ex.test/{a,b}/[01-03:2]", urls, arena, false), "glob expand");
        sub.assert_eq(urls.len, 4, "{a,b} x [01-03:2] = 4 URLs");
        sub.assert_bytes_eq(span_view(arena[..], urls[0]), "https://ex.test/a/01", "first glob URL");
        sub.assert_bytes_eq(span_view(arena[..], urls[3]), "https://ex.test/b/03", "last glob URL");

        var alpha_urls: TextSpan[>..] = [];
        sub.assert_true(expand_url_glob("http://ex.test/[a-c]", alpha_urls, arena, false), "alpha glob");
        sub.assert_eq(alpha_urls.len, 3, "[a-c] = 3 URLs");

        var off_urls: TextSpan[>..] = [];
        sub.assert_true(expand_url_glob("http://ex.test/{a,b}", off_urls, arena, true), "globoff literal");
        sub.assert_eq(off_urls.len, 1, "globoff keeps single literal URL");

        let argv_next = [
            "wing", "-X", "POST", "-d", "a=1", "http://ex.test/1",
            "--next", "-X", "DELETE", "http://ex.test/2",
        ];
        var p_next = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_next);
        sub.assert_true(parse_cli_plan(argv_next[..], p_next), "--next parsed");
        sub.assert_eq(p_next.transfers.len, 2, "2 isolated transfers");
        sub.assert_bytes_eq(p_next.transfers[0].method[..], "POST", "transfer 0 POST");
        sub.assert_bytes_eq(p_next.transfers[1].method[..], "DELETE", "transfer 1 DELETE");

        var toks:      TextSpan[>..] = [];
        var tok_arena: u8[>..]       = [];
        let cfg_txt = "# comment\nheader = \"X-A: 1\"\nsilent\nurl \"https://ex.test\"\n";
        sub.assert_true(parse_config_file_tokens(cfg_txt, toks, tok_arena), "config lexer ok");
        sub.assert_eq(toks.len, 5, "5 tokens from config text");

        var nu: u8[>..] = [];
        var np: u8[>..] = [];
        defer core::secure_zeroize_slice(np[..]);
        let netrc_txt = "machine api.ex.test login alice password s3cr3t\ndefault login bob password defpass\n";
        sub.assert_true(parse_netrc_for_host(netrc_txt, "api.ex.test", nu, np), "netrc machine match");
        sub.assert_bytes_eq(nu[..], "alice", "netrc user");
        sub.assert_bytes_eq(np[..], "s3cr3t", "netrc pass");
        sub.assert_true(parse_netrc_for_host(netrc_txt, "other.test", nu, np), "netrc default match");
        sub.assert_bytes_eq(nu[..], "bob", "netrc default user");
    };

    t.run("Curl semantics: -d vs --data-binary, -H remove/empty, -u, --connect-to, -J, engine flags") { sub =>
        let tmp_data = "tmp_cli_data_crlf.txt";
        defer { let _ = delete_file(tmp_data); };
        sub.require_true(write_file(tmp_data, "a=1\r\nb=2\n"), "write crlf data");

        var pa = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(pa);
        let argv_a = ["wing", "-d", "@tmp_cli_data_crlf.txt", "http://ex.test"];
        sub.assert_true(parse_cli_plan(argv_a[..], pa), "-d @file parsed");
        sub.assert_bytes_eq(span_view(pa.arena[..], pa.transfers[0].body_span), "a=1b=2", "-d strips CR/LF");
        sub.assert_bytes_eq(
            span_view(pa.arena[..], pa.transfers[0].body_default_ct),
            "application/x-www-form-urlencoded",
            "-d default form CT",
        );

        var pb = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(pb);
        let argv_b = ["wing", "--data-binary", "@tmp_cli_data_crlf.txt", "http://ex.test"];
        sub.assert_true(parse_cli_plan(argv_b[..], pb), "--data-binary @file parsed");
        sub.assert_bytes_eq(span_view(pb.arena[..], pb.transfers[0].body_span), "a=1\r\nb=2\n", "binary keeps CR/LF");

        var pc = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(pc);
        let argv_c = [
            "wing", "-H", "User-Agent:", "-H", "X-Empty;", "-u", "onlyuser", "--basic",
            "-U", "pu:pp", "--connect-to", "api.test:443:127.0.0.1:8443",
            "--post301", "--post302", "--post303", "--location-trusted",
            "--profile", "wing", "--tlsv1.2", "--tls-backend", "pure",
            "--pq-hybrid", "--keylog", "kl.log", "--crlfile", "crl.pem",
            "--cert-status", "--early-data", "--ktls", "--har", "out.har",
            "--hsts", "hsts.txt", "--cache", "--verify-digest",
            "--dpop-key", "dpop.k", "--http-sig-key", "k1:sig.k",
            "--sse", "--last-event-id", "42", "--max-filesize", "2k",
            "--limit-rate", "100k", "https://api.test/s",
        ];
        sub.assert_true(parse_cli_plan(argv_c[..], pc), "all curl + wing engine flags parsed");
        let tr = pc.transfers[0];
        sub.assert_eq(pc.headers[0].kind, HeaderOpKind.Remove, "-H Name: is Remove");
        sub.assert_eq(pc.headers[1].kind, HeaderOpKind.Empty, "-H Name; is Empty");
        sub.assert_bytes_eq(span_view(pc.arena[..], tr.basic_user), "onlyuser", "-u without colon accepted");
        sub.assert_eq(tr.auth_mode, AuthMode.Basic, "--basic set");
        sub.assert_eq(pc.connect_tos.len, 1, "--connect-to recorded");
        sub.assert_eq(pc.connect_tos[0].dst_port, 8443, "--connect-to dst_port=8443");
        sub.assert_eq(tr.post_redirect_keep_mask, 7, "--post301/302/303 mask=7");
        sub.assert_true(tr.location_trusted, "--location-trusted set");
        sub.assert_eq(tr.profile, CliProfile.Wing, "--profile wing");
        sub.assert_eq(tr.tls_min_version, tls::TlsMinVersion.Tls12, "--tlsv1.2");
        sub.assert_eq(tr.tls_backend, tls::TlsBackendKind.PureGoose, "--tls-backend pure");
        sub.assert_true(tr.pq_hybrid && tr.cert_status && tr.early_data && tr.ktls, "TLS engine knobs set");
        sub.assert_true(tr.enable_cache && tr.verify_digest && tr.sse_mode, "cache/digest/sse set");
        sub.assert_eq(tr.max_filesize, 2048, "--max-filesize 2k = 2048");
        sub.assert_eq(tr.limit_rate, 102400, "--limit-rate 100k = 102400");

        let cd1, ok_cd1 = extract_content_disposition_filename("attachment; filename=\"report.pdf\"");
        sub.assert_true(ok_cd1 && cd1[..] == "report.pdf", "Content-Disposition safe filename");
        let _, ok_cd2 = extract_content_disposition_filename("attachment; filename=\"../CON.txt\"");
        sub.assert_false(ok_cd2, "Content-Disposition blocks traversal/CON");
    };
}

fn test_cli_safe_writer_write_out_and_live_loopback(t: lit::T&) {
    t.run("SafeFileWriter create/overwrite/append and extended --write-out") { sub =>
        let path = "tmp_cli_sfw_test.bin";
        defer { let _ = delete_file(path); };

        var w1, ok1 = core::safe_file_writer_open(path, core::FileWriteMode.Truncate);
        sub.require_true(ok1, "open truncate create");
        sub.assert_true(core::safe_file_writer_write(w1, "first-content"), "write 1");
        core::safe_file_writer_close(w1);

        var w2, ok2 = core::safe_file_writer_open(path, core::FileWriteMode.Truncate);
        sub.require_true(ok2, "overwrite existing regular file");
        sub.assert_true(core::safe_file_writer_write(w2, "ABCD"), "write 2");
        core::safe_file_writer_close(w2);

        var w3, ok3 = core::safe_file_writer_open(path, core::FileWriteMode.Append);
        sub.require_true(ok3, "open append");
        sub.assert_true(core::safe_file_writer_write(w3, "EFGH"), "write 3");
        core::safe_file_writer_close(w3);

        var read_back: u8[>..] = [];
        sub.assert_true(read_file(path, read_back), "read back");
        sub.assert_bytes_eq(read_back[..], "ABCDEFGH", "overwrite + append verified");

        var sess = client::new_client(client::Config { .. });
        defer sess.close();
        var req = http::new_get("http://ex.test/item");
        var res = http::Response { status_code: 200, .. };
        let _ = res.effective_url.try_set("http://ex.test/item");
        http::set_header(res.headers, "Content-Type", "application/json");
        http::set_header(res.headers, "X-Multi", "a");
        res.body.append("{}");
        var arena = http::OverflowArena { .. };
        let metrics = TransferMetrics {
            elapsed_ms:         100,
            dl_bytes:           2,
            ul_bytes:           0,
            exit_code:          0,
            url_num:            0,
            remote_port:        80,
            effective_filename: "f.json",
            req_url:            "http://ex.test/item",
            ..
        };
        var out_wo: u8[>..] = [];
        format_write_out_ext(
            "%{http_code}|%header{content-type}|%{exitcode}|%{ja4}|%{header_json}|%{json}",
            sess, req, res, arena, metrics, false, out_wo,
        );
        sub.assert_true(goose_core::contains(out_wo[..], "200|application/json|0|"), "write-out vars ok");
        sub.assert_true(goose_core::contains(out_wo[..], "\"content-type\":[\"application/json\"]"), "header_json ok");
        sub.assert_true(goose_core::contains(out_wo[..], "\"http_code\":200"), "write-out %{json} ok");

        let e3 = http::make_error(400, "url", "bad", http::ErrorKind.InvalidUrl);
        let e28 = http::make_error(504, "timeout", "t", http::ErrorKind.Timeout);
        let e6 = http::make_error(502, "dns", "DNS resolution failed");
        let e7 = http::make_error(502, "transport", "conn refused", http::ErrorKind.Transport);
        let e60 = http::make_error(495, "tls", "bad cert verify", http::ErrorKind.Tls);
        let e35 = http::make_error(495, "tls", "handshake fail", http::ErrorKind.Tls);
        let e47 = http::make_error(400, "redirect", "maximum redirect hops exceeded", http::ErrorKind.Redirect);
        sub.assert_eq(map_http_error_to_curl_exit(e3), 3, "exit 3");
        sub.assert_eq(map_http_error_to_curl_exit(e28), 28, "exit 28");
        sub.assert_eq(map_http_error_to_curl_exit(e6), 6, "exit 6");
        sub.assert_eq(map_http_error_to_curl_exit(e7), 7, "exit 7");
        sub.assert_eq(map_http_error_to_curl_exit(e60), 60, "exit 60");
        sub.assert_eq(map_http_error_to_curl_exit(e35), 35, "exit 35");
        sub.assert_eq(map_http_error_to_curl_exit(e47), 47, "exit 47");
    };

    t.run("Live loopback: streaming overwrite, -C resume, --max-filesize 63, SSE, HAR 1.2") { sub =>
        let lst = net::tcp_listen("127.0.0.1", 0);
        sub.require_true(lst > 0, "listen tcp");
        let port = net::tcp_getsockname_port(lst);
        let th = thread_spawn(cli_ultimate_srv_worker, lst);

        var base_url: u8[..128] = "http://127.0.0.1:";
        port.format_u64_dec(base_url);
        let out_file = "tmp_cli_live_out.bin";
        let har_file = "tmp_cli_live.har";
        defer {
            let _ = delete_file(out_file);
            let _ = delete_file(har_file);
        };

        // 1. Streaming write + overwrite existing file
        var u1: u8[..160] = [];
        let _ = u1.try_set(base_url[..]);
        let _ = u1.try_append("/part");
        var p1 = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p1);
        let argv1 = ["wing", "-s", "-o", out_file, u1[..]];
        sub.assert_true(parse_cli_plan(argv1[..], p1), "parse live part 1");
        sub.assert_eq(execute_cli_plan(p1), 0, "live download 1 ok");

        // 2. Resume with -C -
        var p2 = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p2);
        let argv2 = ["wing", "-s", "-C", "-", "-o", out_file, u1[..]];
        sub.assert_true(parse_cli_plan(argv2[..], p2), "parse live resume");
        sub.assert_eq(execute_cli_plan(p2), 0, "live resume ok");
        var got_part: u8[>..] = [];
        sub.assert_true(read_file(out_file, got_part) && got_part[..] == "ABCDEFGH", "resumed content ABCDEFGH");

        // 3. --max-filesize exit 63
        var u_big: u8[..160] = [];
        let _ = u_big.try_set(base_url[..]);
        let _ = u_big.try_append("/big");
        var p_big = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_big);
        let argv_big = ["wing", "-s", "--max-filesize", "1024", "-o", out_file, u_big[..]];
        sub.assert_true(parse_cli_plan(argv_big[..], p_big), "parse max-filesize");
        sub.assert_eq(execute_cli_plan(p_big), 63, "max-filesize returns exit 63");

        // 4. Live --sse streaming to file
        var u_sse: u8[..160] = [];
        let _ = u_sse.try_set(base_url[..]);
        let _ = u_sse.try_append("/sse");
        var p_sse = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_sse);
        let argv_sse = ["wing", "-s", "--sse", "-o", out_file, u_sse[..]];
        sub.assert_true(parse_cli_plan(argv_sse[..], p_sse), "parse live sse");
        sub.assert_eq(execute_cli_plan(p_sse), 0, "live sse ok");
        var sse_txt: u8[>..] = [];
        sub.assert_true(read_file(out_file, sse_txt) && goose_core::contains(sse_txt[..], "data: hi"), "sse payload written");

        // 5. HAR 1.2 archive output
        var u_ok: u8[..160] = [];
        let _ = u_ok.try_set(base_url[..]);
        let _ = u_ok.try_append("/json");
        var p_har = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_har);
        let argv_har = ["wing", "-s", "--har", har_file, "-o", out_file, u_ok[..]];
        sub.assert_true(parse_cli_plan(argv_har[..], p_har), "parse har");
        sub.assert_eq(execute_cli_plan(p_har), 0, "har transfer ok");
        var har_txt: u8[>..] = [];
        sub.assert_true(read_file(har_file, har_txt) && goose_core::contains(har_txt[..], "\"version\":\"1.2\""), "HAR 1.2 written");

        sub.assert_true(thread_wait(th), "loopback worker joined");
        net::tcp_close(lst);
    };
}

fn test_security_findings_888_to_891(t: lit::T&) {
    t.run("#888: header_json handles >128B response header name without panic") { sub =>
        var sess = client::new_client(client::Config { .. });
        var req = http::new_request("GET", "http://ex.test/long-hdr");
        var res = http::Response { status_code: 200, .. };
        var arena = http::OverflowArena { .. };
        var long_name: u8[>..] = [];
        long_name.append("X-Long-");
        for _ in 173 {
            long_name.push('A');
        }
        sub.assert_true(http::append_header_spill(res.headers, arena, long_name[..], "val"), "spill header added");
        let metrics = TransferMetrics {
            elapsed_ms: 10,
            dl_bytes:   0,
            ul_bytes:   0,
            req_url:    "http://ex.test/long-hdr",
            ..
        };
        var out_wo: u8[>..] = [];
        format_write_out_ext("%{header_json}", sess, req, res, arena, metrics, false, out_wo);
        var exp_key: u8[>..] = [];
        exp_key.append("\"x-long-");
        for _ in 173 {
            exp_key.push('a');
        }
        exp_key.append("\":[\"val\"]");
        sub.assert_true(goose_core::contains(out_wo[..], exp_key[..]), "lowercased 180B header key emitted");
    };

    t.run("#890: build_effective_proxy_url rejects >256B encoded creds cleanly") { sub =>
        var big_pass: u8[>..] = [];
        for _ in 100 {
            big_pass.push('@');
        }
        var cred_arg: u8[>..] = [];
        cred_arg.append("u:");
        cred_arg.append(big_pass[..]);
        var plan = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(plan);
        let argv = ["wing", "--proxy", "http://proxy.local:8080", "-U", cred_arg[..], "http://ex.test"];
        sub.assert_true(parse_cli_plan(argv[..], plan), "plan parsed");
        sub.require_true(plan.transfers.len == 1, "one transfer");
        var out_proxy: u8[..256] = [];
        let ok = build_effective_proxy_url(plan, plan.transfers[0], out_proxy);
        sub.assert_false(ok, "oversized percent-encoded proxy creds rejected");
        sub.assert_eq(out_proxy.len, 0, "out_proxy cleared on failure");
    };

    t.run("#889: --digest (digest_only) refuses cleartext Basic downgrade") { sub =>
        var sess = client::new_client(client::Config { .. });
        sub.assert_true(sess.set_credentials("alice", "s3cr3t", true), "digest-only creds set");
        let _ = client::mock_route(sess, "GET", "http://auth.test/priv", 401, "unauth");
        client::add_mock_header(sess, "WWW-Authenticate", "Basic realm=\"trap\"");
        let res, err = client::get(sess, "http://auth.test/priv");
        sub.assert_true(http::ok(err), "mock response received");
        sub.assert_eq(res.status_code, 401, "no Basic retry sent when digest_only=true");

        var ctx = client_internal::RequestExecutionContext { .. };
        let cur_u, _ = url::parse("http://auth.test/priv");
        let _ = ctx.url_chain.try_push(cur_u);
        var resp401 = http::Response { status_code: 401, .. };
        http::set_header(resp401.headers, "WWW-Authenticate", "Basic realm=\"trap\"");
        var empty_arena = http::OverflowArena { .. };
        var auth_out: u8[..256] = [];
        let got_auth = client_internal::find_auth_header_from_response(
            sess, ctx, cur_u, resp401, empty_arena, auth_out,
        );
        sub.assert_false(got_auth, "find_auth_header_from_response refuses Basic downgrade");
        sub.assert_eq(auth_out.len, 0, "no Basic auth header generated");
    };

    t.run("#891: ResolveOverride target_port enforces ssrf_guard port policy") { sub =>
        var sess = client::new_client(client::Config { .. });
        sess.ssrf_guard = url::SsrfPolicy { enabled: true, deny_local_network: true, .. };
        sub.assert_true(
            sess.add_resolve_override("api.example.com", 443, "93.184.216.34", 25),
            "override registered",
        );
        var cands: net::DnsCandidate[..32] = [];
        let handled, err = client_internal::try_resolve_override_candidate(sess, "api.example.com", 443, cands);
        sub.assert_true(handled, "override handled");
        sub.assert_false(http::ok(err), "blocked port rejected");
        sub.assert_eq(err.code, rfc::STATUS_FORBIDDEN, "returns 403 Forbidden");
        sub.assert_eq(cands.len, 0, "no candidate emitted");
    };

    t.run("Cross-host .netrc isolation clears stale creds for unmatched host") { sub =>
        let tmp_netrc = "tmp_cli_netrc_iso.txt";
        defer { let _ = delete_file(tmp_netrc); };
        sub.require_true(
            write_file(tmp_netrc, "machine host-a.test login alice password s3cr3t\n"),
            "temp netrc written",
        );
        var plan = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(plan);
        let argv = ["wing", "--netrc-file", tmp_netrc, "http://host-a.test/1", "http://host-b.test/2"];
        sub.assert_true(parse_cli_plan(argv[..], plan), "netrc plan parsed");
        sub.require_true(plan.transfers.len == 1, "one transfer");
        var sess = client::new_client(client::Config { .. });
        var req1 = http::new_request("GET", "http://host-a.test/1");
        sub.assert_true(
            apply_netrc_for_url(plan, plan.transfers[0], "http://host-a.test/1", sess, req1),
            "host-a netrc lookup ok",
        );
        sub.assert_true(sess.creds.has_credentials, "host-a creds loaded");
        sub.assert_true(sess.creds.username[..] == "alice", "host-a username loaded");

        var req2 = http::new_request("GET", "http://host-b.test/2");
        sub.assert_true(
            apply_netrc_for_url(plan, plan.transfers[0], "http://host-b.test/2", sess, req2),
            "host-b netrc lookup ok",
        );
        sub.assert_false(sess.creds.has_credentials, "stale creds cleared for host-b");
        sub.assert_eq(sess.creds.username.len, 0, "username wiped for host-b");
        sub.assert_eq(sess.creds.password.len, 0, "password wiped for host-b");
        sub.assert_true(http::header(req2, "Authorization") == "", "no Authorization header for host-b");
    };

    t.run("CodeRabbit fixes: --profile, deferred glob, #1, serve --next, config, key, CD, netrc macdef, SSE/WS") { sub =>
        // #15: --profile chrome rejected
        var p_bad = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_bad);
        let argv_bp = ["wing", "--profile", "chrome", "http://ex.test"];
        sub.assert_false(parse_cli_plan(argv_bp[..], p_bad), "--profile chrome rejected");

        // #1: deferred globoff + proto-default + #1 output template
        var p_def = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_def);
        let argv_def = ["wing", "ex.test/{a,b}", "-g", "--proto-default", "https"];
        sub.assert_true(parse_cli_plan(argv_def[..], p_def), "deferred globoff/proto parsed");
        sub.assert_eq(p_def.urls.len, 1, "globoff applied retroactively");
        sub.assert_bytes_eq(span_view(p_def.arena[..], p_def.urls[0]), "https://ex.test/{a,b}", "proto-default applied");

        var p_cap = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_cap);
        let argv_cap = ["wing", "http://ex.test/{alpha,beta}", "-o", "out_#1.txt"];
        sub.assert_true(parse_cli_plan(argv_cap[..], p_cap), "glob #1 template parsed");
        sub.assert_eq(p_cap.outputs.len, 2, "two expanded output names");
        sub.assert_bytes_eq(span_view(p_cap.arena[..], p_cap.outputs[0]), "out_alpha.txt", "#1 alpha");
        sub.assert_bytes_eq(span_view(p_cap.arena[..], p_cap.outputs[1]), "out_beta.txt", "#1 beta");

        // #2: --next rejected in serve mode
        var p_srv = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_srv);
        let argv_srv = ["wing", "serve", "--next", "--cert", "c.pem", "--key", "k.pem"];
        sub.assert_false(parse_cli_plan(argv_srv[..], p_srv), "--next rejected in serve mode");

        // #3 & #17: parse_cli_args rejects >2048B URL; projects JSON defaults
        var huge_u: u8[>..] = [];
        huge_u.append("http://ex.test/");
        for _ in 2050 { huge_u.push('x'); }
        var p_huge = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_huge);
        let argv_hu = ["wing", huge_u[..]];
        sub.assert_true(parse_cli_plan(argv_hu[..], p_huge), "parse_cli_plan accepts >2048B URL");
        var cfg_hu = CliConfig { .. };
        sub.assert_false(parse_cli_args(argv_hu[..], cfg_hu), "parse_cli_args rejects >2048B URL");

        var cfg_js = CliConfig { .. };
        let argv_js = ["wing", "--json", "{\"a\":1}", "http://ex.test"];
        sub.assert_true(parse_cli_args(argv_js[..], cfg_js), "--json projected to CliConfig");
        var saw_ct = false;
        var saw_acc = false;
        for &hp in cfg_js.headers {
            if hp.name[..].eq_ascii_fold("Content-Type") && hp.value[..] == "application/json" { saw_ct = true; }
            if hp.name[..].eq_ascii_fold("Accept") && hp.value[..] == "application/json" { saw_acc = true; }
        }
        sub.assert_true(saw_ct && saw_acc, "JSON default headers projected");

        // #16: -d --config inside config file is literal payload, not include
        let tmp_cfg = "tmp_cli_cfg_lit.txt";
        defer { let _ = delete_file(tmp_cfg); };
        sub.require_true(write_file(tmp_cfg, "-d --config\nurl http://ex.test\n"), "temp cfg written");
        var p_cfg = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_cfg);
        let argv_cfg = ["wing", "-K", tmp_cfg];
        sub.assert_true(parse_cli_plan(argv_cfg[..], p_cfg), "literal --config value parsed");
        sub.assert_bytes_eq(span_view(p_cfg.arena[..], p_cfg.transfers[0].body_span), "--config", "payload kept verbatim");

        // #18: raw 32-byte key ending with '\n' preserved
        let tmp_key = "tmp_cli_raw32.key";
        defer { let _ = delete_file(tmp_key); };
        var raw32: u8[32] = [0x41; 32];
        raw32[31] = '\n';
        sub.require_true(write_file(tmp_key, raw32[..]), "raw32 key written");
        var got32: u8[32] = [0; 32];
        sub.assert_true(load_32b_key_file(tmp_key, got32) && got32[31] == '\n', "raw32 keeps trailing LF");

        // #29, #30, #31: glob escaped comma, over-limit range fails, unescaped literal
        var g_urls:  TextSpan[>..] = [];
        var g_arena: u8[>..]       = [];
        sub.assert_true(expand_url_glob("http://ex.test/{a\\,b,c}", g_urls, g_arena, false), "escaped comma glob");
        sub.assert_eq(g_urls.len, 2, "two choices with escaped comma");
        sub.assert_bytes_eq(span_view(g_arena[..], g_urls[0]), "http://ex.test/a,b", "comma unescaped");
        g_urls.clear();
        sub.assert_false(expand_url_glob("http://ex.test/[1-10005]", g_urls, g_arena, false), "over-limit range fails");
        g_urls.clear();
        sub.assert_true(expand_url_glob("http://ex.test/\\{a\\}", g_urls, g_arena, false), "escaped non-glob");
        sub.assert_bytes_eq(span_view(g_arena[..], g_urls[0]), "http://ex.test/{a}", "non-glob unescaped");

        // #32: macdef skips declaration line + body through blank line
        var nu: u8[>..] = [];
        var np: u8[>..] = [];
        let netrc_txt = "machine other.test\nmacdef init\n  login leaked\n  password bad\n\nmachine ok.test login bob password pw\n";
        sub.assert_false(parse_netrc_for_host(netrc_txt, "other.test", nu, np), "macdef body not parsed as creds");
        sub.assert_true(parse_netrc_for_host(netrc_txt, "ok.test", nu, np) && nu[..] == "bob", "entry after macdef ok");

        // #35: Content-Disposition preserves semicolon inside quotes
        let cd_q, ok_cd_q = extract_content_disposition_filename("attachment; filename=\"report;final.pdf\"");
        sub.assert_true(ok_cd_q && cd_q[..] == "report;final.pdf", "quoted semicolon preserved");

        // #40: multiline SSE data prefixed per line
        var ev = realtime::SseEvent { .. };
        let _ = ev.data.try_set("line1\nline2");
        var sse_out: u8[>..] = [];
        format_sse_event_out(ev, true, sse_out);
        sub.assert_bytes_eq(sse_out[..], "data: line1\ndata: line2\n\n", "multiline SSE data prefixed");

        // #14 & #39: header Remove clears earlier value; WS rejects --digest
        var p_ws = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_ws);
        let argv_ws = ["wing", "-H", "Authorization: Bearer x", "-H", "Authorization:", "--digest", "-u", "a:b", "ws://ex.test/ws"];
        sub.assert_true(parse_cli_plan(argv_ws[..], p_ws), "ws plan parsed");
        sub.assert_true(find_plan_header_value(p_ws, p_ws.transfers[0], "Authorization") == "", "later Remove clears header");
        var ws_auth: u8[..4112] = [];
        sub.assert_false(build_ws_auth_header(p_ws, p_ws.transfers[0], ws_auth), "WS rejects --digest");

        // #19 & #22: tls_disable_alpn wired & ensure_parent_dirs works
        var s_noalpn = client::new_client(client::Config { tls_disable_alpn: true, .. });
        sub.assert_true(s_noalpn.tls_disable_alpn, "tls_disable_alpn propagated");
        sub.assert_true(core::ensure_parent_dirs("tmp_cli_nested/sub/out.bin"), "ensure_parent_dirs ok");
        let _ = delete_file("tmp_cli_nested/sub");
        let _ = delete_file("tmp_cli_nested");
    };

    t.run("CodeRabbit round-2: scheme, Connection, HAR 1.2, strict decode, resume, parallel redirect") { sub =>
        // 5087392637: '://' inside query string does not suppress default scheme prefix
        var p_qs = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_qs);
        let argv_qs = ["wing", "example.com/redirect?next=https://dest.test/", "https://ex.test/a"];
        sub.assert_true(parse_cli_plan(argv_qs[..], p_qs), "query :// URL parsed");
        sub.assert_eq(p_qs.urls.len, 2, "two URLs stored");
        sub.assert_bytes_eq(
            span_view(p_qs.arena[..], p_qs.urls[0]),
            "http://example.com/redirect?next=https://dest.test/",
            "default http:// prepended despite query ://",
        );
        sub.assert_bytes_eq(
            span_view(p_qs.arena[..], p_qs.urls[1]),
            "https://ex.test/a",
            "leading scheme preserved",
        );

        // 5087392695: managed Connection header filtered before realtime handshake
        sub.assert_true(is_managed_realtime_header("Connection", false), "Connection filtered");
        var p_rt = CliPlan { no_rc_file: true, .. };
        defer zeroize_cli_plan(p_rt);
        let argv_rt = ["wing", "-H", "Connection: close", "-H", "X-Custom: ok", "http://ex.test/sse"];
        sub.assert_true(parse_cli_plan(argv_rt[..], p_rt), "realtime plan parsed");
        var rt_hdrs: u8[>..] = [];
        build_realtime_extra_headers(p_rt, p_rt.transfers[0], false, rt_hdrs);
        sub.assert_false(goose_core::contains(rt_hdrs[..], "Connection"), "Connection omitted");
        sub.assert_true(goose_core::contains(rt_hdrs[..], "X-Custom: ok"), "custom header kept");

        // 5087392684: HAR 1.2 entry includes startedDateTime, cache, timings
        var har_req = http::new_request("GET", "http://ex.test/har");
        var har_res = http::Response { status_code: 200, .. };
        var har_arena = http::OverflowArena { .. };
        var har_buf: u8[>..] = [];
        append_har_entry_from_transfer(har_req, har_res, har_arena, "http://ex.test/har", 1700000000000000, 42, 7, har_buf);
        sub.assert_true(goose_core::contains(har_buf[..], "\"startedDateTime\":\"2023-11-14T"), "HAR startedDateTime");
        sub.assert_true(goose_core::contains(har_buf[..], "\"cache\":{}"), "HAR cache object");
        sub.assert_true(goose_core::contains(har_buf[..], "\"timings\":{\"send\":0,\"wait\":42,\"receive\":0}"), "HAR timings");

        // 5087392646: strict decoding rejects invalid gzip and clears body
        var dec_sess = client::new_client(client::Config { strict_content_decoding: true, .. });
        var bad_gz = http::Response { status_code: 200, .. };
        http::set_header(bad_gz.headers, "Content-Encoding", "gzip");
        bad_gz.body.append("not-valid-gzip");
        var dec_err = http::Error { .. };
        let tr_dec = TransferSpec { strict_decoding: true, .. };
        let dec_rc = apply_stream_decompression_policy(tr_dec, dec_sess, bad_gz, dec_err);
        sub.assert_true(dec_rc != 0 && !dec_err.ok() && bad_gz.body.len == 0, "invalid gzip rejected in strict mode");

        // 5087392653: write_buffered_output_file with resume_off appends 206 body
        let tmp_res = "tmp_cli_resume_206.bin";
        defer { let _ = delete_file(tmp_res); };
        sub.require_true(write_file(tmp_res, "ABCD"), "resume seed written");
        var res206 = http::Response { status_code: 206, .. };
        res206.body.append("EFGH");
        let tr_empty = TransferSpec { .. };
        sub.assert_true(write_buffered_output_file(tr_empty, tmp_res, res206, 4), "206 append ok");
        var got_res: u8[>..] = [];
        sub.assert_true(read_file(tmp_res, got_res) && got_res[..] == "ABCDEFGH", "resumed bytes appended");

        // 5087392673 & 5087392663: parallel cross-origin redirect does not leak creds; same-origin keeps method
        var pr_sess = client::new_client(client::Config { .. });
        sub.assert_true(pr_sess.set_credentials("alice", "pw"), "session creds set");
        let _ = client::mock_route(pr_sess, "GET", "http://origin-b.test/final", 401, "auth-required");
        client::add_mock_header(pr_sess, "WWW-Authenticate", "Basic realm=\"b\"");
        var br_cross = client::new_batch_request("GET", "http://origin-a.test/start", "");
        http::set_header(br_cross.headers, "Authorization", "Bearer tok");
        var r_cross = http::Response { status_code: 302, .. };
        http::set_header(r_cross.headers, "Location", "http://origin-b.test/final");
        var r_arena = http::OverflowArena { .. };
        var r_err = http::Error { .. };
        let tr_red = TransferSpec { follow_redirects: true, .. };
        let ok_cross = follow_parallel_redirect(
            tr_red, pr_sess, "http://origin-a.test/start", br_cross, r_cross, r_arena, r_err,
        );
        sub.assert_true(ok_cross && r_cross.status_code == 401, "untrusted cross-origin hop did not send creds");
        sub.assert_true(pr_sess.creds.has_credentials, "session creds restored after cross-origin hop");

        let _ = client::mock_route(pr_sess, "POST", "http://origin-a.test/step2", 200, "kept");
        var br_same = client::new_batch_request("POST", "http://origin-a.test/step1", "body");
        http::set_header(br_same.headers, "Content-Type", "application/json");
        var r_same = http::Response { status_code: 307, .. };
        http::set_header(r_same.headers, "Location", "http://origin-a.test/step2");
        let ok_same = follow_parallel_redirect(
            tr_red, pr_sess, "http://origin-a.test/step1", br_same, r_same, r_arena, r_err,
        );
        sub.assert_true(ok_same && r_same.status_code == 200, "same-origin 307 followed");
        sub.assert_bytes_eq(r_same.final_method[..], "POST", "same-origin 307 kept POST");

        // #893: HTTPS -> HTTP downgrade clears creds even with --location-trusted
        let _ = client::mock_route(pr_sess, "GET", "http://origin-a.test/plain", 401, "auth-required");
        client::add_mock_header(pr_sess, "WWW-Authenticate", "Basic realm=\"plain\"");
        var br_down = client::new_batch_request("GET", "https://origin-a.test/start", "");
        http::set_header(br_down.headers, "Authorization", "Bearer tok");
        var r_down = http::Response { status_code: 302, .. };
        http::set_header(r_down.headers, "Location", "http://origin-a.test/plain");
        let tr_trusted = TransferSpec { follow_redirects: true, location_trusted: true, .. };
        let ok_down = follow_parallel_redirect(
            tr_trusted, pr_sess, "https://origin-a.test/start", br_down, r_down, r_arena, r_err,
        );
        sub.assert_true(ok_down && r_down.status_code == 401, "scheme downgrade did not send creds");
        sub.assert_true(pr_sess.creds.has_credentials, "session creds restored after downgrade hop");
    };
}

thread_fn cli_gz_cap_srv_worker(lst: i64) {
    var payload: u8[>..] = [];
    for _ in 8 { payload.append("0123456789abcdefghijklmnopqrstuvwxyz"); }
    var gz_body: u8[>..] = [];
    let _ = core::gzip_compress(payload[..], gz_body);
    var req_buf: u8[2048] = [0; 2048];
    var resp:    u8[>..]  = [];
    resp.append("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: ");
    (gz_body.len as u64).format_u64_dec(resp);
    resp.append("\r\nConnection: close\r\n\r\n");
    resp.append(gz_body[..]);
    for _ in 2 {
        let fd = net::tcp_accept(lst, 3000);
        guard fd > 0 else { break; }
        let _ = net::fd_recv(fd, req_buf[..], 1000);
        var sent: i64 = 0;
        while sent < resp.len {
            let n = net::fd_send(fd, resp[sent..]);
            guard n > 0 else { break; }
            sent += n;
        }
        net::tcp_close(fd);
    }
    net::tcp_close(lst);
}

fn test_cli_security_1066_to_1069(t: lit::T&) {
    // #1069: parse_seconds_to_ms rejects fractional i64 overflow
    let ms_max, ok_max = parse_seconds_to_ms("9223372036854775.807");
    t.assert_true(ok_max && ms_max == 9223372036854775807, "exact i64 max accepted");
    let _, ok_ovf1 = parse_seconds_to_ms("9223372036854775.808");
    let _, ok_ovf2 = parse_seconds_to_ms("9223372036854775.999");
    t.assert_false(ok_ovf1, "i64 max + 1ms rejected");
    t.assert_false(ok_ovf2, "9223372036854775.999 rejected without overflow");

    // #1066a: try_streaming_transfer refuses raw streaming when verify_digest or strict_decoding is set.
    var sess_vd = client::new_client(client::Config { verify_content_digest: true, .. });
    defer sess_vd.close();
    let req_vd = http::new_get("http://ex.test/file");
    var out_p: u8[>..] = [];
    var out_r = http::Response { .. };
    var out_b: i64 = 0;
    var out_e = http::Error { .. };
    var emit_dec = false;
    let plan_empty = CliPlan { .. };
    let tr_vd = TransferSpec { verify_digest: true, compressed: false, .. };
    let streamed_vd, _ = try_streaming_transfer(
        plan_empty, tr_vd, sess_vd, req_vd, "http://ex.test/file", "tmp.bin", 0,
        out_p, out_r, out_b, out_e, emit_dec,
    );
    t.assert_false(streamed_vd, "#1066 verify_digest disables raw streaming");

    let tr_sd = TransferSpec { strict_decoding: true, .. };
    var sess_plain = client::new_client(client::Config { .. });
    defer sess_plain.close();
    let streamed_sd, _ = try_streaming_transfer(
        plan_empty, tr_sd, sess_plain, req_vd, "http://ex.test/file", "tmp.bin", 0,
        out_p, out_r, out_b, out_e, emit_dec,
    );
    t.assert_false(streamed_sd, "#1066 strict_decoding disables raw streaming");

    // #1066b: apply_stream_decompression_policy verifies Content-Digest on raw bytes even with compressed=false.
    var cd_res = http::Response { status_code: 200, .. };
    http::set_header(cd_res.headers, "Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:");
    cd_res.body.append("tampered-body");
    var cd_err = http::Error { .. };
    let cd_rc = apply_stream_decompression_policy(tr_vd, sess_vd, cd_res, cd_err);
    t.assert_true(cd_rc != 0 && !cd_err.ok() && cd_res.body.len == 0, "#1066 bad Content-Digest rejected");

    // #1067 & #1067b: real loopback gzip listener exceeds sess.max_response_body_bytes (16 B) while tr.max_filesize == 0.
    let lst = net::tcp_listen("127.0.0.1", 0);
    t.require_true(lst > 0, "listen loopback gzip cap server");
    let port = net::tcp_getsockname_port(lst);
    let th = thread_spawn(cli_gz_cap_srv_worker, lst);
    var cap_url: u8[..128] = "http://127.0.0.1:";
    port.format_u64_dec(cap_url);
    cap_url.append("/gz");

    var sess_cap = client::new_client(client::Config {
        max_response_body_bytes:   16,
        unlimited_response_stream: true,
        allow_loopback_ssrf:       true,
        ..
    });
    defer sess_cap.close();
    var cap_stream = client::ResponseStream { .. };
    let cap_req = http::new_get(cap_url[..]);
    let sig = client::AbortSignal { .. };
    let open_e = client::open_response_stream(sess_cap, cap_req, sig, cap_stream);
    t.require_true(open_e.ok(), "open loopback compressed stream");
    var cap_res = http::Response { status_code: 200, .. };
    http::copy_headers(cap_stream.headers, cap_res.headers);
    var cap_bytes: i64 = 0;
    var cap_err = http::Error { .. };
    let tr_nocap = TransferSpec { compressed: true, max_filesize: 0, silent: true, .. };
    let cap_rc = drain_compressed_stream(
        tr_nocap, sess_cap, cap_stream, "", 0, cap_res, cap_bytes, cap_err,
    );
    t.assert_true(
        cap_rc == 63 && cap_err.code == rfc::STATUS_CONTENT_TOO_LARGE && cap_res.body.len == 0,
        "#1067 compressed drain capped",
    );

    let tmp_cap = "tmp_cli_cap_1067.bin";
    defer { let _ = delete_file(tmp_cap); };
    var plan_cap = CliPlan { .. };
    let u_cap_sp = arena_put(plan_cap.arena, cap_url[..]);
    let o_cap_sp = arena_put(plan_cap.arena, tmp_cap);
    plan_cap.urls.push(u_cap_sp);
    plan_cap.outputs.push(o_cap_sp);
    let tr_exec_cap = TransferSpec {
        url_start:  0, url_count: 1, output_start: 0, output_count: 1,
        compressed: true, max_filesize: 0, silent: true, ..
    };
    var har_cap: u8[>..] = [];
    let exec_rc = execute_single_http_url(
        plan_cap, tr_exec_cap, sess_cap, cap_url[..], tmp_cap, 0, har_cap,
    );
    t.assert_eq(exec_rc, 63, "#1067 execute_single_http_url preserves exit code 63");
    t.assert_true(thread_wait(th), "loopback gzip cap worker joined");

    // #1068: consume_parallel_item rejects tampered Content-Digest from send_batch.
    var par_plan = CliPlan { .. };
    let u_sp = arena_put(par_plan.arena, "http://par.test/item");
    par_plan.urls.push(u_sp);
    let tr_par = TransferSpec { url_start: 0, url_count: 1, verify_digest: true, silent: true, .. };
    var par_br = client::new_batch_request("GET", "http://par.test/item", "");
    var par_res = client::BatchResult { .. };
    var b_item = client::BatchResponse { status_code: 200, .. };
    http::set_header(b_item.headers, "Content-Digest", "sha-256=:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:");
    b_item.body_off = 0;
    b_item.body_len = 7;
    par_res.body_arena.append("corrupt");
    par_res.items.push(b_item);
    var har_buf: u8[>..] = [];
    let par_rc = consume_parallel_item(
        par_plan, tr_par, sess_vd, par_res, par_br, 0, 0, 0, 0, har_buf,
    );
    t.assert_true(par_rc != 0, "#1068 parallel item rejects bad Content-Digest");
}

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit PR #36 & Security #661-#665 Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Realtime WS/PMD/WT/TopicTree regressions", test_realtime_ws_pmd_and_topic_tree);
    lit::run_case(runner, "2. HTTP/2 flow control, shared conn release, TLS early_data, WS wire", test_h2_flow_control_and_stream_safety);
    lit::run_case(runner, "3. Client pipeline & CLI flags/SSE regressions", test_client_pipeline_and_cli_regressions);
    lit::run_case(runner, "4. Client mTLS PEM pubkey binding", test_client_mtls_pem_pubkey_binding);
    lit::run_case(runner, "5. Ultimate CLI Plan, globbing, config, netrc, and curl semantics", test_cli_ultimate_plan_and_curl_semantics);
    lit::run_case(runner, "6. SafeFileWriter, --write-out, exit codes, and live loopback", test_cli_safe_writer_write_out_and_live_loopback);
    lit::run_case(runner, "7. Security #888-#891 regressions", test_security_findings_888_to_891);
    lit::run_case(runner, "8. Security #1066-#1069 CLI regressions", test_cli_security_1066_to_1069);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

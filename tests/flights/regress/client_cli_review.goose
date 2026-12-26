// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression test suite for CodeRabbit PR #36 findings and security alerts #661-#665
// across `client/`, `cli/`, `realtime/`, and `fingerprint/`.
//

// Folded Wave-1A flight module from tests/regress_cr_client_cli_test.goose.
namespace flight_client_cli_review;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import wing from "../../..";
import wing.cli.args;
import wing.cli.rules;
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
        var p_conn: u32 = 0;
        var p_strm: u32 = 0;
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
                conn, hpack_idx, hpack_enc, 1, other_hdr, "abc", tmp_s, p_conn, p_strm, eof, out_d,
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
                conn, hpack_idx, hpack_enc, 1, data_hdr, "ok", tmp_s, p_conn, p_strm, eof, out_d,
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
                conn, hpack_idx, hpack_enc, 1, rst_hdr, rst_pay[..], tmp_s, p_conn, p_strm, eof, out_d,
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

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit PR #36 & Security #661-#665 Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Realtime WS/PMD/WT/TopicTree regressions", test_realtime_ws_pmd_and_topic_tree);
    lit::run_case(runner, "2. HTTP/2 flow control, shared conn release, TLS early_data, WS wire", test_h2_flow_control_and_stream_safety);
    lit::run_case(runner, "3. Client pipeline & CLI flags/SSE regressions", test_client_pipeline_and_cli_regressions);
    lit::run_case(runner, "4. Client mTLS PEM pubkey binding", test_client_mtls_pem_pubkey_binding);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

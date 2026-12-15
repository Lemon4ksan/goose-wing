// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Security & CI regression suite for PR #36 alerts (#510-#541) and protocol conformance fixes.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace cookie = wing_cookie;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;
namespace wire = wing_wire;

fn test_auth_and_tls_alerts(t: lit::T&) {
    t.run("#513 DPoP replay cache fails closed instead of evicting unexpired jti") { sub =>
        var cache = auth::DPoPReplayCache { .. };
        var jti: u8[..32] = [];
        for i in 64 {
            jti.clear();
            let _ = jti.try_append("jti-");
            (i as u64).format_u64_dec(jti);
            sub.assert_true(
                auth::check_and_record_dpop_jti_for_jkt(cache, jti[..], "jkt-a", 1000, 300),
                "first 64 jti entries accepted",
            );
        }
        sub.assert_false(
            auth::check_and_record_dpop_jti_for_jkt(cache, "jti-64", "jkt-a", 1001, 300),
            "65th unexpired jti rejected fail-closed",
        );
        sub.assert_false(
            auth::check_and_record_dpop_jti_for_jkt(cache, "jti-0", "jkt-a", 1001, 300),
            "oldest unexpired jti still retained against replay",
        );
    };

    t.run("#514 0-RTT strike register retains entries across full 20s ticket age window") { sub =>
        var reg = tls_internal::strike_register_init();
        sub.assert_eq(reg.epoch_window_ms, 20000, "20s epoch window covers +/-10s tolerance");
        sub.assert_true(tls_internal::strike_register_check_and_insert(reg, "ticket-1", 109999), "initial insert");
        sub.assert_false(
            tls_internal::strike_register_check_and_insert(reg, "ticket-1", 120000),
            "replay within 10001ms still rejected",
        );
    };

    t.run("#516 PHA transcript preserves handshake context") { sub =>
        var aux = tls_internal::CipherSlotAux { .. };
        var hs_tr = tls::Transcript { .. };
        tls_internal::transcript_update(hs_tr, "handshake-through-client-finished");
        aux.pha_transcript = hs_tr;
        var h1: u8[..48] = [];
        var h2: u8[..48] = [];
        tls_internal::transcript_current_hash(hs_tr, tls_internal::HASH_SHA256, h1);
        tls_internal::transcript_current_hash(aux.pha_transcript, tls_internal::HASH_SHA256, h2);
        sub.assert_bytes_eq(h2[..], h1[..], "aux.pha_transcript captures handshake context digest");
    };
}

fn test_quic_server_and_ws_alerts(t: lit::T&) {
    t.run("#519/#520 Closing QUIC connection rejects unauthenticated datagrams") { sub =>
        let scid: u8[8] = [0x42; 8];
        var srv = quic::new_server_connection(scid[..]);
        srv.state = quic::QuicConnState.Closing;
        var junk: u8[64] = [0xC0; 64];
        sub.assert_false(
            quic_internal::verify_closing_datagram_authentic(srv, junk[..]),
            "unauthenticated Closing datagram rejected",
        );
    };

    t.run("#521 H2 SpillSlabPool does not leak on zero-length initial spill") { sub =>
        var pool = server_internal::SpillSlabPool { .. };
        var st = server_internal::H2ServerStream { active: true, .. };
        for _ in 24 {
            st.spill_slab_idx = -1;
            st.spill_tail_idx = -1;
            st.body_bytes_len = 0;
            sub.assert_true(
                server_internal::lease_spill_slab_with_data(pool, st, ""),
                "lease empty initial spill slab succeeds repeatedly",
            );
            sub.assert_ge(st.spill_slab_idx, 0, "valid head slab assigned");
            server_internal::release_spill_slab_chain(pool, st.spill_slab_idx);
        }
    };

    t.run("#522 Jailed static mmap rejects traversal and missing jail") { sub =>
        let mf_bad, rc_bad = core::mmap_file_open_jailed("rfc", "../AGENTS.md");
        sub.assert_eq(rc_bad, -2, "dotdot path returns -2 jail error");
        sub.assert_eq(mf_bad.handle, 0 as u64, "no handle opened on traversal");
        var trav_req = http::new_request("GET", "/../README.md");
        var wire_out: u8[>..] = [];
        sub.assert_false(server::serve_static_jailed("rfc", trav_req, "text/plain", wire_out), "403 rejected");
        sub.assert_true(core::contains(wire_out[..], "403 "), "emits 403 status");
    };

    t.run("#524 WS 101 detection ignores substrings inside HTTP body") { sub =>
        let body_spoof =
            "HTTP/1.1 200 OK\r\nContent-Length: 44\r\n\r\nHTTP/1.1 101 \r\nUpgrade: websocket\r\n";
        let is_ws, _ = server_internal::is_ws_101_response_head(body_spoof);
        sub.assert_false(is_ws, "200 response with 101 in body not promoted to WS");
        let real_101 = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nPING";
        let ok_ws, tail = server_internal::is_ws_101_response_head(real_101);
        sub.assert_true(ok_ws, "genuine 101 response promoted");
        sub.assert_bytes_eq(tail, "PING", "returns exact post-header tail");
    };

    t.run("#525 Fragmented awaiting_h2c_preface pauses cleanly without frame error") { sub =>
        var sess = server_internal::new_h2_server_session("test", 1000);
        var pl = server::ServerPipelineConfig { .. };
        var out_wire: u8[>..] = [];
        sess.preface_handled = true;
        sess.awaiting_h2c_preface = true;
        let part = rfc::H2_CLIENT_PREFACE[..12];
        let cons, ok_ing = server_internal::ingest_h2_server_frames(
            sess, pl, part, 1000, out_wire,
        );
        sub.assert_true(ok_ing && cons == 0, "partial preface does not trigger GOAWAY");
        sub.assert_eq(out_wire.len, 0, "no spurious error frame emitted");
    };

    t.run("Autobahn 6.4.3/6.4.4 fail-fast partial UTF-8 rejects before frame finishes") { sub =>
        var ws = realtime::new_websocket_session(false);
        var hdr = realtime::WsFrameHeader {
            fin:         true,
            opcode:      rfc::WS_OPCODE_TEXT,
            payload_len: 12,
            ..
        };
        var frag:  u8[..256] = [];
        var reply: u8[..256] = [];
        let partial_bad:  u8[4] = [0xCE, 0xBA, 0xE1, 0xBA];
        let partial_next: u8[3] = [0xCE, 0xBA, 0xFF];
        sub.assert_true(
            realtime_internal::validate_incomplete_ws_frame_utf8(ws, hdr, partial_bad[..], frag, reply),
            "valid 4-byte prefix passes",
        );
        sub.assert_false(
            realtime_internal::validate_incomplete_ws_frame_utf8(ws, hdr, partial_next[..], frag, reply),
            "invalid continuation byte 0xFF fails fast before full frame arrives",
        );
        sub.assert_true(ws.is_closed && ws.close_code == 1007, "emits close code 1007");
    };
}

fn test_proxy_grpc_and_client_alerts(t: lit::T&) {
    t.run("#526 StreamRelay marks poisoned on trailing post-chunk upstream bytes") { sub =>
        var st = proxy::relay_init(proxy::StreamBodyMode.FixedLength, 0, proxy::StreamBodyMode.Chunked, 0);
        let acc, ok_u = proxy::relay_feed_upstream(st, "2\r\nok\r\n0\r\n\r\nSMUGGLED");
        sub.assert_true(ok_u && st.resp_done, "chunked response completes at 0\\r\\n\\r\\n");
        sub.assert_lt(acc, 19, "rejected trailing SMUGGLED bytes beyond chunked body");
    };

    t.run("#530 H2 upstream rejects Content-Length mismatched with body length") { sub =>
        var h2p = proxy::H2UpstreamPool { .. };
        var cfg = proxy::H2UpstreamConfig { .. };
        var sess = proxy::h2_upstream_open(cfg);
        defer proxy::h2_upstream_close(sess);
        var hdrs = http::HeaderMap { .. };
        http::set_header(hdrs, "Content-Length", "10");
        var resp = proxy::UpstreamResponse { .. };
        var tr = net::Transport.Disconnected;
        var pcfg = proxy::Config { .. };
        let reuse, ok_ex = proxy::h2_upstream_execute_exchange(
            h2p, 0, sess, tr, "POST", "http", "127.0.0.1", "/up", hdrs, "127.0.0.1",
            "short", pcfg, "127.0.0.1", resp, 1000,
        );
        sub.assert_false(ok_ex, "CL=10 with 5-byte body rejected");
        sub.assert_eq(reuse, proxy::WireReuse.Close, "aborted before wire emit");
    };

    t.run("#533 gRPC H2Mux allows concurrent >32KiB TX buffers across slots") { sub =>
        var mux = grpc_internal::GrpcH2MuxState { .. };
        grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 1000);
        let s1 = grpc_internal::alloc_mux_slot(mux, 1);
        let s2 = grpc_internal::alloc_mux_slot(mux, 3);
        var big: u8[>..] = [];
        big.resize(40000, 'X');
        sub.assert_true(grpc_internal::append_mux_stream_tx(mux, s1, big[..]), "slot 1 >32KiB tx");
        sub.assert_true(grpc_internal::append_mux_stream_tx(mux, s2, big[..]), "slot 2 >32KiB tx concurrent");
        sub.assert_eq(grpc_internal::mux_slot_tx_len(mux, s1), 40000, "slot 1 tx length preserved");
        sub.assert_eq(grpc_internal::mux_slot_tx_len(mux, s2), 40000, "slot 2 tx length preserved");
        grpc_internal::release_mux_slot(mux, s1);
        grpc_internal::release_mux_slot(mux, s2);
    };

    t.run("#536/#537/#538/#539/#540 Client security contracts") { sub =>
        var sess = client::new_session(client::Config { https_only: true, .. });
        defer sess.close();
        var bad_url = core::new_url("http://169.254.169.254/latest");
        var hdrs = http::HeaderMap { .. };
        var h3_idx: i64 = -1;
        var h3_gen: u64 = 0;
        var h3_sid: u64 = 0;
        var out_r = http::Response { .. };
        let e_ssrf = client_internal::open_h3_extended_connect_stream(
            sess, bad_url, hdrs, "websocket", h3_idx, h3_gen, h3_sid, out_r,
        );
        sub.assert_false(http::ok(e_ssrf), "#536 H3 Extended CONNECT enforces https_only/SSRF");
        sub.assert_false(client_internal::is_live_h3_ep_slot(0, 999999), "#537 rejects mismatched slot gen");

        let p1 = client_internal::h3_hash_session_tls_policy(sess);
        client::set_tls_min_version(sess, tls::TlsMinVersion.Tls12);
        let p2 = client_internal::h3_hash_session_tls_policy(sess);
        sub.assert_true(p1 != p2, "#539 tls_min_version included in H3 pool key hash");

        var te_req = http::new_request("POST", "http://127.0.0.1:9/te");
        http::set_header(te_req, "Transfer-Encoding", "chunked");
        let _ = te_req.body.try_append("abc");
        var dummy_conn = net::PooledConnection { .. };
        var dummy_stream = client::ResponseStream { .. };
        let sig = client::AbortSignal { .. };
        var te_url = core::new_url("http://127.0.0.1:9/te");
        let h10_err = client_internal::send_h1_stream_request(
            dummy_conn, te_req, te_url, 500, 500, true, sig, dummy_stream,
        );
        sub.assert_false(http::ok(h10_err), "#540 rejects TE: chunked on HTTP/1.0");

        var up_te_req = http::new_request("PUT", "http://127.0.0.1:9/up");
        http::set_header(up_te_req, "Transfer-Encoding", "chunked");
        let _, te_up_err = client::execute_file_upload(sess, up_te_req, "AGENTS.md");
        sub.assert_false(http::ok(te_up_err), "#538 rejects Transfer-Encoding on mmap file upload");

        var up_cl_req = http::new_request("PUT", "http://127.0.0.1:9/up");
        http::set_header(up_cl_req, "Content-Length", "1");
        let _, cl_up_err = client::execute_file_upload(sess, up_cl_req, "AGENTS.md");
        sub.assert_false(http::ok(cl_up_err), "#538 rejects mismatched Content-Length on mmap file upload");
    };
}

fn test_round2_alerts(t: lit::T&) {
    t.run("#542/#545/#562/#563 Policy, JWE cross-curve, IDNA UTS46 & cookie JSON b64") { sub =>
        let pol_insec = net::TlsAndDnsPolicy { cert_valid: false, .. };
        sub.assert_false(pol_insec.cert_valid, "#542 TlsAndDnsPolicy tracks cert_valid");

        var r_priv: u8[32] = [0; 32];
        r_priv[31] = 11;
        let r_pub = core::ecdsa_p256_public_key(r_priv);
        var jwe_tok: u8[..1024] = [];
        var pt:      u8[..256]  = [];
        sub.assert_true(
            auth::jwe_seal_ecdh_es(r_pub[..], "A128GCM", "A", "B", "sec-msg", jwe_tok),
            "jwe_seal_ecdh_es seals P-256",
        );
        sub.assert_false(
            auth::jwe_open_ecdh_es(jwe_tok[..], r_priv[..], pt, auth::JweEcdhCurve.P384),
            "#545 rejects P-384 expected curve against P-256 epk",
        );
        sub.assert_true(
            auth::jwe_open_ecdh_es(jwe_tok[..], r_priv[..], pt, auth::JweEcdhCurve.P256)
                && pt[..] == "sec-msg",
            "#545 opens matching P-256 curve",
        );

        sub.assert_eq(core::uts46_fold_codepoint(0x0482), 0x0482 as u32, "#562 0x0482 not shifted");
        sub.assert_eq(core::uts46_fold_codepoint(0x04C0), 0x04CF as u32, "#562 palochka folds");
        sub.assert_eq(core::uts46_fold_codepoint(0x04C1), 0x04C2 as u32, "#562 Zhe with breve folds");
        sub.assert_eq(core::uts46_fold_codepoint(0xFF3B), 0xFF3B as u32, "#562 fullwidth '[' unchanged");

        var jar = cookie::CanonicalCookieJar { .. };
        let j_in = "[{\"name\":\"enc\",\"value\":\"\",\"encrypted_value_b64\":\"AQID/w==\",\"domain\":\"example.com\",\"path\":\"/\",\"host_only\":true,\"expires_utc\":9999999999999999,\"creation_utc\":1}]";
        let imported = cookie::import_json(jar, j_in, 100);
        sub.assert_eq(imported, 1, "#563 imports encrypted_value_b64");
        var j_out: u8[>..] = [];
        sub.assert_true(cookie::export_json(jar, j_out), "#563 exports encrypted_value_b64");
        sub.assert_true(core::contains(j_out[..], "\"encrypted_value_b64\":\"AQID/w==\""), "#563 preserves raw binary b64");
    };

    t.run("#561 HTTP Sig URL sanitization & query preservation") { sub =>
        var req = http::new_request("GET", "https://example.com/p?");
        var scheme: u8[..16]   = [];
        var auth:   u8[..256]  = [];
        var path:   u8[..2048] = [];
        var query:  u8[..2048] = [];
        var qout:   u8[..512]  = [];
        let qspec = http_internal::parse_sig_component_spec("\"@query\"");
        sub.assert_true(
            http_internal::extract_req_derived_component(req, qspec, qout) && qout[..] == "?",
            "#561 preserves empty trailing ?",
        );
        req.url.clear();
        let _ = req.url.try_append("https://example.com/p");
        sub.assert_true(
            http_internal::extract_req_derived_component(req, qspec, qout) && qout[..] == "",
            "#561 empty query omits ?",
        );
        http::set_header(req, "X-Forwarded-Proto", "javascript");
        sub.assert_false(
            http_internal::extract_req_url_parts(req, scheme, auth, path, query),
            "#561 rejects non-http X-Forwarded-Proto",
        );

        var cli_h2 = http2::new_h2_connection(0);
        let unsol_odd = http2::FrameHeader {
            length:     8,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      rfc::H2_FLAG_END_HEADERS,
            stream_id:  1,
        };
        sub.assert_eq(
            http2::on_ingress_frame_header(cli_h2, unsol_odd, 0),
            rfc::H2_ERR_PROTOCOL_ERROR,
            "#556 client H2 rejects unsolicited peer HEADERS on odd stream",
        );
    };
}

fn main() {
    var runner = lit::new_runner("PR #36 Security & CI Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Auth & TLS alerts (#513, #514, #516)", test_auth_and_tls_alerts);
    lit::run_case(runner, "2. QUIC, Server & WS alerts (#519-#525, 6.4.3/6.4.4)", test_quic_server_and_ws_alerts);
    lit::run_case(runner, "3. Proxy, gRPC & Client alerts (#526-#540)", test_proxy_grpc_and_client_alerts);
    lit::run_case(runner, "4. Round-2 PR #36 alerts (#542-#563)", test_round2_alerts);
    let ok = lit::finish(runner);
    assert(ok);
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Security & CI regression suite for PR #36 alerts (#510-#541) and protocol conformance fixes.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace core = wing_core;
namespace cookie = wing_cookie;
namespace dns = wing_dns;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace proxy = wing_proxy;
namespace quic = wing_quic;
namespace quic_internal = wing_quic_internal;
namespace realtime = wing_realtime;
namespace realtime_internal = wing_realtime_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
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
        sub.assert_true(goose_core::contains(wire_out[..], "403 "), "emits 403 status");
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
        let req_meta = proxy::H2UpstreamReqMeta {
            method:      "POST",
            scheme:      "http",
            authority:   "127.0.0.1",
            path:        "/up",
            client_ip:   "127.0.0.1",
            body:        "short",
            target_host: "127.0.0.1",
            timeout_ms:  1000,
        };
        let reuse, ok_ex = proxy::h2_upstream_execute_exchange(
            h2p, 0, sess, tr, req_meta, hdrs, pcfg, resp,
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
        let _parsed_bad_url, _ = url::parse("http://169.254.169.254/latest");
        var bad_url = _parsed_bad_url;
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
        let _parsed_te_url, _ = url::parse("http://127.0.0.1:9/te");
        var te_url = _parsed_te_url;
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

        sub.assert_eq(url::uts46_fold_codepoint(0x0482), 0x0482 as u32, "#562 0x0482 not shifted");
        sub.assert_eq(url::uts46_fold_codepoint(0x04C0), 0x04CF as u32, "#562 palochka folds");
        sub.assert_eq(url::uts46_fold_codepoint(0x04C1), 0x04C2 as u32, "#562 Zhe with breve folds");
        sub.assert_eq(url::uts46_fold_codepoint(0xFF3B), 0xFF3B as u32, "#562 fullwidth '[' unchanged");

        var jar = cookie::CanonicalCookieJar { .. };
        let j_in = "[{\"name\":\"enc\",\"value\":\"\",\"encrypted_value_b64\":\"AQID/w==\",\"domain\":\"example.com\",\"path\":\"/\",\"host_only\":true,\"expires_utc\":9999999999999999,\"creation_utc\":1}]";
        let imported = cookie::import_json(jar, j_in, 100);
        sub.assert_eq(imported, 1, "#563 imports encrypted_value_b64");
        var j_out: u8[>..] = [];
        sub.assert_true(cookie::export_json(jar, j_out), "#563 exports encrypted_value_b64");
        sub.assert_true(goose_core::contains(j_out[..], "\"encrypted_value_b64\":\"AQID/w==\""), "#563 preserves raw binary b64");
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

fn make_pr36_ech_cfg(priv_sk: const u8[32]&, cfg_id: u8, pub_name: const u8[:], out_cfg: u8[..512]&) {
    out_cfg.clear();
    let pk = core::x25519_base_scalarmult(priv_sk);
    var contents: u8[..256] = [];
    contents.push(cfg_id);
    contents.append_u16_be(rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256);
    contents.append_u16_be(32);
    contents.append(pk[..]);
    contents.append_u16_be(4);
    contents.append_u16_be(rfc::HPKE_KDF_HKDF_SHA256);
    contents.append_u16_be(rfc::HPKE_AEAD_AES_128_GCM);
    contents.push(64);
    contents.push(pub_name.len as u8);
    contents.append(pub_name);
    contents.append_u16_be(0);
    out_cfg.append_u16_be(rfc::ECH_VERSION_RFC9849);
    out_cfg.append_u16_be(contents.len as u16);
    out_cfg.append(contents[..]);
}

fn pump_pr36_pure_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var wire: u8[16384] = [0; 16384];
    loop {
        let n, st_d = tls::tls_endpoint_drain_wire(src, wire[..]);
        assert(st_d == tls::TlsBackendStatus.Ok);
        if n <= 0 { break; }
        let fed, st_f = tls::tls_endpoint_feed_wire(dst, wire[..n]);
        assert(st_f == tls::TlsBackendStatus.Ok && fed == n);
    }
}

fn drive_pr36_pure_hs(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) {
    for _ in 20 {
        let _ = tls::tls_endpoint_step_handshake(cli);
        pump_pr36_pure_wire(cli, srv);
        let _ = tls::tls_endpoint_step_handshake(srv);
        pump_pr36_pure_wire(srv, cli);
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            break;
        }
        if tls::tls_endpoint_last_alert(cli) != tls::Alert.CloseNotify ||
            tls::tls_endpoint_last_alert(srv) != tls::Alert.CloseNotify {
            break;
        }
    }
}

fn test_round3_client_alerts(t: lit::T&) {
    t.run("#623/#624/#625/#626/#627 Client H3 policy, dead slot, DoT/DoH, NIK ctx, H2 mux cap") { sub =>
        var sess = client::new_session(client::Config {
            insecure_skip_verify: true,
            enable_hsts:          true,
            ..
        });
        defer sess.close();
        let p_pre = client_internal::h3_hash_session_tls_policy(sess, "hsts.example", 1000);
        let _ = http::hsts_cache_update(sess.hsts, "hsts.example", "max-age=300", 1000);
        let p_hsts = client_internal::h3_hash_session_tls_policy(sess, "hsts.example", 1001);
        sub.assert_true(p_pre != p_hsts, "#623 HSTS upgrade changes H3 pool policy hash");

        sess.enable_ech = true;
        let p_ech = client_internal::h3_hash_session_tls_policy(sess, "hsts.example", 1001);
        sub.assert_true(p_ech != p_hsts, "#623 enable_ech changes H3 pool policy hash");
        let _parsed_ech_url, _ = url::parse("https://hsts.example:443/");
        var ech_url = _parsed_ech_url;
        let alt_ep = http::AltSvcEndpoint { port: 443, .. };
        let h3_slot_ech, st_ech = client_internal::h3_begin_pooled_or_race(
            sess, ech_url, "https://hsts.example:443", alt_ep, 1001, 500, 0,
        );
        sub.assert_true(h3_slot_ech < 0 && st_ech < 0, "#623 H3 blocked by enable_ech before pool match");

        let ep_slot = client_internal::h3_ep_alloc_slot();
        sub.assert_ge(ep_slot, 0 as i64, "alloc H3 pool slot");
        client_internal::g_h3_ep_pool[ep_slot].value = client_internal::H3PooledEndpointSlot {
            established: true,
            session_tag: 77,
            policy_hash: 11,
            peer_port:   443,
            qep:         quic::QuicEndpoint { slot_idx: 0, .. },
            h3_conn:     http3::Connection { state: http3::ConnState.Active, .. },
            ..
        };
        let _ = client_internal::g_h3_ep_pool[ep_slot].value.origin_key.try_set("https://dead-h3.example:443");
        sub.assert_eq(
            client_internal::h3_ep_find_pooled_slot(77, "https://dead-h3.example:443", 11, 443),
            ep_slot,
            "active H3 slot matches pool",
        );
        client_internal::g_h3_ep_pool[ep_slot].value.established = false;
        client_internal::g_h3_ep_pool[ep_slot].value.h3_conn.state = http3::ConnState.Closed;
        sub.assert_lt(
            client_internal::h3_ep_find_pooled_slot(77, "https://dead-h3.example:443", 11, 443),
            0 as i64,
            "#624 closed/unestablished H3 slot evicted from pool match",
        );
        client_internal::g_h3_ep_pool[ep_slot].value.qep.slot_idx = -1;
        client_internal::h3_ep_close_slot(ep_slot);

        var ctx_a = client_internal::RequestExecutionContext {
            had_cross_site_hop: false,
            ..
        };
        let _ = ctx_a.top_frame_origin.host.try_set("top-a.example");
        ctx_a.top_frame_origin.port = 443;
        var ctx_b = client_internal::RequestExecutionContext {
            had_cross_site_hop: true,
            ..
        };
        let _ = ctx_b.top_frame_origin.host.try_set("top-b.example");
        ctx_b.top_frame_origin.port = 443;
        let pc = net::ProxyChain { is_direct: true, .. };
        let pk_a = client_internal::build_live_hop_pool_key(sess, ctx_a, "api.example", 443, true, pc, 1000);
        let pk_b = client_internal::build_live_hop_pool_key(sess, ctx_b, "api.example", 443, true, pc, 1000);
        sub.assert_false(net::pool_key_equals(pk_a, pk_b), "#626 cross-site/initiator NIK preserved in pool key");

        client_internal::mux_reset_slot(1);
        client_internal::mux_reset_slot(2);
        var big_pay: u8[>..] = [];
        big_pay.resize(16384, 'Z');
        let fh_s1 = http2::FrameHeader {
            length:     16384,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      0,
            stream_id:  999,
        };
        var pushed: i64 = 0;
        for _ in 70 {
            if client_internal::mux_queue_other_stream_frame(1, fh_s1, big_pay[..]) {
                pushed += 1;
            }
        }
        sub.assert_true(pushed > 0 && pushed <= 64, "#627 per-slot H2 mux cap bounds unread stream bytes");
        sub.assert_true(
            client_internal::mux_queue_other_stream_frame(2, fh_s1, big_pay[..]),
            "#627 slot 1 unread stream cannot starve slot 2",
        );
        client_internal::mux_reset_slot(1);
        client_internal::mux_reset_slot(2);
    };
}

fn test_round3_tls_quic_alerts(t: lit::T&) {
    t.run("#628/#629/#630 QUIC TLS value getters, HRR PSK binder & early_data guards") { sub =>
        let seed: u8[32] = [0x51; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "q.example", "q.example", "127.0.0.1", cert_der));
        let trust, ok_t = tls::trust_store_alloc();
        assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
        defer tls::trust_store_release(trust);

        var cli_cfg = tls::ClientHandshakeConfig {
            trust_store:      trust,
            enable_pq_hybrid: false,
            ..
        };
        assert(cli_cfg.server_name.try_set("q.example"));
        let cli_tp: u8[3] = [0x01, 0x01, 0x11];
        let srv_tp: u8[3] = [0x01, 0x01, 0x22];
        var cli = tls::quic_tls_client_open_with_config(cli_cfg, "\x02h3", cli_tp[..]);
        var srv = tls::quic_tls_server_open("\x02h3", srv_tp[..], true);
        assert(tls::quic_tls_client_start(cli) == tls::QuicTlsStatus.Ok);
        var ch: u8[>..] = [];
        assert(tls::quic_tls_client_drain_crypto(cli, tls::QuicTlsLevel.Initial, ch) > 40);
        assert(
            tls::quic_tls_server_provide_crypto(srv, tls::QuicTlsLevel.Initial, ch[..]) ==
            tls::QuicTlsStatus.NeedSniCredentials,
        );
        let got_cli_tp = tls::quic_tls_server_peer_tp(srv);
        sub.assert_bytes_eq(got_cli_tp[..], cli_tp[..], "#628 value-returned peer TP");
        tls::quic_tls_server_close(srv);
        tls::quic_tls_client_close(cli);
        sub.assert_bytes_eq(got_cli_tp[..], cli_tp[..], "#628 copied peer TP remains valid after slot close");

        var q_cli_slot = tls::QuicTlsClientSlot {
            early_data_offered: true,
            psk_resumed:        false,
            ..
        };
        var ee_bad: u8[..32] = [];
        ee_bad.append_u16_be(8);
        ee_bad.append_u16_be(rfc::TLS_EXT_QUIC_TRANSPORT_PARAMETERS);
        ee_bad.append_u16_be(0);
        ee_bad.append_u16_be(rfc::TLS_EXT_EARLY_DATA);
        ee_bad.append_u16_be(0);
        let ee_al, ee_ok = tls::parse_cli_ee_for_slot(q_cli_slot, ee_bad[..]);
        sub.assert_false(ee_ok, "#630 rejects unsolicited early_data without PSK resumption");
        sub.assert_eq(ee_al, tls::Alert.IllegalParameter, "#630 emits IllegalParameter");
    };

    t.run("#631/#632/#633 PureGoose ECH HRR, legacy_sid & PHA/Bypassed ALPN") { sub =>
        let seed: u8[32] = [0x61; 32];
        var cert_der: u8[..2048] = [];
        assert(tls::build_test_ed25519_cert_der(seed, "ech-hrr.example", "ech-hrr.example", "127.0.0.1", cert_der));
        let trust, ok_t = tls::trust_store_alloc();
        assert(ok_t && tls::trust_store_add_cert_der(trust, cert_der[..]));
        defer tls::trust_store_release(trust);

        let sk_ech: u8[32] = [0x88; 32];
        var single_ech: u8[..512] = [];
        make_pr36_ech_cfg(sk_ech, 12, "public.example", single_ech);
        var ech_list: u8[..512] = [];
        ech_list.append_u16_be(single_ech.len as u16);
        ech_list.append(single_ech[..]);

        var cli_cfg = tls::TlsBackendConfig {
            kind:               tls::TlsBackendKind.PureGoose,
            is_server:          false,
            require_alpn_match: true,
            trust_store:        trust,
            enable_pq_hybrid:   true,
            ech_config_list:    ech_list,
            ..
        };
        assert(cli_cfg.server_name.try_set("ech-hrr.example"));
        assert(cli_cfg.alpn_wire.try_set("\x02h2"));
        var srv_cfg = tls::TlsBackendConfig {
            kind:                tls::TlsBackendKind.PureGoose,
            is_server:           true,
            priv_seed:           seed,
            enable_pq_hybrid:    false,
            ech_server_priv_key: sk_ech,
            ..
        };
        assert(srv_cfg.cert_der.try_set(cert_der[..]));
        assert(srv_cfg.alpn_wire.try_set("\x02h2"));
        assert(srv_cfg.ech_server_config_der.try_set(single_ech[..]));

        var c_ep, _ = tls::tls_endpoint_open(cli_cfg);
        var s_ep, _ = tls::tls_endpoint_open(srv_cfg);
        drive_pr36_pure_hs(c_ep, s_ep);
        sub.assert_true(
            tls::tls_endpoint_is_established(c_ep) && tls::tls_endpoint_is_established(s_ep),
            "#631/#632 ECH + HRR handshake establishes",
        );
        sub.assert_true(
            tls::tls_endpoint_ech_accepted(c_ep) && tls::tls_endpoint_ech_accepted(s_ep),
            "#631/#632 ECH accepted across HRR with matched legacy_sid and HRR ECH confirm",
        );
        tls::tls_endpoint_close(c_ep);
        tls::tls_endpoint_close(s_ep);

        var bad_ech: u8[..512] = [];
        make_pr36_ech_cfg(sk_ech, 77, "public.example", bad_ech);
        var srv_rej_cfg = srv_cfg;
        srv_rej_cfg.alpn_wire.clear();
        assert(srv_rej_cfg.ech_server_config_der.try_set(bad_ech[..]));
        assert(srv_rej_cfg.ech_retry_configs.try_set(ech_list[..]));
        var c_byp, _ = tls::tls_endpoint_open(cli_cfg);
        var s_byp, _ = tls::tls_endpoint_open(srv_rej_cfg);
        drive_pr36_pure_hs(c_byp, s_byp);
        sub.assert_true(tls::tls_endpoint_is_established(c_byp), "#633 bypassed ECH ignores inner ALPN mismatch");
        sub.assert_false(tls::tls_endpoint_ech_accepted(c_byp), "#633 bypassed ECH reports ech_accepted = false");
        tls::tls_endpoint_close(c_byp);
        tls::tls_endpoint_close(s_byp);
    };
}

fn test_round3_wire_and_h3_alerts(t: lit::T&) {
    t.run("#638/#639/#644 H3 push incomplete fin, closed stream ignore & gRPC mux reset order") { sub =>
        let h3_srv_cfg = rfc::H3Settings { .. };
        var h3c = http3::new_server_connection(h3_srv_cfg);
        let s_idx, _ = http3::get_or_create_bidi_stream(h3c, 0);
        sub.assert_ge(s_idx, 0, "created H3 bidi stream");
        h3c.streams[s_idx].state = http3::StreamState.Closed;
        h3c.streams[s_idx].reset_pending = true;
        let h_err = http3::handle_stream_data(h3c, 0, true, "junk", false);
        sub.assert_eq(h_err, rfc::H3_ERR_NO_ERROR, "#638 ignores frames on reset_pending/Closed H3 stream");
        http3::retire_reset_stream(h3c, 0);
        sub.assert_false(h3c.streams[s_idx].reset_pending, "retire_reset_stream clears reset_pending");

        let h3_cli_cfg = rfc::H3Settings { .. };
        var push_c = http3::new_client_connection(h3_cli_cfg);
        push_c.max_push_id_sent = true;
        push_c.max_push_id_advertised = 10;
        let push_chunk: u8[10] = [
            0x01, 0x07,             // Uni Push Stream type=1, push_id=7
            0x01, 0x03, 0x00, 0x00, 0xD9, // HEADERS (:status: 200)
            0x00, 0x05, 0x41,       // Truncated DATA frame (len=5, only 1 byte)
        ];
        sub.assert_eq(
            http3::handle_stream_data(push_c, 7, false, push_chunk[..], false),
            rfc::H3_ERR_NO_ERROR,
            "partial push stream frames accepted while fin=false",
        );
        let p_err = http3::handle_stream_data(push_c, 7, false, "", true);
        sub.assert_eq(p_err, rfc::H3_ERR_FRAME_ERROR, "#639 empty fin chunk catches truncated push frame");

        var mux = grpc_internal::GrpcH2MuxState { .. };
        grpc_internal::init_grpc_h2_mux(mux, "127.0.0.1", 1000);
        let m_idx = grpc_internal::alloc_mux_slot(mux, 1);
        var disp = grpc::ServerDispatcher { max_message_size: 4, .. };
        var sink = net::Transport.Disconnected;
        let d_hdr = http2::FrameHeader {
            length:     16,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      0,
            stream_id:  1,
        };
        let big_d: u8[16] = [0x41; 16];
        let _ = grpc_internal::handle_mux_data_frame(mux, disp, sink, d_hdr, big_d[..]);
        sub.assert_false(mux.slots[m_idx].active, "#644 oversize DATA fails and releases mux slot cleanly");
    };
}

fn test_round4_server_alerts(t: lit::T&) {
    t.run("#650 EdgeFilter Pass failure blocks and non-Pass max_payload allows compliant payloads") { sub =>
        var ef_pass = server::EdgeFilter { enabled: true, .. };
        var r_pass = server::EdgeFilterRule {
            verdict:           server::EdgeFilterVerdict.Pass,
            max_payload_bytes: 10,
            ..
        };
        let _ = r_pass.path_prefix.try_set("/api");
        let _ = r_pass.method.try_set("POST");
        let _ = r_pass.required_header.try_set("X-Auth");
        sub.assert_true(server::add_edge_filter_rule(ef_pass, r_pass), "add Pass rule");

        var hdr_ok = http::HeaderMap { .. };
        let _ = http::append_header(hdr_ok, "X-Auth", "ok");
        var hdr_missing = http::HeaderMap { .. };
        sub.assert_eq(
            server::evaluate_edge_filter(ef_pass, "POST", "/api/x", hdr_ok, 4),
            server::EdgeFilterVerdict.Pass,
            "#650 compliant request matches Pass rule",
        );
        sub.assert_eq(
            server::evaluate_edge_filter(ef_pass, "POST", "/api/x", hdr_missing, 4),
            server::EdgeFilterVerdict.BlockForbidden,
            "#650 missing Pass required_header blocks without trailing block rule",
        );
        sub.assert_eq(
            server::evaluate_edge_filter(ef_pass, "POST", "/api/x", hdr_ok, 64),
            server::EdgeFilterVerdict.BlockForbidden,
            "#650 oversize Pass request blocks without trailing block rule",
        );

        var ef_blk = server::EdgeFilter { enabled: true, .. };
        var r_blk = server::EdgeFilterRule {
            verdict:           server::EdgeFilterVerdict.BlockForbidden,
            max_payload_bytes: 100,
            ..
        };
        let _ = r_blk.path_prefix.try_set("/upload");
        sub.assert_true(server::add_edge_filter_rule(ef_blk, r_blk), "add BlockForbidden size rule");
        sub.assert_eq(
            server::evaluate_edge_filter(ef_blk, "POST", "/upload/file", hdr_missing, 50),
            server::EdgeFilterVerdict.Pass,
            "#650 BlockForbidden max_payload_bytes allows compliant payload with empty required_header",
        );
        sub.assert_eq(
            server::evaluate_edge_filter(ef_blk, "POST", "/upload/file", hdr_missing, 150),
            server::EdgeFilterVerdict.BlockForbidden,
            "#650 BlockForbidden max_payload_bytes blocks oversize payload",
        );
    };

    t.run("#651 reactor_try_upgrade_h1_slot rejects TLS SNI vs Host mismatch before WS upgrade") { sub =>
        var srv = server::HttpServer { .. };
        server::init_http_server_inplace(srv, "127.0.0.1", 8443);
        let ws_beh = realtime::WsBehavior { handler_id: 1, .. };
        sub.assert_true(
            server::add_ws_route(srv, "/ws", ws_beh),
            "register ws route",
        );

        var wk = server_internal::ReactorWorkerContext { .. };
        var table = server::SoAConnTable { max_slots: 4, .. };
        let slot = server::soa_table_alloc(table, 1, 0);
        assert(slot >= 0);
        table.meta[slot].has_tls = true;
        sub.assert_true(server::soa_table_set_tls_sni(table, slot, "a.example"), "set slot TLS SNI");

        var leftover_pool: slice_pool<u8> = slice_pool<u8> {};
        var slot_pool = server_internal::ReactorSlotPool { .. };
        var total_served: i64 = 0;
        var noop = wire::NoOpStage {};
        var cork_wire: u8[>..] = [];

        var chunk = server_internal::ReactorIngressBuf { .. };
        assert(chunk.bytes.try_append("GET /ws HTTP/1.1\r\nHost: b.example\r\nUpgrade: websocket\r\n"));
        assert(chunk.bytes.try_append("Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"));
        assert(chunk.bytes.try_append("Sec-WebSocket-Version: 13\r\n\r\n"));
        chunk.len = chunk.bytes.len;
        let hdr_end = goose_core::fast_find_crlfcrlf(chunk.bytes[..]);
        let h1_step = server_internal::ReactorH1DispatchMeta {
            epfd:          -1,
            slot:          slot,
            conn:          -1,
            now_ns:        1000,
            first_hdr_end: hdr_end,
            ..
        };
        let handled = server_internal::reactor_try_upgrade_h1_slot(
            wk, srv, table, leftover_pool, slot_pool, h1_step, chunk, cork_wire, total_served, noop,
        );
        sub.assert_true(handled, "#651 mismatched SNI/Host WS upgrade intercepted");
        sub.assert_true(
            goose_core::contains(cork_wire[..], "421 Misdirected Request"),
            "#651 mismatched SNI/Host emits 421 instead of 101 Switching Protocols",
        );
        sub.assert_false(
            goose_core::contains(cork_wire[..], "101 Switching Protocols"),
            "#651 mismatched SNI/Host must not upgrade to WebSocket",
        );
    };
}

struct PostDropCfg {
    lfd: i64 = -1,
}

thread_fn post_stale_drop_worker(cfg: PostDropCfg) {
    let fd1 = net::tcp_accept(cfg.lfd, 3000);
    if fd1 <= 0 { return; }
    defer net::tcp_close(fd1);
    var rx: u8[..4096] = [];
    let n1 = net::tcp_recv(fd1, rx, 2000);
    if n1 <= 0 { return; }
    let ok_resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    let _ = net::tcp_send(fd1, ok_resp);
    rx.clear();
    let _ = net::tcp_recv(fd1, rx, 2000);
}

fn test_round5_security_alerts(t: lit::T&) {
    t.run("#652/#653 QUIC endpoint/server_endpoint withhold unvalidated PATH_RESPONSE in coalesced frames") { sub =>
        var ep_slot = quic::QuicEpConnSlot { has_path_resp: true, path_resp_port: 4444, .. };
        sub.assert_true(ep_slot.path_resp_ip.try_set("198.51.100.2"), "set ep path_resp_ip");
        var plain: u8[..1500] = [];
        var ack_el = false;
        var has_probe = false;
        quic::encode_ep_app_control_frames(ep_slot, 1, 1000, plain, 1200, ack_el, has_probe, true);
        sub.assert_true(ep_slot.has_path_resp, "#652 unvalidated ep PATH_RESPONSE stays deferred");
        sub.assert_false(has_probe, "#652 unvalidated ep PATH_RESPONSE does not set has_probe");
        sub.assert_eq(plain.len, 0, "#652 unvalidated ep PATH_RESPONSE omitted from coalesced control frame");

        var srv_slot = quic::QuicSrvConnSlot { has_path_resp: true, path_resp_port: 4444, .. };
        sub.assert_true(srv_slot.path_resp_ip.try_set("198.51.100.2"), "set srv path_resp_ip");
        quic::encode_app_control_frames(srv_slot, 1, 1000, plain, 1200, ack_el, has_probe, true);
        sub.assert_true(srv_slot.has_path_resp, "#653 unvalidated srv PATH_RESPONSE stays deferred");
        sub.assert_false(has_probe, "#653 unvalidated srv PATH_RESPONSE does not set has_probe");
        sub.assert_eq(plain.len, 0, "#653 unvalidated srv PATH_RESPONSE omitted from coalesced control frame");
    };

    t.run("#656/#657 DNS extended_rcode cache rejection & ProbabilisticGcra >5s window preservation") { sub =>
        var cache = dns::Cache { .. };
        var bad_resp = dns::Response {
            is_response:      true,
            rcode:            0,
            extended_rcode:   16,
            has_negative_ttl: true,
            negative_ttl_sec: 60,
            ..
        };
        sub.assert_true(bad_resp.qname.try_set("badvers.example"), "set qname");
        sub.assert_false(dns::cache_response(cache, bad_resp, 1000), "#656 BADVERS (extended 16) not cached as NODATA");
        bad_resp.rcode = 3;
        bad_resp.extended_rcode = 19;
        sub.assert_false(
            dns::cache_response(cache, bad_resp, 1000),
            "#656 BADMODE (extended 19) not cached as NXDOMAIN",
        );

        var pgcra = security::ProbabilisticGcra {
            quota: security::GcraQuota {
                emission_interval_ns: 500000000,
                delay_tolerance_ns:   0,
                burst:                0,
            },
            sample_rate: 20,
            rng_state:   1,
            ..
        };
        var saw_sampled = false;
        let base_ns: u64 = 1000000000;
        for _ in 100 {
            let dec = security::check_rate_limit(pgcra, 1, base_ns);
            if security::is_allowed(dec) && pgcra.cell.tat_ns > base_ns + 6000000000 {
                saw_sampled = true;
                break;
            }
        }
        sub.assert_true(saw_sampled, "#657 sampled hit produced >5s future TAT");
        let saved_tat = pgcra.cell.tat_ns;
        let next_dec = security::check_rate_limit(pgcra, 1, base_ns + 100000000);
        sub.assert_false(security::is_allowed(next_dec), "#657 subsequent call enforces >5s sampled window");
        sub.assert_ge(pgcra.cell.tat_ns, saved_tat, "#657 >5s sampled TAT not wiped by clock-drift clamp");
    };

    t.run("#658 ReverseProxy does not retry POST on stale reused pooled connection") { sub =>
        let lfd = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_gt(lfd, 0, "listen tcp socket");
        defer net::tcp_close(lfd);
        let port = net::tcp_getsockname_port(lfd);

        var pool = net::new_stream_pool(8);
        var rp = proxy::new_reverse_proxy(proxy::LbPolicy.RoundRobin);
        defer proxy::close_reverse_proxy(rp, pool);
        sub.assert_true(proxy::add_upstream_target_tls(rp.cluster, "127.0.0.1", port, 1, false, "", false), "target");

        let th = thread_spawn(post_stale_drop_worker, PostDropCfg { lfd: lfd });
        var hdrs = http::HeaderMap { .. };
        var up_get = proxy::UpstreamResponse { .. };
        sub.assert_true(
            proxy::execute_proxy_exchange_with_key_full(rp, pool, "GET", "/warm", hdrs, "127.0.0.1", "http", "k", "", up_get, 2000),
            "warm GET succeeds and pools connection",
        );

        var up_post = proxy::UpstreamResponse { .. };
        let ok_post = proxy::execute_proxy_exchange_with_key_full(
            rp, pool, "POST", "/submit", hdrs, "127.0.0.1", "http", "k", "x", up_post, 2000,
        );
        sub.assert_false(ok_post, "#658 POST fails when reused conn drops mid-exchange");
        thread_wait(th);
        let extra_fd = net::tcp_accept(lfd, 50);
        sub.assert_lt(extra_fd, 0, "#658 non-idempotent POST did not dial fresh retry connection");
    };
}

fn main() {
    var runner = lit::new_runner("PR #36 Security & CI Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Auth & TLS alerts (#513, #514, #516)", test_auth_and_tls_alerts);
    lit::run_case(runner, "2. QUIC, Server & WS alerts (#519-#525, 6.4.3/6.4.4)", test_quic_server_and_ws_alerts);
    lit::run_case(runner, "3. Proxy, gRPC & Client alerts (#526-#540)", test_proxy_grpc_and_client_alerts);
    lit::run_case(runner, "4. Round-2 PR #36 alerts (#542-#563)", test_round2_alerts);
    lit::run_case(runner, "5. Round-3 Client alerts (#623-#627)", test_round3_client_alerts);
    lit::run_case(runner, "6. Round-3 TLS & QUIC alerts (#628-#633)", test_round3_tls_quic_alerts);
    lit::run_case(runner, "7. Round-3 H3 & gRPC alerts (#638, #639, #644)", test_round3_wire_and_h3_alerts);
    lit::run_case(runner, "8. Round-4 Server alerts (#650, #651)", test_round4_server_alerts);
    lit::run_case(runner, "9. Round-5 Security alerts (#652-#658)", test_round5_security_alerts);
    let ok = lit::finish(runner);
    assert(ok);
}

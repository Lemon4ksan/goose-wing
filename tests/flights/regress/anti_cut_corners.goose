// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Anti-cut-corner regression suite covering Wave 1 and Wave 2 invariants.
//

// Folded Wave-1A flight module from tests/regress_anti_cut_corners_test.goose.
namespace flight_anti_cut_corners;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace rfc = wing_rfc;
namespace tls = wing_tls;
namespace tls_internal = wing_tls_internal;
namespace wire = wing_wire;

struct FailingDummyInner {
    calls: u32 = 0,
}

fn wing_wire::exchange(
    inner: flight_anti_cut_corners::FailingDummyInner&,
    _req:  const http::Request&,
    _res:  http::Response&,
) -> wire::StageVerdict {
    inner.calls = goose_core::add_sat_u32(inner.calls, 1);
    return wire::StageVerdict.Abort { err_code: -503 };
}

fn test_driver_probes_return_enosys(t: lit::T&) {
    t.run("ACC-01: wing_dpdk_probe and Windows wing_smartnic_probe fail closed with -ENOSYS") { sub =>
        let raw_dpdk = net_internal::native_dpdk_probe();
        sub.assert_eq(raw_dpdk, net_internal::ERR_ENOSYS, "wing_dpdk_probe returns -ENOSYS without opt-in");

        let dpdk_res = net_internal::probe_transport_driver_for_platform(
            net_internal::TransportDriverKind.Dpdk,
            net_internal::TargetPlatform.Linux,
        );
        if net_internal::detect_target_platform() == net_internal::TargetPlatform.Linux {
            sub.assert_false(dpdk_res.available, "DPDK driver unavailable without hardware/env opt-in");
            sub.assert_eq(dpdk_res.error_code, net_internal::ERR_ENOSYS, "DPDK probe reports -ENOSYS");
        } else {
            sub.assert_true(dpdk_res.available, "Synthetic Linux DPDK probe reports available on non-Linux host");
            sub.assert_eq(dpdk_res.error_code, net_internal::ERR_SUCCESS, "Synthetic Linux DPDK probe reports ERR_SUCCESS");
        }

        let snic_win = net_internal::probe_transport_driver_for_platform(
            net_internal::TransportDriverKind.SmartNicOffload,
            net_internal::TargetPlatform.Windows,
        );
        sub.assert_false(snic_win.available, "Windows SmartNIC offload unavailable without hardware/opt-in");
        sub.assert_eq(snic_win.error_code, net_internal::ERR_ENOSYS, "Windows SmartNIC probe reports -ENOSYS");

        if net_internal::detect_target_platform() == net_internal::TargetPlatform.Windows {
            sub.assert_eq(
                net_internal::native_smartnic_probe(),
                net_internal::ERR_ENOSYS,
                "native Windows wing_smartnic_probe returns -ENOSYS",
            );
        }
    };
}

fn test_circuit_breaker_live_monotonic(t: lit::T&) {
    t.run("ACC-02: CircuitBreakerService reads live core::monotonic_now() without manual clock") { sub =>
        var cb = wire::new_circuit_breaker_service(FailingDummyInner { .. }, 2, 2000);
        sub.assert_false(cb.manual_clock, "default circuit breaker uses live monotonic clock");

        let req = http::Request { .. };
        var res = http::Response { .. };

        let v1 = cb.exchange(req, res);
        sub.assert_true(match v1 { Abort _ => true, _ => false }, "1st failure propagates Abort");
        sub.assert_eq(cb.state, wire::BreakerState.Closed, "remains Closed below threshold");

        let before_ms = core::as_nanos(core::monotonic_now()) / 1000000;
        let v2 = cb.exchange(req, res);
        let after_ms = core::as_nanos(core::monotonic_now()) / 1000000;

        sub.assert_true(match v2 { Abort _ => true, _ => false }, "2nd failure trips breaker");
        sub.assert_eq(cb.state, wire::BreakerState.Open, "trips to Open on threshold");
        sub.assert_true(cb.now_ms >= before_ms && cb.now_ms <= after_ms, "cb.now_ms reflects live monotonic_now()");
        sub.assert_eq(cb.open_until_ms, goose_core::add_sat_u64(cb.now_ms, 2000), "open_until_ms = live now_ms + cooldown");
        sub.assert_true(cb.is_breaker_open(), "breaker actively open inside cooldown window");

        let v3 = cb.exchange(req, res);
        sub.assert_true(
            match v3 { ShortCircuit s => s.status_code == 503, _ => false },
            "open breaker short-circuits with 503",
        );
        sub.assert_eq(cb.inner.calls, 2, "inner service not invoked while breaker is Open");
    };
}

fn test_pool_tcp_recv_peek_liveness(t: lit::T&) {
    t.run("ACC-03: Connection pool MSG_PEEK (tcp_recv_peek) distinguishes live vs closed peers") { sub =>
        let lis = net::tcp_listen("127.0.0.1", 0, 8);
        sub.assert_true(lis > 0, "listen loopback");
        defer net::tcp_close(lis);

        let port = net::tcp_getsockname_port(lis);
        let c_fd = net::tcp_connect("127.0.0.1", port, 2000);
        sub.assert_true(c_fd > 0, "connect loopback");
        defer net::tcp_close(c_fd);

        let s_fd = net::tcp_accept(lis, 2000);
        sub.assert_true(s_fd > 0, "accept loopback");

        var peek: u8[4] = [0; 4];
        let rc_idle = net::tcp_recv_peek(c_fd, peek[..]);
        sub.assert_eq(rc_idle, -2, "empty live socket returns -2 (EAGAIN) on MSG_PEEK");

        var pconn = net::PooledConnection {
            transport:  net::Transport.Tcp { fd: c_fd, .. },
            idle_at_ns: 1,
            ..
        };
        sub.assert_true(net::is_connection_healthy(pconn, 2000000000, true), "stale check passes for live peer");

        let sent = net::tcp_send(s_fd, "X");
        sub.assert_eq(sent, 1, "server sends probe byte");
        let rc_peek = net::tcp_recv_peek(c_fd, peek[..]);
        sub.assert_eq(rc_peek, 1, "MSG_PEEK observes queued byte");
        sub.assert_eq(peek[0], 'X', "peeked byte matches");

        var drain: u8[4] = [0; 4];
        let rc_drain = net::tcp_recv_slice(c_fd, drain[..], 1000);
        sub.assert_eq(rc_drain, 1, "MSG_PEEK left byte in socket rx queue");
        sub.assert_eq(drain[0], 'X', "drained byte matches");

        net::tcp_close(s_fd);
        sub.assert_false(
            net::is_connection_healthy(pconn, 2000000000, true),
            "closed peer rejected by MSG_PEEK liveness probe",
        );
    };
}

fn test_qpack_decoder_ack_emission(t: lit::T&) {
    t.run("ACC-04: H3EdgeSession emits RFC 9204 QPACK Section Acknowledgement on decoder stream") { sub =>
        var sess = http3::h3_edge_open();
        sub.assert_true(sess.generation != 0, "open H3EdgeSession");
        defer http3::h3_edge_close(sess);

        let settings = rfc::H3Settings {
            qpack_max_table_capacity: 4096,
            max_field_section_size:   16384,
            qpack_blocked_streams:    4,
            ..
        };
        sub.assert_true(http3::h3_edge_set_local_settings(sess, settings), "set local H3Settings");

        var cli_ctrl: u8[..64] = [];
        let _ = rfc::encode_varint(rfc::H3_STREAM_CONTROL, cli_ctrl);
        sub.assert_true(http3::encode_settings_frame(cli_ctrl, settings), "encode peer settings");
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 2, cli_ctrl[..], false), "feed peer control stream");

        var cli_qenc: u8[..64] = [];
        var peer_tbl = http3::new_qpack_table(4096, 4);
        let _ = rfc::encode_varint(rfc::H3_STREAM_QPACK_ENCODER, cli_qenc);
        sub.assert_true(http3::encode_qpack_set_capacity(peer_tbl, 4096, cli_qenc), "set qpack capacity");
        let _, ok_ins = http3::encode_qpack_dynamic_insert(peer_tbl, "x-anti-cut", "real-ack", cli_qenc, false);
        sub.assert_true(ok_ins, "dynamic table insert");
        sub.assert_true(http3::h3_edge_feed_uni_stream(sess, 6, cli_qenc[..], false), "feed encoder stream");

        var inc_out: u8[>..] = [];
        let n_inc = http3::h3_edge_drain_qpack_decoder(sess, inc_out);
        sub.assert_true(n_inc > 0, "decoder emitted Insert Count Increment");

        // Build field section with Required Insert Count = 1 (encoded as 0x02), Delta Base = 0 (0x00),
        // static :method GET (0xD1), :scheme https (0xD7), :path / (0xC1), literal :authority, and dyn idx 0 (0x80).
        var qsec: u8[..128] = [];
        sub.assert_true(qsec.try_push(0x02) && qsec.try_push(0x00), "encoded RIC=1, base=1");
        sub.assert_true(qsec.try_push(0xD1) && qsec.try_push(0xD7) && qsec.try_push(0xC1), "static pseudo-headers");
        sub.assert_true(http3::encode_qpack_field(qsec, ":authority", "localhost", false), "literal :authority");
        sub.assert_true(qsec.try_push(0x80), "relative dynamic table ref 0");

        var h3_req: u8[..256] = [];
        sub.assert_true(http3::encode_headers_frame(h3_req, qsec[..]), "encode H3 HEADERS frame");
        sub.assert_true(http3::h3_edge_feed_bidi_stream(sess, 0, h3_req[..], true), "feed request stream 0");

        var ack_out: u8[>..] = [];
        let n_ack = http3::h3_edge_drain_qpack_decoder(sess, ack_out);
        sub.assert_true(n_ack > 0 && ack_out.len > 0, "decoder emitted Section Acknowledgement");
        sub.assert_eq(ack_out[0], 0x80, "QPACK Section Acknowledgement for stream 0 (RFC 9204 Section 4.4.1)");
    };
}

fn test_mozilla_psl_boundaries(t: lit::T&) {
    t.run("ACC-05: Full Mozilla PSL rejects bare suffixes and preserves eTLD+1 for co.uk and github.io") { sub =>
        sub.assert_true(rfc::is_public_suffix("co.uk"), "co.uk is a public suffix");
        sub.assert_true(rfc::is_public_suffix("github.io"), "github.io is a public suffix");

        var out: u8[..128] = [];
        url::extract_etld_plus_one("app.co.uk", out);
        sub.assert_bytes_eq(out[..], "app.co.uk", "core eTLD+1 for app.co.uk");

        url::extract_etld_plus_one("user.github.io", out);
        sub.assert_bytes_eq(out[..], "user.github.io", "core eTLD+1 for user.github.io");

        url::extract_etld_plus_one("co.uk", out);
        sub.assert_eq(out.len, 0, "bare co.uk yields empty eTLD+1 in core");

        url::extract_etld_plus_one("github.io", out);
        sub.assert_eq(out.len, 0, "bare github.io yields empty eTLD+1 in core");

        cookie::extract_etld_plus_one("co.uk", out);
        sub.assert_eq(out.len, 0, "bare co.uk yields empty eTLD+1 in cookie");

        cookie::extract_etld_plus_one("github.io", out);
        sub.assert_eq(out.len, 0, "bare github.io yields empty eTLD+1 in cookie");

        cookie::extract_etld_plus_one("sub.user.github.io", out);
        sub.assert_bytes_eq(out[..], "user.github.io", "cookie eTLD+1 strips subdomain over github.io");
    };
}

fn test_ssrf_ipv6_metadata_and_ports(t: lit::T&) {
    t.run("ACC-06: SSRF distinguishes 00fc::1 vs fc00::1 and blocks metadata endpoints and internal ports") { sub =>
        sub.assert_false(url::is_private_or_reserved_ip("00fc::1"), "00fc::1 is not RFC 4193 ULA");
        sub.assert_true(url::is_private_or_reserved_ip("fc00::1"), "fc00::1 is RFC 4193 ULA and blocked");
        sub.assert_true(
            url::is_cloud_metadata_or_reserved_ip("100.100.100.200"),
            "100.100.100.200 (Alibaba metadata) blocked",
        );
        sub.assert_true(url::is_cloud_metadata_domain("metadata.goog"), "metadata.goog blocked");
        sub.assert_true(
            url::is_cloud_metadata_domain("metadata.azure.internal"),
            "metadata.azure.internal blocked",
        );

        let blocked_ports: i32[11] = [53, 111, 445, 1433, 1521, 3306, 5432, 6379, 6443, 9200, 10250];
        for p in blocked_ports {
            sub.assert_true(url::is_dangerous_service_port(p), "internal service port blocked");
        }
        sub.assert_false(url::is_dangerous_service_port(443), "HTTPS port 443 allowed");
    };
}

fn build_ed25519_jwks_json(pub32: const u8[32]&, cert_der: const u8[:], out: u8[>..]&) {
    out.clear();
    var x_b64: u8[..64] = [];
    core::base64url_encode(pub32[..], x_b64);
    var cert_b64: u8[>..] = [];
    core::base64_encode(cert_der, cert_b64);
    out.append("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"x5c-k1\",\"x\":\"");
    out.append(x_b64[..]);
    out.append("\",\"x5c\":[\"");
    out.append(cert_b64[..]);
    out.append("\"]}]}");
}

fn test_forged_x5c_signature_rejected(t: lit::T&) {
    t.run("ACC-07: Forged x5c certificate signature is rejected while valid signature succeeds") { sub =>
        let seed: u8[32] = [0x29; 32];
        let pub32 = core::ed25519_public_key(seed);
        var cert_der: u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(seed, "jwks.example.test", "jwks.example.test", "127.0.0.1", cert_der),
            "build valid Ed25519 self-signed DER",
        );

        var jwks_json: u8[>..] = [];
        build_ed25519_jwks_json(pub32, cert_der[..], jwks_json);
        var valid_jwks = auth::Jwks { .. };
        sub.assert_true(auth::parse_jwks_json(jwks_json[..], valid_jwks), "valid x5c cert accepted");

        // Flip 1 bit in the trailing Ed25519 signature bytes without altering ASN.1 DER structure or SPKI.
        let last_idx = goose_core::sub_sat_i64(cert_der.len, 1);
        cert_der[last_idx] = cert_der[last_idx] ^ 0x01;
        build_ed25519_jwks_json(pub32, cert_der[..], jwks_json);
        var forged_jwks = auth::Jwks { .. };
        sub.assert_false(
            auth::parse_jwks_json(jwks_json[..], forged_jwks),
            "forged x5c signature rejected fail-closed",
        );
    };
}

fn test_trust_anchor_store_capacity_256(t: lit::T&) {
    t.run("ACC-08: TrustAnchorStore holds 256 roots and verifies anchor #200 (>100)") { sub =>
        var store = tls::TrustAnchorStore { .. };
        var der_200: u8[..2048] = [];
        var cn_buf:  u8[..32]   = [];
        var der_buf: u8[..2048] = [];

        for i in 256 {
            var seed: u8[32] = [0x11; 32];
            seed[0] = (i & 0xFF) as u8;
            cn_buf.clear();
            format(cn_buf, "root-", i as i64, ".test");
            der_buf.clear();
            sub.assert_true(
                tls::build_test_ed25519_cert_der(seed, cn_buf[..], cn_buf[..], "127.0.0.1", der_buf),
                "build root anchor DER",
            );
            sub.assert_true(tls::add_trust_anchor_cert_der(store, der_buf[..]), "insert trust anchor <= 256");
            if i == 200 {
                sub.assert_true(der_200.try_set(der_buf[..]), "save anchor #200");
            }
        }
        sub.assert_eq(store.anchors.len, 256, "TrustAnchorStore contains 256 roots");

        var extra_seed: u8[32]     = [0xFE; 32];
        var extra_der:  u8[..2048] = [];
        sub.assert_true(
            tls::build_test_ed25519_cert_der(extra_seed, "overflow.test", "overflow.test", "127.0.0.1", extra_der),
            "build 257th anchor",
        );
        sub.assert_false(
            tls::add_trust_anchor_cert_der(store, extra_der[..]),
            "257th trust anchor fails closed at capacity 256",
        );

        var cert200 = tls::ParsedCert { .. };
        sub.assert_true(tls::parse_x509_certificate(der_200[..], cert200), "parse anchor #200");
        var chain: tls::ParsedCert[..8] = [];
        var raws:  const u8[:][..8]     = [];
        sub.assert_true(chain.try_push(cert200) && raws.try_push(der_200[..]), "push chain");
        let alert = tls::verify_certificate_chain(
            chain, raws, store, core::now().wall_sec, tls::CertValidationRole.Any,
        );
        sub.assert_eq(alert, tls::Alert.CloseNotify, "chain against anchor #200 (>100) verifies cleanly");
    };
}

fn test_hpack_slots_non_aliasing_past_64(t: lit::T&) {
    t.run("ACC-09: g_hpack_slots allocates >64 distinct non-aliasing slots") { sub =>
        var slots: i32[72] = [-1; 72];
        for i in 72 {
            let sid, ok = http2::alloc_hpack_slot();
            sub.assert_true(ok && sid >= 0, "alloc_hpack_slot succeeds past 64");
            for j in i {
                sub.assert_true(slots[j] != sid, "allocated slot ID does not alias earlier slot");
            }
            slots[i] = sid;
        }
        sub.assert_true(slots[65] != slots[0], "slot 65 distinct from slot 0");

        let s0 .= http2::ensure_and_get_hpack_slot(slots[0]);
        let s65 .= http2::ensure_and_get_hpack_slot(slots[65]);
        s0.enc.current_max_size = 1024;
        s65.enc.current_max_size = 2048;
        sub.assert_eq(
            http2::ensure_and_get_hpack_slot(slots[0]).enc.current_max_size,
            1024,
            "slot 0 isolated from slot 65",
        );
        sub.assert_eq(
            http2::ensure_and_get_hpack_slot(slots[65]).enc.current_max_size,
            2048,
            "slot 65 isolated from slot 0",
        );

        for i in 72 {
            http2::free_hpack_slot(slots[i]);
        }
    };
}

fn test_proxy_i32_saturation_and_wrr_bounds(t: lit::T&) {
    t.run("ACC-10: proxy i32 counters saturate at I32_MAX without wrapping negative") { sub =>
        var cluster = proxy::new_upstream_cluster(proxy::LbPolicy.WeightedRoundRobin, 3);
        sub.require_true(proxy::add_upstream_target(cluster, "10.0.10.1", 8080, 2), "add target 0");
        sub.require_true(proxy::add_upstream_target(cluster, "10.0.10.2", 8080, 2), "add target 1");

        cluster.targets[0].active_conns = 2147483647;
        proxy_internal::record_target_dispatch(cluster.targets[0]);
        sub.assert_eq(cluster.targets[0].active_conns, 2147483647, "active_conns saturates at I32_MAX");
        sub.assert_eq(
            proxy::evaluate_two_choice(cluster.targets[0], 0, cluster.targets[1], 1),
            1,
            "evaluate_two_choice avoids saturated backend instead of picking wrapped negative",
        );
        proxy_internal::dec_active_conns(cluster.targets[0]);
        sub.assert_eq(cluster.targets[0].active_conns, 2147483646, "dec_active_conns decrements saturated count");

        cluster.targets[1].active_conns = -5;
        sub.assert_eq(
            proxy::evaluate_two_choice(cluster.targets[0], 0, cluster.targets[1], 1),
            1,
            "evaluate_two_choice clamps negative active_conns safely",
        );
        proxy_internal::record_target_dispatch(cluster.targets[1]);
        sub.assert_eq(cluster.targets[1].active_conns, 1, "negative active_conns recovers to 1");

        cluster.targets[0].fails = 2147483647;
        sub.assert_eq(proxy_internal::inc_target_fails(cluster.targets[0]), 2147483647, "fails saturates");
        sub.assert_false(
            proxy_internal::evaluate_circuit_breaker(cluster.targets[0], 3),
            "saturated fails still trips circuit breaker",
        );
        sub.assert_eq(
            cluster.targets[0].health_state,
            proxy::UpstreamHealthState.Down,
            "target marked Down at I32_MAX fails",
        );

        cluster.targets[0].successes = 2147483647;
        sub.assert_eq(proxy_internal::inc_target_successes(cluster.targets[0]), 2147483647, "successes saturates");

        var tmo_cnt: i32 = 2147483647;
        proxy_internal::inc_timeouts_count(tmo_cnt);
        sub.assert_eq(tmo_cnt, 2147483647, "timeout count saturates at I32_MAX");

        cluster.targets[0].health_state = proxy::UpstreamHealthState.Up;
        cluster.targets[0].is_healthy = true;
        cluster.targets[0].fails = 0;
        cluster.dyn_balancer.entries[0].active_inflight = 2147483647;
        cluster.dyn_balancer.entries[1].need_drain = true;
        cluster.targets[1].draining = true;
        let chosen, ok_wrr = proxy::select_upstream(cluster);
        sub.assert_true(ok_wrr && chosen == 0, "WRR selects target 0");
        sub.assert_eq(
            cluster.dyn_balancer.entries[0].active_inflight,
            2147483647,
            "active_inflight saturates at I32_MAX",
        );

        var bal = proxy::DynamicWeightBalancer { max_weight_per_server: 2147483647, error_penalty: 15, .. };
        sub.require_true(
            bal.entries.try_push(proxy::DynamicWeightEntry { effective_weight: -2147483648, .. }),
            "push entry",
        );
        proxy::penalize_upstream_weight(bal, 0);
        sub.assert_eq(bal.entries[0].effective_weight, 1, "penalize_upstream_weight clamps I32_MIN to 1");
        bal.entries[0].effective_weight = 2147483640;
        proxy::reward_upstream_weight(bal, 0);
        sub.assert_eq(bal.entries[0].effective_weight, 2147483647, "reward_upstream_weight clamps to cap");
        bal.current_index = 2147483647;
        bal.current_weight = -2147483648;
        bal.weight_gcd = 1;
        bal.max_effective_weight = 100;
        sub.assert_eq(proxy_internal::step_weighted_round_robin(bal, 2), 0, "WRR index wraps cleanly from I32_MAX");
        sub.assert_eq(bal.current_weight, 100, "WRR weight resets cleanly from I32_MIN");

        let huge_health = proxy::UpstreamHealth {
            state:                 proxy::HealthState.Down,
            consecutive_failures:  0xFFFFFFFF,
            consecutive_successes: 0xFFFFFFFF,
            ..
        };
        proxy_internal::sync_cluster_target_health(cluster, 0, huge_health, proxy::HealthState.Down);
        sub.assert_eq(cluster.targets[0].fails, 2147483647, "sync_cluster_target_health clamps u32 fails to I32_MAX");
    };
}

fn test_proxy_metadata_te_and_stream_framing(t: lit::T&) {
    t.run("ACC-11: long X_Forwarded_* strip, compound upstream TE reject, comma-CL stream mode") { sub =>
        var long_xf_under: u8[..80] = [];
        sub.require_true(long_xf_under.try_set("X_Forwarded_"), "prefix");
        for _ in 53 { sub.require_true(long_xf_under.try_push('a'), "pad"); }
        sub.assert_eq(long_xf_under.len, 65, "65-byte underscore header");
        sub.assert_true(
            proxy::is_forwarded_metadata_header(long_xf_under[..]),
            "65-byte X_Forwarded_* stripped symmetrically with X-Forwarded-*",
        );

        var long_custom: u8[..80] = [];
        sub.require_true(long_custom.try_set("X_Custom_"), "custom prefix");
        for _ in 56 { sub.require_true(long_custom.try_push('a'), "pad custom"); }
        sub.assert_false(
            proxy::is_forwarded_metadata_header(long_custom[..]),
            "non-forwarded >64B underscore header allowed",
        );

        var in_hdrs = http::HeaderMap { .. };
        var out_hdrs = http::HeaderMap { .. };
        sub.require_true(http::append_header(in_hdrs, "Host", "edge.test"), "host");
        sub.require_true(http::append_header(in_hdrs, long_xf_under[..], "spoof"), "long xf");
        sub.require_true(http::append_header(in_hdrs, long_custom[..], "keep"), "long custom");
        let cfg = proxy::Config { .. };
        sub.assert_true(
            proxy::filter_and_forward_headers(in_hdrs, out_hdrs, "203.0.113.10", "https", "up.test", cfg, "GET"),
            "filter succeeds",
        );
        sub.assert_false(http::has_header(out_hdrs, long_xf_under[..]), "long X_Forwarded_* stripped from output");
        sub.assert_true(http::has_header(out_hdrs, long_custom[..]), "long X_Custom_* preserved");

        var head_res = proxy::UpstreamHeadResult { .. };
        let compound_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
        sub.assert_eq(
            proxy::parse_upstream_response_head(compound_te, "GET", head_res),
            -1,
            "compound upstream TE (gzip, chunked) rejected by stream relay head parser",
        );
        let pure_te = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        sub.assert_eq(
            proxy::parse_upstream_response_head(pure_te, "GET", head_res),
            1,
            "pure upstream chunked TE accepted",
        );
        sub.assert_true(head_res.is_chunked, "pure TE marks is_chunked");

        var cl_hdrs = http::HeaderMap { .. };
        sub.require_true(http::append_header(cl_hdrs, "Content-Length", "5, 5"), "comma CL");
        let req_mode, req_len = proxy::resolve_stream_req_body_mode(cl_hdrs, false);
        sub.assert_true(
            req_mode == proxy::StreamBodyMode.FixedLength && req_len == 5,
            "identical comma-list Content-Length resolves to exact length 5",
        );

        var h10_in = http::HeaderMap { .. };
        var h10_out = http::HeaderMap { .. };
        var h10_arena = http::OverflowArena { .. };
        sub.require_true(http::append_header(h10_in, "Transfer-Encoding", "chunked"), "te");
        sub.assert_false(
            proxy_internal::ensure_forwarded_head_framing_spill(
                h10_in, h10_in.entries[..0], "", h10_out, h10_arena, "POST", "http/1.0",
            ),
            "lowercase http/1.0 rejects Transfer-Encoding forwarding",
        );

        // Exact ALPN token matching (reject substring false positive "not-http/1.1")
        var alpn_cfg = proxy::UpstreamTlsConfig { .. };
        sub.require_true(alpn_cfg.alpn.try_set("not-http/1.1"), "alpn substr");
        let _, ok_substr = proxy_internal::resolve_alpn_csv_for_mode(
            alpn_cfg, false, proxy_internal::UpstreamProtoMode.Http1Only,
        );
        sub.assert_false(ok_substr, "Http1Only rejects substring match not-http/1.1");
        sub.require_true(alpn_cfg.alpn.try_set("h2, http/1.1"), "alpn valid");
        let tok_out, ok_tok = proxy_internal::resolve_alpn_csv_for_mode(
            alpn_cfg, false, proxy_internal::UpstreamProtoMode.Http1Only,
        );
        sub.assert_true(ok_tok && tok_out == "http/1.1", "Http1Only accepts comma-delimited http/1.1");

        // Async health probe immediate failure updates last_probe_time_ms to avoid tight-loop retries
        var hc_cluster = proxy::new_upstream_cluster(proxy::LbPolicy.RoundRobin, 3);
        sub.require_true(proxy::add_upstream_target(hc_cluster, "unresolved.example.invalid", 8080, 1), "add hc");
        var hc = proxy::new_cluster_health_checker(proxy::new_health_check_config(5000, 1000, 2, 3));
        sub.require_true(proxy::register_target_for_probing(hc, 0), "reg hc");
        let _, comp1 = proxy::step_async_health_probes(hc, hc_cluster, 10000);
        sub.assert_eq(comp1, 1, "first async probe fails immediately without resolved IP");
        sub.assert_eq(hc.slots[0].health.last_probe_time_ms, 10000, "last_probe_time_ms recorded on failure");
        let act2, comp2 = proxy::step_async_health_probes(hc, hc_cluster, 10001);
        sub.assert_true(act2 == 0 && comp2 == 0, "second tick within interval_ms does not storm-retry");

        // 101 Upgrade token enforcement under AllowWebSocket
        var upg_h2c = http::HeaderMap { .. };
        sub.require_true(http::append_header(upg_h2c, "Upgrade", "h2c"), "h2c upg");
        sub.assert_false(proxy::has_websocket_upgrade_token(upg_h2c), "101 Upgrade: h2c rejected for AllowWebSocket");
        var upg_ws = http::HeaderMap { .. };
        sub.require_true(http::append_header(upg_ws, "Upgrade", "h2c, WebSocket"), "ws upg");
        sub.assert_true(proxy::has_websocket_upgrade_token(upg_ws), "101 Upgrade with websocket token accepted");
    };
}

fn test_proxy_h2_max_forwards_and_ev_purge(t: lit::T&) {
    t.run("ACC-12: H2 upstream enforces Max-Forwards, purges stream events, saturates active_streams") { sub =>
        let h2_cfg = proxy::H2UpstreamConfig { transport: proxy::H2UpstreamTransport.H2c, .. };
        var up = proxy::h2_upstream_open(h2_cfg);
        defer proxy::h2_upstream_close(up);

        var mf0_hdrs = http::HeaderMap { .. };
        sub.require_true(http::append_header(mf0_hdrs, "Max-Forwards", "0"), "mf0");
        let _, ok_mf0 = proxy::h2_upstream_open_stream(up, "OPTIONS", "https", "ex.test", "/", mf0_hdrs, "198.51.100.1");
        sub.assert_false(ok_mf0, "H2 upstream rejects OPTIONS with Max-Forwards: 0");

        var mf_bad = http::HeaderMap { .. };
        sub.require_true(http::append_header(mf_bad, "Max-Forwards", "not-a-num"), "mf_bad");
        let _, ok_bad = proxy::h2_upstream_open_stream(up, "TRACE", "https", "ex.test", "/", mf_bad, "198.51.100.1");
        sub.assert_false(ok_bad, "H2 upstream rejects malformed Max-Forwards");

        var mf3_hdrs = http::HeaderMap { .. };
        sub.require_true(http::append_header(mf3_hdrs, "Max-Forwards", "3"), "mf3");
        let sid1, ok_mf3 = proxy::h2_upstream_open_stream(
            up, "OPTIONS", "https", "ex.test", "/", mf3_hdrs, "198.51.100.1", proxy::H2UpstreamStreamEnd.EndStream,
        );
        sub.assert_true(ok_mf3 && sid1 == 1, "H2 upstream opens stream for Max-Forwards: 3");

        var wire_out: u8[>..] = [];
        sub.assert_true(proxy::h2_upstream_drain_wire(up, wire_out) > 24, "drained preface + HEADERS");
        var edge = http2::h2_edge_open();
        defer http2::h2_edge_close(edge);
        let fed, ok_fed = http2::h2_edge_feed(edge, wire_out[..]);
        sub.assert_true(ok_fed && fed == wire_out.len, "edge parsed H2 client wire");
        var edge_ev = http2::H2EdgeEvent { .. };
        sub.assert_true(http2::h2_edge_poll_event(edge, edge_ev), "edge emitted RequestHead");
        sub.assert_bytes_eq(http::get_header(edge_ev.headers, "max-forwards"), "2", "Max-Forwards decremented 3 -> 2");

        // Feed response HEADERS(200) + DATA("ok", END_STREAM) and verify reset purges queued events.
        var srv_dt = http2::new_dynamic_table(4096);
        var srv_hdrs = http::HeaderMap { .. };
        let srv_pseudo = http2::PseudoHeaders { status: 200, has_status: true, .. };
        var hpack_b: u8[..256] = [];
        sub.require_true(wire::encode_hpack_from_map(srv_dt, srv_pseudo, srv_hdrs, hpack_b, true), "encode resp");
        var srv_wire: u8[>..] = [];
        let fh_h = wire::WireFrameHeader {
            length:     hpack_b.len as u32,
            frame_type: rfc::H2_FRAME_HEADERS,
            flags:      rfc::H2_FLAG_END_HEADERS,
            stream_id:  sid1,
        };
        sub.require_true(wire::encode_frame_header(fh_h, srv_wire), "hdr frame");
        srv_wire.append(hpack_b[..]);
        let fh_d = wire::WireFrameHeader {
            length:     2,
            frame_type: rfc::H2_FRAME_DATA,
            flags:      rfc::H2_FLAG_END_STREAM,
            stream_id:  sid1,
        };
        sub.require_true(wire::encode_frame_header(fh_d, srv_wire), "data frame");
        srv_wire.append("ok");
        sub.assert_true(proxy::h2_upstream_feed(up, srv_wire[..]), "fed response head + data");
        proxy::h2_upstream_purge_stream_events(up, sid1);
        var leftover_ev = proxy::H2UpstreamEvent { .. };
        sub.assert_false(proxy::h2_upstream_poll_event(up, leftover_ev), "purge removes queued ResponseData/ResponseEnd");

        // H2UpstreamPool active_streams saturation at I32_MAX
        var h2p = proxy::H2UpstreamPool { .. };
        defer proxy::h2_pool_drain(h2p);
        var sp = net::new_stream_pool();
        let _, ok_bind = proxy::h2_pool_bind_or_acquire(h2p, sp, 7, 1000, 0, h2_cfg);
        sub.require_true(ok_bind, "bound h2 pool entry");
        h2p.entries[0].active_streams = 2147483647;
        let _, ok_reuse = proxy::h2_pool_bind_or_acquire(h2p, sp, 7, 1000, 0, h2_cfg);
        sub.assert_true(ok_reuse, "reused h2 pool entry at I32_MAX");
        sub.assert_eq(h2p.entries[0].active_streams, 2147483647, "active_streams saturates at I32_MAX");
    };
}

fn test_x509_cycle_spki_and_quic_tls_wipe(t: lit::T&) {
    t.run("ACC-13: X.509 cycle reject, EC/Ed25519 SPKI validation, QUIC TLS fail secret wipe") { sub =>
        // 1. Cycle [leaf, leaf] rejected even though [leaf] alone matches trust anchor
        let leaf_seed: u8[32] = [0x31; 32];
        var leaf_der: u8[..2048] = [];
        sub.require_true(
            tls::build_test_ed25519_cert_der(leaf_seed, "cycle.test", "cycle.test", "", leaf_der),
            "build leaf",
        );
        var store = tls::TrustAnchorStore { .. };
        sub.require_true(tls::add_trust_anchor_cert_der(store, leaf_der[..]), "add anchor");
        var leaf_cert = tls::ParsedCert { .. };
        sub.require_true(tls::parse_x509_certificate(leaf_der[..], leaf_cert), "parse leaf");

        var ok_chain: tls::ParsedCert[..8] = [];
        var ok_raws:  const u8[:][..8]     = [];
        sub.require_true(ok_chain.try_push(leaf_cert) && ok_raws.try_push(leaf_der[..]), "push ok");
        sub.assert_eq(
            tls::verify_certificate_chain(ok_chain, ok_raws, store, core::now().wall_sec, tls::CertValidationRole.Any),
            tls::Alert.CloseNotify,
            "non-cyclic single cert verifies",
        );

        var cyc_chain: tls::ParsedCert[..8] = [];
        var cyc_raws:  const u8[:][..8]     = [];
        sub.require_true(cyc_chain.try_push(leaf_cert) && cyc_chain.try_push(leaf_cert), "push cycle certs");
        sub.require_true(cyc_raws.try_push(leaf_der[..]) && cyc_raws.try_push(leaf_der[..]), "push cycle raws");
        sub.assert_eq(
            tls::verify_certificate_chain(cyc_chain, cyc_raws, store, core::now().wall_sec, tls::CertValidationRole.Any),
            tls::Alert.BadCertificate,
            "duplicate/cyclic chain rejected with BadCertificate (not bypassed by reorder)",
        );

        // 2. x509_check_cert_spki_policy rejects invalid Ed25519 and off-curve P-256/P-384 SPKI keys
        var bad_ed_buf: u8[64] = [0; 64];
        bad_ed_buf[..3].copy_from(rfc::OID_ED25519[..]);
        bad_ed_buf[10] = 0x00;
        var bad_ed_cert = tls::ParsedCert {
            spki_alg_oid: tls::Span16 { offset: 0, length: 3 },
            spki_pubkey:  tls::Span16 { offset: 10, length: 17 },
            ..
        };
        sub.assert_false(
            tls_internal::x509_check_cert_spki_policy(bad_ed_cert, bad_ed_buf[..]),
            "16-byte Ed25519 SPKI pubkey rejected",
        );
        sub.assert_true(
            tls_internal::x509_check_cert_spki_policy(leaf_cert, leaf_der[..]),
            "valid Ed25519 SPKI pubkey accepted",
        );

        var bad_p256_buf: u8[96] = [0; 96];
        bad_p256_buf[..8].copy_from(rfc::OID_SECP256R1[..]);
        bad_p256_buf[16] = 0x00;
        bad_p256_buf[17] = 0x04;
        var bad_p256_cert = tls::ParsedCert {
            spki_alg_oid: tls::Span16 { offset: 0, length: 8 },
            spki_pubkey:  tls::Span16 { offset: 16, length: 66 },
            ..
        };
        sub.assert_false(
            tls_internal::x509_check_cert_spki_policy(bad_p256_cert, bad_p256_buf[..]),
            "off-curve all-zero P-256 SPKI point rejected",
        );

        // 3. quic_cli_fail and quic_srv_fail zeroize p384_priv, pq_priv, and psk_secret
        var cli_slot = tls::QuicTlsClientSlot { .. };
        for i in 48 { cli_slot.p384_priv[i] = 0xA5; }
        for i in 2400 { cli_slot.pq_priv[i] = 0x5A; }
        sub.require_true(cli_slot.psk_secret.try_set("super-secret-psk-32-bytes-value!"), "set cli psk");
        let _ = tls::quic_cli_fail(cli_slot, tls::Alert.HandshakeFailure);
        var cli_nonzero: i32 = 0;
        for b in cli_slot.p384_priv { if b != 0 { cli_nonzero += 1; } }
        for b in cli_slot.pq_priv { if b != 0 { cli_nonzero += 1; } }
        sub.assert_eq(cli_nonzero, 0, "quic_cli_fail zeroizes p384_priv and pq_priv");
        sub.assert_eq(cli_slot.psk_secret.len, 0, "quic_cli_fail clears psk_secret");

        var srv_slot = tls::QuicTlsServerSlot { .. };
        sub.require_true(srv_slot.psk_secret.try_set("server-psk-secret-32-bytes-here!"), "set srv psk");
        let _ = tls::quic_srv_fail(srv_slot, tls::Alert.HandshakeFailure);
        sub.assert_eq(srv_slot.psk_secret.len, 0, "quic_srv_fail clears psk_secret");

        // 4. RFC 8446 Section 4.4.2.4: X.509 QUIC client emits empty Certificate on CertificateRequest
        var cr_slot = tls::QuicTlsClientSlot { got_cert_req: true, negotiated_cli_rpk: false, .. };
        sub.assert_true(
            tls::emit_cli_cert_and_cv_if_requested(cr_slot),
            "X.509 QUIC client emits empty Certificate instead of failing",
        );
        sub.assert_eq(cr_slot.tx_hs_buf.len, 8, "empty Certificate message is 4B HS header + 1B ctx len + 3B list len");
        sub.assert_eq(cr_slot.tx_hs_buf[0], rfc::TLS_HS_CERTIFICATE, "message type is TLS_HS_CERTIFICATE");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("Anti-Cut-Corners Wave 1 & Wave 2 Regression Suite");
    lit::run_case(runner, "1. DPDK/SmartNIC -ENOSYS Probes", test_driver_probes_return_enosys);
    lit::run_case(runner, "2. CircuitBreakerService Live Monotonic Clock", test_circuit_breaker_live_monotonic);
    lit::run_case(runner, "3. Connection Pool MSG_PEEK Liveness Probe", test_pool_tcp_recv_peek_liveness);
    lit::run_case(runner, "4. QPACK Decoder Stream ACK Emission", test_qpack_decoder_ack_emission);
    lit::run_case(runner, "5. Full Mozilla PSL Boundaries", test_mozilla_psl_boundaries);
    lit::run_case(runner, "6. SSRF IPv6, Cloud Metadata & Internal Ports", test_ssrf_ipv6_metadata_and_ports);
    lit::run_case(runner, "7. Forged x5c Signature Rejection", test_forged_x5c_signature_rejected);
    lit::run_case(runner, "8. TrustAnchorStore >100 Roots (256 Capacity)", test_trust_anchor_store_capacity_256);
    lit::run_case(runner, "9. g_hpack_slots Non-Aliasing Past Slot 64", test_hpack_slots_non_aliasing_past_64);
    lit::run_case(runner, "10. Proxy i32 Saturation & WRR Bounds", test_proxy_i32_saturation_and_wrr_bounds);
    lit::run_case(runner, "11. Proxy Metadata, Compound TE & Comma-CL", test_proxy_metadata_te_and_stream_framing);
    lit::run_case(runner, "12. Proxy H2 Max-Forwards & Event Purge", test_proxy_h2_max_forwards_and_ev_purge);
    lit::run_case(runner, "13. X.509 Cycle/SPKI & QUIC TLS Wipe", test_x509_cycle_spki_and_quic_tls_wipe);
    return if lit::finish(runner) { 0 } else { 1 };
}

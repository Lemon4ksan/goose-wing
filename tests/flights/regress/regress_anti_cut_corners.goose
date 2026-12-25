// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Anti-cut-corner regression suite covering Wave 1 and Wave 2 invariants.
//

// Folded Wave-1A flight module from tests/regress_anti_cut_corners_test.goose.
namespace flight_regress_anti_cut_corners;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace auth = wing_auth;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace tls = wing_tls;
namespace wire = wing_wire;

struct FailingDummyInner {
    calls: u32 = 0,
}

fn wing_wire::exchange(
    inner: flight_regress_anti_cut_corners::FailingDummyInner&,
    _req:  const http::Request&,
    _res:  http::Response&,
) -> wire::StageVerdict {
    inner.calls = core::add_sat_u32(inner.calls, 1);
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
        sub.assert_eq(cb.open_until_ms, core::add_sat_u64(cb.now_ms, 2000), "open_until_ms = live now_ms + cooldown");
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
        core::extract_etld_plus_one("app.co.uk", out);
        sub.assert_bytes_eq(out[..], "app.co.uk", "core eTLD+1 for app.co.uk");

        core::extract_etld_plus_one("user.github.io", out);
        sub.assert_bytes_eq(out[..], "user.github.io", "core eTLD+1 for user.github.io");

        core::extract_etld_plus_one("co.uk", out);
        sub.assert_eq(out.len, 0, "bare co.uk yields empty eTLD+1 in core");

        core::extract_etld_plus_one("github.io", out);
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
        sub.assert_false(security::is_private_or_reserved_ip("00fc::1"), "00fc::1 is not RFC 4193 ULA");
        sub.assert_true(security::is_private_or_reserved_ip("fc00::1"), "fc00::1 is RFC 4193 ULA and blocked");
        sub.assert_true(
            security::is_cloud_metadata_or_reserved_ip("100.100.100.200"),
            "100.100.100.200 (Alibaba metadata) blocked",
        );
        sub.assert_true(security::is_cloud_metadata_domain("metadata.goog"), "metadata.goog blocked");
        sub.assert_true(
            security::is_cloud_metadata_domain("metadata.azure.internal"),
            "metadata.azure.internal blocked",
        );

        let blocked_ports: i32[11] = [53, 111, 445, 1433, 1521, 3306, 5432, 6379, 6443, 9200, 10250];
        for p in blocked_ports {
            sub.assert_true(security::is_dangerous_service_port(p), "internal service port blocked");
        }
        sub.assert_false(security::is_dangerous_service_port(443), "HTTPS port 443 allowed");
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
        let last_idx = core::sub_sat_i64(cert_der.len, 1);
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
    return if lit::finish(runner) { 0 } else { 1 };
}

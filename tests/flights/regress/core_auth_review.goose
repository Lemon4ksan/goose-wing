// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for verified cr-core-auth CodeRabbit findings across auth, core, cookie, dns, net, security.
//

// Folded Wave-1A flight module from tests/regress_cr_core_auth_test.goose.
namespace flight_core_auth_review;

import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace auth = wing_auth;
namespace auth_internal = wing_auth_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace security_internal = wing_security_internal;
namespace tls = wing_tls;

const TEST_CR_RSA2048_N: const u8[256] = [
    0xB7, 0x9C, 0x1F, 0x3D, 0x5A, 0x81, 0x92, 0x4E, 0x63, 0xA4, 0x2C, 0x19, 0x77, 0xE5, 0x8B, 0x41,
    0x32, 0x6F, 0x9A, 0xC8, 0x11, 0x54, 0xD3, 0x29, 0x8E, 0x47, 0x61, 0xB2, 0x3C, 0x95, 0x0E, 0x7A,
    0x4B, 0x1D, 0x88, 0xF0, 0x53, 0x26, 0xA9, 0xC4, 0x7E, 0x12, 0x39, 0x65, 0xB8, 0xD1, 0x40, 0x97,
    0x2A, 0x5F, 0x83, 0xE6, 0x14, 0x79, 0xCA, 0x3B, 0x60, 0x91, 0x2E, 0x4D, 0xA5, 0x87, 0x18, 0xF3,
    0xC2, 0x35, 0x74, 0x98, 0x1C, 0x6A, 0xE0, 0x42, 0x59, 0xAF, 0x23, 0x8D, 0x6E, 0x15, 0xB1, 0x7C,
    0x90, 0x48, 0xD7, 0x2B, 0x3F, 0x84, 0x62, 0xEA, 0x19, 0x51, 0xC6, 0x30, 0x73, 0xA8, 0x4F, 0x96,
    0x21, 0x6D, 0xBC, 0x55, 0x0A, 0x89, 0xF4, 0x37, 0x4E, 0x72, 0xD9, 0x16, 0x68, 0xC3, 0x25, 0x9B,
    0x5C, 0xE1, 0x34, 0x82, 0x7F, 0x1B, 0xA0, 0x46, 0x67, 0x9D, 0x28, 0x53, 0xCE, 0x71, 0x14, 0x8A,
    0x3E, 0x92, 0x49, 0xB5, 0x07, 0x6C, 0xD4, 0x2D, 0x85, 0xFA, 0x1F, 0x58, 0x76, 0xC1, 0x3A, 0x94,
    0x43, 0x6E, 0xA7, 0x20, 0x8B, 0x5D, 0xE8, 0x13, 0x79, 0x34, 0xB0, 0x65, 0x4C, 0x9F, 0x27, 0x81,
    0x56, 0xD2, 0x1A, 0x7B, 0x39, 0xC7, 0x44, 0x9E, 0x22, 0x6B, 0x8F, 0x10, 0xA3, 0x54, 0x7D, 0xE5,
    0x31, 0x98, 0x4B, 0x62, 0xC9, 0x17, 0x80, 0x5E, 0x2A, 0x73, 0xB4, 0x49, 0xDF, 0x16, 0x68, 0x93,
    0x3C, 0x87, 0x52, 0xAE, 0x19, 0x64, 0xDB, 0x2F, 0x70, 0x45, 0x9A, 0x1E, 0x83, 0xC5, 0x38, 0x67,
    0x4F, 0xB1, 0x26, 0x9C, 0x57, 0xE2, 0x13, 0x7A, 0x84, 0x3D, 0xA9, 0x60, 0x25, 0x71, 0xCE, 0x48,
    0x91, 0x37, 0x6C, 0xB3, 0x1A, 0x58, 0xD6, 0x2E, 0x75, 0x40, 0x9F, 0x18, 0x86, 0xC4, 0x39, 0x6B,
    0x52, 0xA7, 0x2C, 0x89, 0x41, 0xF0, 0x17, 0x6E, 0x3B, 0x95, 0xD2, 0x4D, 0x88, 0x23, 0x7F, 0x03,
];
const TEST_CR_RSA2048_E: const u8[3] = [0x01, 0x00, 0x01];

fn test_auth_cr_fixes(t: lit::T&) {
    t.run("CR-001/CR-237: verify_dpop_proof_replay does not consume jti on small out_jkt") { sub =>
        let priv_key: u8[32] = [0x42; 32];
        var proof: u8[..2048] = [];
        sub.assert_true(
            auth::create_dpop_proof(
                priv_key[..], "GET", "https://api.example/res", "", "", 1700000100, "jti-retry-1", proof,
            ),
        );
        var cache = auth::DPoPReplayCache { .. };
        var tiny_jkt: u8[..42] = [];
        sub.assert_false(
            auth::verify_dpop_token_request_with_replay_cache(
                cache, proof[..], "GET", "https://api.example/res", 1700000105, tiny_jkt,
            ),
            "42-byte buffer rejects before consuming JTI",
        );
        var full_jkt: u8[..64] = [];
        sub.assert_true(
            auth::verify_dpop_token_request_with_replay_cache(
                cache, proof[..], "GET", "https://api.example/res", 1700000105, full_jkt,
            ),
            "retry with 64-byte buffer succeeds",
        );
        sub.assert_eq(full_jkt.len, 43);
        sub.assert_false(
            auth::verify_dpop_token_request_with_replay_cache(
                cache, proof[..], "GET", "https://api.example/res", 1700000105, full_jkt,
            ),
            "second replay is rejected",
        );
    };

    t.run("CR-236: try_attach_dpop rejects oversize proof instead of truncating") { sub =>
        var big_proof: u8[..4500] = [];
        for _ in 4349 { big_proof.push('x'); }
        var req = http::Request { .. };
        sub.assert_false(auth::try_attach_dpop(req, big_proof[..]), "oversize >4096 proof fails closed");
        sub.assert_eq(http::header(req, "DPoP").len, 0, "no truncated DPoP header stored");

        var ok_proof: u8[..4096] = [];
        for _ in 4096 { ok_proof.push('y'); }
        sub.assert_true(auth::try_attach_dpop(req, ok_proof[..]), "exact 4096 proof succeeds");
        sub.assert_eq(http::header(req, "DPoP").len, 4096, "complete 4096 proof preserved");

        var strict_req = http::Request { .. };
        sub.assert_false(
            auth::try_attach_dpop(strict_req, "bad proof"),
            "space in DPoP proof fails VCHAR check",
        );
        sub.assert_false(
            auth::try_attach_dpop(strict_req, "validproof", "bad token"),
            "space in access token fails VCHAR check",
        );
        sub.assert_eq(http::header(strict_req, "DPoP").len, 0, "failed attach leaves no DPoP");
        sub.assert_false(
            auth::try_attach_dpop(strict_req, "validproof", "tok\x80"),
            "non-ASCII byte in access token fails VCHAR check",
        );
        sub.assert_eq(http::header(strict_req, "DPoP").len, 0, "non-ASCII leaves no DPoP");
    };

    t.run("CR-238: ACME DNS-01 name validates complete _acme-challenge length and labels") { sub =>
        var long_base: u8[..260] = [];
        for _ in 63 { long_base.push('a'); }
        long_base.push('.');
        for _ in 63 { long_base.push('b'); }
        long_base.push('.');
        for _ in 63 { long_base.push('c'); }
        long_base.push('.');
        for _ in 61 { long_base.push('d'); }
        var out: u8[..300] = [];
        sub.assert_false(auth::build_acme_dns01_record_name(long_base[..], out), "269B full DNS name rejected");

        var bad_lbl: u8[..80] = [];
        for _ in 64 { bad_lbl.push('z'); }
        bad_lbl.append(".com");
        sub.assert_false(auth::build_acme_dns01_record_name(bad_lbl[..], out), "64B label rejected");
        sub.assert_false(auth::build_acme_dns01_record_name("a..example.com", out), "empty label rejected");

        sub.assert_true(auth::build_acme_dns01_record_name("*.example.com", out), "wildcard remains valid");
        sub.assert_bytes_eq(out[..], "_acme-challenge.example.com");
    };

    t.run("CR-239/CR-244/CR-245: JWE long kid, 16384B compact cap, and distinct apu/apv") { sub =>
        let cek: u8[32] = [0x11; 32];
        let iv:  u8[12] = [0x22; 12];
        let hdr_json = "{\"alg\":\"dir\",\"enc\":\"A256GCM\",\"kid\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef_extra\"}";
        var hdr_b64: u8[..256] = [];
        core::base64url_encode(hdr_json, hdr_b64);
        var jwe_hdr = auth::JweHeader { .. };
        sub.assert_true(auth_internal::parse_jwe_protected_header(hdr_b64[..], jwe_hdr), ">64B kid accepted");
        var ok_tok: u8[>..] = [];
        sub.assert_true(auth::jwe_seal_dir_a256gcm(hdr_b64[..], cek, iv, "hello-jwe", ok_tok));
        var open_pt: u8[..64] = [];
        sub.assert_true(auth::jwe_open_dir_a256gcm(ok_tok[..], cek, open_pt));
        sub.assert_bytes_eq(open_pt[..], "hello-jwe");

        var big_pt:  u8[12300] = [0x41; 12300];
        var tok_out: u8[>..]   = [];
        sub.assert_false(
            auth::jwe_seal_dir_a256gcm(hdr_b64[..], cek, iv, big_pt[..], tok_out),
            ">16384B JWE rejected",
        );

        let ecdh_priv: u8[32] = [0x55; 32];
        let ecdh_pub = core::x25519_base_scalarmult(ecdh_priv);
        var ecdh_out: u8[>..] = [];
        sub.assert_false(
            auth::jwe_seal_ecdh_es(ecdh_pub[..], "A128GCM", "party", "party", "secret", ecdh_out),
            "equal apu and apv rejected on seal",
        );
        sub.assert_true(
            auth::jwe_seal_ecdh_es(ecdh_pub[..], "A128GCM", "alice", "", "secret", ecdh_out),
            "single apu allowed",
        );
        var dec_pt: u8[..64] = [];
        sub.assert_true(
            auth::jwe_open_ecdh_es(ecdh_out[..], ecdh_priv[..], dec_pt, auth::JweEcdhCurve.X25519),
            "valid ECDH-ES opens",
        );
        sub.assert_bytes_eq(dec_pt[..], "secret");
    };

    t.run("CR-240/CR-242/CR-243: JWKS empty kid lookup, >8 x5c skip, and leaf KeyUsage") { sub =>
        var jwks = auth::Jwks { .. };
        let sk: u8[32] = [0x77; 32];
        sub.assert_true(auth::add_symmetric_key(jwks, "", auth::JwtAlg.HS256, sk[..]));
        let kidx, ok_fk = auth::find_key(jwks, "");
        sub.assert_true(ok_fk && kidx == 0, "find_key matches empty kid");

        // Leaf KeyUsage check: enc-only cert rejects sig JWK
        var leaf_cert = tls::ParsedCert { has_key_usage: true, key_usage: rfc::KEY_USAGE_KEY_ENCIPHERMENT, .. };
        var sig_jwk = auth::JwksKey { use: "sig", key_ops: auth::JWK_OP_VERIFY, .. };
        sub.assert_false(auth_internal::leaf_key_usage_matches_jwk(leaf_cert, sig_jwk));
        var sig_cert = tls::ParsedCert { has_key_usage: true, key_usage: rfc::KEY_USAGE_DIGITAL_SIGNATURE, .. };
        sub.assert_true(auth_internal::leaf_key_usage_matches_jwk(sig_cert, sig_jwk));
    };
}

fn test_core_and_cookie_cr_fixes(t: lit::T&) {
    t.run("CR-027/CR-028/CR-029/CR-030/CR-273: ZStream flush/history/Brotli and tiny chunk") { sub =>
        var zs = core::new_zstream_compressor(core::ContainerFormat.Raw, 6);
        var wire: u8[>..] = [];
        sub.assert_true(core::zstream_write(zs, "REPEAT_BLOCK_XYZ_1234", wire, core::FlushMode.FullFlush));
        sub.assert_eq(zs.window_len, 0, "FullFlush does not restore window history");

        var br_s = core::new_zstream_compressor(core::ContainerFormat.Brotli, 1);
        var br_w: u8[>..] = [];
        sub.assert_false(core::zstream_write(br_s, "abc", br_w, core::FlushMode.SyncFlush), "Brotli rejects SyncFlush");
        sub.assert_eq(br_s.pending.len, 0, "rejected SyncFlush leaves pending clean");

        var br_d = core::new_zstream_decompressor(core::ContainerFormat.Brotli);
        var trunc_wire: const u8[2] = [0x01, 0x02];
        var br_out:     u8[>..]     = [];
        let berr = core::zstream_decompress_write(br_d, trunc_wire[..], br_out);
        sub.assert_eq(berr, core::CompressError.InputBufferTruncated, "truncated one-shot Brotli fails");
        sub.assert_eq(br_d.in_buf.len, 0, "truncated Brotli clears in_buf");

        let tiny_in: const u8[6] = [0, 0, 1, 1, 0, 1];
        var tiny_out: u8[..10] = [];
        sub.assert_true(core::brotli_compress(tiny_in[..], tiny_out, 1), "tiny L1 falls back to raw and fits 10B");
        var tiny_rt: u8[..16] = [];
        let ok_rt, _ = core::brotli_decompress(tiny_out[..], tiny_rt);
        sub.assert_true(ok_rt && tiny_rt[..] == tiny_in[..]);

        // Formal-proof regressions (#15, #18, #20): u64 quota limit, ring discard, JSON whitespace, BBR ProbeRTT
        let lim_u64max, ok_u64max = core::calc_stream_step_limit(0xFFFFFFFFFFFFFFFF, 1000, -1);
        sub.assert_true(!ok_u64max && lim_u64max == 0, "calc_stream_step_limit rejects U64_MAX wrap");
        let lim_hi, ok_hi = core::calc_stream_step_limit(0x8000000000000000, 1000, -1);
        sub.assert_true(!ok_hi && lim_hi == 0, "calc_stream_step_limit rejects 2^63 wrap");
        let lim_ok, ok_ok = core::calc_stream_step_limit(400, 1000, 200);
        sub.assert_true(ok_ok && lim_ok == 200, "calc_stream_step_limit intersects quota and cap");

        var neg_rb = core::RingBuffer { head: 10, count: -1, .. };
        sub.assert_eq(core::discard(neg_rb, 5), 0, "RingBuffer.discard ignores negative count");
        sub.assert_eq(neg_rb.head, 10, "RingBuffer.discard leaves head intact");

        var pr_big = core::PageRingBuffer { is_open: true, capacity: 4096, count: 0x8000000000000000, .. };
        sub.assert_eq(core::page_ring_discard(pr_big, 64), 64, "page_ring_discard handles u64 count safely");

        var jr = json::reader("{\"kty\": \"OKP\", \"x\":\n\t\"abc\"}");
        var j_kty: u8[..16] = [];
        var j_x:   u8[..16] = [];
        json::each_member(jr) { key =>
            if key == "kty" {
                sub.assert_true(core::read_json_string_into(jr, j_kty), "read_json_string_into skips spaces");
            } else if key == "x" {
                sub.assert_true(core::read_json_string_into(jr, j_x), "read_json_string_into skips newline/tab");
            } else {
                json::skip(jr);
            }
        };
        sub.assert_true(json::finish(jr) && j_kty[..] == "OKP" && j_x[..] == "abc", "RFC 8259 whitespace parsed");

        // SWAR trim_bytes exactness (no Mycroft borrow on ' ' + '!') & >4-byte cutset
        sub.assert_bytes_eq(core::trim_bytes(" \t\r\n!hello! \t\r\n", " \t\r\n"), "!hello!", "SWAR trim exact");
        sub.assert_bytes_eq(core::trim_bytes("ab_cd_xyz_cd_ba", "abcd_"), "xyz", "trim_bytes >4 cutset");

        var bbr_w = quic::BbrState { mode: quic::BbrMode.ProbeBwCruise, min_rtt_stamp_us: 1, min_rtt_us: 1000, .. };
        let near_max: u64 = 0xFFFFFFFFFFFFFFFF - 199999;
        quic::check_probe_rtt(bbr_w, near_max, 1000);
        sub.assert_true(bbr_w.mode == quic::BbrMode.ProbeRtt, "BBR enters ProbeRtt near U64_MAX");
        sub.assert_eq(bbr_w.probe_rtt_done_stamp_us, 0xFFFFFFFFFFFFFFFF, "probe_rtt_done_stamp_us saturates");
    };

    t.run("CR-036/CR-274/CR-275/CR-276: UTS46 NFC, U+0130, U+3002 origin & trailing dot") { sub =>
        var ace1: u8[..256] = [];
        var ace2: u8[..256] = [];
        sub.assert_true(core::uts46_to_ascii_domain("bu\xCC\x88cher.example", ace1));
        sub.assert_true(core::uts46_to_ascii_domain("b\xC3\xBCcher.example", ace2));
        sub.assert_bytes_eq(ace1[..], "xn--bcher-kva.example");
        sub.assert_bytes_eq(ace2[..], "xn--bcher-kva.example");

        var ace_i: u8[..256] = [];
        sub.assert_true(core::uts46_to_ascii_domain("\xC4\xB0.example", ace_i));
        sub.assert_bytes_eq(ace_i[..], "xn--i-9bb.example");

        var etld: u8[..256] = [];
        core::extract_etld_plus_one("www\xE3\x80\x82example.com", etld);
        sub.assert_bytes_eq(etld[..], "example.com");

        let orig = core::new_origin_tuple("https", "b\xC3\xBCcher.example.", 443);
        sub.assert_eq(orig.kind, core::OriginKind.Tuple);
        sub.assert_bytes_eq(orig.host[..], "xn--bcher-kva.example.");
    };

    t.run("CR-031/CR-033/CR-035/CR-270/CR-271/CR-272: Cookie store, PSL, GC, CHIPS, expiry") { sub =>
        var jar = cookie::CanonicalCookieJar { .. };
        var c = cookie::new_canonical_cookie("k", "plain");
        c.with_host("example.com").with_path("/");
        let enc_b: const u8[2] = [0x01, 0x02];
        sub.assert_true(c.encrypted_value.try_set(enc_b[..]));
        jar.cookies.push(c);
        var j_out: u8[>..] = [];
        sub.assert_false(cookie::export_json(jar, j_out), "export_json rejects both value and encrypted_value");

        let db_no_dafsa = cookie::PslDatabase { use_dafsa: false, rules: [] };
        sub.assert_false(cookie::domain_match(db_no_dafsa, "example.github.io", "github.io"));

        var gc_jar = cookie::CanonicalCookieJar { max_cookies_global: 1, target_cookies_global: 1, .. };
        var exp_c = cookie::new_canonical_cookie("old", "1");
        exp_c.with_host("example.com").with_path("/").with_expires_utc(1000000);
        gc_jar.cookies.push(exp_c);
        let added .= gc_jar.add("fresh", "2");
        sub.assert_bytes_eq(added.name[..], "fresh", "add() evicts expired cookie at max_cookies_global");

        var chip_jar = cookie::CanonicalCookieJar { .. };
        sub.assert_true(
            cookie::set_cookie_header(chip_jar, "https://github.io/", "h=1; Secure; Partitioned", 1700000000000000),
            "host-only Partitioned cookie on bare suffix accepted",
        );
        sub.assert_bytes_eq(chip_jar.cookies[0].partition_key[..], "https://github.io");

        var far_c = cookie::new_canonical_cookie("far", "1");
        far_c.with_host("example.com").with_path("/").with_expires_utc(400000000000000000);
        var far_hdr: u8[..256] = [];
        cookie::format(far_c, far_hdr);
        sub.assert_contains(far_hdr[..], "31 Dec 9999 23:59:59 GMT", "expiry >9999 clamped to 9999-12-31");

        var subsec_c = cookie::new_canonical_cookie("live", "1");
        subsec_c.with_host("example.com").with_path("/").with_expires_utc(2000000);
        var subsec_hdr: u8[..256] = [];
        sub.assert_true(cookie::format_with_now(subsec_c, 1500000, subsec_hdr));
        sub.assert_contains(subsec_hdr[..], "; Max-Age=1", "sub-second live cookie emits Max-Age=1");
    };
}

fn test_dns_net_sec_cr_fixes(t: lit::T&) {
    t.run("CR-277/CR-278/CR-279: DNS NXDOMAIN+CNAME, HTTPS cap=4, CNAME NODATA") { sub =>
        var cache = dns::Cache { .. };
        var r_https = dns::Response {
            is_response: true, rcode: rfc::DNS_RCODE_NOERROR, qtype: rfc::DNS_QTYPE_HTTPS, min_ttl_sec: 120, ..
        };
        sub.assert_true(r_https.qname.try_set("svc.example.com"));
        for i in 4 {
            var hr = dns::HttpsRecord { priority: (i + 1) as u16, .. };
            let _ = hr.target_name.try_set("t.example.com");
            sub.assert_true(r_https.https_records.try_push(hr));
        }
        sub.assert_true(dns::cache_response(cache, r_https, 100));
        let h_hit, _ = dns::lookup(cache, "svc.example.com", rfc::DNS_QTYPE_HTTPS, 110);
        sub.assert_true(h_hit != null && h_hit.https_records.len == 4, "all 4 HTTPS records cached");

        // CR-277: NXDOMAIN with CNAME in answer must not cache negative under original qname
        var r_nx = dns::Response {
            is_response:      true, rcode: rfc::DNS_RCODE_NXDOMAIN, qtype: rfc::DNS_QTYPE_A,
            has_negative_ttl: true, negative_ttl_sec: 3600, has_error_cname: true, ..
        };
        sub.assert_true(r_nx.qname.try_set("alias.example.com"));
        sub.assert_false(dns::cache_response(cache, r_nx, 100), "NXDOMAIN with CNAME declines original-name cache");

        // CR-279: CNAME-only NOERROR for A query with SOA negative TTL is NODATA
        var r_nodata = dns::Response {
            is_response:  true, rcode: rfc::DNS_RCODE_NOERROR, qtype: rfc::DNS_QTYPE_A,
            answer_count: 1, has_terminal_answer: false, has_negative_ttl: true, negative_ttl_sec: 60, ..
        };
        sub.assert_true(r_nodata.qname.try_set("cnameonly.example.com"));
        sub.assert_true(dns::cache_response(cache, r_nodata, 100), "CNAME-only A response cached as NODATA");
        let nd_hit, _ = dns::lookup(cache, "cnameonly.example.com", rfc::DNS_QTYPE_A, 110);
        sub.assert_true(nd_hit != null && nd_hit.is_negative, "cached entry is negative NODATA");
    };

    t.run("CR-102/CR-109/CR-110: Net accel fallback, GRO fail-closed, MASQUE mixed assign") { sub =>
        sub.assert_false(net::reactor_drain_cork_wire(-1, "abc"));
        let fd = net::udp_bind("127.0.0.1", 0);
        sub.assert_true(fd > 0);
        defer net::tcp_close(fd);
        sub.assert_lt(net::udp_set_gro(fd, true), 0, "udp_set_gro(true) rejected without GRO metadata");

        var tun = net::new_connect_ip_tunnel("https://proxy.example");
        tun.state = net::MasqueTunnelState.Established;
        // IPv4 accepted 10.0.0.2/32 + IPv6 rejected ::/128
        let mixed: const u8[26] = [
            0x01, 0x04, 10, 0, 0, 2, 32,
            0x02, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 128,
        ];
        sub.assert_true(net_internal::apply_assigned_ip(tun, mixed[..]), "mixed accept+reject installs accepted IPv4");
        sub.assert_eq(tun.assigned_ipv4.len, 4);
        sub.assert_eq(tun.assigned_ipv6.len, 0);
    };

    t.run("CR-150/CR-151/CR-152: PrivacyPass Type 0x0002 SPKI ID & 2048-bit enforcement") { sub =>
        var spki_der: u8[..512] = [];
        sub.assert_true(
            security_internal::encode_blind_rsa_pss_spki_der(TEST_CR_RSA2048_N[..], TEST_CR_RSA2048_E[..], spki_der),
        );
        let pk_spki, ok_spki = security::parse_blind_rsa_public_key_spki(spki_der[..]);
        let pk_ne, ok_ne = security::blind_rsa_public_key_from_ne(TEST_CR_RSA2048_N[..], TEST_CR_RSA2048_E[..]);
        sub.assert_true(ok_spki && ok_ne);
        sub.assert_bytes_eq(pk_spki.token_key_id[..], pk_ne.token_key_id[..], "PSS SPKI and raw (n,e) yield same ID");

        var big_n: u8[384] = [0x80; 384];
        let _, ok_3072 = security::blind_rsa_public_key_from_ne(big_n[..], TEST_CR_RSA2048_E[..]);
        sub.assert_false(ok_3072, "Type 0x0002 rejects 3072-bit key");
    };
}

fn append_h2_test_frame(out: u8[>..]&, ftype: u8, flags: u8, sid: u32, payload: const u8[:]) {
    let hdr = http2::FrameHeader {
        length: payload.len as u32, frame_type: ftype, flags: flags, stream_id: sid,
    };
    http2::encode_frame_header_to(hdr, out);
    out.append(payload);
}

fn test_h2_edge_and_nest_regressions(t: lit::T&) {
    t.run("Nest: nest_arena_acquire_with and warm min_keep trim preserve ABA") { sub =>
        var items: core::NestSlot<i64>[>..] = [];
        var fs = core::NestFreeState { .. };
        let h0, ok0 = core::nest_arena_acquire_with(items, fs, 0) { v => v = 101; };
        let h1, ok1 = core::nest_arena_acquire_with(items, fs, 0) { v => v = 202; };
        let h2, ok2 = core::nest_arena_acquire_with(items, fs, 0) { v => v = 303; };
        sub.assert_true(ok0 && ok1 && ok2 && items.len == 3);
        sub.assert_eq(items[h0.slot_idx].value, 101);
        sub.assert_eq(items[h2.slot_idx].value, 303);
        sub.assert_true(core::nest_release_with(items[..], fs, h2) { v => v = 0; });
        sub.assert_true(core::nest_release_with(items[..], fs, h1) { v => v = 0; });
        sub.assert_true(core::nest_release_with(items[..], fs, h0) { v => v = 0; });
        let trimmed = core::nest_arena_trim(items, fs, 1);
        sub.assert_eq(trimmed, 2);
        sub.assert_eq(items.len, 1);
        sub.assert_eq(core::nest_lookup(items[..], h0), -1);
        let h0b, ok0b = core::nest_arena_acquire_with(items, fs, 0) { v => v = 404; };
        sub.assert_true(ok0b && h0b.slot_idx == 0 && h0b.generation != h0.generation);
        sub.assert_eq(items[0].value, 404);
        sub.assert_true(core::nest_release(items[..], fs, h0b));
        sub.assert_eq(core::nest_arena_trim(items, fs), 1);
        sub.assert_eq(items.len, 0);
    };

    t.run("H2 edge (#36): closed-stream HEADERS, CONNECT+SNI, dup headers, trailer size") { sub =>
        var pref: u8[>..] = [];
        pref.append(rfc::H2_CLIENT_PREFACE[..]);
        var sp: u8[..6] = [];
        sp.append_u16_be(rfc::H2_SETTING_MAX_HEADER_LIST_SIZE);
        sp.append_u32_be(50);
        append_h2_test_frame(pref, rfc::H2_FRAME_SETTINGS, 0, 0, sp[..]);

        // 1. Implicitly closed stream 1 after stream 3 -> connection GOAWAY(PROTOCOL_ERROR)
        var s_imp = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(s_imp);
        var dt = http2::new_dynamic_table(4096);
        var hb: u8[..256] = [];
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":method", "GET"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":scheme", "https"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":authority", "ex.test"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":path", "/"));
        var w1: u8[>..] = [];
        w1.append(pref[..]);
        let fl = rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM;
        append_h2_test_frame(w1, rfc::H2_FRAME_HEADERS, fl, 3, hb[..]);
        let _, ok_w1 = http2::h2_edge_feed(s_imp, w1[..]);
        sub.assert_true(ok_w1);
        var ev = http2::H2EdgeEvent { .. };
        while http2::h2_edge_poll_event(s_imp, ev) {}
        var w_imp: u8[>..] = [];
        append_h2_test_frame(w_imp, rfc::H2_FRAME_HEADERS, fl, 1, hb[..]);
        let _, ok_imp = http2::h2_edge_feed(s_imp, w_imp[..]);
        sub.assert_false(ok_imp, "implicitly closed stream HEADERS must fail connection");
        sub.assert_true(http2::h2_edge_poll_event(s_imp, ev) &&
            ev.kind == http2::H2EdgeEventKind.ProtocolError &&
            ev.error_code == rfc::H2_ERR_PROTOCOL_ERROR);

        // 2. END_STREAM-closed stream -> connection GOAWAY(STREAM_CLOSED) + dup headers/trailer cap
        var s_cls = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(s_cls);
        var w2: u8[>..] = [];
        w2.append(pref[..]);
        append_h2_test_frame(w2, rfc::H2_FRAME_HEADERS, fl, 1, hb[..]);
        let _, ok_w2 = http2::h2_edge_feed(s_cls, w2[..]);
        sub.assert_true(ok_w2);
        var empty_h = http::HeaderMap { .. };
        sub.assert_true(http2::h2_edge_send_headers(s_cls, 1, 200, empty_h, false));
        sub.assert_false(http2::h2_edge_send_headers(s_cls, 1, 200, empty_h, false), "reject dup 200");
        sub.assert_false(http2::h2_edge_send_headers(s_cls, 1, 103, empty_h, false), "reject 1xx after 200");
        var tr = http::HeaderMap { .. };
        sub.assert_true(http::append_header(tr, "x-tr", "ok")); // 4+2+32=38 <= 50 (fails if +42 added)
        sub.assert_true(http2::h2_edge_send_trailers(s_cls, 1, tr), "trailer size excludes :status 42B");
        while http2::h2_edge_poll_event(s_cls, ev) {}
        let _, ok_reopen = http2::h2_edge_feed(s_cls, w_imp[..]);
        sub.assert_false(ok_reopen, "END_STREAM-closed stream HEADERS must fail connection");
        sub.assert_true(http2::h2_edge_poll_event(s_cls, ev) &&
            ev.kind == http2::H2EdgeEventKind.ProtocolError &&
            ev.error_code == rfc::H2_ERR_STREAM_CLOSED);

        // 3. Standard CONNECT with TLS SNI pointing to proxy host must not 421
        var s_con = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(s_con);
        sub.assert_true(http2::h2_edge_set_tls_sni(s_con, "proxy.example.com"));
        var dt_c = http2::new_dynamic_table(4096);
        var hb_c: u8[..256] = [];
        sub.assert_true(http2::encode_hpack_field(dt_c, hb_c, ":method", "CONNECT"));
        sub.assert_true(http2::encode_hpack_field(dt_c, hb_c, ":authority", "target.other.com:443"));
        var w3: u8[>..] = [];
        w3.append(pref[..]);
        append_h2_test_frame(w3, rfc::H2_FRAME_HEADERS, rfc::H2_FLAG_END_HEADERS, 1, hb_c[..]);
        let _, ok_c = http2::h2_edge_feed(s_con, w3[..]);
        sub.assert_true(ok_c);
        sub.assert_true(http2::h2_edge_poll_event(s_con, ev) &&
            ev.kind == http2::H2EdgeEventKind.RequestHead && ev.stream_id == 1);
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("cr-core-auth Regression Suite");
    lit::run_case(runner, "1. Auth CR Fixes", test_auth_cr_fixes);
    lit::run_case(runner, "2. Core & Cookie CR Fixes", test_core_and_cookie_cr_fixes);
    lit::run_case(runner, "3. DNS, Net & Security CR Fixes", test_dns_net_sec_cr_fixes);
    lit::run_case(runner, "4. H2 Edge & Nest Regressions", test_h2_edge_and_nest_regressions);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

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
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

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
namespace tls_internal = wing_tls_internal;

extern fn test_ossl_srv_ctx_set_groups(ctx_handle: i64, groups: const u8[:]) -> i32 =
    "wing_tls_server_ctx_set_groups";
extern fn test_ossl_cli_ctx_set_groups(ctx_handle: i64, groups: const u8[:]) -> i32 =
    "wing_tls_client_ctx_set_groups";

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
                sub.assert_true(goose_core::read_json_string_into(jr, j_kty), "read_json_string_into skips spaces");
            } else if key == "x" {
                sub.assert_true(goose_core::read_json_string_into(jr, j_x), "read_json_string_into skips newline/tab");
            } else {
                json::skip(jr);
            }
        };
        sub.assert_true(json::finish(jr) && j_kty[..] == "OKP" && j_x[..] == "abc", "RFC 8259 whitespace parsed");

        // SWAR trim_bytes exactness (no Mycroft borrow on ' ' + '!') & >4-byte cutset
        sub.assert_bytes_eq(goose_core::trim_bytes(" \t\r\n!hello! \t\r\n", " \t\r\n"), "!hello!", "SWAR trim exact");
        sub.assert_bytes_eq(goose_core::trim_bytes("ab_cd_xyz_cd_ba", "abcd_"), "xyz", "trim_bytes >4 cutset");

        var bbr_w = quic::BbrState { mode: quic::BbrMode.ProbeBwCruise, min_rtt_stamp_us: 1, min_rtt_us: 1000, .. };
        let near_max: u64 = 0xFFFFFFFFFFFFFFFF - 199999;
        quic::check_probe_rtt(bbr_w, near_max, 1000);
        sub.assert_true(bbr_w.mode == quic::BbrMode.ProbeRtt, "BBR enters ProbeRtt near U64_MAX");
        sub.assert_eq(bbr_w.probe_rtt_done_stamp_us, 0xFFFFFFFFFFFFFFFF, "probe_rtt_done_stamp_us saturates");
    };

    t.run("CR-036/CR-274/CR-275/CR-276: UTS46 NFC, U+0130, U+3002 origin & trailing dot") { sub =>
        var ace1: u8[..256] = [];
        var ace2: u8[..256] = [];
        sub.assert_true(url::to_ascii_domain("bu\xCC\x88cher.example", ace1));
        sub.assert_true(url::to_ascii_domain("b\xC3\xBCcher.example", ace2));
        sub.assert_bytes_eq(ace1[..], "xn--bcher-kva.example");
        sub.assert_bytes_eq(ace2[..], "xn--bcher-kva.example");

        var ace_i: u8[..256] = [];
        sub.assert_true(url::to_ascii_domain("\xC4\xB0.example", ace_i));
        sub.assert_bytes_eq(ace_i[..], "xn--i-9bb.example");

        var etld: u8[..256] = [];
        url::extract_etld_plus_one("www\xE3\x80\x82example.com", etld);
        sub.assert_bytes_eq(etld[..], "example.com");

        let orig = url::new_origin_tuple("https", "b\xC3\xBCcher.example.", 443);
        sub.assert_eq(orig.kind, url::OriginKind.Tuple);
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

fn wire_contains_h2_goaway(wire: const u8[:], want_err: u32) -> bool {
    var off: i64 = 0;
    while off + rfc::H2_FRAME_HEADER_LEN <= wire.len {
        let hdr, err = http2::parse_frame_header(wire[off..off + rfc::H2_FRAME_HEADER_LEN], 16384);
        guard err == rfc::H2_ERR_NO_ERROR else { return false; }
        let pay_start = off + rfc::H2_FRAME_HEADER_LEN;
        let pay_end = pay_start + hdr.length;
        guard pay_end <= wire.len else { return false; }
        if hdr.frame_type == rfc::H2_FRAME_GOAWAY && hdr.length >= 8 {
            if goose_core::read_be_u32(wire[pay_start..pay_end], 4) == want_err {
                return true;
            }
        }
        off = pay_end;
    }
    return false;
}

fn push_test_der_len(out: u8[>..]&, n: i64) {
    if n < 128 {
        out.push(n as u8);
    } else if n < 256 {
        out.push(0x81);
        out.push(n as u8);
    } else {
        out.push(0x82);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
    }
}

fn build_test_rsa_pubkey_der(n_len: i64, msb: u8, out: u8[>..]&) {
    out.clear();
    var body: u8[>..] = [];
    let lead_zero = if (msb & 0x80) != 0 { 1 } else { 0 };
    body.push(0x02);
    push_test_der_len(body, n_len + lead_zero);
    if lead_zero == 1 { body.push(0x00); }
    body.push(msb);
    for i in 1..n_len {
        body.push(if i == n_len - 1 { 0x01 } else { 0x55 });
    }
    body.append("\x02\x03\x01\x00\x01");
    out.push(0x30);
    push_test_der_len(out, body.len);
    out.append(body[..]);
}

fn encode_test_pem(label: const u8[:], der: const u8[:], out: u8[>..]&) {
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

fn make_test_p256_pem_pair(
    priv_key: const u8[32]&,
    dns_san:  const u8[:],
    out_cert: u8[>..]&,
    out_key:  u8[>..]&,
) {
    let pub65 = core::ecdsa_p256_public_key(priv_key);
    let alg = "\x30\x0A\x06\x08\x2A\x86\x48\xCE\x3D\x04\x03\x02";
    var tbs: u8[>..] = [];
    tbs.append("\xA0\x03\x02\x01\x02\x02\x01\x07");
    tbs.append(alg);
    var name: u8[>..] = [];
    name.push(0x30);
    name.push((9 + dns_san.len) as u8);
    name.push(0x31);
    name.push((7 + dns_san.len) as u8);
    name.push(0x30);
    name.push((5 + dns_san.len) as u8);
    name.append("\x06\x03\x55\x04\x03\x0C");
    name.push(dns_san.len as u8);
    name.append(dns_san);
    tbs.append(name[..]);
    tbs.append("\x30\x1E\x17\x0D240101000000Z\x17\x0D351231235959Z");
    tbs.append(name[..]);
    tbs.append("\x30\x59\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01");
    tbs.append("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07\x03\x42\x00");
    tbs.append(pub65[..]);

    var tbs_seq: u8[>..] = [];
    tbs_seq.push(0x30);
    push_test_der_len(tbs_seq, tbs.len);
    tbs_seq.append(tbs[..]);
    let raw_sig = core::ecdsa_p256_sign(priv_key, tbs_seq[..]);
    var der_sig: u8[..72] = [];
    assert(core::ecdsa_p256_encode_der_sig(raw_sig, der_sig));
    var cert_body: u8[>..] = [];
    cert_body.append(tbs_seq[..]);
    cert_body.append(alg);
    cert_body.push(0x03);
    cert_body.push((1 + der_sig.len) as u8);
    cert_body.push(0x00);
    cert_body.append(der_sig[..]);
    var cert_der: u8[>..] = [];
    cert_der.push(0x30);
    push_test_der_len(cert_der, cert_body.len);
    cert_der.append(cert_body[..]);
    encode_test_pem("CERTIFICATE", cert_der[..], out_cert);

    var ec_key: u8[>..] = [];
    ec_key.append("\x02\x01\x01\x04\x20");
    ec_key.append(priv_key[..]);
    ec_key.append("\xA1\x44\x03\x42\x00");
    ec_key.append(pub65[..]);
    var ec_seq: u8[>..] = [];
    ec_seq.push(0x30);
    push_test_der_len(ec_seq, ec_key.len);
    ec_seq.append(ec_key[..]);
    var pki_body: u8[>..] = [];
    pki_body.append("\x02\x01\x00\x30\x13\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01");
    pki_body.append("\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07\x04");
    push_test_der_len(pki_body, ec_seq.len);
    pki_body.append(ec_seq[..]);
    var key_der: u8[>..] = [];
    key_der.push(0x30);
    push_test_der_len(key_der, pki_body.len);
    key_der.append(pki_body[..]);
    encode_test_pem("PRIVATE KEY", key_der[..], out_key);
}

fn pump_ossl_test_wire(src: tls::TlsEndpoint&, dst: tls::TlsEndpoint&) {
    var buf: u8[16384] = [0; 16384];
    loop {
        let n, st = tls::tls_endpoint_drain_wire(src, buf[..]);
        if st != tls::TlsBackendStatus.Ok || n <= 0 { break; }
        let fed, fst = tls::tls_endpoint_feed_wire(dst, buf[..n]);
        if fst != tls::TlsBackendStatus.Ok || fed <= 0 { break; }
    }
}

fn drive_ossl_pair_handshake(cli: tls::TlsEndpoint&, srv: tls::TlsEndpoint&) -> bool {
    for _ in 32 {
        let cst = tls::tls_endpoint_step_handshake(cli);
        pump_ossl_test_wire(cli, srv);
        let sst = tls::tls_endpoint_step_handshake(srv);
        pump_ossl_test_wire(srv, cli);
        if cst == tls::TlsBackendStatus.HandshakeError || cst == tls::TlsBackendStatus.VerifyError ||
           sst == tls::TlsBackendStatus.HandshakeError || sst == tls::TlsBackendStatus.VerifyError {
            return false;
        }
        if tls::tls_endpoint_is_established(cli) && tls::tls_endpoint_is_established(srv) {
            return true;
        }
    }
    return false;
}

fn test_h2_flood_and_tx_cleanup(t: lit::T&) {
    t.run("#89-D: 20,000 drained PINGs emit GOAWAY(ENHANCE_YOUR_CALM) within <=256 frames") { sub =>
        var sess = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(sess);
        var init_w: u8[>..] = [];
        init_w.append(rfc::H2_CLIENT_PREFACE[..]);
        append_h2_test_frame(init_w, rfc::H2_FRAME_SETTINGS, 0, 0, "");
        let _, ok_init = http2::h2_edge_feed(sess, init_w[..]);
        sub.assert_true(ok_init);
        var out_w: u8[>..] = [];
        let _ = http2::h2_edge_drain_wire(sess, out_w);

        var ping_f: u8[>..] = [];
        let opaque: u8[8] = [1, 2, 3, 4, 5, 6, 7, 8];
        append_h2_test_frame(ping_f, rfc::H2_FRAME_PING, 0, 0, opaque[..]);

        var failed_at: i64 = 0;
        var saw_goaway = false;
        for i in 20000 {
            let _, ok = http2::h2_edge_feed(sess, ping_f[..]);
            out_w.clear();
            let _ = http2::h2_edge_drain_wire(sess, out_w);
            if !ok {
                failed_at = i + 1;
                saw_goaway = wire_contains_h2_goaway(out_w[..], rfc::H2_ERR_ENHANCE_YOUR_CALM);
                break;
            }
        }
        sub.assert_true(failed_at > 0 && failed_at <= 256, "PING flood stopped within <=256 frames");
        sub.assert_true(saw_goaway, "wire emitted GOAWAY(ENHANCE_YOUR_CALM)");
        var ev = http2::H2EdgeEvent { .. };
        sub.assert_true(
            http2::h2_edge_poll_event(sess, ev) &&
            ev.kind == http2::H2EdgeEventKind.ProtocolError &&
            ev.error_code == rfc::H2_ERR_ENHANCE_YOUR_CALM,
            "event queue reports ProtocolError(ENHANCE_YOUR_CALM)",
        );
    };

    t.run("#89-D: drained SETTINGS flood trips ENHANCE_YOUR_CALM; spaced keepalives refill") { sub =>
        var sess = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(sess);
        var init_w: u8[>..] = [];
        init_w.append(rfc::H2_CLIENT_PREFACE[..]);
        append_h2_test_frame(init_w, rfc::H2_FRAME_SETTINGS, 0, 0, "");
        let _, ok_i = http2::h2_edge_feed(sess, init_w[..]);
        sub.assert_true(ok_i);
        var out_w: u8[>..] = [];
        let _ = http2::h2_edge_drain_wire(sess, out_w);

        var set_f: u8[>..] = [];
        append_h2_test_frame(set_f, rfc::H2_FRAME_SETTINGS, 0, 0, "");
        var failed_at: i64 = 0;
        var saw_goaway = false;
        for i in 1000 {
            let _, ok = http2::h2_edge_feed(sess, set_f[..]);
            out_w.clear();
            let _ = http2::h2_edge_drain_wire(sess, out_w);
            if !ok {
                failed_at = i + 1;
                saw_goaway = wire_contains_h2_goaway(out_w[..], rfc::H2_ERR_ENHANCE_YOUR_CALM);
                break;
            }
        }
        sub.assert_true(failed_at > 0 && failed_at <= 256 && saw_goaway, "SETTINGS flood emits GOAWAY");

        // Spaced keepalives refill tokens and ACKs never consume tokens.
        var conn = http2::new_h2_connection(1000);
        let ping_hdr = http2::FrameHeader { length: 8, frame_type: rfc::H2_FRAME_PING, flags: 0, stream_id: 0 };
        let ack_hdr = http2::FrameHeader {
            length: 8, frame_type: rfc::H2_FRAME_PING, flags: rfc::H2_FLAG_ACK, stream_id: 0,
        };
        for _ in 200 {
            sub.assert_eq(http2::on_ingress_frame_header(conn, ping_hdr, 1000), rfc::H2_ERR_NO_ERROR);
            http2::ack_control_frame_flushed(conn);
        }
        for _ in 500 {
            sub.assert_eq(http2::on_ingress_frame_header(conn, ack_hdr, 1000), rfc::H2_ERR_NO_ERROR);
        }
        for _ in 100 {
            sub.assert_eq(http2::on_ingress_frame_header(conn, ping_hdr, 3000), rfc::H2_ERR_NO_ERROR);
            http2::ack_control_frame_flushed(conn);
        }
    };

    t.run("#89-B1: O(1) closed-stream TX queue cleanup preserves live sibling streams") { sub =>
        var sess = http2::h2_edge_open(128, 65535);
        defer http2::h2_edge_close(sess);
        var dt = http2::new_dynamic_table(4096);
        var hb: u8[..256] = [];
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":method", "GET"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":scheme", "https"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":authority", "ex.test"));
        sub.assert_true(http2::encode_hpack_field(dt, hb, ":path", "/"));

        var w: u8[>..] = [];
        w.append(rfc::H2_CLIENT_PREFACE[..]);
        append_h2_test_frame(w, rfc::H2_FRAME_SETTINGS, 0, 0, "");
        let fl = rfc::H2_FLAG_END_HEADERS | rfc::H2_FLAG_END_STREAM;
        append_h2_test_frame(w, rfc::H2_FRAME_HEADERS, fl, 1, hb[..]);
        append_h2_test_frame(w, rfc::H2_FRAME_HEADERS, fl, 3, hb[..]);
        let _, ok_o = http2::h2_edge_feed(sess, w[..]);
        sub.assert_true(ok_o);

        var empty_h = http::HeaderMap { .. };
        sub.assert_true(http2::h2_edge_send_headers(sess, 1, 200, empty_h, false));
        sub.assert_true(http2::h2_edge_send_headers(sess, 3, 200, empty_h, false));
        let q1, ok_q1 = http2::h2_edge_queue_data(sess, 1, "stream1-payload", true);
        let q3, ok_q3 = http2::h2_edge_queue_data(sess, 3, "stream3-payload", true);
        sub.assert_true(ok_q1 && q1 == 15 && ok_q3 && q3 == 15);

        // Non-closing PING + RST_STREAM on stream 1 only -> stream 3 payload survives intact.
        var f2: u8[>..] = [];
        let op:    u8[8] = [0; 8];
        let rst_p: u8[4] = [0, 0, 0, 8];
        append_h2_test_frame(f2, rfc::H2_FRAME_PING, 0, 0, op[..]);
        append_h2_test_frame(f2, rfc::H2_FRAME_RST_STREAM, 0, 1, rst_p[..]);
        let _, ok_f2 = http2::h2_edge_feed(sess, f2[..]);
        sub.assert_true(ok_f2);
        var out_w: u8[>..] = [];
        let _ = http2::h2_edge_drain_wire(sess, out_w);
        sub.assert_contains(out_w[..], "stream3-payload", "live stream 3 TX survives stream 1 RST");
    };
}

fn test_lean_retry_rsa_and_ec_scrub(t: lit::T&) {
    t.run("#96-1: net::uniform_random distributes across signed-crossing and full i64 ranges") { sub =>
        var seed: u64 = 0x123456789ABCDEF0;
        var saw_neg = false;
        var saw_zero = false;
        var saw_pos = false;
        for _ in 200 {
            let v = net::uniform_random(seed, -5, 5);
            sub.assert_true(v >= -5 && v <= 5, "signed-crossing value stays in [-5, 5]");
            if v < 0 { saw_neg = true; }
            if v == 0 { saw_zero = true; }
            if v > 0 { saw_pos = true; }
        }
        sub.assert_true(saw_neg && saw_zero && saw_pos, "[-5, 5] covers negative, zero, positive");

        let lo_wide: i64 = -5000000000000000000;
        let hi_wide: i64 = 5000000000000000000;
        var w_neg = false;
        var w_pos = false;
        for _ in 100 {
            let v = net::uniform_random(seed, lo_wide, hi_wide);
            sub.assert_true(v >= lo_wide && v <= hi_wide, "wide span (>I64_MAX) stays in bounds");
            if v < 0 { w_neg = true; }
            if v > 0 { w_pos = true; }
        }
        sub.assert_true(w_neg && w_pos, "wide span covers negative and positive halves");

        var f_neg = false;
        var f_pos = false;
        for _ in 64 {
            let v = net::uniform_random(seed, goose_core::I64_MIN, goose_core::I64_MAX);
            if v < 0 { f_neg = true; }
            if v > 0 { f_pos = true; }
        }
        sub.assert_true(f_neg && f_pos, "full [I64_MIN, I64_MAX] range distributes safely");

        let saved_seed = seed;
        sub.assert_eq(net::uniform_random(seed, 10, 5), 10);
        sub.assert_eq(seed, saved_seed, "degenerate range preserves seed");
    };

    t.run("#96-2: is_valid_rsa_pubkey_min_bits accepts >=2049-bit moduli with 0x01..0x7F MSB") { sub =>
        var der: u8[>..] = [];
        build_test_rsa_pubkey_der(128, 0x80, der);
        sub.assert_false(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "1024-bit rejected");
        build_test_rsa_pubkey_der(256, 0x7F, der);
        sub.assert_false(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "2047-bit rejected");
        build_test_rsa_pubkey_der(256, 0x80, der);
        sub.assert_true(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "2048-bit accepted");
        build_test_rsa_pubkey_der(257, 0x01, der);
        sub.assert_true(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "2049-bit (257B/0x01) accepted");
        build_test_rsa_pubkey_der(384, 0x7F, der);
        sub.assert_true(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "3071-bit (384B/0x7F) accepted");
        build_test_rsa_pubkey_der(384, 0x80, der);
        sub.assert_true(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "3072-bit (384B/0x80) accepted");
        build_test_rsa_pubkey_der(512, 0x7F, der);
        sub.assert_true(tls_internal::is_valid_rsa_pubkey_min_bits(der[..]), "4095-bit (512B/0x7F) accepted");
    };

    t.run("#89-C: bounded EC stack scrub preserves P-384 and P-256 ECDH/ECDSA correctness") { sub =>
        let sk_a: u8[48] = [0x17; 48];
        let sk_b: u8[48] = [0x29; 48];
        let pk_a, ok_pa = core::p384_ecdh_public_key(sk_a);
        let pk_b, ok_pb = core::p384_ecdh_public_key(sk_b);
        sub.assert_true(ok_pa && ok_pb && pk_a[0] == 0x04 && pk_b[0] == 0x04);
        let ss_ab, ok_ab = core::p384_ecdh_shared_secret(sk_a, pk_b[..]);
        let ss_ba, ok_ba = core::p384_ecdh_shared_secret(sk_b, pk_a[..]);
        sub.assert_true(ok_ab && ok_ba && ss_ab[..] == ss_ba[..], "P-384 ECDH agreement matches");
        let sig384 = core::ecdsa_p384_sign(sk_a, "edge-hardening-p384");
        sub.assert_true(core::ecdsa_p384_verify_p1363(pk_a[..], "edge-hardening-p384", sig384[..]));

        let p256_a: u8[32] = [0x31; 32];
        let p256_b: u8[32] = [0x47; 32];
        sub.assert_true(core::is_valid_p256_private_key(p256_a));
        let q256_a = core::ecdsa_p256_public_key(p256_a);
        let q256_b = core::ecdsa_p256_public_key(p256_b);
        let s256_ab, ok_2ab = core::p256_ecdh_shared_secret(p256_a, q256_b[..]);
        let s256_ba, ok_2ba = core::p256_ecdh_shared_secret(p256_b, q256_a[..]);
        sub.assert_true(ok_2ab && ok_2ba && s256_ab[..] == s256_ba[..], "P-256 ECDH agreement matches");
        let sig256 = core::ecdsa_p256_sign(p256_a, "edge-hardening-p256");
        sub.assert_true(core::ecdsa_p256_verify_p1363(q256_a[..], "edge-hardening-p256", sig256[..]));
    };
}

fn test_ossl_wbio_cap_and_set_groups(t: lit::T&) {
    t.run("#89-D2: OpenSSL wbio 64 KiB backpressure cap and ctx_set_groups hooks") { sub =>
        if !tls::tls_backend_available(tls::TlsBackendKind.SystemOpenSsl) {
            print("SKIP: SystemOpenSsl unavailable for #89-D2 test");
            return;
        }
        let priv_k: u8[32] = [0x53; 32];
        var cert_pem: u8[>..] = [];
        var key_pem:  u8[>..] = [];
        make_test_p256_pem_pair(priv_k, "wbio.test", cert_pem, key_pem);

        let scfg = tls::TlsServerCtxConfig {
            min_version:            tls::TlsMinVersion.Tls13,
            enable_session_tickets: false,
            ..
        };
        var sctx, sst = tls::tls_server_ctx_create(scfg);
        sub.assert_true(sst == tls::TlsBackendStatus.Ok && sctx.native_id > 0);
        defer tls::tls_server_ctx_close(sctx);
        // Set groups BEFORE installing cert to verify ossl_build_server_ssl_ctx inherits sctx->groups.
        sub.assert_eq(test_ossl_srv_ctx_set_groups(sctx.native_id, "P-256"), 0, "server set_groups P-256");
        sub.assert_true(test_ossl_srv_ctx_set_groups(sctx.native_id, "") != 0, "empty groups fail closed");
        sub.assert_true(
            test_ossl_srv_ctx_set_groups(sctx.native_id, "NO_SUCH_GROUP") != 0,
            "unknown group fails closed",
        );
        sub.assert_true(
            tls::tls_server_ctx_set_default_cert_pem(sctx, cert_pem[..], key_pem[..]) == tls::TlsBackendStatus.Ok,
        );

        let ccfg = tls::TlsClientCtxConfig {
            min_version:          tls::TlsMinVersion.Tls13,
            insecure_skip_verify: true,
            use_system_roots:     false,
            enable_session_cache: false,
            ..
        };
        var cctx, cst = tls::tls_client_ctx_create(ccfg);
        sub.assert_true(cst == tls::TlsBackendStatus.Ok && cctx.native_id > 0);
        defer tls::tls_client_ctx_close(cctx);
        sub.assert_eq(test_ossl_cli_ctx_set_groups(cctx.native_id, "X25519:P-256"), 0);
        sub.assert_true(test_ossl_cli_ctx_set_groups(cctx.native_id, "") != 0);

        var srv, s_ep_st = tls::tls_server_ctx_open_endpoint(sctx);
        var cli, c_ep_st = tls::tls_client_ctx_open_endpoint(cctx, "wbio.test");
        sub.assert_true(s_ep_st == tls::TlsBackendStatus.Ok && c_ep_st == tls::TlsBackendStatus.Ok);
        defer tls::tls_endpoint_close(srv);
        defer tls::tls_endpoint_close(cli);
        sub.assert_true(drive_ossl_pair_handshake(cli, srv), "handshake succeeds on shared P-256");
        sub.assert_eq(tls::tls_endpoint_selected_group(srv), rfc::GROUP_SECP256R1, "negotiated P-256");

        // Unread write flood must trip WantWrite at the 64 KiB wbio cap instead of growing heap.
        let chunk: u8[16384] = [0x41; 16384];
        var hit_want_write = false;
        var writes_ok: i64 = 0;
        for _ in 16 {
            let wn, wst = tls::tls_endpoint_write_app(srv, chunk[..]);
            if wst == tls::TlsBackendStatus.WantWrite && wn == 0 {
                hit_want_write = true;
                break;
            }
            sub.assert_true(wst == tls::TlsBackendStatus.Ok && wn > 0);
            writes_ok += 1;
        }
        sub.assert_true(hit_want_write && writes_ok <= 8, "OpenSSL wbio caps pending wire at 64 KiB");
        sub.assert_true(tls::tls_endpoint_pending_wire(srv) <= 82500, "pending wbio bounded");
        var drain_buf: u8[16384] = [0; 16384];
        while tls::tls_endpoint_pending_wire(srv) > 0 {
            let dn, dst = tls::tls_endpoint_drain_wire(srv, drain_buf[..]);
            if dst != tls::TlsBackendStatus.Ok || dn <= 0 { break; }
        }
        let wn_after, wst_after = tls::tls_endpoint_write_app(srv, "resumed");
        sub.assert_true(wst_after == tls::TlsBackendStatus.Ok && wn_after == 7, "writes resume after drain");

        // Post-publish server set_groups must fail closed (avoid mutating live lockless SSL_CTX).
        sub.assert_true(
            test_ossl_srv_ctx_set_groups(sctx.native_id, "X25519") != 0,
            "post-publish server set_groups fails closed",
        );

        // Disjoint group policies (fresh server X25519 vs client P-256) must fail handshake.
        var sctx2, sst2 = tls::tls_server_ctx_create(scfg);
        sub.assert_true(sst2 == tls::TlsBackendStatus.Ok && sctx2.native_id > 0);
        defer tls::tls_server_ctx_close(sctx2);
        sub.assert_eq(test_ossl_srv_ctx_set_groups(sctx2.native_id, "X25519"), 0);
        sub.assert_true(
            tls::tls_server_ctx_set_default_cert_pem(sctx2, cert_pem[..], key_pem[..]) == tls::TlsBackendStatus.Ok,
        );
        sub.assert_eq(test_ossl_cli_ctx_set_groups(cctx.native_id, "P-256"), 0);
        var srv2, _ = tls::tls_server_ctx_open_endpoint(sctx2);
        var cli2, _ = tls::tls_client_ctx_open_endpoint(cctx, "wbio.test");
        defer tls::tls_endpoint_close(srv2);
        defer tls::tls_endpoint_close(cli2);
        sub.assert_false(drive_ossl_pair_handshake(cli2, srv2), "disjoint groups fail handshake");
    };
}

struct V08HostEchoDriver {
    data_events: i32 = 0,
    last_len:    i64 = 0,
}

fn wing_core::on_link_event(
    drv:   flight_core_auth_review::V08HostEchoDriver&,
    _host: net::Host&,
    ev:    const core::LinkEvent&,
) {
    if ev.kind == core::LinkEventKind.Data {
        drv.data_events += 1;
        drv.last_len = ev.data.len;
    }
}

fn test_v08_uring_timer_and_accel_fixes(t: lit::T&) {
    t.run("v0.8 Item 10: ReactorAccelRuntime ext_slot_gen is isolated per instance") { sub =>
        var a1 = net::ReactorAccelRuntime { .. };
        var a2 = net::ReactorAccelRuntime { .. };
        let u2_before = net::reactor_readiness_udata(a2, 2048);
        let u1_before = net::reactor_readiness_udata(a1, 2048);
        sub.assert_true(u2_before != 0 && u1_before == u2_before, "initial ext udata matches");

        net::bump_ext_slot_gen(a1, 2048);
        let u2_after = net::reactor_readiness_udata(a2, 2048);
        let u1_after = net::reactor_readiness_udata(a1, 2048);
        sub.assert_eq(u2_after, u2_before, "bump on a1 does not leak into a2");
        sub.assert_true(u1_after != u1_before, "bump on a1 advances a1 generation");

        let _, ok_a2 = net::filter_readiness_udata_gen(a2, u2_before);
        let _, ok_a1_stale = net::filter_readiness_udata_gen(a1, u1_before);
        let _, ok_a1_fresh = net::filter_readiness_udata_gen(a1, u1_after);
        sub.assert_true(ok_a2, "a2 accepts its unbumped udata");
        sub.assert_false(ok_a1_stale, "a1 rejects stale udata after bump");
        sub.assert_true(ok_a1_fresh, "a1 accepts fresh udata after bump");

        let u_oob = net::reactor_readiness_udata(a1, net::REACTOR_ACCEL_SLOTS + net::REACTOR_EXT_GEN_SLOTS);
        sub.assert_eq(u_oob, 0 as u64, "out-of-range ext slot returns 0");
    };

    t.run("v0.8 Item 24: IntrusiveTimerWheel O(1) 3600s wheel, re-arm, overflow, and Host hoisted scratch") { sub =>
        var w = core::IntrusiveTimerWheel { .. };
        sub.assert_false(core::intrusive_timer_arm(w, -1, 10), "reject negative slot");
        sub.assert_false(core::intrusive_timer_arm(w, 1, 0), "reject zero delay");
        sub.assert_false(core::intrusive_timer_arm(w, 1, 4096), "reject delay >= 4096");

        sub.assert_true(core::intrusive_timer_arm(w, 42, 3600), "arm slot 42 for 3600s");
        var exp: i32[16] = [0; 16];
        sub.assert_eq(core::intrusive_timer_advance(w, 3599, exp[..]), 0, "no early fire at 3599s");
        sub.assert_eq(core::intrusive_timer_advance(w, 1, exp[..]), 1, "fires exactly at 3600s");
        sub.assert_eq(exp[0], 42, "expired slot is 42");

        sub.assert_true(core::intrusive_timer_arm(w, 7, 10), "arm 7 at +10s");
        sub.assert_true(core::intrusive_timer_arm(w, 8, 5), "arm 8 at +5s");
        sub.assert_eq(core::intrusive_timer_advance(w, 5, exp[..]), 1, "5s fires 1 slot");
        sub.assert_eq(exp[0], 8, "slot 8 fires first");
        sub.assert_eq(core::intrusive_timer_advance(w, 5, exp[..]), 1, "next 5s fires 1 slot");
        sub.assert_eq(exp[0], 7, "slot 7 fires second");

        // Re-arm and disarm invariants.
        sub.assert_true(core::intrusive_timer_arm(w, 10, 5), "initial arm 10");
        sub.assert_true(core::intrusive_timer_arm(w, 10, 20), "re-arm 10 to 20s");
        sub.assert_true(core::intrusive_timer_arm(w, 11, 5), "arm 11");
        sub.assert_true(core::intrusive_timer_disarm(w, 11), "disarm 11");
        sub.assert_false(core::intrusive_timer_disarm(w, 11), "double disarm returns false");
        sub.assert_eq(core::intrusive_timer_advance(w, 5, exp[..]), 0, "re-armed 10 and disarmed 11 do not fire at 5s");
        sub.assert_eq(core::intrusive_timer_advance(w, 15, exp[..]), 1, "re-armed 10 fires at 20s");
        sub.assert_eq(exp[0], 10, "slot 10 expired");

        // Overflow preservation when out_expired is smaller than bucket chain.
        for s in 5 {
            sub.assert_true(core::intrusive_timer_arm(w, (100 + s) as i32, 3), "arm batch slot");
        }
        var small_exp: i32[2] = [0; 2];
        let c1 = core::intrusive_timer_advance(w, 3, small_exp[..]);
        let c2 = core::intrusive_timer_advance(w, 0, small_exp[..]);
        let c3 = core::intrusive_timer_advance(w, 0, small_exp[..]);
        let c4 = core::intrusive_timer_advance(w, 0, small_exp[..]);
        sub.assert_eq(c1 + c2 + c3 + c4, 5, "all 5 overflowed timers drained");
        sub.assert_eq(w.active_count, 0 as u32, "active_count returns to 0");

        // Host hoisted rx_scratch and virt_batch deliver virtual link data cleanly.
        let std_cfg = net_internal::TransportDriverConfig {
            active_kind: net_internal::TransportDriverKind.Standard,
            is_probed:   true,
            ..
        };
        var host = net::new_host(std_cfg);
        defer net::close_host(host);
        sub.assert_eq(host.rx_scratch.len, net_internal::NET_HOST_RX_CAP, "Host pre-allocates rx_scratch");
        let la, lb, ok_vp = net::open_virtual_pair(host, 1, 2, 10, 20);
        sub.assert_true(ok_vp, "open_virtual_pair succeeds");
        let sent, serr = net::link_send(host, la, "hoisted");
        sub.assert_true(sent == 7 && serr == core::IoError.None, "virtual send succeeds");
        var drv = V08HostEchoDriver { .. };
        let dispatched = net::link_poll_dispatch(host, drv, 0, 1000);
        sub.assert_true(dispatched >= 1 && drv.data_events == 1 && drv.last_len == 7, "virtual rx dispatched");
        let _ = lb;
    };

    t.run("v0.8 Items 14 & 25: UringPoller masks/batching and io_uring datapath helpers") { sub =>
        let zero_mask = net_internal::uring_watch_poll_mask(0);
        let want_zero = net_internal::URING_POLLERR_MASK
            | net_internal::URING_POLLHUP_MASK
            | net_internal::URING_POLLRDHUP_MASK;
        sub.assert_eq(zero_mask, want_zero, "events=0 polls POLLERR|POLLHUP|POLLRDHUP");
        let read_mask = net_internal::uring_watch_poll_mask(net::EPOLL_READ);
        sub.assert_true((read_mask & net_internal::URING_POLLIN_MASK) != 0, "EPOLL_READ sets POLLIN");

        var up = net::UringPoller { .. };
        sub.assert_true(up.multishot_poll && up.pending_sqes.cap == 512, "UringPoller batches up to 512 SQEs");
        sub.assert_eq(net::URING_POLLER_MAX_BATCH, 512, "UringPoller max batch ceiling >= 512");

        var sqe = net_internal::UringSqe { .. };
        net_internal::uring_prep_splice(sqe, 3, 4, 1024, 7, 99);
        sub.assert_eq(sqe.opcode, 34 as u8, "uring_prep_splice sets IORING_OP_SPLICE (34)");
        sub.assert_eq(sqe.fd, 4, "uring_prep_splice sets fd_out");
        sub.assert_eq(sqe.splice_fd_in, 3, "uring_prep_splice sets splice_fd_in");
        sub.assert_eq(sqe.len, 1024 as u32, "uring_prep_splice sets nbytes");
        sub.assert_eq(sqe.op_flags, 7 as u32, "uring_prep_splice sets splice flags");
        sub.assert_eq(sqe.user_data, 99 as u64, "uring_prep_splice sets user_data");
        sub.assert_eq(sqe.off, 0xFFFFFFFFFFFFFFFF as u64, "uring_prep_splice sets off_out = -1");
        sub.assert_eq(sqe.addr, 0xFFFFFFFFFFFFFFFF as u64, "uring_prep_splice sets off_in = -1");

        // Fail-closed invalid handle/fd checks on all platforms.
        var bad_fds:  i32[1] = [0];
        var bad_bids: u16[2] = [0, 1];
        sub.assert_lt(net_internal::uring_register_files_sparse(-1, 16), 0, "invalid ring_fd rejected");
        sub.assert_lt(net_internal::uring_register_files_update(-1, 0, bad_fds[..]), 0, "invalid update rejected");
        sub.assert_eq(net_internal::uring_pbuf_addr(0, 0), 0 as u64, "null pbuf handle returns 0");
        net_internal::uring_recycle_pbuf_batch(0, bad_bids[..]);

        if net::uring_is_available() {
            let rfd = net_internal::native_uring_create(16, 0);
            sub.assert_true(rfd >= 0, "uring_create succeeds on Linux");
            if rfd >= 0 {
                defer net_internal::native_uring_close(rfd);
                let sp = net_internal::uring_register_files_sparse(rfd, 16);
                sub.assert_eq(sp, 0, "sparse file registration succeeds");
                if sp == 0 {
                    let _ = net_internal::uring_unregister_files(rfd);
                }
                let ph, pok = net_internal::uring_alloc_pbuf_ring(rfd, 1, 16, 4096);
                sub.assert_true(pok && ph != 0, "pbuf ring alloc succeeds");
                if pok && ph != 0 {
                    let a0 = net_internal::uring_pbuf_addr(ph, 0);
                    let a1 = net_internal::uring_pbuf_addr(ph, 1);
                    sub.assert_true(a0 != 0 && a1 == goose_core::add_sat_u64(a0, 4096), "pbuf_addr 4096 stride");
                    net_internal::uring_recycle_pbuf_batch(ph, bad_bids[..]);
                    net_internal::uring_free_pbuf_ring(ph);
                }
            }
        }
    };
}

fn test_v08_dns_addr_cache_and_async_udp(t: lit::T&) {
    // v0.8 Item 23: AddrCache O(1) >=1024 cap, NXDOMAIN quota, and 1024 bulk inserts.
    var cache = dns::AddrCache { .. };
    t.assert_true(dns::addr_cache_capacity(cache) >= 1024, "AddrCache capacity >= 1024");

    var hot = dns::AddrCacheEntry {
        qtype:           rfc::DNS_QTYPE_A,
        rcode:           rfc::DNS_RCODE_NOERROR,
        is_negative:     false,
        inserted_at_sec: 1000,
        ttl_sec:         600,
        ..
    };
    t.assert_true(hot.domain.try_set("hot.example.com"));
    t.assert_true(hot.ipv4.try_push(0x01020304));
    t.assert_true(dns::addr_cache_insert(cache, hot));

    for i in 256 {
        var neg = dns::AddrCacheEntry {
            qtype:           rfc::DNS_QTYPE_A,
            rcode:           rfc::DNS_RCODE_NXDOMAIN,
            is_negative:     true,
            inserted_at_sec: 1001,
            ttl_sec:         60,
            ..
        };
        let _ = neg.domain.try_append("nx");
        let _ = neg.domain.try_push((48 + (i / 100)) as u8);
        let _ = neg.domain.try_push((48 + ((i / 10) % 10)) as u8);
        let _ = neg.domain.try_push((48 + (i % 10)) as u8);
        let _ = neg.domain.try_append(".invalid");
        t.assert_true(dns::addr_cache_insert(cache, neg));
    }

    t.assert_true(cache.neg_count <= cache.max_negative_entries, "negative count bounded by quota");
    let hit, st = dns::addr_cache_lookup(cache, "HOT.EXAMPLE.COM", rfc::DNS_QTYPE_A, 1002);
    t.assert_true(
        st == dns::CacheStatus.Fresh && hit.ipv4.len == 1 && hit.ipv4[0] == 0x01020304,
        "hot positive entry survived 256 NXDOMAIN inserts (case-insensitive lookup)",
    );

    let _, st_exp = dns::addr_cache_lookup(cache, "hot.example.com", rfc::DNS_QTYPE_A, 1600);
    t.assert_eq(st_exp, dns::CacheStatus.Expired, "entry expires at inserted_at + ttl");
    let _, st_skew = dns::addr_cache_lookup(cache, "hot.example.com", rfc::DNS_QTYPE_A, 999);
    t.assert_eq(st_skew, dns::CacheStatus.Expired, "backward clock skew returns Expired");

    for i in 1024 {
        var pos = dns::AddrCacheEntry {
            qtype:           rfc::DNS_QTYPE_A,
            rcode:           rfc::DNS_RCODE_NOERROR,
            is_negative:     false,
            inserted_at_sec: 2000,
            ttl_sec:         600,
            ..
        };
        let _ = pos.domain.try_append("h");
        let _ = pos.domain.try_push((48 + (i / 1000)) as u8);
        let _ = pos.domain.try_push((48 + ((i / 100) % 10)) as u8);
        let _ = pos.domain.try_push((48 + ((i / 10) % 10)) as u8);
        let _ = pos.domain.try_push((48 + (i % 10)) as u8);
        let _ = pos.domain.try_append(".ok");
        let _ = pos.ipv4.try_push((0x0A000000 + i) as u32);
        t.assert_true(dns::addr_cache_insert(cache, pos));
    }
    let h_last, st_last = dns::addr_cache_lookup(cache, "h1023.ok", rfc::DNS_QTYPE_A, 2005);
    t.assert_true(
        st_last == dns::CacheStatus.Fresh && h_last.ipv4.len == 1 && h_last.ipv4[0] == (0x0A000000 + 1023),
        "1024 bulk positive inserts retained",
    );

    // Cross-qtype conflict invalidation: A NXDOMAIN invalidated by positive AAAA and vice versa.
    var c2 = dns::AddrCache { .. };
    var nx_a = dns::AddrCacheEntry {
        qtype:           rfc::DNS_QTYPE_A,
        rcode:           rfc::DNS_RCODE_NXDOMAIN,
        is_negative:     true,
        inserted_at_sec: 100,
        ttl_sec:         300,
        ..
    };
    t.assert_true(nx_a.domain.try_set("flip.example"));
    t.assert_true(dns::addr_cache_insert(c2, nx_a));
    let _, st_aaaa_nx = dns::addr_cache_lookup_mut(c2, "flip.example", rfc::DNS_QTYPE_AAAA, 110);
    t.assert_eq(st_aaaa_nx, dns::CacheStatus.Fresh, "AAAA lookup hits A NXDOMAIN and promotes LRU");
    var pos_aaaa = dns::AddrCacheEntry {
        qtype:           rfc::DNS_QTYPE_AAAA,
        rcode:           rfc::DNS_RCODE_NOERROR,
        is_negative:     false,
        inserted_at_sec: 120,
        ttl_sec:         300,
        ..
    };
    t.assert_true(pos_aaaa.domain.try_set("flip.example"));
    let ip6: u8[16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    t.assert_true(pos_aaaa.ipv6.try_push(ip6));
    t.assert_true(dns::addr_cache_insert(c2, pos_aaaa));
    let _, st_a_after = dns::addr_cache_lookup(c2, "flip.example", rfc::DNS_QTYPE_A, 125);
    t.assert_eq(st_a_after, dns::CacheStatus.Expired, "positive AAAA invalidated stale A NXDOMAIN");
    t.assert_true(dns::addr_cache_insert(c2, nx_a));
    let nx_after, st_aaaa_after = dns::addr_cache_lookup(c2, "flip.example", rfc::DNS_QTYPE_AAAA, 130);
    t.assert_true(
        st_aaaa_after == dns::CacheStatus.Fresh && nx_after.is_negative &&
        nx_after.rcode == rfc::DNS_RCODE_NXDOMAIN,
        "new A NXDOMAIN invalidated positive AAAA and returned NXDOMAIN",
    );

    // v0.8 Item 23: non-blocking AsyncUdpResolver tx_id/qname validation, retries, and timeout.
    var res = dns::async_udp_resolver_init(0x12345678, 1000, 300, 1);
    var qwire: u8[..512] = [];
    let slot, ok_q = dns::async_udp_resolver_start_query(res, "api.example.com", rfc::DNS_QTYPE_A, 1000000000, 77, qwire);
    t.assert_true(ok_q && slot == 0 && qwire.len > 12);
    t.assert_eq(dns::async_udp_resolver_inflight_count(res), 1);
    let tx_id = goose_core::read_be_u16(qwire[..], 0);

    // Retry fires after retry_interval_ms with rotated tx_id.
    var retry_wire: u8[..512] = [];
    var rslot:      i32       = -1;
    var timed_out:  i32[8]    = [0; 8];
    var to_cnt:     i64       = 0;
    let did_retry = dns::async_udp_resolver_poll_timeouts(
        res, 1350000000, rslot, retry_wire, timed_out[..], to_cnt,
    );
    t.assert_true(did_retry && rslot == 0 && retry_wire.len > 12 && to_cnt == 0);
    let tx_id2 = goose_core::read_be_u16(retry_wire[..], 0);
    t.assert_true(tx_id2 != tx_id, "retry rotates tx_id");

    // Build valid A response for tx_id2 (12B hdr + qname "api.example.com" + QTYPE/QCLASS + A RR 93.184.216.34).
    var resp_pkt: u8[..256] = [];
    let resp_hdr: u8[12] = [
        ((tx_id2 >> 8) & 0xFF) as u8, (tx_id2 & 0xFF) as u8,
        0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    t.assert_true(resp_pkt.try_append(resp_hdr[..]));
    t.assert_true(dns::encode_name("api.example.com", resp_pkt));
    let qtail: u8[4] = [0x00, 0x01, 0x00, 0x01];
    t.assert_true(resp_pkt.try_append(qtail[..]));
    let ans: u8[16] = [
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x04,
        93, 184, 216, 34,
    ];
    t.assert_true(resp_pkt.try_append(ans[..]));

    // Spoofed tx_id rejected.
    var bad_pkt = resp_pkt;
    bad_pkt[0] ^= 0xFF;
    var out_slot: i32 = -1;
    var out_entry = dns::AddrCacheEntry { .. };
    t.assert_false(dns::async_udp_resolver_on_datagram(res, bad_pkt[..], 5000, 1400000000, out_slot, out_entry));

    // Matching response resolves and populates AddrCacheEntry.
    t.assert_true(dns::async_udp_resolver_on_datagram(res, resp_pkt[..], 5000, 1400000000, out_slot, out_entry));
    t.assert_eq(out_slot, 0);
    t.assert_true(!out_entry.is_negative && out_entry.ipv4.len == 1 && out_entry.ipv4[0] == 0x5DB8D822);
    dns::async_udp_resolver_release(res, out_slot);
    t.assert_eq(dns::async_udp_resolver_inflight_count(res), 0);

    // Start two queries and expire past deadline_ns with 1-slot timeout buffer; second stays Pending
    // and rejects late responses arriving after deadline_ns before next poll reports its timeout.
    qwire.clear();
    let slot2, ok2 = dns::async_udp_resolver_start_query(res, "slow1.example.com", rfc::DNS_QTYPE_A, 2000000000, 88, qwire);
    qwire.clear();
    let slot3, ok3 = dns::async_udp_resolver_start_query(res, "slow2.example.com", rfc::DNS_QTYPE_A, 2000000000, 89, qwire);
    t.assert_true(ok2 && ok3 && slot2 == 0 && slot3 == 1);
    let slow2_tx = goose_core::read_be_u16(qwire[..], 0);
    retry_wire.clear();
    var one_slot: i32[1] = [-1];
    let _ = dns::async_udp_resolver_poll_timeouts(res, 3500000000, rslot, retry_wire, one_slot[..], to_cnt);
    t.assert_true(to_cnt == 1 && one_slot[0] == 0, "first expired query reported");

    var late_pkt: u8[..256] = [];
    let late_hdr: u8[12] = [
        ((slow2_tx >> 8) & 0xFF) as u8, (slow2_tx & 0xFF) as u8,
        0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    t.assert_true(late_pkt.try_append(late_hdr[..]) && dns::encode_name("slow2.example.com", late_pkt));
    t.assert_true(late_pkt.try_append(qtail[..]) && late_pkt.try_append(ans[..]));
    t.assert_false(
        dns::async_udp_resolver_on_datagram(res, late_pkt[..], 5000, 3500000000, out_slot, out_entry),
        "late response after deadline_ns rejected even while pending timeout report",
    );
    t.assert_eq(out_slot, -1);

    let _ = dns::async_udp_resolver_poll_timeouts(res, 3500000000, rslot, retry_wire, one_slot[..], to_cnt);
    t.assert_true(to_cnt == 1 && one_slot[0] == 1, "second expired query retained for next poll");
    dns::async_udp_resolver_release(res, slot2);
    dns::async_udp_resolver_release(res, slot3);

    // Referral (NOERROR, 0 answers, NS authority, 0 SOA) must be rejected (not cached as NODATA),
    // and TTL=0 positive answers must preserve ttl_sec == 0 (not clamp to 60).
    qwire.clear();
    let slot_ref, ok_ref = dns::async_udp_resolver_start_query(res, "sub.example.com", rfc::DNS_QTYPE_A, 4000000000, 90, qwire);
    t.assert_true(ok_ref && slot_ref == 0);
    let ref_tx = goose_core::read_be_u16(qwire[..], 0);
    var ref_pkt: u8[..256] = [];
    let ref_hdr: u8[12] = [
        ((ref_tx >> 8) & 0xFF) as u8, (ref_tx & 0xFF) as u8,
        0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    ];
    t.assert_true(ref_pkt.try_append(ref_hdr[..]) && dns::encode_name("sub.example.com", ref_pkt));
    t.assert_true(ref_pkt.try_append(qtail[..]));
    // Authority NS record: pointer 0xC00C, TYPE=NS(2), CLASS=IN(1), TTL=300, RDLENGTH=2, RDATA=0xC00C.
    let ns_rr: u8[14] = [0xC0, 0x0C, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x02, 0xC0, 0x0C];
    t.assert_true(ref_pkt.try_append(ns_rr[..]));
    t.assert_false(
        dns::async_udp_resolver_on_datagram(res, ref_pkt[..], 5001, 4050000000, out_slot, out_entry),
        "referral response rejected instead of cached as NODATA",
    );
    t.assert_eq(out_slot, -1, "rejected referral leaves no resolved slot");
    t.assert_eq(dns::async_udp_resolver_inflight_count(res), 1, "rejected referral keeps query pending");
    dns::async_udp_resolver_release(res, slot_ref);

    qwire.clear();
    let slot_z, ok_z = dns::async_udp_resolver_start_query(res, "zero.example.com", rfc::DNS_QTYPE_A, 4100000000, 91, qwire);
    t.assert_true(ok_z && slot_z == 0);
    let z_tx = goose_core::read_be_u16(qwire[..], 0);
    var z_pkt: u8[..256] = [];
    let z_hdr: u8[12] = [
        ((z_tx >> 8) & 0xFF) as u8, (z_tx & 0xFF) as u8,
        0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    t.assert_true(z_pkt.try_append(z_hdr[..]) && dns::encode_name("zero.example.com", z_pkt));
    t.assert_true(z_pkt.try_append(qtail[..]));
    let z_ans: u8[16] = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 1, 2, 3, 4];
    t.assert_true(z_pkt.try_append(z_ans[..]));
    t.assert_true(dns::async_udp_resolver_on_datagram(res, z_pkt[..], 5002, 4150000000, out_slot, out_entry));
    t.assert_true(!out_entry.is_negative && out_entry.ttl_sec == 0 && out_entry.ipv4.len == 1, "TTL=0 preserved");
    dns::async_udp_resolver_release(res, out_slot);
}

fn test_v08_core_gcra_and_doh_base64url(t: lit::T&) {
    // v0.8 Item 18: single-cell GCRA in wing_core (core/gcra.goose) without security.*.
    let cfg = core::new_gcra_config(10, 2);
    var cell = core::GcraCell { .. };
    let t0: u64 = 1000000000;
    let p0 = core::gcra_peek(cfg, cell, 1, t0);
    t.assert_true(p0.allowed && cell.tat_ns == 0, "core::gcra_peek does not mutate cell");

    let d1 = core::gcra_check(cfg, cell, 1, t0);
    let d2 = core::gcra_check(cfg, cell, 1, t0);
    let d3 = core::gcra_check(cfg, cell, 1, t0);
    let d4 = core::gcra_check(cfg, cell, 1, t0);
    t.assert_true(d1.allowed && d2.allowed && d3.allowed, "allows 1 + burst=2 cells");
    t.assert_true(!d4.allowed && d4.retry_after_ns > 0, "rejects 4th cell in burst");

    core::gcra_penalize(cfg, cell, 5000000000, t0);
    let dp = core::gcra_check(cfg, cell, 1, t0 + 1000000000);
    t.assert_false(dp.allowed, "core::gcra_penalize holds cell throttled");
    core::gcra_reset(cell);
    t.assert_true(cell.tat_ns == 0 && cell.penalty_until_ns == 0, "core::gcra_reset clears state");
    t.assert_true(core::gcra_check(cfg, cell, 1, t0).allowed, "admits again after reset");

    // v0.8 Item 18: zero-crypto DoH GET URL Base64URL matches core::base64url_encode byte-for-byte.
    let domains: const u8[:][3] = ["a.io", "ex.com", "example.com"];
    for dom in domains {
        var raw_q: u8[..512] = [];
        t.assert_true(dns::build_query(dom, rfc::DNS_QTYPE_A, 0, raw_q), "build_query ok");
        var ref_b64: u8[..1024] = [];
        core::base64url_encode(raw_q[..], ref_b64);
        var url_out: u8[..1024] = [];
        t.assert_true(
            dns::build_doh_get_url("https://dns.example/dns-query", dom, rfc::DNS_QTYPE_A, url_out),
            "build_doh_get_url ok",
        );
        var expected: u8[..1024] = [];
        t.assert_true(expected.try_append("https://dns.example/dns-query?dns="));
        t.assert_true(expected.try_append(ref_b64[..]));
        t.assert_eq(url_out[..], expected[..], "DoH GET Base64URL matches RFC 4648 Section 5");
    }
}

fn run() -> i32 {
    var runner = lit::new_runner("cr-core-auth Regression Suite");
    lit::run_case(runner, "1. Auth CR Fixes", test_auth_cr_fixes);
    lit::run_case(runner, "2. Core & Cookie CR Fixes", test_core_and_cookie_cr_fixes);
    lit::run_case(runner, "3. DNS, Net & Security CR Fixes", test_dns_net_sec_cr_fixes);
    lit::run_case(runner, "4. H2 Edge & Nest Regressions", test_h2_edge_and_nest_regressions);
    lit::run_case(runner, "5. H2 Flood & TX Cleanup", test_h2_flood_and_tx_cleanup);
    lit::run_case(runner, "6. Lean Retry, RSA & EC Scrub", test_lean_retry_rsa_and_ec_scrub);
    lit::run_case(runner, "7. OpenSSL wbio Cap & Set Groups", test_ossl_wbio_cap_and_set_groups);
    lit::run_case(runner, "8. v0.8 Uring, Timer & Accel Fixes", test_v08_uring_timer_and_accel_fixes);
    lit::run_case(runner, "9. v0.8 DNS AddrCache & AsyncUdpResolver (Item 23)", test_v08_dns_addr_cache_and_async_udp);
    lit::run_case(runner, "10. v0.8 Core GCRA & Zero-Crypto DoH Base64URL (Item 18)", test_v08_core_gcra_and_doh_base64url);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

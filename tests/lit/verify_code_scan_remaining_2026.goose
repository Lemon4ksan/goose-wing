// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose %s | %FileCheck %s
// Regression suite for GitHub Code Scanning alerts #176..#182 (client ECH, cookie).

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace net = wing_net;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn make_https_ech_cache_entry(
    domain:     const u8[:],
    has_ech:    bool,
    ech_bytes:  const u8[:],
    inserted_s: i64,
) -> dns::CacheEntry {
    var rec = dns::HttpsRecord { has_ech: has_ech, .. };
    if ech_bytes.len > 0 {
        let _ = rec.ech_config_list.try_append(ech_bytes);
    }
    var entry = dns::CacheEntry {
        qtype:           rfc::DNS_QTYPE_HTTPS,
        inserted_at_sec: inserted_s,
        ttl_sec:         60,
        valid:           true,
        ..
    };
    let _ = entry.domain.try_set(domain);
    let _ = entry.https_records.try_push(rec);
    return entry;
}

fn test_176_h3_quic_ech_fail_closed() {
    var sess = client::Session {
        enable_ech:             true,
        enable_protocol_racing: true,
        enable_altsvc:          true,
        ..
    };
    sess.ssrf_guard.enabled = false;
    assert(client_internal::is_h3_quic_blocked_by_ech(sess, "ech.example.com", 1000));

    var ctx = client_internal::RequestExecutionContext { .. };
    let u = core::new_url("https://ech.example.com/v1");
    var ep = http::AltSvcEndpoint { port: 443, .. };
    var resp = http::Response { .. };
    assert(!client_internal::execute_live_h3_hop(sess, ctx, u, "https://ech.example.com:443", ep, 1000, resp));

    var st = client_internal::H3QuicHopState { .. };
    var crypto_buf: u8[>..] = [];
    assert(!client_internal::h3_quic_start_tls_handshake(st, sess, u, "", 500, 1000, crypto_buf));
    assert(crypto_buf.len == 0);

    // auto_ech_discovery blocks H3/QUIC when fresh HTTPS SVCB advertises ECH
    sess.enable_ech = false;
    sess.auto_ech_discovery = true;
    let ech_entry = make_https_ech_cache_entry("auto-ech.example.com", true, "\x00\x04\xfe\x0d", 1000);
    dns::insert(sess.dns_cache, ech_entry);
    assert(client_internal::is_h3_quic_blocked_by_ech(sess, "auto-ech.example.com", 1010));
    assert(!client_internal::is_h3_quic_blocked_by_ech(sess, "plain.example.com", 1010));
    let u_auto = core::new_url("https://auto-ech.example.com/v1");
    assert(!client_internal::execute_live_h3_hop(
        sess, ctx, u_auto, "https://auto-ech.example.com:443", ep, 1010, resp,
    ));
    print("CLIENT_176_OK\n");
}

fn test_177_live_realtime_ech_fail_closed() {
    var sess = client::Session {
        virtual_clock_us:   1000000000,
        enable_ech:         true,
        auto_ech_discovery: false,
        ..
    };
    sess.ssrf_guard.enabled = false;
    var ws_conn = realtime::WsConn { .. };
    var sse_conn = client::SseConn { .. };
    assert(!client::dial_ws(sess, "wss://127.0.0.1:443/ws", ws_conn));
    assert(!client::dial_sse(sess, "https://127.0.0.1:443/events", sse_conn));

    let tr, ok_tr = client::upgrade_live_tls_fd(-1, "secret.example.com", sess, 200);
    assert(!ok_tr && !net::is_connected(tr));

    // SystemOnly must fail closed when ECH config is active
    let ech_entry = make_https_ech_cache_entry("ech.example.com", true, "\x00\x04\xfe\x0d", 1000);
    dns::insert(sess.dns_cache, ech_entry);
    sess.tls_backend = tls::TlsBackendKind.SystemOnly;
    assert(!client::dial_ws(sess, "wss://ech.example.com/ws", ws_conn));
    assert(!client::dial_sse(sess, "https://ech.example.com/events", sse_conn));

    // auto_ech_discovery with has_ech=true but empty ech_config_list fails closed
    sess.enable_ech = false;
    sess.auto_ech_discovery = true;
    sess.tls_backend = tls::TlsBackendKind.Auto;
    let empty_ech = make_https_ech_cache_entry("broken-ech.example.com", true, "", 1000);
    dns::insert(sess.dns_cache, empty_ech);
    let _, ok_auto = client::upgrade_live_tls_fd(-1, "broken-ech.example.com", sess, 200);
    assert(!ok_auto);
    print("CLIENT_177_OK\n");
}

fn test_178_179_cookie_scheme_and_site_for_cookies() {
    let u_js = cookie::parse_canonical_cookie_url("javascript://victim.com/login");
    let u_file = cookie::parse_canonical_cookie_url("file://victim.com/etc/passwd");
    let u_ftp = cookie::parse_canonical_cookie_url("ftp://victim.com/pub");
    let u_bare = cookie::parse_canonical_cookie_url("victim.com/login");
    let u_local = cookie::parse_canonical_cookie_url("localhost/admin");
    assert(u_js.scheme.len == 0 && u_js.host.len == 0);
    assert(u_file.scheme.len == 0 && u_file.host.len == 0);
    assert(u_ftp.scheme.len == 0 && u_ftp.host.len == 0);
    assert(u_bare.scheme.len == 0 && u_bare.host.len == 0);
    assert(u_local.scheme.len == 0 && u_local.host.len == 0);

    var jar = cookie::CanonicalCookieJar { .. };
    let now_us: i64 = 1700000000000000;
    assert(!jar.set_cookie_header("javascript://victim.com/login", "sid=evil; Path=/", now_us));
    assert(!jar.set_cookie_header("file://victim.com/x", "sid=evil; Path=/", now_us));
    assert(!jar.set_cookie_header("localhost/admin", "__Host-sid=evil; Secure; Path=/", now_us));
    assert(jar.set_cookie_header("https://victim.com/", "vtok=secret; Path=/", now_us));

    assert(jar.get("javascript://victim.com/", "vtok", now_us) == "");
    assert(jar.get("victim.com/", "vtok", now_us) == "");
    var hdr_out: u8[..256] = [];
    jar.build_cookie_header("file://victim.com/", now_us, hdr_out);
    assert(hdr_out.len == 0);
    jar.build_cookie_header("victim.com/", now_us, hdr_out);
    assert(hdr_out.len == 0);
    var idxs: u16[..180] = [];
    jar.get_canonical_cookies_for_request("ftp://victim.com/", true, "", now_us, idxs);
    assert(idxs.len == 0);

    // >2048-byte HTTP(S) URL still parses; >2048-byte non-HTTP(S) fails closed
    var long_https: u8[..2200] = [];
    long_https.append("https://example.com:8443/api?q=");
    for _ in 2060 { long_https.push('a'); }
    let u_long = cookie::parse_canonical_cookie_url(long_https[..]);
    assert(u_long.scheme[..] == "https" && u_long.host[..] == "example.com" && u_long.port == 8443);

    var long_js: u8[..2200] = [];
    long_js.append("javascript://victim.com/?q=");
    for _ in 2060 { long_js.push('a'); }
    let u_long_js = cookie::parse_canonical_cookie_url(long_js[..]);
    assert(u_long_js.scheme.len == 0 && u_long_js.host.len == 0);

    // #179: SiteForCookies rejects non-HTTP(S) schemes on top and ancestor URLs
    assert(cookie::site_for_cookies_from_url("javascript://victim.com/x").is_null);
    assert(cookie::site_for_cookies_from_url("file://victim.com/x").is_null);
    assert(cookie::site_for_cookies_from_url("victim.com/x").is_null);
    let pu_js = core::new_url("javascript://victim.com/x");
    let pu_file = core::new_url("file://victim.com/x");
    let pu_ftp = core::new_url("ftp://victim.com/x");
    assert(cookie::site_for_cookies_from_parsed_url(pu_js).is_null);
    assert(cookie::site_for_cookies_from_parsed_url(pu_file).is_null);
    assert(cookie::site_for_cookies_from_parsed_url(pu_ftp).is_null);

    let anc_js:   const u8[:][1] = ["javascript://victim.com/x"];
    let anc_file: const u8[:][1] = ["file://victim.com/x"];
    let anc_data: const u8[:][1] = ["DATA:text/html,hi"];
    let anc_http: const u8[:][1] = ["http://victim.com/x"];
    let s_js = cookie::compute_site_for_cookies_with_ancestors("https://victim.com/", anc_js[..]);
    let s_file = cookie::compute_site_for_cookies_with_ancestors("https://victim.com/", anc_file[..]);
    let s_data = cookie::compute_site_for_cookies_with_ancestors("https://victim.com/", anc_data[..]);
    assert(s_js.is_null && !cookie::is_first_party(s_js, "https://victim.com/", false));
    assert(s_file.is_null && !cookie::is_first_party(s_file, "https://victim.com/", false));
    assert(s_data.is_null);

    let s_http = cookie::compute_site_for_cookies_with_ancestors("https://victim.com/", anc_http[..]);
    assert(!s_http.is_null && !s_http.schemefully_same);
    assert(!cookie::is_first_party(s_http, "https://victim.com/", true));
    assert(cookie::is_first_party(s_http, "https://victim.com/", false));
    print("COOKIE_178_179_OK\n");
}

fn test_180_181_182_cookie_export_and_partition_key() {
    var jar = cookie::CanonicalCookieJar { .. };
    let now_us: i64 = 1700000000000000;
    assert(jar.set_cookie_header("https://example.com/", "sid=abc123; Path=/; Secure; HttpOnly", now_us));

    // #180: export_netscape bounded rollback
    var tiny_ns: u8[..64] = [];
    tiny_ns.append("keep:");
    assert(!cookie::export_netscape(jar, tiny_ns) && tiny_ns[..] == "keep:");
    var mid_ns: u8[..140] = [];
    mid_ns.append("keep:");
    assert(!cookie::export_netscape(jar, mid_ns) && mid_ns[..] == "keep:");
    var fit_ns: u8[..512] = [];
    assert(cookie::export_netscape(jar, fit_ns));
    var jar_ns = cookie::CanonicalCookieJar { .. };
    assert(cookie::import_netscape(jar_ns, fit_ns[..], now_us) == 1);

    // #181: export_json bounded rollback
    var tiny_js: u8[..32] = [];
    tiny_js.append("keep:");
    assert(!cookie::export_json(jar, tiny_js) && tiny_js[..] == "keep:");
    var mid_js: u8[..256] = [];
    mid_js.append("keep:");
    assert(!cookie::export_json(jar, mid_js) && mid_js[..] == "keep:");
    var fit_js: u8[..1024] = [];
    assert(cookie::export_json(jar, fit_js));
    var jar_js = cookie::CanonicalCookieJar { .. };
    assert(cookie::import_json(jar_js, fit_js[..], now_us) == 1);

    var empty_jar = cookie::CanonicalCookieJar { .. };
    var one_b: u8[..1] = [];
    assert(!cookie::export_json(empty_jar, one_b) && one_b.len == 0);

    // #182: assign_partition_key supports valid 135-byte eTLD+1 (>128 bytes)
    var etld: u8[..160] = [];
    for _ in 63 { etld.push('a'); }
    etld.push('.');
    for _ in 63 { etld.push('b'); }
    etld.append(".kobe.jp");
    assert(etld.len == 135);

    var expected_pk: u8[..256] = [];
    expected_pk.append("https://");
    expected_pk.append(etld[..]);
    assert(expected_pk.len == 143);

    var u1: u8[..320] = [];
    u1.append("https://sub1.");
    u1.append(etld[..]);
    u1.push('/');
    var u2: u8[..320] = [];
    u2.append("https://sub2.");
    u2.append(etld[..]);
    u2.push('/');
    var u3: u8[..320] = [];
    u3.append("https://");
    for _ in 57 { u3.push('c'); }
    u3.push('.');
    for _ in 57 { u3.push('d'); }
    u3.push('.');
    u3.append(etld[..]);
    u3.push('/');

    var pjar = cookie::CanonicalCookieJar { .. };
    assert(pjar.set_cookie_header(u1[..], "p1=1; Secure; Path=/; Partitioned", now_us));
    assert(pjar.set_cookie_header(u2[..], "p2=2; Secure; Path=/; Partitioned", now_us));
    assert(pjar.set_cookie_header(u3[..], "p3=3; Secure; Path=/; Partitioned", now_us));
    assert(pjar.cookies.len == 3);
    for i in 3 {
        assert(pjar.cookies[i].partition_key[..] == expected_pk[..]);
    }
    print("COOKIE_180_182_OK\n");
}

fn main() {
    test_176_h3_quic_ech_fail_closed();
    test_177_live_realtime_ech_fail_closed();
    test_178_179_cookie_scheme_and_site_for_cookies();
    test_180_181_182_cookie_export_and_partition_key();
}

// CHECK: CLIENT_176_OK
// CHECK: CLIENT_177_OK
// CHECK: COOKIE_178_179_OK
// CHECK: COOKIE_180_182_OK

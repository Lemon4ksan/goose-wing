// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Consolidated LIT regression suite for GitHub Code Scanning alerts
// (#53-#54, #74-#182, #196-#219, plus follow-ups on #162, #170; h1/ #100-#102, #195 in verify_vulkan_h1_pipeline.goose).
//
// RUN: goose --debug %s | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import wing from "../..";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace dns = wing_dns;
namespace goose_io = wing_io;
namespace grpc = wing_grpc;
namespace grpc_internal = wing_grpc_internal;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace http2 = wing_http2;
namespace http3 = wing_http3;
namespace net = wing_net;
namespace net_internal = wing_net_internal;
namespace proxy = wing_proxy;
namespace proxy_internal = wing_proxy_internal;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;
namespace security = wing_security;
namespace server = wing_server;
namespace server_internal = wing_server_internal;
namespace tls = wing_tls;

struct BindTestDto {
    name: u8[..32] = [],
    flag: bool     = false,
}

struct SecretPayloadDto {
    token: core::Secret<u8[..32]> = core::Secret<u8[..32]> { .. },
}

fn dummy_grpc_handler(
    _id:  u16,
    _ctx: grpc::ServerContext&,
    _req: const u8[:],
    _out: u8[>..]&,
) -> grpc::Status {
    return grpc::Status { code: grpc::StatusCode.Ok, .. };
}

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

fn check_hsts_variant(cache: const http::HstsCache&, raw_url: const u8[:], expected: const u8[:]) {
    var out_u: u8[..256] = [];
    assert(http::hsts_upgrade_url(cache, raw_url, 1000, out_u));
    assert(out_u[..] == expected);
}

// ---- Core & IO Alerts (#53-#54, #83-#95, #197-#204) ------------------------

fn probe_53_54_83_core_basics() {
    let base = core::parse_url("https://good.example/dir/page");
    let ep, err = core::parse_endpoint(base, "https:evil.example/path");
    assert(err == core::UrlParseError.None && ep.valid && ep.hostname() == "good.example");

    var out: u8[..256] = [];
    let rej_slash = !core::punycode_encode_domain("evil.com/path", out);
    let rej_hyphen = !core::punycode_encode_domain("-bad.example", out);
    let dot_equiv: u8[9] = ['f', 'o', 'o', 0xE3, 0x80, 0x82, 'b', 'a', 'r'];
    let rej_dot_equiv = !core::punycode_encode_domain(dot_equiv[..], out);
    var over_253: u8[..260] = [];
    for _ in 4 {
        for _ in 62 { over_253.push('a'); }
        over_253.push('.');
    }
    over_253.append("com");
    let rej_len = !core::punycode_encode_domain(over_253[..], out) && out.len == 0;
    let ok_valid = core::punycode_encode_domain("example.com", out) && out[..] == "example.com";
    assert(rej_slash && rej_hyphen && rej_dot_equiv && rej_len && ok_valid);

    var raw_def: u8[..128] = [];
    var gz_buf:  u8[..128] = [];
    var zl_buf:  u8[..128] = [];
    assert(core::deflate("hello world", raw_def));
    assert(core::gzip_compress("hello world", gz_buf));
    assert(core::zlib_compress("hello world", zl_buf));

    var dec_out: u8[>..] = [];
    let ok_d0, e_d0 = core::inflate_with_limit(raw_def[..], dec_out, 0);
    let ok_dn, e_dn = core::inflate_with_limit(raw_def[..], dec_out, -1);
    let ok_g0, e_g0 = core::gzip_decompress_with_limit(gz_buf[..], dec_out, 0);
    let ok_gn, e_gn = core::gzip_decompress_with_limit(gz_buf[..], dec_out, -1);
    let ok_z0, e_z0 = core::zlib_decompress_with_limit(zl_buf[..], dec_out, 0);
    let ok_zn, e_zn = core::zlib_decompress_with_limit(zl_buf[..], dec_out, -1);

    var empty_def: u8[..32] = [];
    assert(core::deflate("", empty_def));
    let ok_empty, _ = core::inflate_with_limit(empty_def[..], dec_out, 0);
    assert(
        !ok_d0 && e_d0 == core::CompressError.OutputBufferOverflow &&
        !ok_dn && e_dn == core::CompressError.OutputBufferOverflow &&
        !ok_g0 && e_g0 == core::CompressError.OutputBufferOverflow &&
        !ok_gn && e_gn == core::CompressError.OutputBufferOverflow &&
        !ok_z0 && e_z0 == core::CompressError.OutputBufferOverflow &&
        !ok_zn && e_zn == core::CompressError.OutputBufferOverflow &&
        ok_empty,
    );
}

fn probe_84_85_86_94_95_url_and_origin() {
    let f1 = core::parse_url("file:evil.com/etc/passwd");
    let fbase = core::parse_url("file:///var/data/index.html");
    let f2 = core::parse_url_with_base("file:secret.txt", fbase);
    assert(f1.valid && f1.hostname() == "" && f2.valid && f2.hostname() == "" && f2.pathname() == "/var/data/secret.txt");

    var norm_out: u8[..256] = [];
    assert(
        core::normalize_http_target_uri("https://api.example.com/public/../admin", norm_out) &&
        norm_out[..] == "https://api.example.com/admin",
    );

    var host247: u8[..256] = [];
    for _ in 4 {
        for _ in 60 { host247.push('a'); }
        host247.push('.');
    }
    host247.append("com");
    let long_orig = core::new_origin_tuple("https", host247[..], 8443);
    var small_256: u8[..256] = [];
    core::serialize_origin(long_orig, small_256);
    var fit_320: u8[..320] = [];
    core::serialize_origin(long_orig, fit_320);
    assert(small_256.len == 0 && fit_320.len > 256);

    let o_raw = core::new_origin_tuple("https", "2001:0db8::1", 443);
    let u_v6 = core::parse_url("https://[2001:db8::1]");
    let o_url = core::origin_from_url(u_v6);
    let o_zone = core::new_origin_tuple("https", "fe80::1%eth0", 443);
    assert(core::is_same_origin(o_raw, o_url) && o_zone.host[..] == "[fe80::1]");

    var long_uri: u8[..320] = [];
    long_uri.append("https://");
    long_uri.append(host247[..]);
    long_uri.append("/ok");
    var norm_long: u8[..320] = [];
    assert(core::normalize_http_target_uri(long_uri[..], norm_long) && norm_long.len > 250);
}

fn probe_87_to_93_zstd_io_duration() {
    var pdict = core::ParsedZstdDict {};
    let bad_dict: u8[12] = [0x37, 0xA4, 0x30, 0xEC, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
    assert(core::parse_zstd_dictionary(bad_dict[..], pdict) != core::CompressError.None && !pdict.is_formatted);

    let no_seq_frame: u8[13] = [0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x03, 0x25, 0x00, 0x00, 0x18, 'a', 'b', 'c'];
    var out: u8[>..] = [];
    let ok_88, err_88 = core::zstd_decompress(no_seq_frame[..], out);
    assert(!ok_88 && err_88 == core::CompressError.CorruptedBitstream);

    let rle_ok: u8[17] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x45, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00, 0x01,
    ];
    let rle_slow_pad: u8[18] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x4D, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    let rle_fast_pad: u8[24] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x7D, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    var out_rle: u8[>..] = [];
    let ok_r, _ = core::zstd_decompress(rle_ok[..], out_rle);
    let ok_sp, err_sp = core::zstd_decompress(rle_slow_pad[..], out);
    let ok_fp, err_fp = core::zstd_decompress(rle_fast_pad[..], out);
    assert(
        ok_r && out_rle[..] == "AAAA" &&
        !ok_sp && err_sp == core::CompressError.CorruptedBitstream &&
        !ok_fp && err_fp == core::CompressError.CorruptedBitstream,
    );

    var tbl = core::HufWeightTable { table_log: 1, is_defined: true, .. };
    tbl.entries[0] = core::HufWeightEntry { symbol: 1, nb_bits: 0, new_state: 0 };
    tbl.entries[1] = core::HufWeightEntry { symbol: 1, nb_bits: 0, new_state: 0 };
    var weights: u8[256] = [0; 256];
    let trailing_bits: u8[2] = [0xFF, 0x80];
    var r_bad = core::new_zstd_bit_reader(trailing_bits[..]);
    var nsym_bad: i32 = 0;
    let rej_trail = !core::decode_fse_huf_weights(tbl, r_bad, weights, nsym_bad);
    let exact_bits: u8[1] = [0x04];
    var r_ok = core::new_zstd_bit_reader(exact_bits[..]);
    var nsym_ok: i32 = 0;
    let acc_exact = core::decode_fse_huf_weights(tbl, r_ok, weights, nsym_ok) && nsym_ok == 255;
    assert(rej_trail && acc_exact);

    var iov = core::new_iovec_array();
    assert(core::iovec_push(iov, "hello") && core::iovec_push(iov, "world"));
    assert(core::iovec_consume(iov, 5) == 5);
    let consumed = core::iovec_consume_head(iov, 9999, 50);
    core::iovec_compact(iov);
    assert(core::iovec_push(iov, "a") && core::iovec_push(iov, "bc"));
    iov.head = 1;
    iov.head_offset = 99;
    core::iovec_compact(iov);
    assert(consumed == 5 && core::iovec_count(iov) == 0);

    var cb = core::new_cork_buffer();
    var chunk: u8[1024] = [0x41; 1024];
    for _ in 16 { assert(cb.try_append(chunk[..])); }
    assert(
        !cb.try_append("x") && !cb.try_push('x') &&
        core::cork_write_exact(cb, "x") == core::IoError.BufferFull &&
        core::cork_pending(cb) == 16384,
    );

    let max_s = core::secs(9223372037);
    let min_s = core::secs(-9223372037);
    let max_d = core::days(200000);
    let min_d = core::days(-200000);
    assert(
        max_s.nanos == core::DURATION_MAX_NANOS && min_s.nanos == core::DURATION_MIN_NANOS &&
        max_d.nanos == core::DURATION_MAX_NANOS && min_d.nanos == core::DURATION_MIN_NANOS,
    );
}

fn probe_197_204_core_new() {
    // #197: find_two_way handles empty needle and oversized needle without OOB read
    assert(core::find_two_way("abc", "") == 0);
    assert(core::find_two_way("", "") == 0);
    assert(core::find_two_way("ab", "abcd") == -1);
    assert(core::find_two_way("xxabcdyy", "abcd") == 2);

    // #198 & #199: rsa_be_mul_mod guards operand widths and scrubs stack
    let mod_odd: u8[4] = [0x00, 0x00, 0x00, 0x05];
    var too_big: u8[17]    = [0x01; 17];
    var mul_out: u8[..512] = [0xAA; 4];
    core::rsa_be_mul_mod(too_big[..], mod_odd[..], mod_odd[..], mul_out);
    assert(mul_out.len == 0);
    let op_a: u8[4] = [0x00, 0x00, 0x00, 0x02];
    let op_b: u8[4] = [0x00, 0x00, 0x00, 0x03];
    core::rsa_be_mul_mod(op_a[..], op_b[..], mod_odd[..], mul_out);
    assert(mul_out.len == 4 && mul_out[3] == 1);

    // #200 & #201: RSA sign rejects invalid key cleanly without leaving key limbs unzeroized
    var sig_out: u8[..512] = [];
    assert(!core::rsa_pkcs1_sha256_sign_blinded(mod_odd[..], op_a[..], op_b[..], "msg", sig_out));
    assert(!core::rsa_pss_sign_core(mod_odd[..], op_a[..], op_b[..], op_a[..], "msg", 2048, sig_out));

    // #202: is_valid_p256_private_key validates range and scrubs scalar limbs
    let zero_key: u8[32] = [0; 32];
    var one_key: u8[32] = [0; 32];
    one_key[31] = 1;
    assert(!core::is_valid_p256_private_key(zero_key));
    assert(core::is_valid_p256_private_key(one_key));

    // #203: ZStreamDecompressor keeps reporting CorruptedBitstream after trailing garbage
    var z_wire: u8[..256] = [];
    assert(core::zlib_compress("hello-zlib-stream", z_wire));
    assert(z_wire.try_push(0xDE) && z_wire.try_push(0xAD));
    var zd = core::new_zstream_decompressor(core::ContainerFormat.Zlib);
    var z_out: u8[>..] = [];
    let err1 = core::zstream_decompress_write(zd, z_wire[..], z_out);
    let err2 = core::zstream_decompress_write(zd, "", z_out);
    assert(err1 == core::CompressError.CorruptedBitstream);
    assert(err2 == core::CompressError.CorruptedBitstream);

    // #204: compute_public_suffix clears output and returns false when capacity overflows
    var tiny2: u8[..2] = [];
    assert(!core::compute_public_suffix("www.city.kobe.jp", tiny2) && tiny2.len == 0);
    assert(!core::compute_public_suffix("foo.compute.amazonaws.com", tiny2) && tiny2.len == 0);
    assert(!core::compute_public_suffix("sub.co.uk", tiny2) && tiny2.len == 0);
    assert(!core::compute_public_suffix("localhost", tiny2) && tiny2.len == 0);
    var ps_buf: u8[..64] = [];
    assert(core::compute_public_suffix("sub.compute.amazonaws.com", ps_buf));
    assert(ps_buf[..] == "sub.compute.amazonaws.com");
}

// ---- Client, Cookie, gRPC (#74-#82, #96-#99, #176-#182) ------------------

fn probe_74_to_82_client_cookie() {
    var session = client::Client { .. };
    session.https_only = true;
    var stream = client::ResponseStream { .. };
    let sig = client::AbortSignal { .. };
    let req_http = http::new_request("GET", "http://example.com/");
    let err_https = client::open_response_stream(session, req_http, sig, stream);
    session.https_only = false;
    let req_meta = http::new_request("GET", "http://metadata.google.internal/");
    let err_meta = client::open_response_stream(session, req_meta, sig, stream);
    let req_port = http::new_request("GET", "http://example.com:25/");
    let err_port = client::open_response_stream(session, req_port, sig, stream);
    assert(!http::ok(err_https) && !http::ok(err_meta) && !http::ok(err_port));

    session.ssrf_guard.enabled = false;
    let req_file = http::new_request("GET", "file:///etc/hosts");
    let _, err_exec_file = client::execute_request(session, req_file);
    let err_stream_file = client::open_response_stream(session, req_file, sig, stream);
    assert(!http::ok(err_exec_file) && !http::ok(err_stream_file));

    var ctx = client_internal::RequestExecutionContext { .. };
    ctx.cors_mode = true;
    ctx.has_initiator = true;
    let init_url = core::parse_url("https://app.example");
    ctx.initiator = core::origin_from_url(init_url);
    let target = core::parse_url("https://api.example/data");
    var resp = http::Response { status_code: 200, .. };
    var arena = http::OverflowArena { .. };
    let err_missing_acao = client_internal::validate_cors_and_corp_response(ctx, target, resp, arena);
    assert(!http::ok(err_missing_acao));
    http::append_header(resp.headers, "Access-Control-Allow-Origin", "https://app.example");
    let err_allowed = client_internal::validate_cors_and_corp_response(ctx, target, resp, arena);
    assert(http::ok(err_allowed));

    var dot_sess = client::Client { .. };
    assert(dot_sess.dot.sni.try_set("dns.example"));
    dot_sess.tls_use_system_roots = false;
    dot_sess.tls_require_ocsp_stapling = true;
    dot_sess.tls_min_version = tls::TlsMinVersion.Tls12;
    dot_sess.insecure_skip_verify = true;
    dot_sess.enable_hsts = true;
    assert(http::hsts_cache_update(dot_sess.hsts, "dns.example", "max-age=3600", 100));
    dot_sess.virtual_clock_us = 100000000;
    var cfg = tls::TlsBackendConfig { .. };
    assert(
        client_internal::build_dot_tls_config(dot_sess, "dns.example", 853, cfg) &&
        !cfg.use_system_roots && cfg.require_ocsp_stapling &&
        cfg.min_version == tls::TlsMinVersion.Tls12 && !cfg.insecure_skip_verify,
    );
    dot_sess.has_invalid_tls_config = true;
    assert(!client_internal::build_dot_tls_config(dot_sess, "dns.example", 853, cfg));

    let url_val = core::parse_url("https://api.example/v1");
    let chain = net::ProxyChain { .. };
    var req1 = http::new_request("GET", "https://api.example/v1");
    var req2 = http::new_request("GET", "https://api.example/v1");
    http::append_header(req1.headers, "Authorization", "Bearer token-alice");
    http::append_header(req2.headers, "Authorization", "Bearer token-bob");
    let ctx1 = client_internal::init_execution_context(dot_sess, req1, url_val);
    let ctx2 = client_internal::init_execution_context(dot_sess, req2, url_val);
    let k1 = client_internal::build_live_hop_pool_key(dot_sess, ctx1, "api.example", 443, true, chain);
    let k2 = client_internal::build_live_hop_pool_key(dot_sess, ctx2, "api.example", 443, true, chain);
    assert(k1.tls_and_dns_policy.socket_auth_binding != k2.tls_and_dns_policy.socket_auth_binding);

    var rstream = client::ResponseStream { status_code: 200, content_length: 10, bytes_read: 5, .. };
    assert(client_internal::h2_stream_content_length_ok(rstream, false));
    assert(!client_internal::h2_stream_content_length_ok(rstream, true));
    rstream.bytes_read = 10;
    assert(client_internal::h2_stream_content_length_ok(rstream, true));
    rstream.bytes_read = 12;
    assert(!client_internal::h2_stream_content_length_ok(rstream, false));
}

fn probe_80_81_82_cookie() {
    let now_us: i64 = 1000000;
    var jar = cookie::CanonicalCookieJar { .. };
    assert(!cookie::set_cookie_header(jar, "https://attacker.co.uk/", "sid=1; Domain=[co.uk]", now_us));
    assert(!cookie::domain_match("victim.co.uk", "[co.uk]"));
    assert(cookie::is_public_suffix_domain("[co.uk]"));
    assert(cookie::domain_match("::1", "[::1]"));

    var long_bs: u8[>..] = [];
    long_bs.append("https://attacker.com\\.victim.com?");
    for _ in 2060 { long_bs.push('q'); }
    assert(!cookie::set_cookie_header(jar, long_bs[..], "sid=evil; Domain=victim.com", now_us));
    assert(cookie::set_cookie_header(jar, "https://victim.com/", "vtok=secret; Domain=victim.com", now_us));
    var hdr_bs: u8[..256] = [];
    cookie::build_cookie_header(jar, long_bs[..], now_us, hdr_bs);
    assert(hdr_bs.len == 0);

    var jar2 = cookie::CanonicalCookieJar { .. };
    assert(cookie::set_cookie_header(jar2, "https://example.com/public/a", "pub=1; Path=/public", now_us));
    assert(cookie::set_cookie_header(jar2, "https://example.com/admin/a", "adm=2; Path=/admin", now_us));
    var long_dot: u8[>..] = [];
    long_dot.append("https://example.com/public/../admin?");
    for _ in 2060 { long_dot.push('q'); }
    var hdr_dot: u8[..256] = [];
    cookie::build_cookie_header(jar2, long_dot[..], now_us, hdr_dot);
    assert(hdr_dot[..] == "adm=2");
}

fn probe_96_to_99_grpc() {
    var big_res = http::Response { status_code: 200, .. };
    http::append_header(big_res.headers, "content-type", "application/grpc");
    for _ in 70000 { big_res.body.push('Z'); }
    var hpack_enc = http2::new_dynamic_table(4096);
    var dyn_wire: u8[>..] = [];
    let ok_dyn = grpc::emit_h2_response_frames(hpack_enc, 1, big_res, dyn_wire);
    var small_wire: u8[..1024] = [];
    let ok_small = grpc::emit_h2_response_frames(hpack_enc, 1, big_res, small_wire);
    assert(ok_dyn && dyn_wire.len > 70000 && !ok_small && small_wire.len == 0);

    var h1_dyn: u8[>..] = [];
    assert(server_internal::try_serialize_http1_response(big_res, "wing", h1_dyn) && h1_dyn.len > 70000);

    assert(net::tcp_init());
    let l6 = net::tcp_listen("::1", 0, 16);
    assert(l6 > 0);
    let p6 = net::tcp_getsockname_port(l6);
    let c6 = net::tcp_connect_ip("::1", p6, 2000, net::IpFamily.Ipv6Only);
    let a6 = net::tcp_accept(l6, 2000);
    assert(c6 > 0 && a6 > 0);
    var srv = server::new_http_server("::1", p6);
    srv.allow_shutdown_route = true;
    srv.is_running = true;
    srv.add_static_get_route("/shutdown", "text/plain", "bye", 1);
    srv.pipeline.enable_rate_limiter = true;
    srv.pipeline.limiter = security::new_sharded_limiter(security::GcraQuota { .. });
    var rl_key: u8[..64] = [];
    server_internal::normalize_rate_limit_ip_key("::1", rl_key);
    let _ = security::check_rate_limit(srv.pipeline.limiter, rl_key[..], 1, 0);
    let disp = grpc::ServerDispatcher { .. };
    let handled = grpc_internal::try_dispatch_connection_turn(
        srv, disp, a6, "GET /shutdown HTTP/1.1\r\nHost: localhost\r\n\r\n", dummy_grpc_handler,
    );
    net::tcp_close(a6);
    net::tcp_close(c6);
    net::tcp_close(l6);
    assert(handled && srv.is_running);

    var hdrs = http::HeaderMap { .. };
    let trailers = http::HeaderMap { .. };
    http::append_header(hdrs, ":status", "200");
    http::append_header(hdrs, "content-type", "application/grpc-web-text");
    http::append_header(hdrs, "grpc-status", "0");
    var resp_b64 = grpc::Response { status: grpc::StatusCode.Ok, .. };
    let ok_b64 = grpc_internal::parse_web_unary_body(hdrs, trailers, "!!!invalid-base64!!!", resp_b64);

    var hdrs_bin = http::HeaderMap { .. };
    http::append_header(hdrs_bin, ":status", "200");
    http::append_header(hdrs_bin, "content-type", "application/grpc-web");
    http::append_header(hdrs_bin, "grpc-status", "0");
    let dup_data: u8[12] = [0, 0, 0, 0, 1, 'a', 0, 0, 0, 0, 1, 'b'];
    var resp_dup = grpc::Response { status: grpc::StatusCode.Ok, .. };
    let ok_dup = grpc_internal::parse_web_unary_body(hdrs_bin, trailers, dup_data[..], resp_dup);
    assert(
        !ok_b64 && resp_b64.status == grpc::StatusCode.Internal && !resp_b64.is_success() &&
        !ok_dup && resp_dup.status == grpc::StatusCode.Internal && !resp_dup.is_success(),
    );
}

fn probe_176_177_ech() {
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
    assert(!client_internal::h3_quic_start_tls_handshake(st, sess, u, "", 500, 1000, crypto_buf) && crypto_buf.len == 0);

    sess.enable_ech = false;
    sess.auto_ech_discovery = true;
    let ech_entry1 = make_https_ech_cache_entry("auto-ech.example.com", true, "\x00\x04\xfe\x0d", 1000);
    dns::insert(sess.dns_cache, ech_entry1);
    assert(client_internal::is_h3_quic_blocked_by_ech(sess, "auto-ech.example.com", 1010));
    assert(!client_internal::is_h3_quic_blocked_by_ech(sess, "plain.example.com", 1010));
    let u_auto = core::new_url("https://auto-ech.example.com/v1");
    assert(!client_internal::execute_live_h3_hop(sess, ctx, u_auto, "https://auto-ech.example.com:443", ep, 1010, resp));

    var rt_sess = client::Session { virtual_clock_us: 1000000000, enable_ech: true, auto_ech_discovery: false, .. };
    rt_sess.ssrf_guard.enabled = false;
    var ws_conn = realtime::WsConn { .. };
    var sse_conn = client::SseConn { .. };
    assert(!client::dial_ws(rt_sess, "wss://127.0.0.1:443/ws", ws_conn));
    assert(!client::dial_sse(rt_sess, "https://127.0.0.1:443/events", sse_conn));
    let _, ok_tr = client::upgrade_live_tls_fd(-1, "secret.example.com", rt_sess, 200);
    assert(!ok_tr);

    let ech_entry2 = make_https_ech_cache_entry("ech.example.com", true, "\x00\x04\xfe\x0d", 1000);
    dns::insert(rt_sess.dns_cache, ech_entry2);
    rt_sess.tls_backend = tls::TlsBackendKind.SystemOnly;
    assert(!client::dial_ws(rt_sess, "wss://ech.example.com/ws", ws_conn));
    assert(!client::dial_sse(rt_sess, "https://ech.example.com/events", sse_conn));

    rt_sess.enable_ech = false;
    rt_sess.auto_ech_discovery = true;
    rt_sess.tls_backend = tls::TlsBackendKind.Auto;
    let empty_ech = make_https_ech_cache_entry("broken-ech.example.com", true, "", 1000);
    dns::insert(rt_sess.dns_cache, empty_ech);
    let _, ok_auto = client::upgrade_live_tls_fd(-1, "broken-ech.example.com", rt_sess, 200);
    assert(!ok_auto);
}

fn probe_178_179_cookie_scheme() {
    assert(cookie::parse_canonical_cookie_url("javascript://victim.com/login").host.len == 0);
    assert(cookie::parse_canonical_cookie_url("file://victim.com/etc/passwd").host.len == 0);
    assert(cookie::parse_canonical_cookie_url("ftp://victim.com/pub").host.len == 0);
    assert(cookie::parse_canonical_cookie_url("victim.com/login").host.len == 0);
    assert(cookie::parse_canonical_cookie_url("localhost/admin").host.len == 0);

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

    var long_https: u8[..2200] = [];
    long_https.append("https://example.com:8443/api?q=");
    for _ in 2060 { long_https.push('a'); }
    let u_long = cookie::parse_canonical_cookie_url(long_https[..]);
    assert(u_long.scheme[..] == "https" && u_long.host[..] == "example.com" && u_long.port == 8443);

    var long_js: u8[..2200] = [];
    long_js.append("javascript://victim.com/?q=");
    for _ in 2060 { long_js.push('a'); }
    assert(cookie::parse_canonical_cookie_url(long_js[..]).host.len == 0);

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
    assert(!s_http.is_null && !s_http.schemefully_same && !cookie::is_first_party(s_http, "https://victim.com/", true));
    assert(cookie::is_first_party(s_http, "https://victim.com/", false));
}

fn probe_180_to_182_cookie_export_partition() {
    var jar = cookie::CanonicalCookieJar { .. };
    let now_us: i64 = 1700000000000000;
    assert(jar.set_cookie_header("https://example.com/", "sid=abc123; Path=/; Secure; HttpOnly", now_us));

    var tiny_ns: u8[..64] = "keep:";
    assert(!cookie::export_netscape(jar, tiny_ns) && tiny_ns[..] == "keep:");
    var mid_ns: u8[..140] = "keep:";
    assert(!cookie::export_netscape(jar, mid_ns) && mid_ns[..] == "keep:");
    var fit_ns: u8[..512] = [];
    assert(cookie::export_netscape(jar, fit_ns));
    var jar_ns = cookie::CanonicalCookieJar { .. };
    assert(cookie::import_netscape(jar_ns, fit_ns[..], now_us) == 1);

    var tiny_js: u8[..32] = "keep:";
    assert(!cookie::export_json(jar, tiny_js) && tiny_js[..] == "keep:");
    var mid_js: u8[..256] = "keep:";
    assert(!cookie::export_json(jar, mid_js) && mid_js[..] == "keep:");
    var fit_js: u8[..1024] = [];
    assert(cookie::export_json(jar, fit_js));
    var jar_js = cookie::CanonicalCookieJar { .. };
    assert(cookie::import_json(jar_js, fit_js[..], now_us) == 1);

    var empty_jar = cookie::CanonicalCookieJar { .. };
    var one_b: u8[..1] = [];
    assert(!cookie::export_json(empty_jar, one_b) && one_b.len == 0);

    var etld: u8[..160] = [];
    for _ in 63 { etld.push('a'); }
    etld.push('.');
    for _ in 63 { etld.push('b'); }
    etld.append(".kobe.jp");
    assert(etld.len == 135);

    var expected_pk: u8[..256] = "https://";
    expected_pk.append(etld[..]);
    var u1: u8[..320] = "https://sub1.";
    u1.append(etld[..]);
    u1.push('/');
    var u2: u8[..320] = "https://sub2.";
    u2.append(etld[..]);
    u2.push('/');
    var u3: u8[..320] = "https://";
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
}

// ---- HTTP, H1, HTTP/3, Proxy (#103-#137, #172, #195, #196, #205-#219) ----

fn probe_103_to_116_http_core() {
    var hm = http::HeaderMap { .. };
    var arena = http::OverflowArena { .. };
    var big_val: u8[..2400] = [];
    for _ in 2300 { big_val.push('A'); }
    assert(http::append_header_spill(hm, arena, "X-Big", big_val[..]));
    assert(http::append_header_spill(hm, arena, "X-Small", "ok"));
    var vals: u8[..256][>..] = [];
    http::get_all_values(hm, "X-Big", vals);
    assert(vals.len == 0);
    var small_vals: u8[..256][>..] = [];
    http::get_all_values(hm, "X-Small", small_vals);
    assert(small_vals.len == 1 && small_vals[0][..] == "ok");
    var ser: u8[>..] = [];
    http::serialize_headers(hm, ser);
    assert(core::contains(ser[..], "X-Small: ok\r\n"));

    var hm2 = http::HeaderMap { .. };
    var arena2 = http::OverflowArena { .. };
    assert(http::append_header_spill(hm2, arena2, "X-Keep", "orig"));
    for _ in 28 { assert(http::append_header_spill(hm2, arena2, "X-Pad", big_val[..])); }
    assert(!http::set_or_replace_spill(hm2, arena2, "X-Keep", big_val[..]));
    assert(http::get_header(hm2, "X-Keep") == "orig");

    var cpos: i64 = 0;
    assert(!http::parse_chunk_ext_quoted_val("noquote\"", cpos));
    cpos = 0;
    assert(!http::parse_chunk_ext_quoted_val("\"bad\r\nval\"", cpos));
    cpos = 0;
    assert(http::parse_chunk_ext_quoted_val("\"good\\\"val\"", cpos));

    var req = http::new_request("POST", "https://example.com/upload");
    http::add_trailer(req, "Host\r\n", "evil.test");
    http::add_trailer(req, "Transfer-Encoding\n", "chunked");
    assert(!http::has_header(req.trailers, "Host") && !http::has_header(req.trailers, "Transfer-Encoding"));
    http::set_header(req, "Authorization\r", "Bearer tok");
    assert((req.presence_mask & http::HDR_PRESENCE_AUTHORIZATION) != 0);
    req.body_prechunked = true;
    req.disallow_early_data = true;
    http::reset_request(req);
    assert(!req.body_prechunked && !req.disallow_early_data);

    let bad_ts, ok_ts = http::parse_tracestate("invalid=a\r\n");
    assert(!ok_ts && !bad_ts.valid);
    var tiny_ts: u8[..8] = [];
    let good_ts, ok_gts = http::parse_tracestate("vendor1=00f067aa0ba902b7");
    assert(ok_gts && good_ts.valid);
    http::format_tracestate(good_ts, tiny_ts);
    assert(tiny_ts.len == 0);

    var long_msg: u8[..320] = [];
    for _ in 300 { long_msg.push('E'); }
    let mk_err = http::make_error(500, long_msg[..], long_msg[..]);
    assert(mk_err.stage.len == 64 && mk_err.message.len == 256);

    var res = http::Response { status_code: 200, .. };
    assert(http::append_header(res.headers, "Content-Encoding", "identity"));
    assert(http::append_header(res.headers, "Content-Encoding", "gzip"));
    var gz_body: u8[>..] = [];
    assert(core::gzip_compress("hello-multi-ce", gz_body));
    res.body.append(gz_body[..]);
    assert(http::decode_body(res) && res.body[..] == "hello-multi-ce");

    var cr_out: u8[..96] = [];
    http::format_content_range(1000000000000000000, 1000000000000000001, 2000000000000000000, cr_out);
    assert(cr_out.len == 65);
    var dlen: i64 = 0;
    assert(http_internal::find_header_end("H: 1\r\n\nbody\r\n\r\n", 0, 64, dlen) == 4 && dlen == 3);

    var req_bhttp = http::BhttpRequest { .. };
    var b_wire: u8[>..] = [];
    b_wire.push(0);
    b_wire.push(3);
    b_wire.append("GET");
    b_wire.push(5);
    b_wire.append("https");
    b_wire.push(11);
    b_wire.append("example.com");
    b_wire.push(1);
    b_wire.push('/');
    var fsec: u8[..64] = [];
    fsec.push(4);
    fsec.append("host");
    fsec.push(9);
    fsec.append("other.com");
    b_wire.push(fsec.len as u8);
    b_wire.append(fsec[..]);
    b_wire.push(0);
    b_wire.push(0);
    assert(!http::bhttp_decode_request(b_wire[..], req_bhttp));

    var sec = core::Secret<u8[..8]> { .. };
    var jr = json::Reader { text: "\"super_secret_overflow_value\"", pos: 0 };
    core::json_decode(sec, jr);
    assert(jr.error.len > 0 && sec.val.len == 0);
}

fn probe_117_to_136_http_ext() {
    var cc = http::CacheControl { .. };
    http::parse_cache_control_str("no-store=?0, private=?0, max-age=60", cc);
    assert((cc.flags & http::CC_NO_STORE) != 0 && (cc.flags & http::CC_PRIVATE) != 0);

    var canon_buf: u8[..2048] = [];
    assert(http_internal::canonicalize_cache_url("/cb?next=https://ex.com#frag", canon_buf));
    assert(canon_buf[..] == "/cb?next=https://ex.com");

    var sc = http::ScalableCache { .. };
    var creq = http::new_request("GET", "https://cache.example.com/item");
    http::set_header(creq, "Authorization", "Bearer user-a");
    var cresp = http::Response { status_code: 200, .. };
    http::set_header(cresp, "Cache-Control", "no-cache=\"Vary\", max-age=300");
    http::set_header(cresp, "Vary", "Authorization");
    cresp.body.append("secret-a");
    let _ = sc.store_response(creq, cresp, 1000);
    var creq_b = http::new_request("GET", "https://cache.example.com/item");
    http::set_header(creq_b, "Authorization", "Bearer user-b");
    assert(sc.lookup(creq_b, 1005).kind != http::LookupResultKind.Hit);

    var r304 = http::Response { status_code: 304, .. };
    http::set_header(r304, "Cache-Control", "public, max-age=600");
    var r304_req = http::new_request("GET", "https://cache.example.com/never304");
    var ts304 = http::CacheTimestamps { request_sec: 1000, response_sec: 1001 };
    let _ = sc.on_response(r304_req, r304, ts304, -1);
    assert(sc.lookup(r304_req, 1002).kind == http::LookupResultKind.Miss);

    var o_sess = http::OhttpSession {
        ctx: core::HpkeContext {
            exporter_secret: [0x22; 32],
            kem_id:          rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
            kdf_id:          rfc::HPKE_KDF_HKDF_SHA256,
            aead_id:         rfc::HPKE_AEAD_AES_128_GCM,
            key_len:         16,
            nonce_len:       12,
            role:            core::HpkeRole.Recipient,
            ..
        },
        enc_len:         32,
        response_sealed: false,
        ..
    };
    for _ in 32 { o_sess.enc.push(0x11); }
    let nonce16: u8[16] = [1; 16];
    var sealed1: u8[..8192] = [];
    var slen1:   i32        = 0;
    assert(http::ohttp_seal_response(o_sess, nonce16[..], "ok", sealed1, slen1) && o_sess.response_sealed);
    var slen2: i32 = 0;
    assert(!http::ohttp_seal_response(o_sess, nonce16[..], "ok2", sealed1, slen2));

    var sf_tiny: u8[..4] = [];
    let sf_int = http::SfItem { kind: http::SfType.Integer, int_val: 123456789, .. };
    assert(!http::sf_serialize_item(sf_int, sf_tiny) && sf_tiny.len == 0);
    let mt, ok_mt = http::parse_media_type("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    assert(ok_mt && mt.mime_type.len == 65);

    var bad_link = http::EarlyHintLink { .. };
    assert(!http_internal::parse_single_link("</ok\r\nX-Inj: 1>; rel=preload", bad_link));
    var good_link = http::EarlyHintLink { .. };
    assert(http_internal::parse_single_link("</app.css>; rel=preload; as=style; crossorigin", good_link));
    var tiny_eh: u8[..30] = [];
    assert(!http_internal::format_single_early_hint_link(good_link, tiny_eh) && tiny_eh.len == 0);

    var dto = BindTestDto { .. };
    var vp1 = http::ValidationProblem { .. };
    assert(!http::bind_json("{\"name\":\"a\",\"name\":\"b\"}", dto, vp1));
    var dto2 = BindTestDto { .. };
    var vp2 = http::ValidationProblem { .. };
    assert(http::bind_json("{\"\\u006eame\":\"alice\",\"flag\":true}", dto2, vp2));
    assert(dto2.name[..] == "alice" && dto2.flag);

    assert(!http::url_path_matches_pattern("/any", ""));
    var d_out: u8[..64] = [];
    assert(http::format_dictionary_id_header(d_out, "a\"b\\c") && d_out[..] == "\"a\\\"b\\\\c\"");
    var d_ctrl: u8[..64] = [];
    assert(!http::format_dictionary_id_header(d_ctrl, "bad\r\nid"));

    var cstat = http::CacheStatusEntry { .. };
    assert(cstat.cache_name.try_set("cdn") && cstat.detail.try_set("hit\"bad"));
    var cs_out: u8[..64] = [];
    assert(http::format_cache_status(cstat, cs_out) && core::contains(cs_out[..], "\"hit\\\"bad\""));
    assert(!http::parse_security_txt("Contact: javascript:alert(1)\nExpires: 2027-01-01T00:00:00Z\n").is_valid);

    let ma_big, ok_ma1 = http_internal::parse_hsts_max_age("99999999999999999999999999999999999");
    assert(ok_ma1 && ma_big == 9223372036854775807);
    let ma_pad, ok_ma2 = http_internal::parse_hsts_max_age("\"00000000000000000000000000000000000031536000\"");
    assert(ok_ma2 && ma_pad == 31536000);
}

fn probe_137_172_196_h3_proxy() {
    var ph = http::HeaderMap { .. };
    assert(http::append_header(ph, "Host", "a.example.com") && http::append_header(ph, "Host", "b.example.com"));
    assert(!proxy_internal::has_consistent_framing_headers(ph));
    var ph_empty = http::HeaderMap { .. };
    assert(http::append_header(ph_empty, "Host", "   "));
    assert(!proxy_internal::has_consistent_framing_headers(ph_empty));

    var h3_sess = http3::h3_edge_open();
    assert(h3_sess.slot_idx >= 0);
    defer http3::h3_edge_close(h3_sess);
    assert(!http3::reap_oldest_finished_stream(-1) && !http3::reap_oldest_finished_stream(h3_sess.slot_idx));

    // #196: HTTP/3 QPACK close_connection releases blocked stream slots
    let h3_cfg = rfc::H3Settings { qpack_blocked_streams: 8, .. };
    var h3c = http3::new_server_connection(h3_cfg);
    assert(http3::qpack_block_stream(h3c.qpack_table, 4, 1, "\x00\x00\x80", false, 0));
    assert(h3c.qpack_table.blocked_streams.len == 1);
    http3::close_connection(h3c);
    assert(h3c.qpack_table.blocked_streams.len == 0 && h3c.state == http3::ConnState.Closed);
}

fn probe_205_to_212_headers_hsts_cache() {
    // #205 & #206: HeaderMap.get_combined obeys caller cap; Incremental rejects overflow/multi
    var hm = http::HeaderMap { .. };
    assert(http::append_header(hm, "Incremental", "?1"));
    var pad_inc: u8[..300] = [];
    for _ in 270 { pad_inc.push('x'); }
    assert(http::append_header(hm, "Incremental", pad_inc[..]));
    assert(!http::is_incremental_requested(hm));
    var tiny_comb: u8[..16] = [];
    assert(!hm.get_combined("Incremental", tiny_comb, 16) && tiny_comb.len == 0);
    var hm_ok = http::HeaderMap { .. };
    assert(http::append_header(hm_ok, "Incremental", "?1") && http::is_incremental_requested(hm_ok));

    // #207 & #208: HSTS canonical URL upgrade and fail-closed HstsUpgradeLayer
    var hsts = http::HstsUpgradeLayer { now_sec: 1000, .. };
    assert(http::hsts_cache_update(hsts.cache, "example.com", "max-age=3600", 1000));
    check_hsts_variant(hsts.cache, " http://example.com/a", "https://example.com/a");
    check_hsts_variant(hsts.cache, "ht\ttp://example.com/a", "https://example.com/a");
    check_hsts_variant(hsts.cache, "http://exa\tmple.com/a", "https://example.com/a");
    check_hsts_variant(hsts.cache, "http:\\\\example.com/a", "https://example.com/a");
    check_hsts_variant(hsts.cache, "http:/example.com/a", "https://example.com/a");
    check_hsts_variant(hsts.cache, "http:example.com/a", "https://example.com/a");

    var max_url: u8[..2048] = "http://example.com/";
    while max_url.len < 2048 { max_url.push('a'); }
    var req_hsts = http::new_get(max_url[..]);
    var res_hsts = http::Response { .. };
    assert(hsts.on_request(req_hsts, res_hsts) == core::LayerVerdict.Abort { err_code: rfc::STATUS_URI_TOO_LONG });
    assert(req_hsts.url[..] == max_url[..]);

    // #209: targeted Cache-Control retains no-cache and must-revalidate alongside max-age
    var cc_hdrs = http::HeaderMap { .. };
    assert(http::append_header(cc_hdrs, "CDN-Cache-Control", "max-age=60, no-cache=\"Auth\", must-revalidate"));
    let parsed_cc = http::parse_targeted_cache_control_headers(cc_hdrs, "CDN");
    assert(
        (parsed_cc.flags & http::CC_HAS_MAX_AGE) != 0 &&
        (parsed_cc.flags & http::CC_NO_CACHE) != 0 &&
        (parsed_cc.flags & http::CC_MUST_REVALIDATE) != 0,
    );

    // #210: dictionary matching fails closed on empty eff_url, now_sec <= 0, or expired TTL
    var dcache = http::DictionaryCache { .. };
    let dict_seed = "shared-dictionary-payload-for-regression-test-210";
    let dict_sha = core::sha256(dict_seed);
    assert(http::dictionary_cache_insert(dcache, "https://cdn.example.com", "/js/*", "v1", dict_seed, 3600, 1000));
    assert(http::find_matching_dict_entry(dcache, dict_sha[..], "", 1100) == -1);
    assert(http::find_matching_dict_entry(dcache, dict_sha[..], "https://evil.test/js/a.js", 1100) == -1);
    assert(http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/js/a.js", 0) == -1);
    assert(http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/js/a.js", 1700000000) == -1);
    assert(http::find_matching_dict_entry(dcache, dict_sha[..], "https://cdn.example.com/js/a.js", 1100) == 0);

    // #211 & #212: Cache-Groups SF escaping/CRLFs and CASPer transactional rollback
    var cg_tags: http::CacheGroupTag[..4] = [];
    var cg_esc = http::CacheGroupTag { .. };
    assert(cg_esc.name.try_set("a\"b\\c") && cg_tags.try_push(cg_esc));
    assert(http::cache_group_list_wire_len(cg_tags[..]) == 9);
    var cg_wire: u8[..64] = [];
    assert(http::serialize_cache_group_list(cg_tags[..], cg_wire) && cg_wire[..] == "\"a\\\"b\\\\c\"");
    var cg_bad: http::CacheGroupTag[..2] = [];
    var cg_crlf = http::CacheGroupTag { .. };
    assert(cg_crlf.name.try_set("bad\r\nid") && cg_bad.try_push(cg_crlf));
    assert(http::cache_group_list_wire_len(cg_bad[..]) == -1);
    var cg_out: u8[..64] = "keep";
    assert(!http::serialize_cache_group_list(cg_bad[..], cg_out) && cg_out[..] == "keep");

    var casper = http::CasperSet { .. };
    assert(casper.keys.try_push(999));
    assert(!http::decode_casper_cookie("invalid!cookie", casper) && casper.keys.len == 0);
}

fn probe_213_to_219_bhttp_range_upload_req() {
    // #213 & #214: BHTTP origin-form containing :// in query, strict authority, dict ID check
    var breq = http::BhttpRequest { .. };
    assert(breq.method.try_set("GET") && breq.scheme.try_set("https"));
    assert(breq.authority.try_set("proxy.example.com"));
    assert(breq.target.try_set("/proxy?next=https://example.com"));
    var b_wire: u8[..8192] = [];
    let b_len = http::bhttp_encode_request(breq, b_wire);
    assert(b_len > 0);
    var b_dec = http::BhttpRequest { .. };
    assert(http::bhttp_decode_request(b_wire[..b_len], b_dec));
    assert(b_dec.target[..] == "/proxy?next=https://example.com");

    var bad_auth = http::BhttpRequest { .. };
    assert(bad_auth.method.try_set("GET") && bad_auth.scheme.try_set("https"));
    assert(bad_auth.authority.try_set("user@evil.test/x") && bad_auth.target.try_set("/"));
    assert(http::bhttp_encode_request(bad_auth, b_wire) == -1);

    var dreq = http::new_get("https://cdn.example.com/app.js");
    let dsha = core::sha256("dict");
    var dsha_b64: u8[..64] = [];
    http::format_available_dictionary_header(dsha_b64, dsha);
    http::set_header(dreq, "Accept-Encoding", "dcz");
    http::set_header(dreq, "Available-Dictionary", dsha_b64[..]);
    let _, ok_neg = http_internal::negotiate_compression_dictionary(dreq, dsha, "bad\r\nid");
    assert(!ok_neg);

    // #215, #216, #217: BMH bounds, Range resource_len check, >2^63 resume tracker
    var bmh_tbl: u16[256] = [0; 256];
    http::build_bmh_shift_table("ll", bmh_tbl);
    assert(http::bmh_find("hello", "ll", bmh_tbl, -5) == -1);
    assert(http::bmh_find("hello", "ll", bmh_tbl, 9223372036854775806) == -1);
    assert(http::bmh_find("hello", "ll", bmh_tbl, 0) == 2);

    var bad_rs = http::RangeSet { is_satisfiable: true, .. };
    assert(bad_rs.ranges.try_push(http::NormalizedRange { start: 0, end_pos: 99 }));
    var r_st: i32 = 0;
    var r_hdrs = http::HeaderMap { .. };
    var r_body: u8[>..] = [];
    var cb_ran = false;
    http::serve_range_set(bad_rs, 50, "text/plain", r_st, r_hdrs, r_body) { off, plen, dst =>
        if off >= 0 && plen >= 0 {
            dst.clear();
            cb_ran = true;
        }
    };
    assert(r_st == 416 && !cb_ran);

    var rtr = http::RangeResumeTracker {
        bytes_received: 9223372036854775808,
        total_length:   1000,
        resumable:      true,
        ..
    };
    assert(rtr.etag.try_set("\"v1\""));
    var rtr_hdrs = http::HeaderMap { .. };
    assert(!http::build_range_resume_headers(rtr, rtr_hdrs));

    // #218 & #219: ResumableUpload offset bounds & URL reset; Request secret wipe & bearer cap
    var up_st = http::init_resumable_upload(100);
    up_st.offset = 20;
    var r_reg = http::Response { status_code: 204, .. };
    http::set_header(r_reg.headers, rfc::HEADER_UPLOAD_OFFSET, "10");
    assert(!http::handle_chunk_response(r_reg, up_st));
    http::set_header(r_reg.headers, rfc::HEADER_UPLOAD_OFFSET, "105");
    assert(!http::handle_chunk_response(r_reg, up_st));

    var up_req = http::new_post("https://old.example.com/u");
    var huge_url: u8[..2100] = [];
    for _ in 2100 { huge_url.push('u'); }
    assert(!http::format_upload_creation_request(up_req, huge_url[..], "", false));
    assert(up_req.url.len == 0);

    var sec_req = http::new_post("https://auth.example.com/login");
    var dto = SecretPayloadDto { .. };
    assert(dto.token.val.try_set("secret-999"));
    assert(http::json_secret(sec_req, dto) && sec_req.is_secret_body);
    sec_req.set_stream_body("plain");
    assert(!sec_req.is_secret_body && sec_req.body[..] == "plain");

    var huge_tok: u8[..4200] = [];
    for _ in 4200 { huge_tok.push('t'); }
    sec_req.bearer("valid-tok");
    assert(sec_req.has_header("Authorization"));
    sec_req.bearer(huge_tok[..]);
    assert(!sec_req.has_header("Authorization"));
}

// ---- Net, Drivers, Async I/O (#138-#171, #162) ----------------------------

fn probe_138_to_171_net_and_drivers() {
    var p_tiny: u8[..20] = [];
    assert(!net::format_connect_udp_path(p_tiny, "example.com", 443) && p_tiny.len == 0);
    var p_inj: u8[..256] = [];
    assert(!net::format_connect_udp_path(p_inj, "evil.com/80?x=1", 443) && p_inj.len == 0);
    var p_v6: u8[..256] = [];
    assert(net::format_connect_udp_path(p_v6, "2001:db8::1", 443));
    assert(p_v6[..] == "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/");
    let bad_tun = net::new_connect_udp_tunnel("not a url", "example.com", 443);
    var m_hdrs = http::HeaderMap { .. };
    var m_path: u8[..256] = [];
    assert(!net::build_masque_connect_request(bad_tun, m_hdrs, m_path));

    var dec_host: u8[..256] = [];
    assert(!net_internal::decode_connect_udp_target_host("evil.com%3A8080", dec_host));
    assert(net_internal::decode_connect_udp_target_host("2001%3Adb8%3A%3A1", dec_host));
    assert(dec_host[..] == "2001:db8::1");

    var long_site: u8[..300] = [];
    for _ in 270 { long_site.push('a'); }
    let nik_ovf = net::new_network_isolation_key(long_site[..], "https://b.test");
    assert(nik_ovf.overflowed && !nik_ovf.is_empty && !net::network_isolation_key_equals(nik_ovf, nik_ovf));
    assert(net::new_network_isolation_key("https://a{b}.test", "https://c.test").overflowed);
    var part_tiny: u8[..8] = [];
    let nik_ok = net::new_network_isolation_key("https://a.test", "https://b.test");
    assert(!net::format_partitioned_key(nik_ok, "base", part_tiny) && part_tiny.len == 0);

    let _, _, ok_a1 = net::parse_authority_host_port("trusted.com@127.0.0.1:443", 443, net::PortRequirement.Required);
    let _, _, ok_a2 = net::parse_authority_host_port("evil.com/path:443", 443, net::PortRequirement.Required);
    let _, cport, ok_a3 = net::parse_authority_host_port("ok.example.com:443", 443, net::PortRequirement.Required);
    assert(!ok_a1 && !ok_a2 && ok_a3 && cport == 443);
    var conn_out: u8[..1024] = "KEEP";
    assert(!net::build_http_connect_request("bad\r\nhost", 443, "", "ua", conn_out) && conn_out[..] == "KEEP");

    let _, _, cerr = net_internal::parse_connect_response_block(
        "HTTP/1.1 200 Connection Established\r\nContent-Length: 5\r\n\r\n",
    );
    assert(cerr != net::ConnectTunnelError.None);

    var s_tgt = net::SocksTarget { .. };
    var s5_pkt: u8[..64] = [];
    assert(s5_pkt.try_push(10) && s5_pkt.try_append("0x7f000001") && s5_pkt.try_push(0) && s5_pkt.try_push(80));
    assert(net_internal::decode_socks5_atyp_domain(s5_pkt[..], 0, s_tgt) != net::SocksParseStatus.Ok);

    let _, ok_hx = net_internal::parse_hex_u16("0x1");
    let hx_ok, ok_hx2 = net_internal::parse_hex_u16("1a2b");
    assert(!ok_hx && ok_hx2 && hx_ok == 0x1a2b);
    var p2_hdr = net::ProxyHeader { .. };
    var p2_off: i64 = 0;
    let dup_ssl: u8[16] = [
        0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
    ];
    assert(!net_internal::parse_proxy_v2_tlvs(dup_ssl[..], p2_off, dup_ssl.len, p2_hdr));
}

fn probe_accel_pool_and_drivers_net() {
    var pool = net::new_stream_pool(16, 4);
    var long_host: u8[..300] = [];
    for _ in 270 { long_host.push('h'); }
    let bad_ep = net::new_origin_endpoint(long_host[..], 443);
    let bad_pk = net::PoolKey { origin_endpoint: bad_ep, .. };
    assert(bad_ep.overflowed && net::register_connection(pool, bad_pk, net::NegotiatedProtocol.Http11, "127.0.0.1", 1, 1000) < 0);

    var c_exh = net::PooledConnection { conn_id: 1, active_allocations: 1, source_exhausted: true, .. };
    assert(!net::is_connection_healthy(c_exh, 1000, false, 60000000000, 60000000000) && c_exh.no_new_exchanges);

    var bp = net::BackPressure { closed: true, .. };
    var cork = core::new_cork_buffer();
    let w_sent, w_poll = net::async_socket_write(999, cork, bp, "abc");
    assert(w_sent == 0 && !w_poll);

    var seed: u64 = 0xFFFFFFFFFFFFFFF0;
    let r1 = net::uniform_random(seed, 0, 1000000);
    let s1 = seed;
    let r2 = net::uniform_random(seed, 0, 1000000);
    assert(s1 != 0xFFFFFFFFFFFFFFFF && seed != s1 && (r1 != r2 || seed != 0xFFFFFFFFFFFFFFFF));

    var mgr = net::AttemptManager { .. };
    for _ in 6 {
        let ep = net::new_dns_candidate(net::AddressFamily.IPv6, "2001:db8::1", 443);
        let _ = mgr.pending_candidates.try_push(ep);
    }
    for _ in 4 { assert(net_internal::launch_next_candidate_attempt(mgr, 1000)); }
    for i in mgr.attempts.len { mgr.attempts[i].state = net::AttemptState.Failed; }
    assert(net_internal::launch_next_candidate_attempt(mgr, 2000) && mgr.current_attempt_idx == 5);

    // #170 & #162: apply_socket_options works on real socket & rejects bad fd; tcp_send2 guard
    let lfd = net::tcp_listen("127.0.0.1", 0);
    assert(lfd > 0);
    defer net::tcp_close(lfd);
    let sopts = net_internal::SocketOptions { .. };
    assert(net_internal::apply_socket_options(lfd, sopts) && !net_internal::apply_socket_options(-1, sopts));
    assert(net::tcp_send2(-1, "a", "b") == 0);

    var xring = net_internal::XskRingState { mask: 127, prod_head: 120, cons_head: 120, .. };
    let addrs: u64[4] = [10, 20, 30, 40];
    assert(net_internal::xsk_fill_ring_enqueue_burst(xring, addrs[..]) == 4 && xring.entries[56] == 10);
    var xs1, xok1 = net_internal::af_xdp_open_loopback();
    assert(xok1);
    let xs1_copy = xs1;
    net_internal::af_xdp_close(xs1);
    var xs2, xok2 = net_internal::af_xdp_open_loopback();
    assert(xok2 && xs2.fd != xs1_copy.fd);
    net_internal::af_xdp_close(xs2);

    var accel = net::ReactorAccelRuntime { .. };
    let udata_ext = net::reactor_readiness_udata(accel, 2050);
    let slot_m, ok_m = net::filter_readiness_udata_gen(accel, udata_ext);
    let _, ok_zero = net::filter_readiness_udata_gen(accel, 2050);
    net::reactor_reset_accel_slot(accel, 2050);
    let _, ok_stale = net::filter_readiness_udata_gen(accel, udata_ext);
    assert(ok_m && slot_m == 2050 && !ok_zero && !ok_stale);

    var ustate = net_internal::RingQueueState { .. };
    var ucqes: net_internal::UringCqe[..32] = [];
    let big_sqe = net_internal::UringSqe { len: 3000000000, .. };
    assert(!net_internal::record_sqe_submission(ustate, big_sqe, ucqes));
    let big_rio = net_internal::RioBufferDescriptor { offset: 5000000000, length: 64, .. };
    assert(net_internal::rio_submit_send(1, big_rio, 1) == -1);
    assert(!net_internal::dpdk_tx_packet_push(999, 0, "hi"));

    var wbuf: u8[..4096] = "payload";
    assert(net_internal::flush_socket_writes(-1, wbuf) == -1 && wbuf.len == 7);
    let el_cfg = net_internal::auto_transport_driver_config();
    var el = net::new_event_loop(el_cfg);
    net::close_event_loop(el);
    assert(!net::bind_connection(el, 10, 7001, core::PollInterest.Read));

    var hl = goose_io::HostLoop { .. };
    hl.out_free_runs.push(goose_io::FreeByteRun { off: 0, cap: 64 });
    hl.out_free_runs.push(goose_io::FreeByteRun { off: 128, cap: 64 });
    goose_io::pool_free_run(hl, 64, 64);
    assert(hl.out_free_runs.len == 1 && hl.out_free_runs[0].cap == 192);

    let p1, ok_p1 = net::alloc_virtual_pipe_slot();
    assert(ok_p1);
    let gen1 = net::g_virtual_pipes[p1 as i64].generation;
    net::free_virtual_pipe_slot(p1);
    let p2, ok_p2 = net::alloc_virtual_pipe_slot();
    assert(ok_p2 && p2 == p1 && net::g_virtual_pipes[p2 as i64].generation != gen1);
    net::free_virtual_pipe_slot(p2);
}

fn main() {
    probe_53_54_83_core_basics();
    probe_84_85_86_94_95_url_and_origin();
    probe_87_to_93_zstd_io_duration();
    probe_197_204_core_new();
    print("CODE_SCAN_CORE_OK");

    probe_74_to_82_client_cookie();
    probe_80_81_82_cookie();
    probe_96_to_99_grpc();
    probe_176_177_ech();
    probe_178_179_cookie_scheme();
    probe_180_to_182_cookie_export_partition();
    print("CODE_SCAN_CLIENT_COOKIE_GRPC_OK");

    probe_103_to_116_http_core();
    probe_117_to_136_http_ext();
    probe_137_172_196_h3_proxy();
    probe_205_to_212_headers_hsts_cache();
    probe_213_to_219_bhttp_range_upload_req();
    print("CODE_SCAN_HTTP_H3_PROXY_OK");

    probe_138_to_171_net_and_drivers();
    probe_accel_pool_and_drivers_net();
    print("CODE_SCAN_NET_OK");
}

// CHECK: CODE_SCAN_CORE_OK
// CHECK-NEXT: CODE_SCAN_CLIENT_COOKIE_GRPC_OK
// CHECK-NEXT: CODE_SCAN_HTTP_H3_PROXY_OK
// CHECK-NEXT: CODE_SCAN_NET_OK

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression tests for client hop security fixes (alerts #1425-#1436).
// RUN: goose build -O0 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace client = wing_client;
namespace client_internal = wing_client_internal;
namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn seed_cached_200(session: client::Client&, eff_url: const u8[:], body: const u8[:], now_sec: i64) {
    var req = http::new_request("GET", eff_url);
    var resp = http::Response { status_code: rfc::STATUS_OK, .. };
    http::set_header(resp, "Cache-Control", "public, max-age=3600");
    resp.body.append(body);
    var ts = http::CacheTimestamps { request_sec: now_sec, response_sec: now_sec, now_sec: now_sec, .. };
    let _ = session.cache.on_response(req, resp, ts, -1);
}

fn test_1425_preflight_ssrf_blocks_cache(t: lit::T&) {
    var session = client::new_client();
    session.enable_cache = true;
    session.virtual_clock_us = 1700000000000000;
    let now_sec = div_euclid(client::effective_clock_us(session), 1000000);
    seed_cached_200(session, "http://127.0.0.1/secret", "cached-secret", now_sec);

    let req = http::new_request("GET", "http://127.0.0.1/secret");
    var raw_url: u8[..2048] = [];
    let _ = raw_url.try_set("http://127.0.0.1/secret");
    var ts = http::CacheTimestamps { request_sec: now_sec, now_sec: now_sec, .. };
    var ctx = client_internal::RequestExecutionContext { .. };
    var out_resp = http::Response { .. };
    var out_err = http::Error { .. };
    var reval_idx: i64 = -1;
    var noop = wire::NoOpStage {};
    var arena = http::OverflowArena { .. };

    let v = client_internal::run_client_preflight_stages(
        session, req, raw_url, ts, ctx, out_resp, out_err, reval_idx, noop, arena,
    );
    let code = match v { Abort ab => ab.err_code, _ => 0 };
    t.assert_eq(code, rfc::STATUS_FORBIDDEN as u16, "SSRF guard must abort with 403");
    t.assert_eq(out_resp.body.len, 0, "cached body must not be served");
    t.assert_false(http::ok(out_err), "error must be populated");

    var h_session = client::new_client();
    h_session.enable_cache = true;
    h_session.https_only = true;
    h_session.virtual_clock_us = 1700000000000000;
    seed_cached_200(h_session, "http://example.com/cached", "plain-cached", now_sec);

    let h_req = http::new_request("GET", "http://example.com/cached");
    var h_raw_url: u8[..2048] = [];
    let _ = h_raw_url.try_set("http://example.com/cached");
    var h_ctx = client_internal::RequestExecutionContext { .. };
    var h_resp = http::Response { .. };
    var h_err = http::Error { .. };
    var h_reval: i64 = -1;

    let hv = client_internal::run_client_preflight_stages(
        h_session, h_req, h_raw_url, ts, h_ctx, h_resp, h_err, h_reval, noop, arena,
    );
    let hcode = match hv { Abort ab => ab.err_code, _ => 0 };
    t.assert_eq(hcode, rfc::STATUS_BAD_REQUEST as u16, "https_only must abort with 400");
    t.assert_eq(h_resp.body.len, 0, "cached body must not be served on https_only violation");
}

fn test_1426_samesite_lax_subframe_and_unsafe(t: lit::T&) {
    var session = client::new_session();
    session.virtual_clock_us = 1700000000000000;
    let now_us = client::effective_clock_us(session);
    cookie::set_cookie_header(
        session.jar,
        "https://victim.example/res",
        "lax_sid=secret; Path=/; Secure; SameSite=Lax",
        now_us,
    );
    cookie::set_cookie_header(
        session.jar,
        "https://victim.example/res",
        "none_sid=ok; Path=/; Secure; SameSite=None",
        now_us,
    );
    cookie::set_cookie_header(
        session.jar,
        "https://victim.example/res",
        "def_sid=recent; Path=/; Secure",
        now_us,
    );
    let u, _ = url::parse("https://victim.example/res");

    var sub_ctx = client_internal::RequestExecutionContext {
        site_for_cookies: cookie::site_for_cookies_from_url("https://victim.example/res"),
        is_main_frame:    false,
        ..
    };
    let ss_sub = cookie::SameSiteCookieContext {
        context_type: cookie::SameSiteContextType.SameSiteLax,
        ..
    };
    client_internal::prepare_hop_cookie_header(session, sub_ctx, u, ss_sub, true);
    let sub_cookie = http::find_header(sub_ctx.headers, "Cookie");
    t.assert_false(goose_core::contains(sub_cookie, "lax_sid=secret"), "subframe must not get Lax");
    t.assert_false(goose_core::contains(sub_cookie, "def_sid=recent"), "subframe must not get Default");
    t.assert_true(goose_core::contains(sub_cookie, "none_sid=ok"), "subframe keeps None");

    var unsafe_ctx = client_internal::RequestExecutionContext {
        site_for_cookies: cookie::site_for_cookies_from_url("https://victim.example/res"),
        is_main_frame:    true,
        ..
    };
    let ss_unsafe = cookie::SameSiteCookieContext {
        context_type: cookie::SameSiteContextType.SameSiteLaxMethodUnsafe,
        ..
    };
    client_internal::prepare_hop_cookie_header(session, unsafe_ctx, u, ss_unsafe, false);
    let unsafe_cookie = http::find_header(unsafe_ctx.headers, "Cookie");
    t.assert_false(goose_core::contains(unsafe_cookie, "lax_sid=secret"), "unsafe must not get Lax");
    t.assert_true(
        goose_core::contains(unsafe_cookie, "def_sid=recent"),
        "main-frame unsafe POST keeps recent Default cookie without cross-site hop",
    );

    var xhop_ctx = client_internal::RequestExecutionContext {
        site_for_cookies: cookie::site_for_cookies_from_url("https://victim.example/res"),
        is_main_frame:    true,
        ..
    };
    let ss_xhop = cookie::SameSiteCookieContext {
        context_type:       cookie::SameSiteContextType.SameSiteLaxMethodUnsafe,
        had_cross_site_hop: true,
        ..
    };
    client_internal::prepare_hop_cookie_header(session, xhop_ctx, u, ss_xhop, false);
    let xhop_cookie = http::find_header(xhop_ctx.headers, "Cookie");
    t.assert_false(
        goose_core::contains(xhop_cookie, "def_sid=recent"),
        "main-frame unsafe POST with cross-site hop drops Default cookie",
    );

    var main_ctx = client_internal::RequestExecutionContext {
        site_for_cookies: cookie::site_for_cookies_from_url("https://victim.example/res"),
        is_main_frame:    true,
        ..
    };
    client_internal::prepare_hop_cookie_header(session, main_ctx, u, ss_sub, true);
    let main_cookie = http::find_header(main_ctx.headers, "Cookie");
    t.assert_true(goose_core::contains(main_cookie, "lax_sid=secret"), "main-frame safe GET gets Lax");
}

fn test_1427_secret_body_not_rewindable(t: lit::T&) {
    let session = client::new_session();
    let u, _ = url::parse("https://api.example.com/login");

    var sec_req = http::new_request("POST", "https://api.example.com/login");
    sec_req.is_secret_body = true;
    sec_req.rewindable = true;
    let _ = sec_req.rewind_buf.try_set("secret-payload");
    let sec_ctx = client_internal::init_execution_context(session, sec_req, u);
    t.assert_false(sec_ctx.rewindable, "secret request must not be rewindable");
    t.assert_eq(sec_ctx.body.len, 0, "secret rewind_buf must not populate ctx.body");

    var non_rew = http::new_request("POST", "https://api.example.com/upload");
    non_rew.rewindable = false;
    let _ = non_rew.rewind_buf.try_set("should-not-copy");
    let non_ctx = client_internal::init_execution_context(session, non_rew, u);
    t.assert_false(non_ctx.rewindable, "non-rewindable request stays non-rewindable");
    t.assert_eq(non_ctx.body.len, 0, "rewind_buf ignored when rewindable=false");

    var ok_rew = http::new_request("POST", "https://api.example.com/retry");
    ok_rew.rewindable = true;
    let _ = ok_rew.rewind_buf.try_set("ok-payload");
    let ok_ctx = client_internal::init_execution_context(session, ok_rew, u);
    t.assert_true(ok_ctx.rewindable, "non-secret rewindable request stays rewindable");
    t.assert_bytes_eq(ok_ctx.body[..], "ok-payload", "rewind_buf copied when allowed");
}

fn test_1428_referrer_sanitization(t: lit::T&) {
    let u, _ = url::parse("https://b.example/api");

    var off_sess = client::new_session();
    off_sess.enable_referer = false;
    var off_req = http::new_request("GET", "https://b.example/api");
    http::set_header(off_req, "Referer", "https://a.example/page");
    let off_ctx = client_internal::init_execution_context(off_sess, off_req, u);
    t.assert_eq(http::find_header(off_ctx.headers, "Referer").len, 0, "disabled referer stripped");
    t.assert_eq(off_ctx.current_referrer.len, 0, "disabled current_referrer cleared");

    var on_sess = client::new_session();
    on_sess.enable_referer = true;
    var big_ref: u8[..2300] = [];
    let _ = big_ref.try_append("https://a.example/");
    for _ in 2200 {
        let _ = big_ref.try_push('x');
    }
    var big_req = http::new_request("GET", "https://b.example/api");
    http::set_header(big_req, "Referer", big_ref[..]);
    let big_ctx = client_internal::init_execution_context(on_sess, big_req, u);
    t.assert_eq(http::find_header(big_ctx.headers, "Referer").len, 0, "oversized referer stripped");
    t.assert_eq(big_ctx.current_referrer.len, 0, "oversized current_referrer cleared");

    var bad_req = http::new_request("GET", "https://b.example/api");
    http::set_header(bad_req, "Referer", "not-a-valid-url");
    let bad_ctx = client_internal::init_execution_context(on_sess, bad_req, u);
    t.assert_eq(http::find_header(bad_ctx.headers, "Referer").len, 0, "malformed referer stripped");
    t.assert_eq(bad_ctx.current_referrer.len, 0, "malformed current_referrer cleared");

    var good_req = http::new_request("GET", "https://b.example/api");
    http::set_header(good_req, "Referer", "https://user:pass@a.example/secret?k=1#frag");
    let good_ctx = client_internal::init_execution_context(on_sess, good_req, u);
    t.assert_bytes_eq(
        http::find_header(good_ctx.headers, "Referer"),
        "https://a.example",
        "cross-origin referer stripped to origin",
    );
}

fn test_1429_effective_url_overflow_fails_closed(t: lit::T&) {
    var base_big: u8[..1500] = [];
    let _ = base_big.try_append("https://example.com/");
    for _ in 1400 {
        let _ = base_big.try_push('a');
    }
    let _ = base_big.try_push('/');
    var rel_big: u8[..1000] = [];
    for _ in 800 {
        let _ = rel_big.try_push('b');
    }
    var empty_q: http::QueryItem[..1] = [];
    var out_url: u8[..2048]           = [];
    let ok_url = client_internal::build_effective_url(base_big[..], rel_big[..], empty_q[..], out_url);
    t.assert_false(ok_url, "oversized effective URL returns false");
    t.assert_eq(out_url.len, 0, "out_url cleared on failure");

    var small_buf: u8[..48] = [];
    let _ = small_buf.try_append("https://ex.com/path#frag");
    var qitems: http::QueryItem[..1] = [];
    var qi = http::QueryItem { .. };
    let _ = qi.key.try_set("k");
    let _ = qi.value.try_set("012345678901234567890123456789");
    let _ = qitems.try_push(qi);
    let ok_q = client_internal::append_query_params_preserving_fragment(small_buf, qitems[..]);
    t.assert_false(ok_q, "overflowing query append returns false");
    t.assert_bytes_eq(small_buf[..], "https://ex.com/path#frag", "small_buf rolled back");

    var cli = client::new_client("https://example.com");
    var req = http::new_request("GET", "/search");
    var seg_val: u8[..256] = [];
    for _ in 250 {
        let _ = seg_val.try_push('q');
    }
    for _ in 10 {
        var bqi = http::QueryItem { .. };
        let _ = bqi.key.try_set("x");
        let _ = bqi.value.try_set(seg_val[..]);
        let _ = req.query_params.try_push(bqi);
    }
    let _, err = client::execute_request(cli, req);
    t.assert_false(http::ok(err), "execute_request rejects oversized query URL");
    t.assert_eq(err.code, rfc::STATUS_BAD_REQUEST, "returns 400 Bad Request");
}

fn test_1430_dpop_blocked_on_cleartext_http(t: lit::T&) {
    var session = client::new_client("http://api.example.com");
    session.dpop.has_key = true;
    session.dpop.private_key = [0x42 as u8; 32];
    let _ = session.dpop.last_nonce.try_set("secret-dpop-nonce");

    let http_url, _ = url::parse("http://api.example.com/data");
    var ctx_auth = client_internal::RequestExecutionContext { .. };
    let _ = ctx_auth.current_method.try_set("GET");
    let _ = ctx_auth.url_chain.try_push(http_url);
    http::set_header(ctx_auth.headers, "Authorization", "DPoP tok-abc");
    var tok_buf: u8[..4096] = [];
    t.assert_false(
        client_internal::resolve_dpop_token_for_hop(session, ctx_auth, http_url, "DPoP tok-abc", tok_buf),
        "resolve_dpop_token_for_hop rejects http:// with Authorization: DPoP",
    );
    client_internal::apply_client_early_data_and_dpop_headers(session, ctx_auth, http_url, 1700000000);
    t.assert_eq(http::find_header(ctx_auth.headers, "DPoP").len, 0, "no DPoP header on cleartext HTTP");

    var ctx_empty = client_internal::RequestExecutionContext { .. };
    let _ = ctx_empty.current_method.try_set("GET");
    let _ = ctx_empty.url_chain.try_push(http_url);
    client_internal::apply_client_early_data_and_dpop_headers(session, ctx_empty, http_url, 1700000000);
    t.assert_eq(
        http::find_header(ctx_empty.headers, "DPoP").len,
        0,
        "no DPoP nonce proof on cleartext HTTP with empty access_token",
    );

    let loop_url, _ = url::parse("http://127.0.0.1:8080/data");
    var ctx_loop = client_internal::RequestExecutionContext { .. };
    let _ = ctx_loop.current_method.try_set("GET");
    let _ = ctx_loop.url_chain.try_push(loop_url);
    http::set_header(ctx_loop.headers, "Authorization", "DPoP tok-abc");
    client_internal::apply_client_early_data_and_dpop_headers(session, ctx_loop, loop_url, 1700000000);
    t.assert_gt(http::find_header(ctx_loop.headers, "DPoP").len, 0, "DPoP allowed on loopback HTTP");
}

fn test_1431_retry_after_redirect_host(t: lit::T&) {
    var cli = client::new_client("https://origin.example");
    cli.virtual_clock_us = 1700000000000000;
    let _ = client::add_retry(cli.pipeline, 2, true);
    let _ = client::mock_route(cli, "GET", "https://origin.example/go", 302, "");
    client::add_mock_header(cli, "Location", "https://other.example/limit");
    let _ = client::mock_route(cli, "GET", "https://other.example/limit", 429, "{}");
    client::add_mock_header(cli, "Retry-After", "120");

    let start_clk = cli.virtual_clock_us;
    let resp, _ = cli.get("/go");
    t.assert_eq(resp.status_code, 429, "followed redirect to 429");
    t.assert_eq(cli.virtual_clock_us, start_clk, "retry loop stopped without sleeping on broken redirect host");
    let now_ns = goose_core::mul_sat_i64(client::effective_clock_us(cli), 1000);
    t.assert_true(
        net::is_host_circuit_broken(cli.circuit_breaker, "other.example", now_ns),
        "final redirect host must be circuit broken",
    );
    t.assert_false(
        net::is_host_circuit_broken(cli.circuit_breaker, "origin.example", now_ns),
        "initial host must not be circuit broken",
    );

    let resp2, err2 = cli.get("/go");
    t.assert_eq(resp2.status_code, rfc::STATUS_SERVICE_UNAVAILABLE, "subsequent redirect hop to broken host returns 503");
    t.assert_bytes_eq(err2.stage[..], "circuit_breaker", "subsequent redirect hop blocked by circuit_breaker");
}

fn test_1435_digest_state_not_corrupted_on_reject(t: lit::T&) {
    var session = client::new_client("https://auth.example.com");
    session.allow_legacy_md5_digest = false;
    session.creds.has_credentials = true;
    let _ = session.creds.username.try_set("alice");
    let _ = session.creds.password.try_set("secret");
    let _ = session.creds.cnonce.try_set("0a4f113b");
    session.creds.last_digest.valid = true;
    let _ = session.creds.last_digest.realm.try_set("api");
    let _ = session.creds.last_digest.nonce.try_set("good-sha256-nonce");
    let _ = session.creds.last_digest.algorithm.try_set("SHA-256");
    let _ = session.creds.last_digest.qop.try_set("auth");
    session.creds.nonce_counter = 5;

    let u, _ = url::parse("https://auth.example.com/data");
    var ctx = client_internal::RequestExecutionContext { .. };
    let _ = ctx.current_method.try_set("GET");
    var out_hdr: u8[..4096] = [];

    let md5_hdr = "Digest realm=\"api\", nonce=\"evil-md5-nonce\", algorithm=MD5, qop=\"auth\"";
    let ok_md5 = client_internal::compute_401_digest_header(session, ctx, u, md5_hdr, out_hdr);
    t.assert_false(ok_md5, "legacy MD5 challenge rejected");
    t.assert_bytes_eq(
        session.creds.last_digest.nonce[..],
        "good-sha256-nonce",
        "last_digest.nonce preserved on reject",
    );
    t.assert_eq(session.creds.nonce_counter, 5 as u32, "nonce_counter preserved on reject");

    let stale_md5 = "Digest realm=\"api\", nonce=\"stale-md5\", algorithm=MD5, qop=\"auth\", stale=true";
    let ok_stale = client_internal::compute_401_digest_header(session, ctx, u, stale_md5, out_hdr);
    t.assert_false(ok_stale, "stale MD5 downgrade rejected");
    t.assert_bytes_eq(
        session.creds.last_digest.nonce[..],
        "good-sha256-nonce",
        "last_digest.nonce preserved on stale reject",
    );
    t.assert_eq(session.creds.nonce_counter, 5 as u32, "nonce_counter preserved on stale reject");

    let sha_hdr = "Digest realm=\"api\", nonce=\"next-sha256-nonce\", algorithm=SHA-256, qop=\"auth\"";
    let ok_sha = client_internal::compute_401_digest_header(session, ctx, u, sha_hdr, out_hdr);
    t.assert_true(ok_sha, "SHA-256 challenge accepted");
    t.assert_bytes_eq(
        session.creds.last_digest.nonce[..],
        "next-sha256-nonce",
        "last_digest.nonce updated on accepted challenge",
    );
    t.assert_eq(session.creds.nonce_counter, 2 as u32, "nonce_counter reset to 1 then incremented");
}

fn test_1436_dict_origin_validation(t: lit::T&) {
    t.assert_false(client_internal::is_secure_dict_origin(""), "empty rejected");
    t.assert_false(client_internal::is_secure_dict_origin("https://"), "empty https host rejected");
    t.assert_false(client_internal::is_secure_dict_origin("evil.com:8080"), "schemeless rejected");
    t.assert_false(client_internal::is_secure_dict_origin("localhost:8080"), "schemeless localhost rejected");
    t.assert_false(client_internal::is_secure_dict_origin("ftp://example.com"), "ftp rejected");
    t.assert_false(client_internal::is_secure_dict_origin("http://evil.com:8080"), "http non-loopback rejected");
    t.assert_false(
        client_internal::is_secure_dict_origin("http://localhost:80@evil.com"),
        "http userinfo spoof rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("http://localhost@evil.com"),
        "http userinfo rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("http://127.0.0.1:80@evil.com"),
        "http 127 userinfo spoof rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("http://[::1]:80@evil.com"),
        "http v6 userinfo spoof rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("http://localhost\\@evil.com"),
        "http backslash spoof rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("https://user:pass@example.com"),
        "https userinfo rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("https://@example.com"),
        "https bare @ rejected",
    );
    t.assert_false(
        client_internal::is_secure_dict_origin("http://127.0.0.1:notaport"),
        "invalid port rejected",
    );
    t.assert_false(
        client_internal::is_localhost_dict_authority("localhost:80@evil.com"),
        "authority userinfo rejected",
    );
    t.assert_false(
        client_internal::is_localhost_dict_authority("localhost.evil.com"),
        "lookalike host rejected",
    );

    t.assert_true(client_internal::is_secure_dict_origin("https://example.com"), "https accepted");
    t.assert_true(client_internal::is_secure_dict_origin("https://example.com:8443"), "https port accepted");
    t.assert_true(client_internal::is_secure_dict_origin("http://localhost"), "http localhost accepted");
    t.assert_true(client_internal::is_secure_dict_origin("http://localhost:8080"), "http localhost port accepted");
    t.assert_true(client_internal::is_secure_dict_origin("http://127.0.0.1:8080"), "http 127 accepted");
    t.assert_true(client_internal::is_secure_dict_origin("http://[::1]:8080"), "http v6 loopback accepted");
    t.assert_true(client_internal::is_localhost_dict_authority("localhost:8080"), "localhost authority accepted");
}

fn test_1432_1433_1434_secret_paths_smoke(t: lit::T&) {
    var session = client::new_client("https://auth.example.com");
    session.creds.has_credentials = true;
    let _ = session.creds.username.try_set("alice");
    let _ = session.creds.password.try_set("secret");
    let u, _ = url::parse("https://auth.example.com/priv");
    var ctx = client_internal::RequestExecutionContext { .. };
    let _ = ctx.current_method.try_set("GET");
    let _ = ctx.url_chain.try_push(u);
    let ss = cookie::SameSiteCookieContext {
        context_type: cookie::SameSiteContextType.SameSiteStrict,
        ..
    };
    var resp_401 = http::Response { status_code: rfc::STATUS_UNAUTHORIZED, .. };
    http::set_header(resp_401, "WWW-Authenticate", "Basic realm=\"api\"");
    var arena = http::OverflowArena { .. };
    let v_auth = client_internal::stage_client_auth_challenge(session, ctx, u, ss, true, resp_401, arena);
    let is_retry = match v_auth { RetryAuth => true, _ => false };
    t.assert_true(is_retry, "stage_client_auth_challenge returns RetryAuth");
    t.assert_gt(http::find_header(ctx.headers, "Authorization").len, 0, "Authorization populated");

    var dpop_sess = client::new_client("https://auth.example.com");
    dpop_sess.dpop.has_key = true;
    dpop_sess.dpop.private_key = [0x42 as u8; 32];
    var dpop_ctx = client_internal::RequestExecutionContext { .. };
    let _ = dpop_ctx.current_method.try_set("GET");
    let _ = dpop_ctx.url_chain.try_push(u);
    http::set_header(dpop_ctx.headers, "Authorization", "DPoP tok-xyz");
    var resp_dpop = http::Response { status_code: rfc::STATUS_UNAUTHORIZED, .. };
    http::set_header(resp_dpop, "DPoP-Nonce", "fresh-nonce-1");
    let retried_dpop = client_internal::try_handle_early_data_or_dpop_challenge(
        dpop_sess, dpop_ctx, u, ss, true, resp_dpop, arena,
    );
    t.assert_true(retried_dpop, "DPoP nonce challenge retried");
    t.assert_gt(http::find_header(dpop_ctx.headers, rfc::DPOP_HEADER).len, 0, "DPoP proof attached");

    var sec_cli = client::new_client("https://auth.example.com");
    sec_cli.virtual_clock_us = 1700000000000000;
    let _ = client::add_retry(sec_cli.pipeline, 1, true);
    let _ = client::mock_route(sec_cli, "PUT", "https://auth.example.com/token", 503, "");
    var sec_req = http::new_request("PUT", "/token");
    sec_req.is_secret_body = true;
    let r_sec, err_sec = client::execute_request(sec_cli, sec_req);
    t.assert_true(http::ok(err_sec), "secret retry completed without error");
    t.assert_eq(r_sec.status_code, 503, "retried 503 cleanly");
}

fn main() {
    var runner = lit::new_runner("client_hop_security", lit::Verbosity.Verbose);
    lit::run_case(runner, "1425_preflight_ssrf_blocks_cache", test_1425_preflight_ssrf_blocks_cache);
    lit::run_case(runner, "1426_samesite_lax_subframe_and_unsafe", test_1426_samesite_lax_subframe_and_unsafe);
    lit::run_case(runner, "1427_secret_body_not_rewindable", test_1427_secret_body_not_rewindable);
    lit::run_case(runner, "1428_referrer_sanitization", test_1428_referrer_sanitization);
    lit::run_case(runner, "1429_effective_url_overflow_fails_closed", test_1429_effective_url_overflow_fails_closed);
    lit::run_case(runner, "1430_dpop_blocked_on_cleartext_http", test_1430_dpop_blocked_on_cleartext_http);
    lit::run_case(runner, "1431_retry_after_redirect_host", test_1431_retry_after_redirect_host);
    lit::run_case(runner, "1435_digest_state_not_corrupted_on_reject", test_1435_digest_state_not_corrupted_on_reject);
    lit::run_case(runner, "1436_dict_origin_validation", test_1436_dict_origin_validation);
    lit::run_case(runner, "1432_1433_1434_secret_paths_smoke", test_1432_1433_1434_secret_paths_smoke);
    let ok = lit::finish(runner);
    assert(ok);
}

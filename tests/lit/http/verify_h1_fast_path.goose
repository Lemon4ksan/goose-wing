// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

// Pure zero-crypto, zero-global wing_h1 fast-path verification suite.
import std;
import wing_h1 from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace h1 = wing_h1;

struct BenchApp {
    calls: i64 = 0,
}

fn handle_fast(app: BenchApp&, req: const h1::H1Req&, rep: h1::H1Reply&) -> bool {
    app.calls += 1;
    if req.path == "/plaintext" && (req.method_id == h1::H1_METH_GET || req.method_id == h1::H1_METH_HEAD) {
        return h1::fast_reply_static(rep, 200, "text/plain", "Hello, World!");
    }
    if req.path == "/json" && req.method_id == h1::H1_METH_GET {
        return h1::fast_reply_static(rep, 200, "application/json", "{\"message\":\"Hello, World!\"}");
    }
    let uid, ok_id = h1::fast_match_param(req.path, "/api/v1/users/");
    if ok_id && req.method_id == h1::H1_METH_GET {
        let region = h1::fast_header(req, "X-Client-Region");
        var body: u8[..256] = [];
        guard h1::buf_append(body, "{\"id\":\"") &&
              h1::fast_json_escape_append(body, uid) &&
              h1::buf_append(body, "\",\"region\":\"") &&
              h1::fast_json_escape_append(body, region) &&
              h1::buf_append(body, "\"}") else {
            return false;
        }
        return h1::fast_reply_static(rep, 200, "application/json", body[..]);
    }
    if req.path == "/echo" && req.method_id == h1::H1_METH_POST {
        guard h1::fast_reply_begin(rep, 200, "text/plain") &&
              h1::fast_reply_header(rep, "X-Echo", "1") &&
              h1::fast_reply_end(rep, req.body) else {
            return false;
        }
        return true;
    }
    if req.path == "/badhdr" {
        return h1::fast_reply_header(rep, "X-Bad", "a\r\nb");
    }
    return h1::fast_reply_static(rep, 404, "text/plain", "Not Found");
}

fn test_date_cache() {
    var dc = h1::H1DateCache { .. };
    let d0_ok = h1::fast_update_date(dc, 0) == "Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n";
    let d1 = h1::fast_update_date(dc, 784111777); // Sun, 06 Nov 1994 08:49:37 GMT (RFC 9110)
    let d1_ok = d1 == "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
    let d1_hit_ok = h1::fast_update_date(dc, 784111777) == "Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n";
    let d_leap_ok = h1::fast_update_date(dc, 1709164800) == "Date: Thu, 29 Feb 2024 00:00:00 GMT\r\n";
    let d_2026_ok = h1::fast_update_date(dc, 1767225600) == "Date: Thu, 01 Jan 2026 00:00:00 GMT\r\n";
    print("date: ", d0_ok && d1_ok && d1_hit_ok && d_leap_ok && d_2026_ok);
}

fn test_smuggling_and_limits() {
    var memo = h1::H1FieldsMemo { enabled: false, .. };
    let _, _, st_lf1 = h1::parse_fast_request("GET / HTTP/1.1\nHost: a\r\n\r\n", memo);
    let _, _, st_lf2 = h1::parse_fast_request("GET / HTTP/1.1\r\nHost: a\n\r\n", memo);
    let _, _, st_cr1 = h1::parse_fast_request("GET / HTTP/1.1\rHost: a\r\n\r\n", memo);
    let _, _, st_tchar = h1::parse_fast_request("GET / HTTP/1.1\r\nBad Name: v\r\nHost: a\r\n\r\n", memo);
    let _, _, st_obs = h1::parse_fast_request("GET / HTTP/1.1\r\nHost: a\r\n cont: v\r\n\r\n", memo);
    let _, _, st_cl_te = h1::parse_fast_request(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        memo,
    );
    let _, _, st_te_cl = h1::parse_fast_request(
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n",
        memo,
    );
    let _, _, st_dup_cl = h1::parse_fast_request(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!",
        memo,
    );
    let _, _, st_dup_h = h1::parse_fast_request(
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n", memo,
    );
    let _, _, st_no_h = h1::parse_fast_request("GET / HTTP/1.1\r\n\r\n", memo);
    let _, _, st_pct1 = h1::parse_fast_request("GET /%ZZ HTTP/1.1\r\nHost: a\r\n\r\n", memo);
    let _, _, st_pct2 = h1::parse_fast_request("GET /%2 HTTP/1.1\r\nHost: a\r\n\r\n", memo);
    let _, _, st_ver = h1::parse_fast_request("GET / HTTP/2.0\r\nHost: a\r\n\r\n", memo);
    let _, _, st_431 = h1::parse_fast_request("GET / HTTP/1.1\r\nHost: a\r\nX-A: bbbb\r\n\r\n", memo, 24);
    let _, _, st_413 = h1::parse_fast_request(
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n0123456789", memo, 8192, 5,
    );
    let _, _, st_inc = h1::parse_fast_request("GET /a%2", memo);
    let _, _, st_v10_ok = h1::parse_fast_request("GET / HTTP/1.0\r\n\r\n", memo);
    let _, _, st_v10_te = h1::parse_fast_request(
        "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", memo,
    );
    let req_abs, _, st_abs = h1::parse_fast_request(
        "GET http://ex.test:8080/api/v1/users/7?x=1 HTTP/1.1\r\nHost: evil.test\r\n\r\n", memo,
    );
    let _, _, st_conn_te = h1::parse_fast_request(
        "CONNECT ex.test:443 HTTP/1.1\r\nHost: ex.test:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        memo,
    );
    let _, _, st_conn_cl = h1::parse_fast_request(
        "CONNECT ex.test:443 HTTP/1.1\r\nHost: ex.test:443\r\nContent-Length: 1\r\n\r\nx",
        memo,
    );
    let req_view_abs, _, st_view_abs = h1::parse_request_view(
        "GET http://ex.test:8080/a?x=1 HTTP/1.1\r\nHost: evil.test\r\n\r\n",
    );
    let _, _, st_view_conn_te = h1::parse_request_view(
        "CONNECT ex.test:443 HTTP/1.1\r\nHost: ex.test:443\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    );
    let _, _, st_ctl = h1::parse_fast_request(
        "GET / HTTP/1.1\r\nHost: a\r\nX-C: ab\x07cd\r\n\r\n", memo,
    );

    let ok = h1::fast_host(req_abs) == "ex.test:8080" &&
        st_view_abs == h1::ParseStatus.Complete && req_view_abs.host == "ex.test:8080" &&
        req_view_abs.path == "/a" &&
        st_view_conn_te == h1::ParseStatus.BadRequest &&
        st_conn_te == h1::ParseStatus.BadRequest &&
        st_conn_cl == h1::ParseStatus.BadRequest &&
        st_lf1 == h1::ParseStatus.BadRequest &&
        st_lf2 == h1::ParseStatus.BadRequest &&
        st_cr1 == h1::ParseStatus.BadRequest &&
        st_tchar == h1::ParseStatus.BadRequest &&
        st_obs == h1::ParseStatus.BadRequest &&
        st_cl_te == h1::ParseStatus.BadRequest &&
        st_te_cl == h1::ParseStatus.BadRequest &&
        st_dup_cl == h1::ParseStatus.BadRequest &&
        st_dup_h == h1::ParseStatus.BadRequest &&
        st_no_h == h1::ParseStatus.BadRequest &&
        st_pct1 == h1::ParseStatus.BadRequest &&
        st_pct2 == h1::ParseStatus.BadRequest &&
        st_ver == h1::ParseStatus.BadRequest &&
        st_431 == h1::ParseStatus.HeadersTooLarge &&
        st_413 == h1::ParseStatus.PayloadTooLarge &&
        st_inc == h1::ParseStatus.Incomplete &&
        st_v10_ok == h1::ParseStatus.Complete &&
        st_v10_te == h1::ParseStatus.BadRequest &&
        st_abs == h1::ParseStatus.Complete &&
        st_ctl == h1::ParseStatus.BadRequest;
    print("smuggle: ", ok);
}

fn test_memo_and_batch() {
    var ctx = h1::init_fast_ctx(BenchApp { .. }, "Server: wing\r\n", h1::H1_CTX_MEMO);
    var tx: u8[1024] = [0; 1024];

    // Prime memo on HTTP/1.1 GET /plaintext
    let pt = "GET /plaintext HTTP/1.1\r\nHost: local\r\n\r\n";
    let c1, t1, cl1, nm1 = h1::on_conn_data(ctx, pt, tx[..], 784111777);
    let r1, n1, s1 = h1::parse_response_view(tx[..t1], false);
    let ok1 = c1 == pt.len && !cl1 && !nm1 && s1 == h1::ParseStatus.Complete && n1 == t1 &&
        r1.status_code == 200 && r1.body == "Hello, World!" &&
        h1::header(r1, "server") == "wing" &&
        h1::header(r1, "date") == "Sun, 06 Nov 1994 08:49:37 GMT";

    // Hit memo on pipelined 2x batch + verify HTTP/1.0 still closes cleanly on same header block.
    let p2 = "GET /plaintext HTTP/1.1\r\nHost: local\r\n\r\nGET /json HTTP/1.1\r\nHost: local\r\n\r\n";
    let c2, t2, cl2, nm2 = h1::on_conn_data(ctx, p2, tx[..], 784111777);
    let r2a, n2a, s2a = h1::parse_response_view(tx[..t2], false);
    let r2b, n2b, s2b = h1::parse_response_view(tx[n2a..t2], false);
    let ok2 = c2 == p2.len && !cl2 && !nm2 && s2a == h1::ParseStatus.Complete &&
        s2b == h1::ParseStatus.Complete && n2a + n2b == t2 &&
        r2a.body == "Hello, World!" && r2b.body == "{\"message\":\"Hello, World!\"}";

    let v10 = "GET /plaintext HTTP/1.0\r\nHost: local\r\n\r\n";
    let c10, t10, cl10, _ = h1::on_conn_data(ctx, v10, tx[..], 784111777);
    let ok10 = c10 == v10.len && t10 > 0 && cl10;

    // Ensure memo cannot bypass lowered max_head_bytes.
    ctx.max_head_bytes = 32;
    let _, _, st_lim = h1::parse_fast_request(pt, ctx.memo, 32, 1024);
    ctx.max_head_bytes = h1::MAX_H1_HEAD_BYTES;

    // Ensure CL/TE blocks are never memoized and fast_host resolves in O(1).
    let cl_req = "POST /echo HTTP/1.1\r\nHost: local\r\nContent-Length: 5\r\n\r\nhello";
    let req_cl, _, st_cl = h1::parse_fast_request(cl_req, ctx.memo);
    let memo_ok = st_lim == h1::ParseStatus.HeadersTooLarge &&
        st_cl == h1::ParseStatus.Complete && req_cl.body == "hello" &&
        h1::fast_host(req_cl) == "local" &&
        ctx.memo.valid && ctx.memo.buf[..ctx.memo.len] == "Host: local\r\n";

    // Dynamic /api/v1/users/:id with X-Client-Region JSON escaping + HEAD + Connection: close.
    let dyn = "GET /api/v1/users/42 HTTP/1.1\r\nHost: local\r\nX-Client-Region: eu-\"c\"\\1\r\n\r\n";
    let _, td, cld, _ = h1::on_conn_data(ctx, dyn, tx[..], 784111777);
    let rd, _, sd = h1::parse_response_view(tx[..td], false);
    let ok_dyn = sd == h1::ParseStatus.Complete && !cld &&
        rd.body == "{\"id\":\"42\",\"region\":\"eu-\\\"c\\\"\\\\1\"}";

    let hd = "HEAD /plaintext HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n";
    let _, thd, clhd, _ = h1::on_conn_data(ctx, hd, tx[..], 784111777);
    let rhd, nhd, shd = h1::parse_response_view(tx[..thd], true);
    let ok_hd = shd == h1::ParseStatus.Complete && clhd && nhd == thd &&
        rhd.body.len == 0 && h1::header(rhd, "content-length") == "13";

    // Partial pipelined batch when TX only holds 1 response.
    var small_tx: u8[160] = [0; 160];
    let cp, tp, clp, nmp = h1::on_conn_data(ctx, p2, small_tx[..], 784111777);
    h1::on_conn_done(ctx);

    // Oversize single response requests bigger TX buffer.
    var tiny_tx: u8[32] = [0; 32];
    let ct, tt, clt, nmt = h1::on_conn_data(ctx, pt, tiny_tx[..], 784111777);
    h1::on_conn_done(ctx);
    let ok_sz = cp == pt.len && tp == t1 && !clp && !nmp &&
        ct == 0 && tt == 0 && !clt && nmt;

    // Chunked request + non-chunked TE 501 + response header CRLF rejection.
    let ch = "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let _, tch, clch, _ = h1::on_conn_data(ctx, ch, tx[..], 784111777);
    let rch, _, sch = h1::parse_response_view(tx[..tch], false);
    let ok_ch = sch == h1::ParseStatus.Complete && !clch && rch.body == "hello";

    let nc = "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
    let _, tnc, clnc, _ = h1::on_conn_data(ctx, nc, tx[..], 784111777);
    let rnc, _, snc = h1::parse_response_view(tx[..tnc], false);
    let ok_nc = snc == h1::ParseStatus.Complete && clnc && rnc.status_code == 501;

    var bad_rep = h1::H1Reply { tx: tx[..], start: 0, pos: 0, status: 200, flags: 0, .. };
    let rej_crlf = !h1::fast_reply_header(bad_rep, "X-Test", "ok\r\nEvil: 1");
    let rej_after = !h1::fast_reply_end(bad_rep, "ignored") && bad_rep.pos == 0;
    var bad_rep2 = h1::H1Reply { tx: tx[..], start: 0, pos: 0, status: 200, flags: 0, .. };
    let rej_cl = !h1::fast_reply_header(bad_rep2, "Content-Length", "99");
    var bad_rep3 = h1::H1Reply { tx: tx[..], start: 0, pos: 0, status: 200, flags: 0, .. };
    let rej_conn = !h1::fast_reply_header(bad_rep3, "Connection", "keep-alive");
    let _, p_dot = h1::fast_match_param("/api/v1/users/..", "/api/v1/users/");
    let _, p_extra = h1::fast_match_param("/api/v1/users/42/posts", "/api/v1/users/");

    // Non-overflow handler failures emit 500 + close without setting need_more_tx.
    let bh = "GET /badhdr HTTP/1.1\r\nHost: local\r\n\r\n";
    let _, tbh, clbh, nmbh = h1::on_conn_data(ctx, bh, tx[..], 784111777);
    let rbh, _, sbh = h1::parse_response_view(tx[..tbh], false);
    let ok_bh = sbh == h1::ParseStatus.Complete && clbh && !nmbh && rbh.status_code == 500;

    var long_req: u8[..512] = [];
    long_req.append("GET /api/v1/users/");
    for _ in 260 { long_req.push('x'); }
    long_req.append(" HTTP/1.1\r\nHost: local\r\n\r\n");
    let _, tlr, cllr, nmlr = h1::on_conn_data(ctx, long_req[..], tx[..], 784111777);
    let rlr, _, slr = h1::parse_response_view(tx[..tlr], false);
    let ok_lr = slr == h1::ParseStatus.Complete && cllr && !nmlr && rlr.status_code == 500;

    // Chunked max_body_bytes counts decoded bytes (5 ok, 6 -> 413); non-chunked TE returns 501 early.
    let ch5 = "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    let ch6 = "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nhello!\r\n0\r\n\r\n";
    let _, _, st_ch5 = h1::parse_fast_request(ch5, ctx.memo, 8192, 5);
    let _, _, st_ch6 = h1::parse_fast_request(ch6, ctx.memo, 8192, 5);
    let nc_nob = "POST /echo HTTP/1.1\r\nHost: local\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    let _, tnc2, clnc2, nmnc2 = h1::on_conn_data(ctx, nc_nob, tx[..], 784111777);
    let rnc2, _, snc2 = h1::parse_response_view(tx[..tnc2], false);
    let ok_te_lim = st_ch5 == h1::ParseStatus.Complete &&
        st_ch6 == h1::ParseStatus.PayloadTooLarge &&
        snc2 == h1::ParseStatus.Complete && clnc2 && !nmnc2 && rnc2.status_code == 501;

    // Invalid server_hdr omitted; status_phrase used for 429; mid-batch Connection: close stops.
    let evil_ctx = h1::init_fast_ctx(BenchApp { .. }, "X-Evil: 1\r\n", 0);
    let ok_srv = !goose_core::contains(evil_ctx.date.common_200[..evil_ctx.date.common_len], "X-Evil");
    var rep429 = h1::H1Reply { tx: tx[..], start: 0, pos: 0, status: 429, flags: 0, .. };
    let ok_429 = h1::fast_reply_begin(rep429, 429, "text/plain") &&
        h1::fast_reply_end(rep429, "slow") &&
        goose_core::starts_with(tx[..rep429.pos], "HTTP/1.1 429 Too Many Requests\r\n");
    let mid_cl = "GET /plaintext HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\nGET /json HTTP/1.1\r\nHost: local\r\n\r\n";
    let cmid, tmid, clmid, nmmid = h1::on_conn_data(ctx, mid_cl, tx[..], 784111777);
    let rmid, nmid, smid = h1::parse_response_view(tx[..tmid], false);
    let ok_mid = cmid == 59 && nmid == tmid && clmid && !nmmid &&
        smid == h1::ParseStatus.Complete && rmid.body == "Hello, World!";

    // Custom max_body_bytes overrides MAX_H1_BODY_BYTES; fast_header rejects ':' in lookup name
    // and handles colons in values and root "/" target.
    var cl_flags: u16 = 0;
    var cl_val:   i64 = 0;
    let st_cl_ok = h1::apply_content_length_header("15000000", cl_flags, cl_val, 20000000);
    var cl_flags2: u16 = 0;
    var cl_val2:   i64 = 0;
    let st_cl_hi = h1::apply_content_length_header("25000000", cl_flags2, cl_val2, 20000000);
    let root_req = "GET / HTTP/1.1\r\nHost: local:8080\r\nX-Note: a:b\r\n_Meta: ok\r\nX-Client-Region: us-east\r\n\r\n";
    let rroot, _, sroot = h1::parse_fast_request(root_req, ctx.memo);
    let _, _, st_nc_parse = h1::parse_fast_request(nc, ctx.memo);
    var dec_lim: u8[>..] = [];
    let _, st_dec_hi = h1::decode_chunked_body("6\r\nhello!\r\n0\r\n\r\n", dec_lim, 5);
    let _, st_dec_ok = h1::decode_chunked_body("5\r\nhello\r\n0\r\n\r\n", dec_lim, 5);
    // Pipelined overflow must spill and never replay the handler.
    var p_ctx = h1::init_fast_ctx(BenchApp { .. }, "Server: wing\r\n", 0);
    var pipe_tx: u8[180] = [0; 180];
    let pipe2 = "GET /plaintext HTTP/1.1\r\nHost: local\r\n\r\nGET /json HTTP/1.1\r\nHost: local\r\n\r\n";
    let pc1, pt1, pcl1, pnm1 = h1::on_conn_data(p_ctx, pipe2, pipe_tx[..], 784111777);
    let calls_after_1 = p_ctx.handler.calls;
    let pr1, _, ps1 = h1::parse_response_view(pipe_tx[..pt1], false);
    let pr1_ok = ps1 == h1::ParseStatus.Complete && pr1.body == "Hello, World!";
    let pc2, pt2, pcl2, pnm2 = h1::on_conn_data(p_ctx, pipe2[pc1..], pipe_tx[..], 784111777);
    let pr2, _, ps2 = h1::parse_response_view(pipe_tx[..pt2], false);
    h1::on_conn_done(p_ctx);
    let ok_no_replay = pc1 == 40 && !pcl1 && !pnm1 && calls_after_1 == 2 &&
        pc2 == 35 && !pcl2 && !pnm2 && p_ctx.handler.calls == 2 &&
        pr1_ok && ps2 == h1::ParseStatus.Complete && pr2.body == "{\"message\":\"Hello, World!\"}";

    // Overflowing fast_reply_error flushes prior replies and emits full 400 on the next turn.
    var e_ctx = h1::init_fast_ctx(BenchApp { .. }, "Server: wing\r\n", 0);
    var err_tx: u8[160] = [0; 160];
    let pipe_bad = "GET /plaintext HTTP/1.1\r\nHost: local\r\n\r\nBAD\r\n\r\n";
    let ec1, et1, ecl1, enm1 = h1::on_conn_data(e_ctx, pipe_bad, err_tx[..], 784111777);
    let er1, _, es1 = h1::parse_response_view(err_tx[..et1], false);
    let er1_ok = es1 == h1::ParseStatus.Complete && er1.status_code == 200 && er1.body == "Hello, World!";
    let direct_n, direct_ok = h1::fast_reply_error(
        err_tx[..], et1, 400, "Bad Request", e_ctx.date.common_200[..e_ctx.date.common_len],
        e_ctx.server_hdr,
    );
    let ec2, et2, ecl2, enm2 = h1::on_conn_data(e_ctx, pipe_bad[ec1..], err_tx[..], 784111777);
    let er2, _, es2 = h1::parse_response_view(err_tx[..et2], false);
    let ok_err_ovf = ec1 == 40 && !ecl1 && !enm1 && er1_ok &&
        !direct_ok && direct_n == 0 &&
        ec2 == 7 && ecl2 && !enm2 &&
        es2 == h1::ParseStatus.Complete && er2.status_code == 400 && er2.body == "Bad Request";

    let ok_edges = st_cl_ok == h1::ParseStatus.Complete && cl_val == 15000000 &&
        st_cl_hi == h1::ParseStatus.PayloadTooLarge &&
        st_nc_parse == h1::ParseStatus.NotImplemented &&
        st_dec_hi == h1::ParseStatus.PayloadTooLarge &&
        st_dec_ok == h1::ParseStatus.Complete &&
        sroot == h1::ParseStatus.Complete && rroot.path == "/" &&
        h1::fast_header(rroot, "host") == "local:8080" &&
        h1::fast_header(rroot, "x-note") == "a:b" &&
        h1::fast_header(rroot, "_meta") == "ok" &&
        h1::fast_header(rroot, "X-Client-Region") == "us-east" &&
        h1::fast_header(rroot, "x-note:a") == "" &&
        h1::fast_header(rroot, "x-missing") == "" &&
        ok_no_replay && ok_err_ovf;

    let ok = ok1 && ok2 && ok10 && memo_ok && ok_dyn && ok_hd && ok_sz && ok_ch && ok_nc &&
        rej_crlf && rej_after && rej_cl && rej_conn && !p_dot && !p_extra &&
        ok_bh && ok_lr && ok_te_lim && ok_srv && ok_429 && ok_mid && ok_edges;
    print("memo_batch: ", ok);
}

fn main() {
    test_date_cache();
    test_smuggling_and_limits();
    test_memo_and_batch();
}

// CHECK: date: true
// CHECK-NEXT: smuggle: true
// CHECK-NEXT: memo_batch: true

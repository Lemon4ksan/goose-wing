// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression checks for code-scanning findings: pool freelist guards, compression limit
// validation, profile header validation, and gRPC-Web health dispatch gating.
// RUN: goose %s | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace grpc = wing_grpc;
namespace http = wing_http;

struct ScanSlot {
    next_idx: i64 = -1,
}

fn test_intrusive_pool_guards() {
    var slots:     ScanSlot[>..] = [];
    var free_head: i64           = -1;
    let a = core::intrusive_acquire(slots, free_head);
    assert(a == 0);
    core::intrusive_release(slots, free_head, a);
    core::intrusive_release(slots, free_head, a);
    let b = core::intrusive_acquire(slots, free_head);
    let c = core::intrusive_acquire(slots, free_head);
    assert(b == 0 && c == 1 && b != c);

    var qslots: ScanSlot[>..] = [];
    var qfree:  i64           = -1;
    let s0 = core::intrusive_acquire(qslots, qfree);
    let s1 = core::intrusive_acquire(qslots, qfree);
    assert(s0 == 0 && s1 == 1);
    var head: i64 = -1;
    var tail: i64 = -1;
    core::fifo_push(qslots, head, tail, s0);
    core::fifo_push(qslots, head, tail, s0);
    core::fifo_push(qslots, head, tail, s1);
    assert(core::fifo_pop(qslots, head, tail) == s0);
    assert(core::fifo_pop(qslots, head, tail) == s1);
    assert(core::fifo_pop(qslots, head, tail) == -1);
}

fn test_compression_negative_limits() {
    var out: u8[..64] = [];
    let ok_z, err_z = core::zstd_decompress_with_limit("", out, -1);
    assert(!ok_z && err_z == core::CompressError.OutputBufferOverflow);
    let ok_b, err_b = core::brotli_decompress_with_limit("", out, -2);
    assert(!ok_b && err_b == core::CompressError.OutputBufferOverflow);
    let ok_zd, err_zd = core::zstd_decompress_with_dict_limit("", "", out, -1);
    assert(!ok_zd && err_zd == core::CompressError.OutputBufferOverflow);
    let ok_bd, err_bd = core::brotli_decompress_with_dict_limit("", "", out, -1);
    assert(!ok_bd && err_bd == core::CompressError.OutputBufferOverflow);

    var dict_out: u8[..64] = [];
    let ok_uz, _ = core::zstd_decompress_with_dict("", "", dict_out);
    assert(!ok_uz);
    let ok_ub, _ = core::brotli_decompress_with_dict("", "", dict_out);
    assert(!ok_ub);
}

fn test_profile_header_validation() {
    var prof = fingerprint::wing_default_profile();
    assert(!fingerprint::try_set_user_agent(prof, "bad\r\nX: y"));
    assert(!fingerprint::try_set_accept(prof, "a\x00b"));
    assert(!fingerprint::try_set_accept_encoding(prof, "gzip\r\n"));
    assert(!fingerprint::try_set_accept_language(prof, "en\n"));
    assert(!fingerprint::try_set_header(prof, "user-agent", "x\r\n"));
    assert(!fingerprint::try_set_header(prof, "x-custom", "bad\x00val"));
    assert(fingerprint::try_set_header(prof, "x-custom", "ok"));
    assert(fingerprint::try_set_user_agent(prof, "WingTest/1.0"));
}

fn noop_unary(
    _hid: u16,
    _ctx: grpc::ServerContext&,
    _req: const u8[:],
    _res: u8[>..]&,
) -> grpc::Status {
    return grpc::ok();
}

fn noop_stream(
    _hid:    u16,
    _ctx:    grpc::ServerContext&,
    _req:    const u8[:],
    _writer: grpc::ServerStreamWriter&,
) -> grpc::Status {
    return grpc::ok();
}

fn make_health_req(path: const u8[:], content_type: const u8[:]) -> http::Request {
    var req = http::new_request("POST", path);
    http::set_header(req.headers, "content-type", content_type);
    var pb: u8[..64] = [];
    assert(grpc::pb_write_bytes_field(1, "svc", pb));
    var lpm: u8[>..] = [];
    grpc::encode_lpm(pb[..], lpm, false);
    req.body.append(lpm[..]);
    return req;
}

fn test_grpc_web_health_gate() {
    var d = grpc::ServerDispatcher { enable_web: false, .. };
    assert(grpc::set_service_health(d, "svc", grpc::ServingStatus.Serving));

    var req = make_health_req("/grpc.health.v1.Health/Check", "application/grpc-web+proto");
    var res = http::Response { .. };
    assert(grpc::dispatch_unary(d, req, 1000, res, 0, noop_unary));
    var tr_payload: u8[..256] = [];
    var is_trailers = false;
    var compressed = false;
    let consumed, ok_frame = grpc::decode_web_frame(
        res.body[..], 0, tr_payload, is_trailers, compressed,
    );
    assert(ok_frame && is_trailers && consumed == (res.body.len as u32));
    var code = grpc::StatusCode.Ok;
    var msg: u8[..64] = [];
    assert(grpc::parse_web_trailers(tr_payload[..], code, msg));
    assert(code == grpc::StatusCode.PermissionDenied);

    var req_w = make_health_req("/grpc.health.v1.Health/Watch", "application/grpc-web+proto");
    var res_w = http::Response { .. };
    assert(grpc::dispatch_server_streaming(d, req_w, 1000, res_w, 0, noop_stream));
    tr_payload.clear();
    is_trailers = false;
    compressed = false;
    let consumed_w, ok_frame_w = grpc::decode_web_frame(
        res_w.body[..], 0, tr_payload, is_trailers, compressed,
    );
    assert(ok_frame_w && is_trailers && consumed_w == (res_w.body.len as u32));
    code = grpc::StatusCode.Ok;
    msg.clear();
    assert(grpc::parse_web_trailers(tr_payload[..], code, msg));
    assert(code == grpc::StatusCode.PermissionDenied);
}

fn main() {
    test_intrusive_pool_guards();
    test_compression_negative_limits();
    test_profile_header_validation();
    test_grpc_web_health_gate();
    print("code_scan_fixes_ok: true\n");
}

// CHECK: code_scan_fixes_ok: true

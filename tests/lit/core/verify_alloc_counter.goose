// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// tests/lit/verify_alloc_counter.goose
// Verification of the runtime allocation counter: interposed slice-pool span
// counting, data-stack growth watermark sampling, explicit note taps, and a
// zero-alloc demonstration over real hot-path wire primitives (CRLFCRLF scan,
// H2 frame header parse, HPACK block decode and field encode).
//
// RUN: goose build --cc gcc -O2 --include %alloc_hook -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import slice_pool;

namespace cookie = wing_cookie;
namespace core = wing_core;
namespace http = wing_http;
namespace http2 = wing_http2;
namespace rfc = wing_rfc;
namespace server = wing_server;

fn test_note_tap() {
    lit::alloc_reset();
    assert(lit::alloc_events() == 0 && lit::alloc_bytes() == 0);

    lit::alloc_note(64);
    lit::alloc_note(16);
    assert(lit::alloc_events() == 2 && lit::alloc_bytes() == 80);

    lit::alloc_disable();
    lit::alloc_note(1);
    assert(lit::alloc_events() == 2 && lit::alloc_bytes() == 80);
    print("ALLOC_NOTE_TAP: OK");
}

fn test_interposed_pool_counting() {
    var pool = slice_pool<u8> {};
    lit::alloc_reset();

    // First allocations grow the pool's items array while the span tree is
    // still empty: data-stack bump, no span placement call.
    let a = pool.alloc_slice(4);
    let b = pool.alloc_slice(4);
    assert(a.len == 4 && b.len == 4 && lit::alloc_events() == 0);

    // Freeing builds span-tree bookkeeping through gs_slice_pool_free.
    pool.free_slice(a);
    assert(lit::alloc_frees() == 1);

    // Placement from the freelist runs gs_slice_pool_place under the
    // alloc_hook.h interposition: the counter observes non-cooperating code.
    let c = pool.alloc_slice(2);
    assert(c.len == 2 && lit::alloc_events() == 1 && lit::alloc_bytes() == 2);

    pool.free_slice(c);
    assert(lit::alloc_frees() == 2);
    print("ALLOC_POOL_INTERPOSE: OK");
}

fn test_growth_watermark() {
    var probe: u8[>..] = [];
    lit::alloc_reset();

    let mark = lit::alloc_mark(probe);
    assert(lit::alloc_growth(probe, mark) == 0);

    // Pure slice scans leave the watermark untouched.
    let req: const u8[:] = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    let off = goose_core::fast_find_crlfcrlf(req);
    assert(off > 0 && lit::alloc_growth(probe, mark) == 0);

    // Surviving growable-array growth on the probe's data stack is visible.
    probe.push(65);
    probe.push(66);
    assert(lit::alloc_growth(probe, mark) == 2);
    print("ALLOC_GROWTH_WATERMARK: OK");
}

fn test_zero_alloc_hot_paths() {
    let req:    const u8[:] = "GET /telemetry HTTP/1.1\r\nHost: api.example.com\r\n\r\n";
    let raw:    u8[9]       = [0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01];
    let hblock: u8[3]       = [0x82, 0x87, 0x84];
    let name:   const u8[:] = "x-request-id";
    let val:    const u8[:] = "9f3d2a1b";

    var dt = http2::new_dynamic_table();
    var pseudo = http2::PseudoHeaders { .. };
    var out = http::HeaderMap { .. };
    var enc:   u8[..256] = [];
    var probe: u8[>..]   = [];

    lit::alloc_reset();
    let mark = lit::alloc_mark(probe);

    for _ in 1000 {
        let off = goose_core::fast_find_crlfcrlf(req);
        assert(off > 0);

        let hdr, err = http2::parse_frame_header(raw[..]);
        assert(err == 0 && hdr.stream_id == 1);

        let derr = http2::decode_hpack_to_map(dt, hblock[..], pseudo, out);
        assert(derr == 0 && pseudo.has_method && pseudo.has_scheme && pseudo.has_path);

        enc.clear();
        let ok = http2::encode_hpack_field(dt, enc, name, val, http2::HpackIndexing.None, true);
        assert(ok && enc.len > 0);
    }

    assert(lit::alloc_growth(probe, mark) == 0);
    assert(lit::alloc_events() == 0 && lit::alloc_frees() == 0);
    print("ZERO_ALLOC_HOT_PATHS: OK");
}

fn test_zero_alloc_protocol_parsers() {
    let req_str = "POST /api/v1/checkout HTTP/1.1\r\nHost: store.example.com\r\nContent-Type: application/json\r\nContent-Length: 17\r\n\r\n{\"item\":\"potion\"}";
    let cookie_str = "session_token=abcdef0123456789; Path=/; Secure; HttpOnly; SameSite=Lax";
    let q_varint: u8[4] = [0x9D, 0x7F, 0x3E, 0x7D]; // 4-byte QUIC varint (value 494878333)

    var probe: u8[>..] = [];
    lit::alloc_reset();
    let mark = lit::alloc_mark(probe);

    var parsed_req = http::new_request("GET", "/");

    for _ in 1000 {
        parsed_req.url.clear();
        let ok_http, consumed = server::parse_http1_wire_request(req_str, parsed_req);
        assert(ok_http && consumed > 0);

        var cur: i64 = 0;
        let span, ok_cookie = cookie::next_span(cookie_str, cur);
        assert(ok_cookie && span.name_len > 0);

        let val, off, ok_q = rfc::decode_varint(q_varint[..], 0);
        assert(ok_q && val == 494878333 && off == 4);
    }

    assert(lit::alloc_growth(probe, mark) == 0);
    assert(lit::alloc_events() == 0 && lit::alloc_frees() == 0);
    print("ZERO_ALLOC_PROTOCOL_PARSERS: OK");
}

fn main() {
    print("=== RUNNING RUNTIME ALLOCATION COUNTER ===");
    test_note_tap();
    test_interposed_pool_counting();
    test_growth_watermark();
    test_zero_alloc_hot_paths();
    test_zero_alloc_protocol_parsers();
    print("RUNTIME ALLOCATION COUNTER COMPLETE: ALL CHECKS PASSED");
}

// CHECK: === RUNNING RUNTIME ALLOCATION COUNTER ===
// CHECK: ALLOC_NOTE_TAP: OK
// CHECK: ALLOC_POOL_INTERPOSE: OK
// CHECK: ALLOC_GROWTH_WATERMARK: OK
// CHECK: ZERO_ALLOC_HOT_PATHS: OK
// CHECK: ZERO_ALLOC_PROTOCOL_PARSERS: OK
// CHECK: RUNTIME ALLOCATION COUNTER COMPLETE: ALL CHECKS PASSED

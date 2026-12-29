// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Minimal H1 Wire Parser, Chunked Decoder, and Response Serializer RDTSC Suite.
// Covers `h1/wire.goose` via the standalone `wing_h1` root package.
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing_h1 from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace h1 = wing_h1;

fn bench_h1_wire_parse_request_view(suite: lit::BenchSuite&, req_wire: const u8[:]) {
    lit::bench(suite, "H1_Wire_Parse_Request_View") { b =>
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let req, n, st = h1::parse_request_view(req_wire);
            assert(st == h1::ParseStatus.Complete && n == req_wire.len);
            checksum += (req.headers.len + h1::header(req, "host").len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_h1_wire_decode_chunked(suite: lit::BenchSuite&, chunk_wire: const u8[:]) {
    lit::bench(suite, "H1_Wire_Decode_Chunked") { b =>
        var out:      u8[..256] = [];
        var checksum: u64       = 0;
        lit::bench_set_bytes(b, chunk_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let n, st = h1::decode_chunked_body(chunk_wire, out);
            assert(st == h1::ParseStatus.Complete && n == chunk_wire.len && out.len == 27);
            checksum += out.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_h1_wire_serialize_response(suite: lit::BenchSuite&, res: const h1::ResponseView&) {
    lit::bench(suite, "H1_Wire_Serialize_Response") { b =>
        var out:      u8[..512] = [];
        var checksum: u64       = 0;
        lit::bench_set_bytes(b, 160);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = h1::serialize_response(res, false, out);
            assert(ok && out.len > 0);
            checksum += out.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var req_buf: u8[..256] = [];
    req_buf.append("GET /api/v1/orders?page=2&limit=50 HTTP/1.1\r\n");
    req_buf.append("Host: api.example.com\r\n");
    req_buf.append("User-Agent: goose-wing/2.0\r\n");
    req_buf.append("Accept: application/json\r\n");
    req_buf.append("Accept-Encoding: gzip, br\r\n");
    req_buf.append("X-Request-Id: req-9f3d2a1b-4c5e\r\n");
    req_buf.append("Connection: keep-alive\r\n\r\n");
    let req_wire = req_buf[..];
    let chunk_wire: const u8[:] =
        "5\r\nhello\r\n6\r\n world\r\n10\r\n0123456789abcdef\r\n0\r\n\r\n";

    var res = h1::ResponseView { .. };
    h1::set_json_view(res, 200, "{\"status\":200,\"items\":42,\"engine\":\"goose-wing\"}");
    assert(h1::add_header(res, "X-Request-Id", "req-9f3d2a1b-4c5e"));
    assert(h1::add_header(res, "Cache-Control", "no-store"));

    var suite = lit::new_bench_suite("Goose-Wing H1 Wire Profiling Suite", 15);
    bench_h1_wire_parse_request_view(suite, req_wire);
    bench_h1_wire_decode_chunked(suite, chunk_wire);
    bench_h1_wire_serialize_response(suite, res);
    lit::finish_bench_suite(suite);
}

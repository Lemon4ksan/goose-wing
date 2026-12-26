// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Protocol Header, SFV (RFC 8941/9651), and HPACK Hardware Cycle Profiling Suite.
// Covers `http/headers*`, `http/sfv*`, and `http2/hpack*` for Pareto evolution.
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace http = wing_http;
namespace http2 = wing_http2;

fn build_sample_h1_request<B>(out: B&) {
    out.clear();
    assert(out.try_append("GET /api/v1/orders?page=2&limit=50 HTTP/1.1\r\n"));
    assert(out.try_append("Host: api.example.com\r\n"));
    assert(out.try_append("User-Agent: goose-wing/2.0\r\n"));
    assert(out.try_append("Accept: application/json\r\n"));
    assert(out.try_append("Accept-Encoding: gzip, br\r\n"));
    assert(out.try_append("Authorization: Bearer tok_bench_0123456789abcdef\r\n"));
    assert(out.try_append("Content-Type: application/json\r\n"));
    assert(out.try_append("Cookie: sid=abc123; theme=dark\r\n"));
    assert(out.try_append("X-Request-Id: req-9f3d2a1b-4c5e\r\n"));
    assert(out.try_append("Connection: keep-alive\r\n\r\n"));
}

fn populate_sample_headermap(map: http::HeaderMap&) -> i64 {
    http::clear(map);
    assert(http::append_header(map, "Host", "api.example.com"));
    assert(http::append_header(map, "Content-Type", "application/json"));
    assert(http::append_header(map, "Authorization", "Bearer tok_bench_0123456789abcdef"));
    assert(http::append_header(map, "Accept-Encoding", "gzip, br"));
    assert(http::append_header(map, "Connection", "keep-alive"));
    assert(http::append_header(map, "X-Trace-B3", "80f198ee56343ba864fe8b2a57d3eff7"));
    http::set_header(map, "X-Request-Id", "req-9f3d2a1b-4c5e");
    return map.raw_buf.len;
}

fn encode_sample_hpack_block<B>(
    dt:       http2::DynamicTable&,
    out:      B&,
    path_val: const u8[:],
    req_id:   const u8[:],
) -> i64 {
    out.clear();
    let inc = http2::HpackIndexing.Incremental;
    let lit_none = http2::HpackIndexing.None;
    assert(http2::encode_hpack_field(dt, out, ":method", "GET", inc, true));
    assert(http2::encode_hpack_field(dt, out, ":scheme", "https", inc, true));
    assert(http2::encode_hpack_field(dt, out, ":authority", "api.example.com", inc, true));
    assert(http2::encode_hpack_field(dt, out, ":path", path_val, inc, true));
    assert(http2::encode_hpack_field(dt, out, "accept", "application/json", inc, true));
    assert(http2::encode_hpack_field(dt, out, "user-agent", "goose-wing/2.0", inc, true));
    assert(http2::encode_hpack_field(dt, out, "content-type", "application/json", inc, true));
    assert(http2::encode_hpack_field(dt, out, "x-request-id", req_id, lit_none, true));
    return 138 + path_val.len + req_id.len;
}

fn bench_h1_parse_request_headers(suite: lit::BenchSuite&, req_wire: const u8[:]) {
    lit::bench(suite, "H1_Parse_Request_Headers") { b =>
        var map = http::HeaderMap { .. };
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, req_wire.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let err = http::parse_request_headers(req_wire, map);
            assert(http::is_ok(err) && map.entries.len == 9);
            let req_id = http::get_header(map, "x-request-id");
            checksum += (map.entries.len + req_id.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_headermap_append_set(suite: lit::BenchSuite&) {
    lit::bench(suite, "HeaderMap_Append_Set") { b =>
        var map = http::HeaderMap { .. };
        var checksum: u64 = 0;
        let sample_len = populate_sample_headermap(map);
        lit::bench_set_bytes(b, sample_len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let n_raw = populate_sample_headermap(map);
            checksum += (n_raw + map.entries.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_headermap_lookup_hit(suite: lit::BenchSuite&) {
    lit::bench(suite, "HeaderMap_Lookup_Hit") { b =>
        var map = http::HeaderMap { .. };
        let _ = populate_sample_headermap(map);
        let keys: const u8[:][4] = ["Host", "content-type", "X-Request-Id", "x-trace-b3"];
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 29);
        lit::bench_reset_timer(b);
        for k in b.n {
            let key = keys[k & 3];
            let present = http::has_header(map, key);
            let val = http::get_header(map, key);
            assert(present && val.len > 0);
            checksum += (val.len as u64) + (val[0] as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_header_bloom_filter_miss(suite: lit::BenchSuite&) {
    lit::bench(suite, "HeaderBloomFilter_FastMiss") { b =>
        var bf = http::HeaderBloomFilter { .. };
        let present_keys: const u8[:][8] = [
            "Host",
            "Content-Type",
            "Authorization",
            "Accept-Encoding",
            "Connection",
            "X-Trace-B3",
            "X-Request-Id",
            "User-Agent",
        ];
        for &key in present_keys {
            http::add_header(bf, key);
            assert(http::might_have_header(bf, key));
        }
        let miss_keys: const u8[:][4] = [
            "Sec-WebSocket-Key",
            "Proxy-Authenticate",
            "X-Forwarded-Proto",
            "Transfer-Encoding",
        ];
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, 18);
        lit::bench_reset_timer(b);
        for k in b.n {
            let mk = miss_keys[k & 3];
            let hit = http::might_have_header(bf, mk);
            assert(!hit);
            checksum += mk.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_sfv_parse_sig_input_dict(suite: lit::BenchSuite&) {
    lit::bench(suite, "SFV_Parse_SigInput_Dict") { b =>
        var sig_buf: u8[..256] = [];
        assert(sig_buf.try_append("sig1=(\"@method\" \"@target-uri\" \"@authority\" \"content-digest\")"));
        assert(sig_buf.try_append(";created=1618884473;keyid=\"test-key-rsa-pss\""));
        assert(sig_buf.try_append(";alg=\"rsa-pss-sha512\", sig2=(\"@status\");tag=\"app-v1\""));
        let sig_input = sig_buf[..];
        let sf_list: const u8[:] =
            "sugar, (\"a\";x=1 \"b\";y=\"hi \\\"there\\\"\");lvl=3, :AQIDBA==:, ?1, 3.14";
        var dict_entries: http::SfDictEntry[..16]         = [];
        var list_items:   http::SfParameterizedItem[..16] = [];
        var checksum:     u64                             = 0;
        lit::bench_set_bytes(b, sig_input.len + sf_list.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let ok_d = http::parse_sf_dict(sig_input, dict_entries);
            let ok_l = http::parse_sf_list(sf_list, list_items);
            assert(ok_d && ok_l && dict_entries.len == 2 && list_items.len == 5);
            checksum += (dict_entries.len + list_items.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_hpack_encode_huffman(suite: lit::BenchSuite&, raw_bytes: i64) {
    lit::bench(suite, "HPACK_Encode_Huffman") { b =>
        var dt = http2::new_dynamic_table();
        var out: u8[..1024] = [];
        let paths:   const u8[:][2] = ["/api/v1/orders?page=1", "/api/v1/orders?page=2"];
        let req_ids: const u8[:][2] = ["req-9f3d2a1b-0001", "req-9f3d2a1b-0002"];
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, raw_bytes);
        lit::bench_reset_timer(b);
        for k in b.n {
            let _ = encode_sample_hpack_block(dt, out, paths[k & 1], req_ids[k & 1]);
            checksum += (out.len as u64) + (out[0] as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_hpack_decode_huffman_scratch(
    suite:      lit::BenchSuite&,
    hpack_wire: const u8[:],
    raw_bytes:  i64,
) {
    lit::bench(suite, "HPACK_Decode_Huffman_Scratch") { b =>
        var dec_dt = http2::new_dynamic_table();
        var pseudo = http2::PseudoHeaders { .. };
        var hdrs = http::HeaderMap { .. };
        var name_buf: u8[..256]  = [];
        var val_buf:  u8[..8192] = [];
        var checksum: u64        = 0;
        lit::bench_set_bytes(b, raw_bytes);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let err = http2::decode_hpack_to_map_with_scratch(
                dec_dt, hpack_wire, pseudo, hdrs, name_buf, val_buf,
            );
            assert(err == 0 && pseudo.has_method && hdrs.entries.len == 4);
            let req_id = http::get_header(hdrs, "x-request-id");
            checksum += (pseudo.path.len + req_id.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    var req_buf: u8[..512] = [];
    build_sample_h1_request(req_buf);
    let req_wire = req_buf[..];

    var enc_dt = http2::new_dynamic_table();
    var hpack_wire: u8[..1024] = [];
    let hpack_raw_bytes = encode_sample_hpack_block(
        enc_dt, hpack_wire, "/api/v1/orders?page=1", "req-9f3d2a1b-0001",
    );

    var suite = lit::new_bench_suite("Goose-Wing Headers, SFV & HPACK Profiling Suite", 15);
    bench_h1_parse_request_headers(suite, req_wire);
    bench_headermap_append_set(suite);
    bench_headermap_lookup_hit(suite);
    bench_header_bloom_filter_miss(suite);
    bench_sfv_parse_sig_input_dict(suite);
    bench_hpack_encode_huffman(suite, hpack_raw_bytes);
    bench_hpack_decode_huffman_scratch(suite, hpack_wire[..], hpack_raw_bytes);
    lit::finish_bench_suite(suite);
}

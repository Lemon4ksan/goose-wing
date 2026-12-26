// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Compression Codec Hardware Cycle Profiling Benchmark (Deflate, Inflate, Zstd, Brotli)
// Measures serialized RDTSC cycles and throughput for Pareto evolution and SLOC tracking.
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;

fn build_sample_json_4k<B>(out: B&) {
    out.clear();
    let row_a: const u8[:] =
        "{\"id\":42,\"service\":\"goose-wing\",\"status\":\"ok\",\"protocol\":\"http/3\",";
    let row_b: const u8[:] =
        "\"tags\":[\"zero-alloc\",\"bce\",\"simd\"],\"latency_us\":184,\"bytes\":4096}\n";
    for _ in 28 {
        let _ = out.try_append(row_a);
        let _ = out.try_append(row_b);
    }
}

fn bench_brotli_compress_4k(suite: lit::BenchSuite&, raw: const u8[:]) {
    lit::bench(suite, "Brotli_Compress_4K") { b =>
        var out: u8[..4608] = [];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = core::brotli_compress(raw, out, 1);
            assert(ok);
        }
    };
}

fn main() {
    var payload: u8[..4608] = [];
    build_sample_json_4k(payload);
    let raw = payload[..];

    var def_l6: u8[..4608] = [];
    assert(core::deflate(raw, def_l6, 6));
    var zst_wire: u8[..4608] = [];
    assert(core::zstd_compress(raw, zst_wire, false));
    var br_wire: u8[..4608] = [];
    assert(core::brotli_compress(raw, br_wire, 1));

    var suite = lit::new_bench_suite("Goose-Wing Core Compression Profiling Suite", 15);

    lit::bench(suite, "Deflate_L1_4K") { b =>
        var out: u8[..4608] = [];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = core::deflate(raw, out, 1);
            assert(ok);
        }
    };

    lit::bench(suite, "Deflate_L6_4K") { b =>
        var out: u8[..4608] = [];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = core::deflate(raw, out, 6);
            assert(ok);
        }
    };

    lit::bench(suite, "Inflate_4K") { b =>
        var out: u8[..4608] = [];
        let comp = def_l6[..];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok, _ = core::inflate(comp, out);
            assert(ok);
        }
    };

    lit::bench(suite, "Zstd_Compress_4K") { b =>
        var out: u8[..4608] = [];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = core::zstd_compress(raw, out, false);
            assert(ok);
        }
    };

    lit::bench(suite, "Zstd_Decompress_4K") { b =>
        var out: u8[..4608] = [];
        let comp = zst_wire[..];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok, _ = core::zstd_decompress(comp, out);
            assert(ok);
        }
    };

    bench_brotli_compress_4k(suite, raw);

    lit::bench(suite, "Brotli_Decompress_4K") { b =>
        var out: u8[..4608] = [];
        let comp = br_wire[..];
        lit::bench_set_bytes(b, raw.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok, _ = core::brotli_decompress(comp, out);
            assert(ok);
        }
    };

    lit::finish_bench_suite(suite);
}

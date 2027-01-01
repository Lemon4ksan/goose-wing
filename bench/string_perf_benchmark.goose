// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Hardware Cycle Profiling Benchmarks for String and Byte Search Kernels:
// 1. Token Equality: unaligned XOR short prefix check (`core::equal_short`).
// 2. Byte Set Trimming: 256-byte lookup table trim (`core::trim_bytes`).
// 3. ASCII Lowercase: 64-bit SWAR parallel transform (`core::make_ascii_lowercase`).
// 4. Substring Search: SIMD Packed-Pair / Two-Way search (`core::find`).
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;

fn bench_bytes_equal_short_8x(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bytes_Equal_Short_8x") { b =>
        let tokens: const u8[:][8] = [
            "Content-Type: application/json",
            "Authorization: Bearer token123",
            "User-Agent: goose-wing/2.0",
            "Host: api.example.internal",
            "Accept: text/html,application/xhtml+xml",
            "Connection: keep-alive",
            "Transfer-Encoding: chunked",
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
        ];
        let prefix: const u8[:] = "Content-Type: ";
        var slots: u8[256] = [0; 256];
        for i in 8 {
            let tok = tokens[i];
            let base = i * 32;
            for j in min(tok.len, 32) {
                slots[base + j] = tok[j];
            }
        }
        var pfx: u8[16] = [0; 16];
        for j in prefix.len {
            pfx[j] = prefix[j];
        }
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, prefix.len * 8);
        lit::bench_reset_timer(b);
        for k in b.n {
            let toggle = ((k ^ (checksum as i64)) & 1) as u8;
            slots[16] = ('a' as u8) ^ toggle;
            for i in 8 {
                let off = i * 32;
                if !goose_core::equal_short(slots[off..off + 14], pfx[..14]) { continue; }
                checksum += (slots[off + 16] as u64) + 1;
            }
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_bytes_trim_byteset(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bytes_Trim_Byteset") { b =>
        let sample: const u8[:] = " \t\r\n  \t\r\nHello World, Zero-Allocation Networking!\r\n \t\r\n ";
        let cutset: const u8[:] = " \t\r\n";
        let expected = goose_core::trim_bytes(sample, cutset).len as u64;
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, sample.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let res = goose_core::trim_bytes(sample, cutset);
            checksum += res.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum == (b.n as u64) * expected);
    };
}

fn bench_bytes_ascii_lower_64b(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bytes_ASCII_Lower_64B") { b =>
        let original: const u8[:] = "HTTP/1.1 200 OK - CONTENT-TYPE: APPLICATION/JSON; CHARSET=UTF-8!";
        assert(original[0] == 'H' && original[32] == 'A');
        var buf: u8[64] = [0; 64];
        for i in original.len {
            buf[i] = original[i];
        }
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, original.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            buf[0] = 'H';
            buf[32] = 'A';
            goose_core::make_ascii_lowercase(buf[..original.len]);
            checksum += (buf[0] as u64) + (buf[32] as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum == (b.n as u64) * (('h' as u64) + ('a' as u64)));
    };
}

fn bench_bytes_find_simd_hit_miss(suite: lit::BenchSuite&) {
    lit::bench(suite, "Bytes_Find_SIMD_HitMiss") { b =>
        var hay_buf: u8[..256] = [];
        assert(hay_buf.try_append(
            "GET /v1/projects/goose-wing/branches/perf-fast-string-search/commits HTTP/1.1\r\n",
        ));
        assert(hay_buf.try_append("Host: api.github.com\r\nUser-Agent: goose-wing/1.0\r\n"));
        assert(hay_buf.try_append(
            "Accept: application/json\r\nAuthorization: Bearer secret_token_xyz\r\n\r\n",
        ));
        let haystack = hay_buf[..];
        let needle_hit:  const u8[:] = "Authorization: Bearer";
        let needle_miss: const u8[:] = "X-Non-Existent-Header: True";
        var hits: i64 = 0;
        lit::bench_set_bytes(b, haystack.len * 2);
        lit::bench_reset_timer(b);
        for _ in b.n {
            if goose_core::find(haystack, needle_hit) >= 0 { hits += 1; }
            if goose_core::find(haystack, needle_miss) >= 0 { hits += 1; }
        }
        lit::bench_stop_timer(b);
        assert(hits == b.n);
    };
}

fn main() {
    var suite = lit::new_bench_suite("Goose-Wing String and Byte Search Profiling Suite", 15);
    bench_bytes_equal_short_8x(suite);
    bench_bytes_trim_byteset(suite);
    bench_bytes_ascii_lower_64b(suite);
    bench_bytes_find_simd_hit_miss(suite);
    lit::finish_bench_suite(suite);
}

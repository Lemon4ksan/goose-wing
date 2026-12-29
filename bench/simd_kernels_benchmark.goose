// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// SIMD Kernel Microbenchmark Suite (gcc -O2 / clang -O2):
// Measures small, medium, and large payload throughput for candidate `simd fn` kernels:
// 1. WebSocket payload masking & shifted unmasking (`realtime/websocket.goose`)
// 2. Constant-time Base64 / Base64URL encode & decode (`core/crypto/base64.goose`)
// 3. BLAKE3 hashing (`core/crypto/blake3.goose`)
// 4. HTTP header lexical validation (`http/headers/lexical.goose`)
// 5. Checksums: Adler-32 & XXH64 (`core/compress/checksum.goose`)
// 6. Constant-time slice equality (`core/crypto/ct.goose`)
//
// RUN: goose build --cc gcc -O2 -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace realtime = wing_realtime;

fn fill_pattern(buf: u8[:]) {
    for i in buf.len {
        buf[i] = ((i * 73 + 41) & 0xFF) as u8;
    }
}

fn fill_ascii_hdr(buf: u8[:]) {
    let sample = "application/json; charset=utf-8, text/plain; q=0.9, */*; q=0.8; token=abc123XYZ";
    for i in buf.len {
        buf[i] = sample[i % sample.len];
    }
}

fn fill_ascii_tok(buf: u8[:]) {
    let sample = "X-Custom-Header-Token-0123456789-abcdefghijklmnopqrstuvwxyz_!#$%&'*+-.^`|~";
    for i in buf.len {
        buf[i] = sample[i % sample.len];
    }
}

fn fill_ascii_h2name(buf: u8[:]) {
    let sample = "x-custom-lowercase-header-name-0123456789-abcdefghijklmnopqrstuvwxyz_!#$%&";
    for i in buf.len {
        buf[i] = sample[i % sample.len];
    }
}

fn bench_ws_mask_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_pattern(buf[..]);
        let mask: u8[4] = [0x37, 0xFA, 0x21, 0x3D];
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for _ in b.n {
            realtime::apply_mask_in_place(buf[..], mask);
            sink ^= buf[0] as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_ws_unmask_shifted_sz(suite: lit::BenchSuite&, name: const u8[:], hdr_len: i64, sz: i64) {
    lit::bench(suite, name) { b =>
        var src: u8[>..] = [];
        src.resize(hdr_len + sz, 0);
        fill_pattern(src[..]);
        var work: u8[>..] = [];
        work.resize(hdr_len + sz, 0);
        let mask: u8[4] = [0x37, 0xFA, 0x21, 0x3D];
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for _ in b.n {
            work[..].copy_from(src[..]);
            let unmasked = realtime::unmask_websocket_shifted(work[..], hdr_len, sz, mask);
            sink ^= unmasked[0] as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_b64_enc_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var src: u8[>..] = [];
        src.resize(sz, 0);
        fill_pattern(src[..]);
        var out: u8[>..] = [];
        out.resize((sz / 3 + 2) * 4, 0);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for _ in b.n {
            out.clear();
            let ok = core::try_base64_encode(src[..], out);
            assert(ok);
            sink ^= out[0] as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_b64_dec_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var src: u8[>..] = [];
        src.resize(sz, 0);
        fill_pattern(src[..]);
        var enc: u8[>..] = [];
        assert(core::try_base64_encode(src[..], enc));
        var dec: u8[>..] = [];
        dec.resize(sz + 4, 0);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, enc.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            dec.clear();
            let ok = core::base64_decode(enc[..], dec);
            assert(ok);
            sink ^= dec[0] as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_blake3_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var src: u8[>..] = [];
        src.resize(sz, 0);
        fill_pattern(src[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let d = core::blake3(src[..]);
            sink ^= d[0] as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_hdr_val_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_ascii_hdr(buf[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            buf[0] = (0x61 + (k & 15)) as u8;
            if http::is_valid_header_value(buf[..]) { sink += 1; }
        }
        lit::bench_stop_timer(b);
        assert(sink == b.n as u64);
    };
}

fn bench_tok_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_ascii_tok(buf[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            buf[0] = (0x61 + (k & 15)) as u8;
            if http::is_valid_token_swar(buf[..]) { sink += 1; }
        }
        lit::bench_stop_timer(b);
        assert(sink == b.n as u64);
    };
}

fn bench_h2name_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_ascii_h2name(buf[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            buf[0] = (0x61 + (k & 15)) as u8;
            if http::is_valid_header_name_h2(buf[..]) { sink += 1; }
        }
        lit::bench_stop_timer(b);
        assert(sink == b.n as u64);
    };
}

fn bench_adler32_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_pattern(buf[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            buf[0] = (k & 0xFF) as u8;
            sink ^= core::adler32(buf[..]) as u64;
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_xxh64_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var buf: u8[>..] = [];
        buf.resize(sz, 0);
        fill_pattern(buf[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            buf[0] = (k & 0xFF) as u8;
            sink ^= core::xxh64(buf[..], k as u64);
        }
        lit::bench_stop_timer(b);
        assert(sink != 999999999);
    };
}

fn bench_ct_eq_sz(suite: lit::BenchSuite&, name: const u8[:], sz: i64) {
    lit::bench(suite, name) { b =>
        var a: u8[>..] = [];
        var c: u8[>..] = [];
        a.resize(sz, 0);
        c.resize(sz, 0);
        fill_pattern(a[..]);
        c[..].copy_from(a[..]);
        var sink: u64 = 0;
        lit::bench_set_bytes(b, sz);
        lit::bench_reset_timer(b);
        for k in b.n {
            let v = (k & 0xFF) as u8;
            a[sz - 1] = v;
            c[sz - 1] = v;
            if core::ct_eq_bytes(a[..], c[..]) { sink += 1; }
        }
        lit::bench_stop_timer(b);
        assert(sink == b.n as u64);
    };
}

fn main() {
    var suite = lit::new_bench_suite("Goose-Wing SIMD Kernels Benchmark", 15);
    bench_ws_mask_sz(suite, "WS_Mask_32B", 32);
    bench_ws_mask_sz(suite, "WS_Mask_256B", 256);
    bench_ws_mask_sz(suite, "WS_Mask_4K", 4096);
    bench_ws_mask_sz(suite, "WS_Mask_64K", 65536);
    bench_ws_unmask_shifted_sz(suite, "WS_UnmaskShift6_4K", 6, 4096);
    bench_ws_unmask_shifted_sz(suite, "WS_UnmaskShift6_64K", 6, 65536);
    bench_b64_enc_sz(suite, "B64_Enc_32B", 32);
    bench_b64_enc_sz(suite, "B64_Enc_256B", 256);
    bench_b64_enc_sz(suite, "B64_Enc_4K", 4096);
    bench_b64_enc_sz(suite, "B64_Enc_64K", 65536);
    bench_b64_dec_sz(suite, "B64_Dec_32B", 32);
    bench_b64_dec_sz(suite, "B64_Dec_256B", 256);
    bench_b64_dec_sz(suite, "B64_Dec_4K", 4096);
    bench_b64_dec_sz(suite, "B64_Dec_64K", 65536);
    bench_blake3_sz(suite, "BLAKE3_1K", 1024);
    bench_blake3_sz(suite, "BLAKE3_8K", 8192);
    bench_blake3_sz(suite, "BLAKE3_16K", 16384);
    bench_blake3_sz(suite, "BLAKE3_64K", 65536);
    bench_hdr_val_sz(suite, "HdrVal_16B", 16);
    bench_hdr_val_sz(suite, "HdrVal_64B", 64);
    bench_hdr_val_sz(suite, "HdrVal_512B", 512);
    bench_hdr_val_sz(suite, "HdrVal_4K", 4096);
    bench_tok_sz(suite, "Token_16B", 16);
    bench_tok_sz(suite, "Token_64B", 64);
    bench_tok_sz(suite, "Token_512B", 512);
    bench_tok_sz(suite, "Token_4K", 4096);
    bench_h2name_sz(suite, "H2Name_16B", 16);
    bench_h2name_sz(suite, "H2Name_64B", 64);
    bench_h2name_sz(suite, "H2Name_512B", 512);
    bench_h2name_sz(suite, "H2Name_4K", 4096);
    bench_adler32_sz(suite, "Adler32_64B", 64);
    bench_adler32_sz(suite, "Adler32_4K", 4096);
    bench_adler32_sz(suite, "Adler32_64K", 65536);
    bench_xxh64_sz(suite, "XXH64_64B", 64);
    bench_xxh64_sz(suite, "XXH64_4K", 4096);
    bench_xxh64_sz(suite, "XXH64_64K", 65536);
    bench_ct_eq_sz(suite, "CtEq_32B", 32);
    bench_ct_eq_sz(suite, "CtEq_256B", 256);
    bench_ct_eq_sz(suite, "CtEq_4K", 4096);
    lit::finish_bench_suite(suite);
}

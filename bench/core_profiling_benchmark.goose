// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Core URL, IDNA Punycode, IPv6/CIDR, and AEAD Hardware Cycle Profiling Suite.
// Measures serialized RDTSC cycles for Pareto evolution and SLOC tracking.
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

const AEAD_RECORD_SIZE: i64 = 1024;

fn fill_aead_fixtures(
    pt:    u8[1024]&,
    aad:   u8[13]&,
    key16: u8[16]&,
    key32: u8[32]&,
    nonce: u8[12]&,
) {
    for i in AEAD_RECORD_SIZE {
        pt[i] = (((i as u64) * 131 + 17) & 0xFF) as u8;
    }
    for i in 13 {
        aad[i] = (0xA0 + (i as u64)) as u8;
    }
    for i in 16 {
        key16[i] = (0x10 + (i as u64)) as u8;
    }
    for i in 32 {
        key32[i] = (0x30 + (i as u64)) as u8;
    }
    for i in 12 {
        nonce[i] = (0x50 + (i as u64)) as u8;
    }
}

fn bench_url_parse_full(suite: lit::BenchSuite&, urls: const u8[:][4], avg_bytes: i64) {
    lit::bench(suite, "URL_Parse_Full") { b =>
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, avg_bytes);
        lit::bench_reset_timer(b);
        for k in b.n {
            let u, err = url::parse(urls[k & 3]);
            assert(url::is_ok(err) && u.valid);
            checksum += (u.href.len as u64) + ((u.pathname_end - u.pathname_start) as u64);
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_url_parse_view(suite: lit::BenchSuite&, urls: const u8[:][4], avg_bytes: i64) {
    lit::bench(suite, "URL_Parse_View") { b =>
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, avg_bytes);
        lit::bench_reset_timer(b);
        for k in b.n {
            let v, err = url::parse_view(urls[k & 3]);
            assert(url::is_ok(err) && v.valid);
            checksum += (v.host.len + v.pathname.len + v.search.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_idna_punycode(suite: lit::BenchSuite&) {
    lit::bench(suite, "IDNA_Punycode_Encode_Domain") { b =>
        let domains: const u8[:][2] = [
            "Example.\xE4\xB8\xAD\xE5\x9B\xBD.example",
            "api.m\xC3\xBCnchen.example.org",
        ];
        var out_ace:  u8[..256] = [];
        var checksum: u64       = 0;
        lit::bench_set_bytes(b, (domains[0].len + domains[1].len) / 2);
        lit::bench_reset_timer(b);
        for k in b.n {
            let ok_enc = url::punycode_encode_domain(domains[k & 1], out_ace);
            let ok_val = url::validate_host_punycode_labels(out_ace[..]);
            assert(ok_enc && ok_val);
            checksum += out_ace.len as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_ip_parse_compress_cidr(suite: lit::BenchSuite&) {
    lit::bench(suite, "IP_Parse_Compress_IPv6_CIDR") { b =>
        let raw_zone: const u8[:] = "[fe80::1%25eth0]";
        let raw_v6:   const u8[:] = "2001:0db8:0000:0000:0000:ff00:0042:8329";
        let cidr, ok_c = url::parse_cidr("2001:db8::/32");
        assert(ok_c);
        var stripped: u8[..64] = [];
        var comp:     u8[..64] = [];
        var checksum: u64      = 0;
        lit::bench_set_bytes(b, raw_zone.len + raw_v6.len);
        lit::bench_reset_timer(b);
        for _ in b.n {
            url::strip_ipv6_zone_id(raw_zone, stripped);
            let ok_comp = url::parse_and_compress_ipv6(raw_v6, comp);
            let ip, ok_ip = url::parse_ip_addr(comp[..]);
            assert(ok_comp && ok_ip && url::cidr_contains_ip(cidr, ip));
            checksum += (stripped.len + comp.len) as u64;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_aes128_gcm_seal_1k(
    suite: lit::BenchSuite&,
    pt:    const u8[1024]&,
    aad:   const u8[13]&,
    key16: const u8[16]&,
    nonce: const u8[12]&,
) {
    lit::bench(suite, "AEAD_AES128_GCM_Seal_1K") { b =>
        var work: u8[1024] = [0; 1024];
        for i in 1024 {
            work[i] = pt[i];
        }
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, AEAD_RECORD_SIZE);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let tag, ok = core::aes128_gcm_seal_inplace(key16, nonce, work[..], aad[..]);
            assert(ok);
            checksum += (tag[0] as u64) + (work[0] as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_aes256_gcm_seal_1k(
    suite: lit::BenchSuite&,
    pt:    const u8[1024]&,
    aad:   const u8[13]&,
    key32: const u8[32]&,
    nonce: const u8[12]&,
) {
    lit::bench(suite, "AEAD_AES256_GCM_Seal_1K") { b =>
        var work: u8[1024] = [0; 1024];
        for i in 1024 {
            work[i] = pt[i];
        }
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, AEAD_RECORD_SIZE);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let tag, ok = core::aes256_gcm_seal_inplace(key32, nonce, work[..], aad[..]);
            assert(ok);
            checksum += (tag[0] as u64) + (work[0] as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn bench_chacha20_poly1305_seal_1k(
    suite: lit::BenchSuite&,
    pt:    const u8[1024]&,
    aad:   const u8[13]&,
    key32: const u8[32]&,
    nonce: const u8[12]&,
) {
    lit::bench(suite, "AEAD_ChaCha20_Poly1305_Seal_1K") { b =>
        var work: u8[1024] = [0; 1024];
        for i in 1024 {
            work[i] = pt[i];
        }
        var checksum: u64 = 0;
        lit::bench_set_bytes(b, AEAD_RECORD_SIZE);
        lit::bench_reset_timer(b);
        for _ in b.n {
            let tag, ok = core::chacha20_poly1305_seal_inplace(key32, nonce, work[..], aad[..]);
            assert(ok);
            checksum += (tag[0] as u64) + (work[0] as u64) + 1;
        }
        lit::bench_stop_timer(b);
        assert(checksum > 0);
    };
}

fn main() {
    let urls: const u8[:][4] = [
        "https://api.example.com:8443/api/v1/../v2/users/42/orders?status=active&limit=50&sort=desc",
        "http://svc.internal:8080/v1/catalog/items/9876/./details?currency=USD&include=inventory",
        "https://cdn.assets.example.org/static/2026/11/../12/bundle.min.js?v=42&cache=1",
        "https://auth.example.net:9443/oauth2/authorize?client_id=gw_app&response_type=code&scope=read",
    ];
    let avg_url_bytes = (urls[0].len + urls[1].len + urls[2].len + urls[3].len) / 4;

    var pt:    u8[1024] = [0; 1024];
    var aad:   u8[13]   = [0; 13];
    var key16: u8[16]   = [0; 16];
    var key32: u8[32]   = [0; 32];
    var nonce: u8[12]   = [0; 12];
    fill_aead_fixtures(pt, aad, key16, key32, nonce);

    var suite = lit::new_bench_suite("Goose-Wing Core URL & AEAD Profiling Suite", 15);
    bench_url_parse_full(suite, urls, avg_url_bytes);
    bench_url_parse_view(suite, urls, avg_url_bytes);
    bench_idna_punycode(suite);
    bench_ip_parse_compress_cidr(suite);
    bench_aes128_gcm_seal_1k(suite, pt, aad, key16, nonce);
    bench_aes256_gcm_seal_1k(suite, pt, aad, key32, nonce);
    bench_chacha20_poly1305_seal_1k(suite, pt, aad, key32, nonce);
    lit::finish_bench_suite(suite);
}

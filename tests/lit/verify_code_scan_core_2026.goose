// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Deterministic --debug LIT Regression Harness for GitHub Code Scanning Alerts in `core/`
// (Antigravity Gemini Security #53, #54, #83..#95).
//
// RUN: goose --debug %s | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import core from "../..";

namespace c = wing_core;

// CHECK: === CODE SCANNING CORE REGRESSION SUITE (15/15) ===

fn probe_53_parse_endpoint_same_scheme_relative() {
    let base = c::parse_url("https://good.example/dir/page");
    let ep, err = c::parse_endpoint(base, "https:evil.example/path");
    let fixed = err == c::UrlParseError.None && ep.valid && ep.hostname() == "good.example";
    print("ALERT_53_FIXED: ", fixed, "\n");
}
// CHECK: ALERT_53_FIXED: true

fn probe_54_punycode_strict_validation() {
    var out: u8[..256] = [];
    let rej_slash = !c::punycode_encode_domain("evil.com/path", out);
    let rej_hyphen = !c::punycode_encode_domain("-bad.example", out);
    let dot_equiv: u8[9] = ['f', 'o', 'o', 0xE3, 0x80, 0x82, 'b', 'a', 'r'];
    let rej_dot_equiv = !c::punycode_encode_domain(dot_equiv[..], out);
    var over_253: u8[..260] = [];
    for _ in 4 {
        for _ in 62 { over_253.push('a'); }
        over_253.push('.');
    }
    over_253.append("com");
    let rej_len = !c::punycode_encode_domain(over_253[..], out) && out.len == 0;
    let ok_valid = c::punycode_encode_domain("example.com", out) && out[..] == "example.com";
    print("ALERT_54_FIXED: ", rej_slash && rej_hyphen && rej_dot_equiv && rej_len && ok_valid, "\n");
}
// CHECK: ALERT_54_FIXED: true

fn probe_83_deflate_zero_and_negative_limits() {
    var raw_def: u8[..128] = [];
    var gz_buf:  u8[..128] = [];
    var zl_buf:  u8[..128] = [];
    assert(c::deflate("hello world", raw_def));
    assert(c::gzip_compress("hello world", gz_buf));
    assert(c::zlib_compress("hello world", zl_buf));

    var out: u8[>..] = [];
    let ok_d0, e_d0 = c::inflate_with_limit(raw_def[..], out, 0);
    let ok_dn, e_dn = c::inflate_with_limit(raw_def[..], out, -1);
    let ok_g0, e_g0 = c::gzip_decompress_with_limit(gz_buf[..], out, 0);
    let ok_gn, e_gn = c::gzip_decompress_with_limit(gz_buf[..], out, -1);
    let ok_z0, e_z0 = c::zlib_decompress_with_limit(zl_buf[..], out, 0);
    let ok_zn, e_zn = c::zlib_decompress_with_limit(zl_buf[..], out, -1);

    var empty_def: u8[..32] = [];
    assert(c::deflate("", empty_def));
    let ok_empty, _ = c::inflate_with_limit(empty_def[..], out, 0);
    let fixed = !ok_d0 && e_d0 == c::CompressError.OutputBufferOverflow
        && !ok_dn && e_dn == c::CompressError.OutputBufferOverflow
        && !ok_g0 && e_g0 == c::CompressError.OutputBufferOverflow
        && !ok_gn && e_gn == c::CompressError.OutputBufferOverflow
        && !ok_z0 && e_z0 == c::CompressError.OutputBufferOverflow
        && !ok_zn && e_zn == c::CompressError.OutputBufferOverflow
        && ok_empty;
    print("ALERT_83_FIXED: ", fixed, "\n");
}
// CHECK: ALERT_83_FIXED: true

fn probe_84_85_86_94_95_url_and_origin() {
    let f1 = c::parse_url("file:evil.com/etc/passwd");
    let fbase = c::parse_url("file:///var/data/index.html");
    let f2 = c::parse_url_with_base("file:secret.txt", fbase);
    let fixed_84 = f1.valid && f1.hostname() == "" && f2.valid
        && f2.hostname() == "" && f2.pathname() == "/var/data/secret.txt";
    print("ALERT_84_FIXED: ", fixed_84, "\n");

    var norm_out: u8[..256] = [];
    let ok_85 = c::normalize_http_target_uri("https://api.example.com/public/../admin", norm_out)
        && norm_out[..] == "https://api.example.com/admin";
    print("ALERT_85_FIXED: ", ok_85, "\n");

    var host247: u8[..256] = [];
    for _ in 4 {
        for _ in 60 { host247.push('a'); }
        host247.push('.');
    }
    host247.append("com");
    let long_orig = c::new_origin_tuple("https", host247[..], 8443);
    var small_256: u8[..256] = [];
    c::serialize_origin(long_orig, small_256);
    var fit_320: u8[..320] = [];
    c::serialize_origin(long_orig, fit_320);
    let fixed_86 = small_256.len == 0 && fit_320.len > 256;
    print("ALERT_86_FIXED: ", fixed_86, "\n");

    let o_raw = c::new_origin_tuple("https", "2001:0db8::1", 443);
    let u_v6 = c::parse_url("https://[2001:db8::1]");
    let o_url = c::origin_from_url(u_v6);
    let o_zone = c::new_origin_tuple("https", "fe80::1%eth0", 443);
    let fixed_94 = c::is_same_origin(o_raw, o_url) && o_zone.host[..] == "[fe80::1]";
    print("ALERT_94_FIXED: ", fixed_94, "\n");

    var long_uri: u8[..320] = [];
    long_uri.append("https://");
    long_uri.append(host247[..]);
    long_uri.append("/ok");
    var norm_long: u8[..320] = [];
    let fixed_95 = c::normalize_http_target_uri(long_uri[..], norm_long) && norm_long.len > 250;
    print("ALERT_95_FIXED: ", fixed_95, "\n");
}
// CHECK: ALERT_84_FIXED: true
// CHECK: ALERT_85_FIXED: true
// CHECK: ALERT_86_FIXED: true
// CHECK: ALERT_94_FIXED: true
// CHECK: ALERT_95_FIXED: true

fn probe_87_88_89_90_zstd_hardening() {
    var pdict = c::ParsedZstdDict {};
    let bad_dict: u8[12] = [0x37, 0xA4, 0x30, 0xEC, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF];
    let d_err = c::parse_zstd_dictionary(bad_dict[..], pdict);
    print("ALERT_87_FIXED: ", d_err != c::CompressError.None && !pdict.is_formatted, "\n");

    let no_seq_frame: u8[13] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x20, 0x03,
        0x25, 0x00, 0x00, 0x18, 'a', 'b', 'c',
    ];
    var out: u8[>..] = [];
    let ok_88, err_88 = c::zstd_decompress(no_seq_frame[..], out);
    print("ALERT_88_FIXED: ", !ok_88 && err_88 == c::CompressError.CorruptedBitstream, "\n");

    let rle_ok: u8[17] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x45, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00, 0x01,
    ];
    let rle_slow_pad: u8[18] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x4D, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00, 0x00, 0x01,
    ];
    let rle_fast_pad: u8[24] = [
        0x28, 0xB5, 0x2F, 0xFD, 0x00, 0x00,
        0x7D, 0x00, 0x00, 0x08, 'A', 0x01, 0x54, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    ];
    var out_rle: u8[>..] = [];
    let ok_r, _ = c::zstd_decompress(rle_ok[..], out_rle);
    let ok_sp, err_sp = c::zstd_decompress(rle_slow_pad[..], out);
    let ok_fp, err_fp = c::zstd_decompress(rle_fast_pad[..], out);
    let fixed_89 = ok_r && out_rle[..] == "AAAA"
        && !ok_sp && err_sp == c::CompressError.CorruptedBitstream
        && !ok_fp && err_fp == c::CompressError.CorruptedBitstream;
    print("ALERT_89_FIXED: ", fixed_89, "\n");

    var tbl = c::HufWeightTable { table_log: 1, is_defined: true, .. };
    tbl.entries[0] = c::HufWeightEntry { symbol: 1, nb_bits: 0, new_state: 0 };
    tbl.entries[1] = c::HufWeightEntry { symbol: 1, nb_bits: 0, new_state: 0 };
    var weights: u8[256] = [0; 256];
    let trailing_bits: u8[2] = [0xFF, 0x80];
    var r_bad = c::new_zstd_bit_reader(trailing_bits[..]);
    var nsym_bad: i32 = 0;
    let rej_trail = !c::decode_fse_huf_weights(tbl, r_bad, weights, nsym_bad);
    let exact_bits: u8[1] = [0x04];
    var r_ok = c::new_zstd_bit_reader(exact_bits[..]);
    var nsym_ok: i32 = 0;
    let acc_exact = c::decode_fse_huf_weights(tbl, r_ok, weights, nsym_ok) && nsym_ok == 255;
    print("ALERT_90_FIXED: ", rej_trail && acc_exact, "\n");
}
// CHECK: ALERT_87_FIXED: true
// CHECK: ALERT_88_FIXED: true
// CHECK: ALERT_89_FIXED: true
// CHECK: ALERT_90_FIXED: true

fn probe_91_92_93_io_and_duration() {
    var iov = c::new_iovec_array();
    assert(c::iovec_push(iov, "hello"));
    assert(c::iovec_push(iov, "world"));
    assert(c::iovec_consume(iov, 5) == 5);
    let consumed = c::iovec_consume_head(iov, 9999, 50);
    c::iovec_compact(iov);
    assert(c::iovec_push(iov, "a"));
    assert(c::iovec_push(iov, "bc"));
    iov.head = 1;
    iov.head_offset = 99;
    c::iovec_compact(iov);
    print("ALERT_91_FIXED: ", consumed == 5 && c::iovec_count(iov) == 0, "\n");

    var cb = c::new_cork_buffer();
    var chunk: u8[1024] = [0x41; 1024];
    for _ in 16 { assert(cb.try_append(chunk[..])); }
    let rej_full_app = !cb.try_append("x") && !cb.try_push('x')
        && c::cork_write_exact(cb, "x") == c::IoError.BufferFull;
    print("ALERT_92_FIXED: ", rej_full_app && c::cork_pending(cb) == 16384, "\n");

    let max_s = c::secs(9223372037);
    let min_s = c::secs(-9223372037);
    let max_d = c::days(200000);
    let min_d = c::days(-200000);
    let fixed_93 = max_s.nanos == c::DURATION_MAX_NANOS
        && min_s.nanos == c::DURATION_MIN_NANOS
        && max_d.nanos == c::DURATION_MAX_NANOS
        && min_d.nanos == c::DURATION_MIN_NANOS;
    print("ALERT_93_FIXED: ", fixed_93, "\n");
}
// CHECK: ALERT_91_FIXED: true
// CHECK: ALERT_92_FIXED: true
// CHECK: ALERT_93_FIXED: true

fn main() {
    print("=== CODE SCANNING CORE REGRESSION SUITE (15/15) ===\n");
    probe_53_parse_endpoint_same_scheme_relative();
    probe_54_punycode_strict_validation();
    probe_83_deflate_zero_and_negative_limits();
    probe_84_85_86_94_95_url_and_origin();
    probe_87_88_89_90_zstd_hardening();
    probe_91_92_93_io_and_duration();
}

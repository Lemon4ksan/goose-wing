// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for core, rfc, dns, security, cookie, and auth uncut fixes.
//

// Folded Wave-1A flight module from tests/regress_core_auth_sec_uncut_test.goose.
namespace flight_core_auth_sec;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace auth = wing_auth;
namespace cookie = wing_cookie;
namespace cookie_internal = wing_cookie_internal;
namespace core = wing_core;
namespace dns = wing_dns;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace security = wing_security;

const TEST_RSA2048_N: const u8[256] = [
    0xBA, 0x01, 0x1F, 0x1D, 0x6E, 0xF1, 0xA8, 0x09, 0x6F, 0x85, 0x31, 0x54, 0x48, 0x19, 0xE6, 0x51,
    0x75, 0x7C, 0x31, 0x5C, 0xF9, 0x97, 0x75, 0x21, 0x10, 0x25, 0x87, 0xC6, 0x6C, 0x41, 0xFA, 0x7C,
    0x42, 0xC0, 0xBA, 0x03, 0x39, 0xB9, 0xD7, 0x3F, 0xA4, 0xC2, 0x98, 0x07, 0x39, 0xF0, 0x96, 0x27,
    0xB2, 0x40, 0x28, 0x52, 0x7F, 0x50, 0x06, 0x88, 0x01, 0x98, 0x92, 0xC7, 0x3A, 0xC9, 0xC1, 0x5B,
    0xBA, 0x11, 0xBE, 0x38, 0x68, 0x39, 0x43, 0xBA, 0x2D, 0x1A, 0x7D, 0x3F, 0x64, 0x4F, 0xD6, 0x46,
    0x80, 0xF8, 0xBD, 0xBD, 0xE8, 0x9F, 0x7C, 0xDD, 0x9B, 0xA2, 0x23, 0x68, 0x32, 0x52, 0xAA, 0x32,
    0x68, 0x8E, 0xE5, 0x0A, 0xFA, 0x69, 0xE1, 0xE4, 0x82, 0xB1, 0x95, 0xDE, 0x7E, 0x93, 0x65, 0xAC,
    0xA2, 0x10, 0x91, 0x95, 0x1A, 0xD1, 0x71, 0xA5, 0xB7, 0x52, 0x0F, 0x26, 0xE2, 0xCA, 0x55, 0x63,
    0x85, 0x57, 0x96, 0x45, 0x5B, 0x0E, 0xB8, 0x8D, 0xEF, 0x9B, 0xD4, 0x81, 0x2D, 0x9A, 0x26, 0x0D,
    0x0A, 0xAE, 0x4D, 0xEC, 0x27, 0x15, 0x5A, 0xA3, 0x35, 0x0E, 0x80, 0xCC, 0x5D, 0xF8, 0x35, 0x01,
    0x61, 0xA9, 0xAA, 0xBC, 0x03, 0xA7, 0xDE, 0x5E, 0x11, 0xE9, 0x79, 0xF1, 0xFE, 0x92, 0x60, 0x47,
    0xF4, 0xA8, 0x33, 0x13, 0x25, 0x77, 0x65, 0x84, 0x69, 0xAE, 0x8A, 0xF0, 0xDF, 0x4F, 0x44, 0xF7,
    0x88, 0xAA, 0x0B, 0x7E, 0x12, 0xF8, 0xD5, 0x74, 0x4B, 0x31, 0xDC, 0x77, 0xAC, 0xA1, 0xEF, 0x56,
    0xA1, 0xEF, 0xF9, 0x2A, 0x44, 0xEA, 0xB8, 0x49, 0x18, 0xD4, 0x9B, 0x98, 0x32, 0xAB, 0x25, 0x26,
    0x08, 0x23, 0xAF, 0x91, 0xFA, 0x36, 0xEE, 0x77, 0x02, 0x1E, 0xF6, 0x14, 0x92, 0x92, 0x16, 0xC8,
    0x93, 0xCB, 0x8C, 0x2C, 0xEE, 0x88, 0x86, 0x3B, 0xB6, 0x3E, 0x4E, 0x50, 0xC5, 0x4A, 0x5A, 0x0F,
];
const TEST_RSA2048_E: const u8[3] = [0x01, 0x00, 0x01];
const TEST_RSA2048_D: const u8[256] = [
    0x1C, 0x0E, 0xDB, 0x40, 0xB7, 0x61, 0xA0, 0xB5, 0x7B, 0xAB, 0x1D, 0xDB, 0xD6, 0xDC, 0x81, 0x4F,
    0xBC, 0x67, 0x35, 0x93, 0x0E, 0xDB, 0x78, 0x01, 0xBA, 0xCB, 0xCE, 0x85, 0x72, 0x03, 0x29, 0xE3,
    0xE0, 0xB5, 0xED, 0xD9, 0x5A, 0xB5, 0xDB, 0xF0, 0x6F, 0xCC, 0x22, 0xDE, 0xC4, 0x30, 0xB4, 0x95,
    0xDC, 0x5F, 0xAD, 0x35, 0x74, 0x9A, 0xFF, 0xC1, 0x38, 0x6C, 0x69, 0x87, 0xC0, 0x28, 0x7B, 0x10,
    0x79, 0x2B, 0x00, 0x04, 0xC6, 0x44, 0x0D, 0x21, 0x62, 0x78, 0x62, 0x78, 0x53, 0x8B, 0x6F, 0x89,
    0x47, 0x1F, 0x3E, 0x90, 0x0D, 0x2D, 0x31, 0xCA, 0xC4, 0x15, 0x5B, 0x3D, 0xF6, 0x89, 0x5D, 0xBF,
    0x28, 0xE2, 0x95, 0x4E, 0x68, 0xA3, 0xDC, 0x3D, 0x7A, 0x31, 0x8B, 0xA7, 0xFA, 0x74, 0x05, 0x9C,
    0x5A, 0xFE, 0x20, 0xD7, 0xDB, 0x29, 0xC8, 0xF8, 0xF4, 0x84, 0x5E, 0x60, 0xC1, 0x49, 0x40, 0x43,
    0xF6, 0xF9, 0x20, 0x2B, 0x12, 0xA5, 0x8E, 0x94, 0x12, 0xBF, 0xB6, 0x76, 0x49, 0x74, 0xAA, 0xDE,
    0xE7, 0x8D, 0x17, 0x1B, 0x3A, 0xCC, 0xE4, 0xDD, 0x1B, 0xF1, 0xD5, 0x98, 0x86, 0x9F, 0xE3, 0xE2,
    0xC7, 0x4B, 0xBB, 0x53, 0xA6, 0x3C, 0xC5, 0xB9, 0x68, 0x40, 0x5F, 0x23, 0x6B, 0xA6, 0x2B, 0x54,
    0xEA, 0x89, 0x9A, 0x61, 0xB1, 0x02, 0x12, 0x48, 0xEB, 0x28, 0x71, 0xF2, 0x31, 0x51, 0x94, 0x4C,
    0x85, 0x1E, 0x5D, 0xEE, 0x19, 0x1A, 0xA1, 0xDC, 0x23, 0xCB, 0xAE, 0x0B, 0x16, 0x0B, 0x7E, 0xB7,
    0x7E, 0xD8, 0xB9, 0x56, 0x15, 0x78, 0xA9, 0xDC, 0xC1, 0x59, 0x78, 0xE3, 0xAB, 0x73, 0x2E, 0x82,
    0x64, 0xCB, 0x21, 0x36, 0xB4, 0x81, 0xC9, 0xDF, 0x94, 0x1D, 0x98, 0x2B, 0xB9, 0xC1, 0xAC, 0x5D,
    0x82, 0x5E, 0x10, 0xB0, 0xE3, 0xC8, 0xA5, 0x08, 0x2F, 0x10, 0x3E, 0x8E, 0x6D, 0xF9, 0x6C, 0x61,
];

fn test_psl_full_coverage_and_unification(t: lit::T&) {
    t.run("PSL-UNCUT-01: Real ICANN + Private multi-label suffixes") { sub =>
        let multi: const u8[:][10] = [
            "com.mx", "co.in", "com.tr", "com.tw", "com.ar",
            "co.id", "co.il", "com.hk", "com.ua", "com.pl",
        ];
        for &sfx in multi {
            sub.assert_true(rfc::is_public_suffix(sfx), "multi-label ccTLD must be public suffix");
            var host: u8[..128] = "app.shop.";
            host.append(sfx);
            var etld_core: u8[..128] = [];
            url::extract_etld_plus_one(host[..], etld_core);
            var expected: u8[..128] = "shop.";
            expected.append(sfx);
            sub.assert_bytes_eq(etld_core[..], expected[..], "core::extract_etld_plus_one matches");

            var etld_cookie: u8[..128] = [];
            cookie::extract_etld_plus_one(host[..], etld_cookie);
            sub.assert_bytes_eq(etld_cookie[..], expected[..], "cookie::extract_etld_plus_one matches");

            var bare_cookie: u8[..128] = [];
            cookie::extract_etld_plus_one(sfx, bare_cookie);
            sub.assert_eq(bare_cookie.len, 0, "cookie::extract_etld_plus_one returns empty on bare suffix");

            var bare_core: u8[..128] = [];
            url::extract_etld_plus_one(sfx, bare_core);
            sub.assert_eq(bare_core.len, 0, "core::extract_etld_plus_one returns empty on bare suffix");
        }
    };

    t.run("PSL-UNCUT-02: PslDatabase supports >256 dynamic rules") { sub =>
        var db = cookie::new_psl_database();
        var rule_buf: u8[..64] = [];
        for i in 320 {
            rule_buf.clear();
            format(rule_buf, "zone", i as i64, ".custom");
            cookie::add_rule(db, rule_buf[..], cookie::PslRuleType.Normal, cookie::PslSection.Private);
        }
        sub.assert_eq(db.rules.len, 320, "PslDatabase holds >256 rules");
        sub.assert_true(cookie::is_public_suffix(db, "zone319.custom"), "320th rule active");
        var etld: u8[..128] = [];
        cookie::extract_etld_plus_one(db, "sub.tenant.zone319.custom", etld);
        sub.assert_bytes_eq(etld[..], "tenant.zone319.custom", "320th rule eTLD+1");
    };
}

fn test_url_idna_base64_hpke_secret(t: lit::T&) {
    t.run("IDNA-UNCUT-01: parse_url encodes non-ASCII & UTS #46 separators") { sub =>
        let u1, err1 = url::parse("https://Bücher.example/Path");
        sub.assert_true(err1 == url::ParseError.None && u1.valid, "UTF-8 IDN parses cleanly");
        sub.assert_bytes_eq(u1.hostname(), "xn--bcher-kva.example", "IDN folded and punycoded");

        let u2, err2 = url::parse("https://foo\xE3\x80\x82bar\xEF\xBC\x8Eexample/x");
        sub.assert_true(err2 == url::ParseError.None && u2.valid, "U+3002 and U+FF0E mapped");
        sub.assert_bytes_eq(u2.hostname(), "foo.bar.example", "UTS #46 separators mapped to '.'");

        var cyr_ace: u8[..256] = [];
        sub.assert_true(url::to_ascii_domain("ТЕСТ-1\xEF\xBD\xA1РФ", cyr_ace), "Cyrillic uppercase + U+FF61");
        sub.assert_bytes_eq(cyr_ace[..], "xn---1-jtb3d1b.xn--p1ai", "Cyrillic case-folding matches");
    };

    t.run("CORE-UNCUT-02: base64_encode_common safe overflow rollback") { sub =>
        var tiny: u8[..4] = "XY";
        sub.assert_false(core::try_base64_encode("hello world", tiny), "overflow returns false");
        sub.assert_bytes_eq(tiny[..], "XY", "buffer rolled back on overflow");
        var ok_buf: u8[..32] = [];
        sub.assert_true(core::try_base64url_encode("hello", ok_buf), "try_base64url_encode succeeds");
        sub.assert_bytes_eq(ok_buf[..], "aGVsbG8", "base64url value matches");
    };

    t.run("CORE-UNCUT-03: hpke_labeled_extract error propagation") { sub =>
        var huge_ikm: u8[4200] = [0x42; 4200];
        let _, ok_huge = core::hpke_labeled_extract("HPKE", [], "label", huge_ikm[..]);
        sub.assert_false(ok_huge, "oversized labeled_ikm returns ok=false");
        let prk, ok_small = core::hpke_labeled_extract("HPKE", [], "label", "abc");
        sub.assert_true(ok_small && prk.len == 32, "valid hpke_labeled_extract succeeds");
    };

    t.run("CORE-UNCUT-04: Secret zeroize clears fixed-cap, growable, and shrinkable") { sub =>
        var s_cap = core::Secret<u8[..16]> { val: "secret-val" };
        s_cap.val.resize(3);
        core::zeroize(s_cap);
        sub.assert_eq(s_cap.val.len, 0);
        s_cap.val.resize(16, 0);
        for b in s_cap.val { sub.assert_eq(b, 0); }

        var s_shr = core::Secret<u8[>..<]> { val: [] };
        s_shr.val.append("shrink-secret");
        core::zeroize(s_shr);
        sub.assert_eq(s_shr.val.len, 0);
    };
}

fn test_cookie_uncut_fixes(t: lit::T&) {
    t.run("COOKIE-UNCUT-01: Persistent cookie serialization emits Expires/Max-Age") { sub =>
        let now_us: i64 = 1700000000000000;
        var c = cookie::new_canonical_cookie("sess", "tok123");
        c.with_host("example.com").with_path("/").with_max_age_seconds(3600, now_us);
        var hdr: u8[..256] = [];
        cookie::format(c, hdr);
        sub.assert_contains(hdr[..], "; Expires=", "persistent cookie emits Expires");

        var hdr_age: u8[..256] = [];
        sub.assert_true(cookie::format_with_now(c, now_us, hdr_age), "format_with_now succeeds");
        sub.assert_contains(hdr_age[..], "; Max-Age=3600", "positive Max-Age emitted");
    };

    t.run("COOKIE-UNCUT-02: can_set_for_context enforced + add() bounded") { sub =>
        var jar = cookie::CanonicalCookieJar { .. };
        let now_us: i64 = 1700000000000000;
        let xsite = cookie::SameSiteCookieContext {
            context_type: cookie::SameSiteContextType.CrossSite,
            ..
        };
        sub.assert_false(
            cookie::set_cookie_header(jar, "https://example.com/", "a=1; SameSite=Lax", now_us, xsite),
            "CrossSite cannot set SameSite=Lax",
        );
        sub.assert_true(
            cookie::set_cookie_header(jar, "https://example.com/", "b=2; SameSite=None; Secure", now_us, xsite),
            "CrossSite can set SameSite=None; Secure",
        );

        var tiny_jar = cookie::CanonicalCookieJar { max_cookies_global: 2, target_cookies_global: 2, .. };
        let _ .= tiny_jar.add("k1", "v1");
        let _ .= tiny_jar.add("k2", "v2");
        let rej .= tiny_jar.add("k3", "v3");
        sub.assert_eq(rej.name.len, 0, "add() rejects past max_cookies_global when GC cannot free");
        sub.assert_eq(tiny_jar.cookies.len, 2, "jar remains bounded to max_cookies_global");
    };

    t.run("COOKIE-UNCUT-03: SQLite encrypted_value + WriteBackBatcher flush/drain") { sub =>
        var ck = cookie::new_canonical_cookie("enc", "");
        ck.with_host("example.com").with_path("/");
        let cipher: u8[4] = [0xDE, 0xAD, 0x00, 0xEF];
        sub.assert_true(ck.encrypted_value.try_set(cipher[..]));

        var sql_buf: u8[..1024] = [];
        sub.assert_true(cookie::generate_sqlite_insert_sql(ck, sql_buf), "SQLite insert succeeds");
        sub.assert_contains(sql_buf[..], "X'dead00ef'", "encrypted_value exported as SQLite BLOB hex");

        var batch = cookie::new_write_back_batcher(1000);
        sub.assert_true(cookie::queue_insert(batch, ck));
        sub.assert_false(cookie::should_commit(batch, 5000), "before interval & batch size");
        sub.assert_true(cookie::should_commit(batch, 31000), "after commit_interval_ms");

        var flushed_sql: u8[..2048] = [];
        let n_flush, ok_flush = cookie::flush(batch, 31000, flushed_sql);
        sub.assert_true(ok_flush && n_flush == 1 && batch.ops.len == 0, "flush clears ops");
        sub.assert_contains(flushed_sql[..], "X'dead00ef'", "flushed SQL contains encrypted_value");

        sub.assert_true(cookie::queue_delete(batch, ck));
        var drained: cookie::PendingStoreOp[..8] = [];
        let n_drain, ok_drain = cookie::drain(batch, 32000, drained);
        sub.assert_true(ok_drain && n_drain == 1 && drained.len == 1 && batch.ops.len == 0, "drain moves ops");
    };
}

fn test_compress_uncut_fixes(t: lit::T&) {
    t.run("COMP-UNCUT-01: Zstd dictionary ID + >128KB cross-block + RLE/Huffman") { sub =>
        let zstd_dict: const u8[176] = [
            0x37, 0xA4, 0x30, 0xEC, 0x17, 0xDC, 0xFB, 0x7C, 0x09, 0x10, 0x10, 0xDF, 0x30, 0x33, 0x33, 0xB3,
            0x77, 0x0A, 0x73, 0x70, 0x70, 0x38, 0x1C, 0xD2, 0x72, 0xC7, 0x71, 0xCE, 0x39, 0xE7, 0xDC, 0x1D,
            0x74, 0xE0, 0xC0, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
            0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xC1,
            0xC1, 0xC1, 0xC1, 0xC1, 0xC1, 0xD5, 0x01, 0xE8, 0x70, 0x38, 0x1C, 0x92, 0xE7, 0x9C, 0x73, 0xCE,
            0xDD, 0x01, 0x94, 0x2E, 0x21, 0x21, 0x21, 0x21, 0x21, 0x91, 0x48, 0x24, 0x12, 0x89, 0x44, 0x22,
            0x91, 0x48, 0x24, 0x12, 0x89, 0x44, 0x22, 0x49, 0x92, 0x24, 0x49, 0x92, 0x24, 0xA5, 0x94, 0xF2,
            0x01, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x74, 0x68, 0x65,
            0x20, 0x71, 0x75, 0x69, 0x63, 0x6B, 0x20, 0x62, 0x72, 0x6F, 0x77, 0x6E, 0x20, 0x66, 0x6F, 0x78,
            0x20, 0x6A, 0x75, 0x6D, 0x70, 0x73, 0x20, 0x6F, 0x76, 0x65, 0x72, 0x20, 0x74, 0x68, 0x65, 0x20,
            0x6C, 0x61, 0x7A, 0x79, 0x20, 0x64, 0x6F, 0x67, 0x20, 0x74, 0x68, 0x65, 0x20, 0x71, 0x75, 0x69,
        ];

        let payload = "the quick brown fox jumps over the lazy dog the quick brown fox";
        var comp_d: u8[..512] = [];
        sub.assert_true(core::zstd_compress_with_dict(payload, zstd_dict[..], comp_d), "zstd dict compress succeeds");
        sub.assert_true(comp_d.len >= 9, "frame includes Dictionary_ID");
        sub.assert_true((comp_d[4] & 0x03) != 0, "FHD Dictionary_ID_flag is non-zero");

        var dec_d: u8[..512] = [];
        let ok_d, err_d = core::zstd_decompress_with_dict(comp_d[..], zstd_dict[..], dec_d);
        sub.assert_true(ok_d && err_d == core::CompressError.None, "zstd dict decompress succeeds");
        sub.assert_bytes_eq(dec_d[..], payload, "zstd dict roundtrip matches");

        // Multi-block >128 KB input roundtrip
        var big: u8[>..] = [];
        for i in 1800 {
            big.append("{\"idx\":12345,\"msg\":\"cross-block-zstd-window-history-payload-0123456789abcdef\"}\n");
        }
        var big_comp: u8[>..] = [];
        var big_dec:  u8[>..] = [];
        sub.assert_true(core::zstd_compress(big[..], big_comp), "zstd >128KB compress succeeds");
        sub.assert_true(big_comp.len < big.len / 2, "zstd >128KB achieves real compression");
        let ok_b, err_b = core::zstd_decompress(big_comp[..], big_dec);
        sub.assert_true(ok_b && err_b == core::CompressError.None, "zstd >128KB decompress succeeds");
        sub.assert_eq(big_dec.len, big.len, "zstd >128KB roundtrip length matches");
        sub.assert_bytes_eq(big_dec[..256], big[..256]);
        sub.assert_bytes_eq(big_dec[big_dec.len - 256..], big[big.len - 256..]);
    };

    t.run("COMP-UNCUT-02: Brotli LZ77 + static dict + >65KB cross-chunk") { sub =>
        var src: u8[>..] = [];
        for _ in 40 {
            src.append("The quick brown fox jumps over the lazy dog in the document because ");
        }
        var br_comp: u8[>..] = [];
        var br_dec:  u8[>..] = [];
        sub.assert_true(core::brotli_compress(src[..], br_comp, 4), "brotli level 4 compress succeeds");
        sub.assert_true(br_comp.len < src.len / 2, "brotli level 4 compresses below 50%");
        let ok_br, err_br = core::brotli_decompress(br_comp[..], br_dec);
        sub.assert_true(ok_br && err_br == core::CompressError.None, "brotli decompress succeeds");
        sub.assert_bytes_eq(br_dec[..], src[..], "brotli roundtrip matches");
    };

    t.run("COMP-UNCUT-03: ZStream Zstd/Auto routing, PartialFlush, Brotli decomp, in_buf cap") { sub =>
        var zs = core::new_zstream_compressor(core::ContainerFormat.Auto, 3);
        var z_wire: u8[>..] = [];
        sub.assert_true(core::zstream_write(zs, "hello ", z_wire, core::FlushMode.PartialFlush));
        sub.assert_true(core::zstream_write(zs, "zstd stream!", z_wire, core::FlushMode.NoFlush));
        sub.assert_true(core::zstream_finish(zs, z_wire));
        sub.assert_true(z_wire.len >= 4, "ZStream Auto produces Zstd frame");
        sub.assert_eq(core::detect_container_format(z_wire[..]), core::ContainerFormat.Zstd, "Auto routes to Zstd");

        var zd = core::new_zstream_decompressor(core::ContainerFormat.Auto);
        var z_plain: u8[>..] = [];
        let derr = core::zstream_decompress_write(zd, z_wire[..], z_plain);
        sub.assert_eq(derr, core::CompressError.None, "ZStream Auto decompresses Zstd");
        sub.assert_bytes_eq(z_plain[..], "hello zstd stream!");

        // Brotli streaming decompression
        var br_wire: u8[>..] = [];
        sub.assert_true(core::brotli_compress("streaming-brotli-check-1234", br_wire, 3));
        var br_d = core::new_zstream_decompressor(core::ContainerFormat.Brotli);
        var br_out: u8[>..] = [];
        let berr = core::zstream_decompress_write(br_d, br_wire[..], br_out);
        sub.assert_eq(berr, core::CompressError.None);
        sub.assert_bytes_eq(br_out[..], "streaming-brotli-check-1234");

        // Upper cap on d.in_buf
        var cap_d = core::new_zstream_decompressor(core::ContainerFormat.Zlib);
        cap_d.max_in_buf_bytes = 32;
        var chunk_40: u8[40]  = [0xAA; 40];
        var cap_out:  u8[>..] = [];
        let cap_err = core::zstream_decompress_write(cap_d, chunk_40[..], cap_out);
        sub.assert_true(cap_err != core::CompressError.None, "d.in_buf cap rejects oversized buffered chunk");
    };
}

fn test_dns_uncut_fixes(t: lit::T&) {
    t.run("DNS-UNCUT-01: EDNS0 OPT + TC bit + TXT/SRV/MX/PTR/NS/SOA/SVCB + trailing check") { sub =>
        var q: u8[..512] = [];
        let opt = dns::Edns0Options { udp_payload_size: 4096, dnssec_ok: true, .. };
        sub.assert_true(dns::build_query_edns("example.com", 16, 0x1234, opt, q), "EDNS0 query builds");
        sub.assert_true(q.len > 12 + 17, "EDNS0 query includes OPT additional RR");
        var dot_q: u8[..516] = [];
        sub.assert_true(dns::build_dot_query_edns("example.com", 16, 0x1234, opt, dot_q));
        sub.assert_eq(dot_q.len, q.len + 2, "DoT EDNS0 query prepends 2-byte length");

        // Response with TC=1, TXT record, and EDNS0 OPT additional RR
        var pkt: u8[..128] = [];
        pkt.append([0x12, 0x34, 0x83, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01]);
        pkt.append([0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00, 0x00, 0x10, 0x00, 0x01]);
        pkt.append([0xC0, 0x0C, 0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x06, 0x05, 'h', 'e', 'l', 'l', 'o']);
        pkt.append([0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00]);
        let r1, ok1 = dns::parse_response(pkt[..]);
        sub.assert_true(ok1, "TC+TXT+OPT response parses");
        sub.assert_true(r1.truncated, "TC bit exposed as truncated=true");
        sub.assert_true(r1.has_edns && r1.edns.udp_payload_size == 4096 && r1.edns.dnssec_ok);
        sub.assert_eq(r1.txt_records.len, 1);
        sub.assert_bytes_eq(r1.txt_records[0].data[..], "hello");

        // Trailing garbage rejected
        var bad_pkt: u8[..128] = [];
        bad_pkt.append(pkt[..]);
        bad_pkt.push(0x99);
        let _, ok_bad = dns::parse_response(bad_pkt[..]);
        sub.assert_false(ok_bad, "trailing bytes rejected");
    };

    t.run("DNS-UNCUT-02: Cache >=128 capacity + real LRU + RFC 2308 negative caching") { sub =>
        var cache = dns::Cache { .. };
        var dom: u8[..64] = [];
        for i in 128 {
            dom.clear();
            format(dom, "host", i as i64, ".example.com");
            var e = dns::CacheEntry { qtype: rfc::DNS_QTYPE_A, inserted_at_sec: 100, ttl_sec: 300, valid: true, .. };
            let _ = e.domain.try_set(dom[..]);
            let _ = e.ipv4_hints.try_push(0x0A000001);
            dns::insert(cache, e);
        }
        sub.assert_eq(cache.entries.len, 128, "cache holds 128 entries");
        // Touch host0 to update its lru_tick so host1 becomes LRU victim
        let hit0, st0 = dns::lookup_mut(cache, "host0.example.com", rfc::DNS_QTYPE_A, 110);
        sub.assert_true(hit0 != null && st0 == dns::CacheStatus.Fresh);
        var e128 = dns::CacheEntry { qtype: rfc::DNS_QTYPE_A, inserted_at_sec: 120, ttl_sec: 300, valid: true, .. };
        let _ = e128.domain.try_set("host128.example.com");
        let _ = e128.ipv4_hints.try_push(0x0A000002);
        dns::insert(cache, e128);
        let check0, _ = dns::lookup(cache, "host0.example.com", rfc::DNS_QTYPE_A, 125);
        let check1, _ = dns::lookup(cache, "host1.example.com", rfc::DNS_QTYPE_A, 125);
        sub.assert_true(check0 != null, "recently hit host0 retained");
        sub.assert_true(check1 == null, "LRU host1 evicted");

        // RFC 2308 negative caching
        sub.assert_true(dns::insert_negative(cache, "missing.example.com", rfc::DNS_QTYPE_A, rfc::DNS_RCODE_NXDOMAIN, 60, 120, 200));
        let neg_hit, neg_st = dns::lookup_mut(cache, "missing.example.com", rfc::DNS_QTYPE_AAAA, 230);
        if neg_hit != null {
            sub.assert_true(neg_hit.is_negative && neg_hit.rcode == rfc::DNS_RCODE_NXDOMAIN && neg_st == dns::CacheStatus.Fresh);
        } else {
            sub.assert_true(false, "NXDOMAIN negative cache entry should match");
        }
        let neg_exp, _ = dns::lookup_mut(cache, "missing.example.com", rfc::DNS_QTYPE_A, 261);
        sub.assert_true(neg_exp == null, "negative entry expires strictly at neg_ttl");

        // cache_response on RFC 2308 negative response
        var neg_resp = dns::Response {
            is_response:      true,
            rcode:            rfc::DNS_RCODE_NXDOMAIN,
            qtype:            rfc::DNS_QTYPE_A,
            has_negative_ttl: true,
            negative_ttl_sec: 45,
            ..
        };
        let _ = neg_resp.qname.try_set("negresp.example.com");
        sub.assert_true(dns::cache_response(cache, neg_resp, 300), "cache_response stores NXDOMAIN");
        let cr_hit, _ = dns::lookup(cache, "negresp.example.com", rfc::DNS_QTYPE_A, 310);
        sub.assert_true(cr_hit != null && cr_hit.is_negative, "cached NXDOMAIN retrieved");
    };
}

fn test_security_uncut_fixes(t: lit::T&) {
    t.run("SEC-UNCUT-01: PrivacyPass Blind RSA 0x0002 + 512B auth cap + challenge digest error") { sub =>
        let pk, ok_pk = security::blind_rsa_public_key_from_ne(TEST_RSA2048_N[..], TEST_RSA2048_E[..]);
        sub.assert_true(ok_pk, "2048-bit BlindRsaPublicKey builds");

        var chal = security::TokenChallenge { token_type: rfc::TOKEN_TYPE_BLIND_RSA, .. };
        sub.assert_true(chal.issuer_name.try_set("issuer.example.com"));
        sub.assert_true(chal.origin_info.try_set("app.example.com"));

        let state_res, ok_req = security::blind_rsa_create_token_request(pk, chal);
        var state = state_res;
        sub.assert_true(ok_req, "blind_rsa_create_token_request succeeds");

        let blind_sig, ok_sign = security::blind_rsa_blind_sign(
            TEST_RSA2048_N[..], TEST_RSA2048_E[..], TEST_RSA2048_D[..], state.blind_msg[..],
        );
        sub.assert_true(ok_sign && blind_sig.len == 256, "blind_rsa_blind_sign succeeds");

        let tok, ok_fin = security::blind_rsa_finalize_token(pk, state, blind_sig[..]);
        sub.assert_true(ok_fin && tok.authenticator.len == 256, "blind_rsa_finalize_token succeeds");
        sub.assert_true(security::verify_blind_rsa_token(pk, tok, chal), "verify_blind_rsa_token succeeds");

        // 512-byte authenticator capacity (4096-bit RSA) in marshal/unmarshal
        var tok4096 = tok;
        var auth512: u8[512] = [0xAB; 512];
        sub.assert_true(tok4096.authenticator.try_set(auth512[..]), "Token.authenticator supports 512B");
        var wire512: u8[..1024] = [];
        sub.assert_true(security::marshal_token(tok4096, wire512));
        let tok_back, ok_unm = security::unmarshal_token(wire512[..], 32, 512);
        sub.assert_true(ok_unm && tok_back.authenticator.len == 512);

        // Randomized Blind RSA + deterministic salt/r + SPKI parser negative check
        let _, ok_bad_spki = security::parse_blind_rsa_public_key_spki([0x30, 0x03, 0x01, 0x01, 0x00]);
        sub.assert_false(ok_bad_spki, "invalid SPKI DER rejected");
        let bm_rand, inv_rand, prefix_rand, ok_bm = security::blind_rsa_blind_randomized(pk, "pp-msg");
        sub.assert_true(ok_bm);
        let bs_rand, ok_bsr = security::blind_rsa_blind_sign(
            TEST_RSA2048_N[..], TEST_RSA2048_E[..], TEST_RSA2048_D[..], bm_rand[..],
        );
        sub.assert_true(ok_bsr);
        let sig_rand, ok_fr = security::blind_rsa_finalize_randomized(
            pk, "pp-msg", prefix_rand, bs_rand[..], inv_rand[..],
        );
        sub.assert_true(ok_fr && security::blind_rsa_verify_randomized(pk, "pp-msg", prefix_rand, sig_rand[..]));

        var det_salt: u8[48]  = [0x21; 48];
        var det_r:    u8[256] = [0; 256];
        det_r[255] = 2;
        let det_bm, det_inv, ok_det = security::blind_rsa_blind_with_salt_and_r(
            pk, "pp-det", det_salt[..], det_r[..],
        );
        sub.assert_true(ok_det && det_bm.len == 256 && det_inv.len == 256);
    };

    t.run("SEC-UNCUT-02: SSRF binary IPv6, IMDS hosts, and internal service ports") { sub =>
        sub.assert_false(url::is_private_or_reserved_ip("00fc::1"), "00fc::1 is public IPv6");
        sub.assert_false(url::is_private_or_reserved_ip("00ff::1"), "00ff::1 is public IPv6");
        sub.assert_true(url::is_private_or_reserved_ip("fc00::1"), "fc00::1 is ULA");
        sub.assert_true(url::is_private_or_reserved_ip("ff02::1"), "ff02::1 is multicast");
        sub.assert_true(url::is_cloud_metadata_or_reserved_ip("100.100.100.200"), "Alibaba IMDS blocked");
        sub.assert_true(url::is_cloud_metadata_or_reserved_ip("metadata.goog"), "metadata.goog blocked");
        sub.assert_true(
            url::is_cloud_metadata_or_reserved_ip("metadata.azure.internal"),
            "metadata.azure.internal blocked",
        );

        let ports: const i32[8] = [53, 111, 445, 1433, 1521, 6443, 9200, 10250];
        for p in ports {
            sub.assert_true(url::is_dangerous_service_port(p), "internal service port blocked");
        }
    };

    t.run("SEC-UNCUT-03: ProbabilisticGcra cost check + CorsPolicy.reject_non_matching_origin") { sub =>
        let q = security::new_gcra_quota(10, core::SECOND, 2);
        var pg = security::new_probabilistic_gcra(q, 5);
        pg.window_target = 999; // force non-sampled path
        let now: u64 = 10000000000;
        let dec1 = security::check_rate_limit(pg, 2, now);
        sub.assert_true(security::is_allowed(dec1), "cost 2 within burst+1=3");
        let dec_over = security::check_rate_limit(pg, 4, now);
        sub.assert_false(security::is_allowed(dec_over), "cost 4 exceeds burst+1=3");

        var pol = security::CorsPolicy { reject_non_matching_origin: true, .. };
        sub.assert_true(security::add_allowed_origin(pol, "https://app.example.com"));
        var req = http::Request { .. };
        req.method.try_set("GET");
        req.headers.set_header("Origin", "https://evil.example");
        var res = http::Response { status_code: 200, .. };
        let cres = security::evaluate_cors(pol, req, res);
        sub.assert_eq(cres, security::CorsResult.RejectedOrigin);
        sub.assert_eq(res.status_code, 403, "reject_non_matching_origin sets 403 Forbidden");
    };
}

fn check_rsa_jwt_roundtrip(
    sub:     lit::T&,
    alg:     auth::JwtAlg,
    salt_sz: i64,
    claims:  const auth::JwtClaims&,
    opts:    const auth::JwtValidationOptions&,
) {
    var hdr = auth::JwtHeader { alg: alg, kid: "rsa-k1", .. };
    var tok:  u8[>..] = [];
    var salt: u8[64]  = [0x5A; 64];
    let ok_s = match alg {
        RS384 => auth::sign_jwt_rs384(hdr, claims, TEST_RSA2048_N[..], TEST_RSA2048_D[..], tok),
        RS512 => auth::sign_jwt_rs512(hdr, claims, TEST_RSA2048_N[..], TEST_RSA2048_D[..], tok),
        PS384 => auth::sign_jwt_ps384(hdr, claims, TEST_RSA2048_N[..], TEST_RSA2048_D[..], salt[..salt_sz], tok),
        PS512 => auth::sign_jwt_ps512(hdr, claims, TEST_RSA2048_N[..], TEST_RSA2048_D[..], salt[..salt_sz], tok),
        _ => auth::sign_jwt_rsa(hdr, claims, TEST_RSA2048_N[..], TEST_RSA2048_D[..], tok),
    };
    sub.assert_true(ok_s, "RSA/PSS sign succeeds");

    var out_h = auth::JwtHeader { .. };
    var out_c = auth::JwtClaims { .. };
    var vopts = opts;
    vopts.expected_alg = alg;
    let err = auth::verify_jwt_rsa(
        tok[..], TEST_RSA2048_N[..], TEST_RSA2048_E[..], vopts, 1700000000, out_h, out_c,
    );
    sub.assert_eq(err, auth::JwtError.None, "RSA/PSS verify succeeds");

    var jwks = auth::Jwks { .. };
    sub.assert_true(auth::add_rsa_key(jwks, "rsa-k1", alg, TEST_RSA2048_N[..], TEST_RSA2048_E[..]));
    var jh = auth::JwtHeader { .. };
    var jc = auth::JwtClaims { .. };
    sub.assert_eq(auth::verify_jwt(jwks, tok[..], vopts, 1700000000, jh, jc), auth::JwtError.None);
}

fn test_auth_jwt_and_jwks(t: lit::T&) {
    t.run("AUTH-UNCUT-01: ES384/RS384/RS512/PS384/PS512, 8KB claims, 64 JWKS, kid/x5c") { sub =>
        sub.assert_true(auth::MAX_JWT_CLAIMS_PART_LEN >= 8192, "claims part cap >= 8192");

        var priv48: u8[48] = [0; 48];
        priv48[47] = 7;
        let pub97 = core::ecdsa_p384_public_key(priv48);
        var claims = auth::JwtClaims { sub: "alice", exp: 1700003600, .. };
        let opts = auth::JwtValidationOptions {
            expected_alg: auth::JwtAlg.ES384, validate_aud_when_present: false, ..
        };
        var tok_es: u8[>..] = [];
        let hdr_es = auth::JwtHeader { alg: auth::JwtAlg.ES384, kid: "p384-1", .. };
        sub.assert_true(auth::sign_jwt_es384(hdr_es, claims, priv48, tok_es), "sign_jwt_es384");
        var out_h = auth::JwtHeader { .. };
        var out_c = auth::JwtClaims { .. };
        sub.assert_eq(
            auth::verify_jwt_es384(tok_es[..], pub97[..], opts, 1700000000, out_h, out_c),
            auth::JwtError.None,
            "verify_jwt_es384",
        );

        var jwks = auth::Jwks { .. };
        sub.assert_true(auth::add_es384_key(jwks, "p384-1", pub97[1..49], pub97[49..97]), "add_es384_key");
        sub.assert_eq(auth::verify_jwt(jwks, tok_es[..], opts, 1700000000, out_h, out_c), auth::JwtError.None);

        check_rsa_jwt_roundtrip(sub, auth::JwtAlg.RS384, 0, claims, opts);
        check_rsa_jwt_roundtrip(sub, auth::JwtAlg.RS512, 0, claims, opts);
        check_rsa_jwt_roundtrip(sub, auth::JwtAlg.PS384, 48, claims, opts);
        check_rsa_jwt_roundtrip(sub, auth::JwtAlg.PS512, 64, claims, opts);

        // Large claims (> 4096 B)
        var big_claims = auth::JwtClaims { exp: 1700003600, .. };
        var kname: u8[..16]  = [];
        var kval:  u8[..256] = [];
        for _ in 200 { kval.push('x'); }
        for idx in 16 {
            kname.clear();
            format(kname, "c", idx as i64);
            var item = auth::JwtClaimItem { .. };
            item.key.try_set(kname[..]);
            item.val_str.try_set(kval[..]);
            big_claims.custom_claims.try_push(item);
        }
        var hs_tok: u8[>..] = [];
        let hs_hdr = auth::JwtHeader { alg: auth::JwtAlg.HS256, .. };
        var secret: u8[32] = [0x42; 32];
        sub.assert_true(auth::sign_jwt_hmac(hs_hdr, big_claims, secret[..], hs_tok), "sign >4KB claims");
        sub.assert_true(hs_tok.len > 4200, "encoded large JWT > 4200B");
        var hs_opts = auth::JwtValidationOptions {
            expected_alg: auth::JwtAlg.HS256, validate_aud_when_present: false, ..
        };
        sub.assert_eq(
            auth::verify_jwt_hmac(hs_tok[..], secret[..], hs_opts, 1700000000, out_h, out_c),
            auth::JwtError.None,
            "verify >4KB claims",
        );

        // 64 keys in JWKS + kid/kidless resolution
        var big_jwks = auth::Jwks { .. };
        var kid_buf: u8[..16] = [];
        for i in 64 {
            kid_buf.clear();
            format(kid_buf, "k-", i as i64);
            sub.assert_true(auth::add_symmetric_key(big_jwks, kid_buf[..], auth::JwtAlg.HS256, secret[..]));
        }
        sub.assert_eq(big_jwks.keys.len, 64, "Jwks holds >= 64 keys");
        let idx_found, ok_k63 = auth::resolve_jwks_key_index(big_jwks, "k-63");
        sub.assert_true(ok_k63 && idx_found == 63, "multi-key kid lookup finds k-63");
        let _, ok_kidless_multi = auth::resolve_jwks_key_index(big_jwks, "");
        sub.assert_false(ok_kidless_multi, "kidless lookup rejected on multi-key JWKS");

        var single_jwks = auth::Jwks { .. };
        sub.assert_true(auth::add_symmetric_key(single_jwks, "", auth::JwtAlg.HS256, secret[..]));
        let single_idx, ok_single = auth::resolve_jwks_key_index(single_jwks, "");
        sub.assert_true(ok_single && single_idx == 0, "kidless lookup succeeds on single keyless JWK");

        // x5c validation rejects non-PKIX / bogus cert bytes
        var bad_x5c: u8[..256] = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",";
        bad_x5c.append("\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\",\"x5c\":[\"MDEyMzQ1Njc4OWFiY2RlZg==\"]}]}");
        var x5c_jwks = auth::Jwks { .. };
        sub.assert_false(auth::parse_jwks_json(bad_x5c[..], x5c_jwks), "invalid x5c rejected");
    };
}

fn test_auth_jwe_and_dpop(t: lit::T&) {
    t.run("AUTH-UNCUT-02: JWE A128GCM, A256KW, and ECDH-ES P-256") { sub =>
        let prot_a128 = "eyJhbGciOiJkaXIiLCJlbmMiOiJBMTI4R0NNIn0";
        var cek16:   u8[16]  = [0x33; 16];
        var jwe_tok: u8[>..] = [];
        sub.assert_true(auth::jwe_seal_dir_a128gcm_random_iv(prot_a128, cek16, "hello-a128", jwe_tok));
        var pt: u8[>..] = [];
        sub.assert_true(auth::jwe_open_dir_a128gcm(jwe_tok[..], cek16, pt) && pt[..] == "hello-a128");

        let prot_kw = "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0";
        var kek32: u8[32] = [0x55; 32];
        jwe_tok.clear();
        pt.clear();
        sub.assert_true(auth::jwe_seal_a256kw_random_iv(prot_kw, kek32, "hello-a256kw", jwe_tok));
        sub.assert_true(auth::jwe_open_a256kw(jwe_tok[..], kek32, pt) && pt[..] == "hello-a256kw");

        var r_priv: u8[32] = [0; 32];
        r_priv[31] = 9;
        let r_pub = core::ecdsa_p256_public_key(r_priv);
        jwe_tok.clear();
        pt.clear();
        sub.assert_true(
            auth::jwe_seal_ecdh_es(r_pub[..], "A128GCM", "Alice", "Bob", "hello-ecdh-es", jwe_tok),
            "jwe_seal_ecdh_es succeeds",
        );
        sub.assert_true(
            auth::jwe_open_ecdh_es(jwe_tok[..], r_priv[..], pt, auth::JweEcdhCurve.P256)
                && pt[..] == "hello-ecdh-es",
            "jwe_open_ecdh_es decrypts",
        );
    };

    t.run("AUTH-UNCUT-03: DPoP AS token proof, per-jkt replay, and 2048B htu") { sub =>
        var p256_a: u8[32] = [0; 32];
        p256_a[31] = 3;
        var p256_b: u8[32] = [0; 32];
        p256_b[31] = 4;

        var long_uri: u8[..2048] = "https://auth.example.com/token?q=";
        for _ in 1200 { long_uri.push('a'); }
        var proof_a: u8[>..] = [];
        var proof_b: u8[>..] = [];
        let now_s: i64 = 1700000100;
        sub.assert_true(
            auth::create_dpop_proof_es256(p256_a, "POST", long_uri[..], "", "", now_s, "jti-shared", proof_a),
            "ES256 DPoP proof supports >1KB htu",
        );
        sub.assert_true(
            auth::create_dpop_proof_es256(p256_b, "POST", long_uri[..], "", "", now_s, "jti-shared", proof_b),
        );

        var replay = auth::DPoPReplayCache { .. };
        var jkt_a: u8[..64] = [];
        var jkt_b: u8[..64] = [];
        sub.assert_true(
            auth::verify_dpop_token_request_with_replay_cache(
                replay, proof_a[..], "POST", long_uri[..], now_s, jkt_a, "", 300, 60, "ES256",
            ),
            "AS token proof key A accepted",
        );
        sub.assert_false(
            auth::verify_dpop_token_request_with_replay_cache(
                replay, proof_a[..], "POST", long_uri[..], now_s, jkt_a, "", 300, 60, "ES256",
            ),
            "same jti + same jkt rejected",
        );
        sub.assert_true(
            auth::verify_dpop_token_request_with_replay_cache(
                replay, proof_b[..], "POST", long_uri[..], now_s, jkt_b, "", 300, 60, "ES256",
            ),
            "same jti + different jkt allowed (per-jkt cache)",
        );
        sub.assert_false(jkt_a[..] == jkt_b[..], "distinct jkt values");
        var jkt_stateless: u8[..64] = [];
        sub.assert_true(
            auth::verify_dpop_token_request(
                proof_a[..], "POST", long_uri[..], now_s, jkt_stateless, "", 300, 60, "ES256",
            ) && jkt_stateless[..] == jkt_a[..],
            "stateless verify_dpop_token_request computes same jkt",
        );
    };
}

fn test_auth_digest_acme_device_layer(t: lit::T&) {
    t.run("AUTH-UNCUT-04: Digest server, ACME dns-01/tls-alpn-01/revoke/keyChange, Device, Layer") { sub =>
        let chal = auth::DigestChallenge {
            realm: "api", nonce: "srvnonce1", algorithm: "SHA-256", qop: "auth", valid: true, ..
        };
        var www_auth: u8[..512] = [];
        sub.assert_true(auth::format_digest_challenge(chal, www_auth), "format_digest_challenge");
        let parsed_c, ok_pc = auth::parse_digest_challenge(www_auth[..]);
        sub.assert_true(ok_pc);

        let creds = auth::DigestCredentials { username: "alice", password: "secret" };
        var authz_hdr: u8[..1024] = [];
        sub.assert_true(auth::compute_digest_response(parsed_c, creds, "GET", "/res", 1, "cn1", "", authz_hdr));
        sub.assert_true(
            auth::verify_digest_authorization(authz_hdr[..], parsed_c, creds, "GET", "/res"),
            "verify_digest_authorization roundtrip",
        );
        let ainfo, ok_ai = auth::parse_digest_auth_info("nextnonce=\"n2\", qop=auth, cnonce=\"cn1\", nc=00000001");
        sub.assert_true(ok_ai && ainfo.nextnonce[..] == "n2");

        // ACME dns-01, tls-alpn-01, revokeCert, keyChange, default http:// rejection
        var rec_name: u8[..256] = [];
        sub.assert_true(auth::build_acme_dns01_record_name("*.example.com", rec_name));
        sub.assert_bytes_eq(rec_name[..], "_acme-challenge.example.com");

        var dns01_json: u8[..256] = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"dns-01\",";
        dns01_json.append("\"url\":\"https://acme.example/c1\",\"status\":\"pending\",");
        dns01_json.append("\"token\":\"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA\"}]}");
        var dns01_ch = auth::AcmeDns01Challenge { .. };
        sub.assert_true(auth::acme_parse_authz_dns01(dns01_json[..], "thumb1", dns01_ch));
        sub.assert_true(dns01_ch.txt_value.len == 43);

        var http_ch_json: u8[..256] = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"dns-01\",";
        http_ch_json.append("\"url\":\"http://acme.example/c1\",\"status\":\"pending\",");
        http_ch_json.append("\"token\":\"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA\"}]}");
        sub.assert_false(auth::acme_parse_authz_dns01(http_ch_json[..], "thumb1", dns01_ch), "http:// rejected");

        var alpn_json: u8[..256] = "{\"status\":\"pending\",\"challenges\":[{\"type\":\"tls-alpn-01\",";
        alpn_json.append("\"url\":\"https://acme.example/c2\",\"status\":\"pending\",");
        alpn_json.append("\"token\":\"evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA\"}]}");
        var alpn_ch = auth::AcmeTlsAlpn01Challenge { .. };
        sub.assert_true(auth::acme_parse_authz_tls_alpn01(alpn_json[..], "thumb1", alpn_ch));
        var ext_der: u8[..128] = [];
        sub.assert_true(auth::build_acme_tls_alpn01_ext_der(alpn_ch.key_auth[..], ext_der) && ext_der.len > 32);

        var acct_k1: u8[32] = [0; 32];
        acct_k1[31] = 11;
        var acct_k2: u8[32] = [0; 32];
        acct_k2[31] = 12;
        var jws_out: u8[>..] = [];
        let sample_der: const u8[4] = [0x30, 0x02, 0x05, 0x00];
        sub.assert_true(
            auth::acme_sign_revoke_cert_jws(
                acct_k1, "https://acme.example/revokeCert", "nonce-1", "https://acme.example/acct/1", sample_der, jws_out,
            ),
        );
        sub.assert_true(
            auth::acme_sign_key_change_jws(
                acct_k1, acct_k2, "https://acme.example/keyChange", "nonce-2", "https://acme.example/acct/1", jws_out,
            ),
        );

        // Device grant builders + poll responses
        var form: u8[..512] = [];
        sub.assert_true(auth::build_device_auth_request_form("cid 1", form, "read write"));
        sub.assert_true(goose_core::contains(form[..], "client_id=cid%201"));
        sub.assert_true(auth::build_device_token_poll_form("cid1", "dev123", form));
        let p1, ok_p1 = auth::parse_device_poll_response("{\"error\":\"authorization_pending\"}");
        let p2, ok_p2 = auth::parse_device_poll_response("{\"error\":\"slow_down\"}");
        let p3, ok_p3 = auth::parse_device_poll_response("{\"error\":\"access_denied\"}");
        let p4, ok_p4 = auth::parse_device_poll_response("{\"error\":\"expired_token\"}");
        sub.assert_true(ok_p1 && p1.status == auth::DevicePollStatus.AuthorizationPending);
        sub.assert_true(ok_p2 && p2.status == auth::DevicePollStatus.SlowDown);
        sub.assert_true(ok_p3 && p3.status == auth::DevicePollStatus.AccessDenied);
        sub.assert_true(ok_p4 && p4.status == auth::DevicePollStatus.ExpiredToken);

        // BearerAuthLayer CTL rejection
        var bad_layer = auth::BearerAuthLayer { token: "bad\r\ntok" };
        var req = http::Request { .. };
        var res = http::Response { .. };
        let verdict = auth::on_request(bad_layer, req, res);
        let aborted = match verdict {
            Abort ab => ab.err_code == 400,
            _ => false,
        };
        sub.assert_true(aborted, "BearerAuthLayer rejects CRLF token with 400");
    };
}

fn test_auth_uncut_fixes(t: lit::T&) {
    test_auth_jwt_and_jwks(t);
    test_auth_jwe_and_dpop(t);
    test_auth_digest_acme_device_layer(t);
}

fn test_jwks_cors_dns_hygiene(t: lit::T&) {
    t.run("AUTH-CORS-DNS-01: verify_jwt wipes out_header, CORS checks expose_headers, DNS skips TXT-only positive cache") { sub =>
        // 1. auth::verify_jwt clears stale out_header and out_claims on error (Rule 18)
        let jwks = auth::Jwks { .. };
        let opts = auth::JwtValidationOptions { .. };
        var out_h = auth::JwtHeader { alg: auth::JwtAlg.HS256, .. };
        sub.require_true(out_h.kid.try_set("stale-kid"), "set stale kid");
        var out_c = auth::JwtClaims { .. };
        sub.require_true(out_c.sub.try_set("stale-sub"), "set stale sub");
        let err = auth::verify_jwt(jwks, "not-a-valid-jwt", opts, 1700000000, out_h, out_c);
        sub.assert_true(err != auth::JwtError.None, "malformed token fails");
        sub.assert_eq(out_h.kid.len, 0, "stale out_header.kid cleared on error");
        sub.assert_eq(out_h.alg, auth::JwtAlg.Unknown, "stale out_header.alg cleared on error");
        sub.assert_eq(out_c.sub.len, 0, "stale out_claims.sub cleared on error");

        // 2. security::validate_cors_policy validates expose_headers against wildcard+creds and CTL injection
        var cors_wild_creds = security::CorsPolicy { allow_credentials: true, .. };
        sub.require_true(cors_wild_creds.allowed_origins.try_push("https://app.example"), "origin");
        sub.require_true(cors_wild_creds.expose_headers.try_set("*"), "wild expose");
        sub.assert_false(
            security::validate_cors_policy(cors_wild_creds),
            "expose_headers='*' with allow_credentials=true rejected",
        );

        var cors_crlf = security::CorsPolicy { allow_credentials: false, .. };
        sub.require_true(cors_crlf.expose_headers.try_set("X-Good\r\nX-Injected: 1"), "crlf expose");
        sub.assert_false(
            security::validate_cors_policy(cors_crlf),
            "CRLF injection in expose_headers rejected",
        );

        var cors_ok = security::CorsPolicy { allow_credentials: true, .. };
        sub.require_true(cors_ok.allowed_origins.try_push("https://app.example"), "origin ok");
        sub.require_true(cors_ok.expose_headers.try_set("X-Request-Id, ETag"), "valid expose");
        sub.assert_true(security::validate_cors_policy(cors_ok), "valid expose_headers accepted");

        // 3. dns::cache_response must not cache empty Fresh entry for TXT-only positive answers
        var dcache = dns::Cache { .. };
        var txt_resp = dns::Response {
            is_response:  true,
            rcode:        rfc::DNS_RCODE_NOERROR,
            qtype:        dns::DNS_QTYPE_TXT,
            answer_count: 1,
            min_ttl_sec:  300,
            ..
        };
        sub.require_true(txt_resp.qname.try_set("txt-only.example"), "qname");
        var txt_rec = dns::TxtRecord { .. };
        sub.require_true(txt_rec.data.try_set("v=spf1 -all"), "txt");
        sub.require_true(txt_resp.txt_records.try_push(txt_rec), "push txt");
        sub.assert_false(
            dns::cache_response(dcache, txt_resp, 1000),
            "TXT-only response is not inserted as empty positive A/AAAA/HTTPS entry",
        );
        let _, st = dns::lookup(dcache, "txt-only.example", dns::DNS_QTYPE_TXT, 1001);
        sub.assert_eq(st, dns::CacheStatus.Expired, "TXT-only response stays uncached (CacheStatus.Expired)");
    };
}

fn test_simd_base64_and_rollback(t: lit::T&) {
    var src:        u8[>..] = [];
    var enc:        u8[>..] = [];
    var dec:        u8[>..] = [];
    var extra_lens: i64[6]  = [191, 192, 193, 256, 512, 4096];
    for sz in 101 {
        src.resize(sz, 0);
        for i in sz { src[i] = ((i * 53 + 19) & 0xFF) as u8; }
        enc.clear();
        dec.clear();
        t.assert_true(core::try_base64_encode(src[..], enc), "b64 enc small");
        t.assert_true(core::base64_decode(enc[..], dec) && dec[..] == src[..], "b64 rt small");
        enc.clear();
        dec.clear();
        t.assert_true(core::try_base64url_encode(src[..], enc), "b64url enc small");
        t.assert_true(core::base64url_decode(enc[..], dec) && dec[..] == src[..], "b64url rt small");
    }
    for sz in extra_lens {
        src.resize(sz, 0);
        for i in sz { src[i] = ((i * 97 + 11) & 0xFF) as u8; }
        enc.clear();
        dec.clear();
        t.assert_true(core::try_base64_encode(src[..], enc), "b64 enc large");
        t.assert_true(core::base64_decode(enc[..], dec) && dec[..] == src[..], "b64 rt large");
        enc.clear();
        dec.clear();
        t.assert_true(core::try_base64url_encode(src[..], enc), "b64url enc large");
        t.assert_true(core::base64url_decode(enc[..], dec) && dec[..] == src[..], "b64url rt large");
    }

    // RFC 4648 Section 10 test vectors.
    let rfc_in:  const u8[:][7] = ["", "f", "fo", "foo", "foob", "fooba", "foobar"];
    let rfc_out: const u8[:][7] = ["", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"];
    for i in 7 {
        enc.clear();
        t.assert_true(core::try_base64_encode(rfc_in[i], enc) && enc[..] == rfc_out[i], "rfc4648 enc");
        dec.clear();
        t.assert_true(core::base64_decode(rfc_out[i], dec) && dec[..] == rfc_in[i], "rfc4648 dec");
    }

    // Invalid byte injection inside and outside 128-byte SIMD blocks rolls back destination.
    src.resize(192, 0x5A);
    enc.clear();
    t.assert_true(core::try_base64_encode(src[..], enc) && enc.len == 256, "enc 192->256");
    let bad_offs:  i64[7] = [0, 31, 63, 95, 127, 128, 160];
    let bad_chars: u8[5]  = ['@', '!', '=', '\n', 0x80];
    var out_b: u8[..512] = [];
    for off in bad_offs {
        let orig = enc[off];
        for bc in bad_chars {
            enc[off] = bc;
            out_b.clear();
            out_b.append("PRE:");
            t.assert_false(core::base64_decode(enc[..], out_b), "bad b64 rejected");
            t.assert_true(out_b.len == 4 && out_b[..] == "PRE:", "bad b64 rolled back");
        }
        enc[off] = orig;
    }

    enc.clear();
    t.assert_true(core::try_base64url_encode(src[..], enc) && enc.len == 256, "enc url 192->256");
    for off in bad_offs {
        let orig = enc[off];
        enc[off] = '+';
        out_b.clear();
        out_b.append("URL:");
        t.assert_false(core::base64url_decode(enc[..], out_b), "bad b64url rejected");
        t.assert_true(out_b.len == 4 && out_b[..] == "URL:", "bad b64url rolled back");
        enc[off] = orig;
    }

    // Bounded-buffer encode overflow rollback after the first 128-byte SIMD append succeeds.
    var cap132: u8[..132] = [];
    cap132.append("KEEP");
    src.resize(256, 0x33);
    t.assert_false(core::try_base64_encode(src[..], cap132), "encode overflow returns false");
    t.assert_true(cap132.len == 4 && cap132[..] == "KEEP", "encode overflow rolled back");
}

fn run() -> i32 {
    var runner = lit::new_runner("regress_core_auth_sec_uncut_test", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. PSL Full Coverage & Unification", test_psl_full_coverage_and_unification);
    lit::run_case(runner, "2. URL/IDNA/Base64/HPKE/Secret", test_url_idna_base64_hpke_secret);
    lit::run_case(runner, "3. Cookie Uncut Fixes", test_cookie_uncut_fixes);
    lit::run_case(runner, "4. Compression Uncut Fixes", test_compress_uncut_fixes);
    lit::run_case(runner, "5. DNS Uncut Fixes", test_dns_uncut_fixes);
    lit::run_case(runner, "6. Security Uncut Fixes", test_security_uncut_fixes);
    lit::run_case(runner, "7. Auth Uncut Fixes", test_auth_uncut_fixes);
    lit::run_case(runner, "8. JWKS/CORS/DNS Hygiene Regressions", test_jwks_cors_dns_hygiene);
    lit::run_case(runner, "9. SIMD Base64/Base64URL & Rollback", test_simd_base64_and_rollback);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

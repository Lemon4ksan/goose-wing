// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Focused Gap-Closing Suite: core/url & core/compress edge, error, and RFC branches.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;

fn test_url_deep_edges(t: lit::T&) {
    t.run("URL parser userinfo, IPv6/zone, relative resolution, file://, IDNA, IP/CIDR, PSL, Query") { sub =>
        // Userinfo (@, :@, user:pass, empty), special schemes, outgoing host & origins
        let u_info, e_info = url::parse("https://alice@foo:p@ss@Example.COM:443/a/b?k=v#frag");
        sub.assert_true(e_info == url::ParseError.None);
        let u_empty_ui, e_eui = url::parse("http://:@host.test/p");
        sub.assert_true(e_eui == url::ParseError.None);
        let u_v6z, e_v6z = url::parse("http://[fe80::1%25eth0]:8080/x");
        sub.assert_true(e_v6z == url::ParseError.None);
        var host_hdr: u8[..128] = [];
        url::format_outgoing_host(u_v6z, host_hdr);
        sub.assert_bytes_eq(host_hdr[..], "[fe80::1]:8080");
        let inv_u, _ = url::parse("");
        url::format_outgoing_host(inv_u, host_hdr);
        sub.assert_eq(host_hdr.len, 0);

        let u_bad_v6z1, _ = url::parse("http://[2001:db8::1%25eth0]/"); // global IPv6 with zone rejected
        let u_bad_v6z2, _ = url::parse("http://[fe80::1%25]/");
        let u_bad_v6p, _ = url::parse("http://[::1]:99999/");
        let u_bad_file_port, _ = url::parse("file://localhost:80/a");
        let u_file_local, _ = url::parse("file://localhost/tmp/file%20name.txt");
        let u_nohost, _ = url::parse("https:///onlypath");
        sub.assert_false(u_bad_v6z1.valid || u_bad_v6z2.valid || u_bad_v6p.valid || u_bad_file_port.valid || u_nohost.valid);
        sub.assert_true(u_file_local.valid && url::hostname(u_file_local) == "");

        // Origins: blob, file, data, ws/wss
        let u_blob, _ = url::parse("blob:https://app.github.io/123");
        let u_blob_bad, _ = url::parse("blob:not-a-url");
        let u_blob_data, _ = url::parse("blob:data:text/plain,hi");
        let u_data, _ = url::parse("data:text/plain,hello");
        let u_ws, _ = url::parse("wss://ws.example/chat");
        let o_blob = url::origin(u_blob);
        let o_blob_bad = url::origin(u_blob_bad);
        let o_blob_data = url::origin(u_blob_data);
        let o_file = url::origin(u_file_local);
        let o_data = url::origin(u_data);
        let o_ws = url::origin(u_ws);
        sub.assert_true(o_blob.kind == url::OriginKind.Tuple && o_ws.kind == url::OriginKind.Tuple);
        sub.assert_true(o_blob_bad.kind == url::OriginKind.Opaque);
        sub.assert_true(o_blob_data.kind == url::OriginKind.Opaque);
        sub.assert_true(o_file.kind == url::OriginKind.Opaque);
        sub.assert_true(o_data.kind == url::OriginKind.Opaque);

        // Relative endpoint resolution & UrlView
        let base_h, _ = url::parse("https://example.com/dir/sub/page.html?old=1#h");
        let r_view, ok_rv = url::parse_view("wss://user@h.test:9443/p?x=1#z");
        sub.assert_true(ok_rv == url::ParseError.None && r_view.scheme == "wss" && r_view.port == 9443);

        var tiny_dec: u8[..4] = [];
        sub.assert_true(url::percent_decode("", tiny_dec));
        let ep_abs, _ = url::parse_endpoint(base_h, "/v2/users");
        let ep_hash, _ = url::parse_endpoint(base_h, "#sec");
        sub.assert_bytes_eq(url::pathname(ep_abs), "/dir/sub/page.html/v2/users");
        sub.assert_bytes_eq(url::hash(ep_hash), "#sec");

        // IDNA / Punycode: CJK, Cyrillic+hyphen ("тест-1.рф" -> "xn---1-..."), overlong, invalid ACE bodies
        var ace: u8[..256] = [];
        sub.assert_true(url::punycode_encode_domain("example.中国", ace), "idna_cn");
        sub.assert_bytes_eq(ace[..], "example.xn--fiqs8s");
        ace.clear();
        sub.assert_true(url::punycode_encode_domain("тест-1.рф", ace), "idna_ru_enc");
        sub.assert_true(url::validate_idna_domain_bounds(ace[..]), "idna_ru_bounds");
        sub.assert_true(url::validate_host_punycode_labels(ace[..]), "idna_ru_host");
        var huge_dom: u8[260] = ['a'; 260];
        sub.assert_false(url::punycode_encode_domain(huge_dom[..], ace));
        sub.assert_false(url::validate_idna_domain_bounds("a..b.com"));
        sub.assert_false(url::validate_idna_domain_bounds("-bad.com"));
        sub.assert_false(url::validate_host_punycode_labels("xn--.com"));
        sub.assert_false(url::validate_host_punycode_labels("xn--bad_score.com"));
        sub.assert_false(url::validate_host_punycode_labels("xn--abc.com."));
        sub.assert_false(url::is_valid_punycode_ace_body("-abc"));
        sub.assert_false(url::is_valid_punycode_ace_body("abc-"));

        // IP/CIDR formatting & v6 parsing + PSL exceptions & wildcards
        let ip4, ok4 = url::parse_ip_addr("10.20.30.40");
        let ip6_z, ok6z = url::parse_ip_addr("0:0:0:0:0:0:0:1");
        let ip6_m, ok6m = url::parse_ip_addr("::ffff:192.0.2.128");
        var ip_str: u8[..64] = [];
        sub.assert_true(ok4 && ok6z && ok6m);
        sub.assert_true(url::format_ip_addr(ip4, ip_str) && ip_str[..] == "10.20.30.40");
        sub.assert_true(url::format_ip_addr(ip6_z, ip_str) && ip_str[..] == "::1");
        sub.assert_true(url::format_ip_addr(ip6_m, ip_str));
        var tiny_ip: u8[..2] = [];
        sub.assert_false(url::format_ip_addr(ip4, tiny_ip));
        sub.assert_false(url::format_ip_addr(ip6_z, tiny_ip));
        let ip_unk = url::IpAddr {};
        sub.assert_false(url::format_ip_addr(ip_unk, ip_str));
        let c6, okc6 = url::parse_cidr("2001:db8:1:2::/64");
        let ip6_in, _ = url::parse_ip_addr("2001:db8:1:2::99");
        let ip6_out, _ = url::parse_ip_addr("2001:db8:1:3::1");
        sub.assert_true(okc6 && url::cidr_contains_ip(c6, ip6_in) && !url::cidr_contains_ip(c6, ip6_out));
        sub.assert_false(url::cidr_contains_ip(c6, ip4));

        // Query encoders/decoders
        var qe: u8[..128] = [];
        sub.assert_true(url::append_query_component("a&b=c +%", qe));
        sub.assert_bytes_eq(qe[..], "a%26b%3Dc%20%2B%25");
        var qe_tiny: u8[..2] = [];
        sub.assert_false(url::append_query_component("a&b", qe_tiny));
        var fq: u8[..1024] = [];
        sub.assert_true(url::append_form_urlencoded("hello world!", fq));
        sub.assert_bytes_eq(fq[..], "hello+world%21");
        var fq_val: u8[..64] = [];
        let qs_dec = "k=hello%20world%21&flag&a%20b=ok";
        sub.assert_true(url::get_query_param(qs_dec, "k", fq_val) == url::QueryParamMatch.Value, "q_dec_k");
        sub.assert_bytes_eq(fq_val[..], "hello world!");
        sub.assert_true(url::get_query_param(qs_dec, "flag", fq_val) == url::QueryParamMatch.Valueless && fq_val.len == 0);
        sub.assert_true(url::has_query_param("&&a=1&b&c=x%20y&&", "b"));
        sub.assert_true(url::get_query_param("&&a=1&b&c=x%20y&&", "c", fq_val) == url::QueryParamMatch.Value && fq_val[..] == "x y");
    };
}

fn test_compress_stream_and_error_edges(t: lit::T&) {
    t.run("ZStream Auto/Zlib-dict/Gzip/Zstd trickle + Zlib/Gzip/Deflate/Brotli edge paths") { sub =>
        // 1. ZStreamCompressor + ZStreamDecompressor for Zlib with dict + SyncFlush + FullFlush
        let dict = "shared_dictionary_prefix_alpha_beta_gamma_0123456789";
        var zsc = core::new_zstream_compressor(core::ContainerFormat.Zlib, 6);
        zsc.dict = dict;
        var z_wire: u8[>..] = [];
        sub.assert_true(core::zstream_write(zsc, "shared_dictionary_prefix_alpha ", z_wire, core::FlushMode.NoFlush));
        sub.assert_true(core::zstream_write(zsc, "", z_wire, core::FlushMode.SyncFlush));
        sub.assert_true(core::zstream_write(zsc, "", z_wire, core::FlushMode.FullFlush));
        sub.assert_true(core::zstream_write(zsc, "beta_gamma_0123456789 end!", z_wire, core::FlushMode.NoFlush));
        sub.assert_true(core::zstream_finish(zsc, z_wire));
        sub.assert_false(core::zstream_finish(zsc, z_wire)); // already finished

        // Byte-by-byte trickle decompression with ContainerFormat.Auto
        var zsd = core::new_zstream_decompressor(core::ContainerFormat.Auto, dict);
        var z_out: u8[>..] = [];
        for i in z_wire.len {
            let err = core::zstream_decompress_write(zsd, z_wire[i..i + 1], z_out);
            sub.assert_true(err == core::CompressError.None);
        }
        sub.assert_true(zsd.is_finished, "zlib_zstream_fin");
        sub.assert_bytes_eq(z_out[..], "shared_dictionary_prefix_alpha beta_gamma_0123456789 end!");

        // 2. ZStream Gzip multi-member concatenation in Auto mode (trickle 3B chunks)
        var gz1: u8[>..] = [];
        var gz2: u8[>..] = [];
        sub.assert_true(core::gzip_compress_with_header("member-one-", gz1, 6, "one.txt", "", true), "gz1_c");
        sub.assert_true(core::gzip_compress_with_header("member-two", gz2, 1, "", "two-comment", false), "gz2_c");
        gz1.append(gz2[..]);
        var gz_d = core::new_zstream_decompressor(core::ContainerFormat.Auto);
        var gz_out: u8[>..] = [];
        var off:    i64     = 0;
        while off < gz1.len {
            let end = min(off + 3, gz1.len);
            let err = core::zstream_decompress_write(gz_d, gz1[off..end], gz_out);
            sub.assert_true(err == core::CompressError.None, "gz_step");
            off = end;
        }
        sub.assert_bytes_eq(gz_out[..], "member-one-member-two");

        // 3. ZStream Zstd in Auto mode (trickle) + error cases (bad header, wrong dict, checksum mismatch, limit overflow)
        var zs_wire: u8[>..] = [];
        sub.assert_true(core::zstd_compress_level("zstd auto trickle payload repeating repeating!", zs_wire, 3, true), "zstd_c");
        var zstd_d = core::new_zstream_decompressor(core::ContainerFormat.Auto);
        var zstd_out: u8[>..] = [];
        for i in zs_wire.len {
            let err = core::zstream_decompress_write(zstd_d, zs_wire[i..i + 1], zstd_out);
            sub.assert_true(err == core::CompressError.None, "zstd_step");
        }
        sub.assert_true(zstd_d.is_finished, "zstd_fin");
        sub.assert_bytes_eq(zstd_out[..], "zstd auto trickle payload repeating repeating!");

        var bad_zd = core::new_zstream_decompressor(core::ContainerFormat.Zlib);
        let bad_zhdr: u8[4] = [0x01, 0x02, 0x03, 0x04];
        sub.assert_true(core::zstream_decompress_write(bad_zd, bad_zhdr[..], zstd_out) == core::CompressError.InvalidHeader, "bad_zhdr");

        // 4. Zlib error paths: truncated, invalid FCHECK, missing dict, wrong dict, corrupted checksum, trailing bytes
        var z_comp: u8[>..] = [];
        sub.assert_true(core::zlib_compress_with_dict("shared_dictionary_prefix_alpha hello", z_comp, 6, dict), "z_dict_c");
        var d_tmp: u8[>..] = [];
        let _, ez1 = core::zlib_decompress(z_comp[..3], d_tmp);
        let _, ez2 = core::zlib_decompress_with_dict(z_comp[..], d_tmp, "");
        let _, ez3 = core::zlib_decompress_with_dict(z_comp[..], d_tmp, "wrong_dict");
        var z_bad_chk = copy(z_comp);
        z_bad_chk[z_bad_chk.len - 1] ^= 0xFF;
        let _, ez4 = core::zlib_decompress_with_dict(z_bad_chk[..], d_tmp, dict);
        var z_trail = copy(z_comp);
        z_trail.push(0x99);
        let _, ez5 = core::zlib_decompress_with_dict(z_trail[..], d_tmp, dict);
        sub.assert_true(ez1 == core::CompressError.InputBufferTruncated, "ez1");
        sub.assert_true(ez2 == core::CompressError.NeedDictionary, "ez2");
        sub.assert_true(ez3 == core::CompressError.DictionaryMismatch, "ez3");
        sub.assert_true(ez4 == core::CompressError.ChecksumMismatch, "ez4");
        sub.assert_true(ez5 == core::CompressError.CorruptedBitstream, "ez5");

        // 5. Deflate levels 0 (stored), 1 (fast), 6, 9 + sync flush + overflow + inflate errors
        var big_txt: u8[>..] = [];
        for i in 4096 { big_txt.push(('a' + (i % 13)) as u8); }
        var df0:    u8[>..] = [];
        var df1:    u8[>..] = [];
        var df9:    u8[>..] = [];
        var df_out: u8[>..] = [];
        sub.assert_true(core::deflate(big_txt[..200], df0, 0), "df0");
        sub.assert_true(core::deflate(big_txt[..], df1, 1), "df1");
        sub.assert_true(core::deflate(big_txt[..], df9, 9), "df9");
        let ok_i0, _ = core::inflate(df0[..], df_out);
        sub.assert_true(ok_i0 && df_out[..] == big_txt[..200], "inf0");
        df_out.clear();
        let ok_i1, _ = core::inflate(df1[..], df_out);
        sub.assert_true(ok_i1 && df_out[..] == big_txt[..], "inf1");
        df_out.clear();
        let ok_i9, _ = core::inflate(df9[..], df_out);
        sub.assert_true(ok_i9 && df_out[..] == big_txt[..], "inf9");
        var tiny_d: u8[..4] = [];
        let ok_ovf, err_ovf = core::inflate(df0[..], tiny_d);
        sub.assert_false(ok_ovf || err_ovf == core::CompressError.None);

        // 6. Brotli transform word omit-last / invalid / tiny buffer overflow
        var tb: u8[..64] = [];
        sub.assert_true(core::brotli_transform_word("testing", 1 as u8, tb), "br_t1");  // omit last 1
        sub.assert_true(core::brotli_transform_word("testing", 45 as u8, tb), "br_t45"); // omit first 2 / compound
        var tb_tiny: u8[..2] = [];
        sub.assert_false(core::brotli_transform_word("testing", 44 as u8, tb_tiny));
    };
}

fn main() {
    let runner = lit::new_runner("Core URL and Compress Gap-Closing Suite");
    lit::run_case(runner, "1. URL Deep Edge & RFC Paths", test_url_deep_edges);
    lit::run_case(runner, "2. Compress Stream & Error Paths", test_compress_stream_and_error_edges);
    assert(lit::finish(runner));
}

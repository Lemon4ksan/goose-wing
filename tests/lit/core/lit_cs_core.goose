// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression tests for core/ code-scanning alerts #718-#720 and #724-#727.
// RUN: goose build --debug -O0 -o %t.exe %s
// RUN: %t.exe | %FileCheck %s

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;

struct TestFifoNode {
    next_idx: i64 = -1,
    tag:      i32 = 0,
}

fn test_idna_fullwidth_and_canonical_ace() {
    var ace: u8[..256] = [];
    // #718: fullwidth ASCII punctuation/delimiters must fail closed instead of encoding as xn--.
    assert(!url::to_ascii_domain("example.com\xEF\xBC\xA0evil.com", ace) && ace.len == 0);
    assert(!url::to_ascii_domain("a\xEF\xBC\x83b.com", ace) && ace.len == 0); // '#'
    assert(!url::to_ascii_domain("a\xEF\xBC\x85b.com", ace) && ace.len == 0); // '%'
    assert(!url::to_ascii_domain("a\xEF\xBC\x8Fb.com", ace) && ace.len == 0); // '/'
    assert(!url::to_ascii_domain("a\xEF\xBC\x9Ab.com", ace) && ace.len == 0); // ':'
    assert(!url::to_ascii_domain("a\xEF\xBC\x9Fb.com", ace) && ace.len == 0); // '?'
    assert(!url::to_ascii_domain("a\xEF\xBC\xBBb.com", ace) && ace.len == 0); // '['
    assert(!url::to_ascii_domain("a\xEF\xBC\xBCb.com", ace) && ace.len == 0); // '\'
    assert(!url::to_ascii_domain("a\xEF\xBD\x9Eb.com", ace) && ace.len == 0); // '~'

    let bad_u, bad_err = url::parse("https://example.com\xEF\xBC\xA0evil.com/");
    assert(!bad_u.valid && bad_err != url::ParseError.None);

    // Valid fullwidth LDH chars and fullwidth dot still fold cleanly.
    assert(url::to_ascii_domain(
        "\xEF\xBC\xA1\xEF\xBC\xA2\xEF\xBC\xA3\xEF\xBC\x8D\xEF\xBC\x91\xEF\xBC\x8Eexample",
        ace,
    ));
    assert(ace[..] == "abc-1.example");
    // Preserve PR #36 (#562) unit-test expectation for uts46_fold_codepoint(0xFF3B).
    assert(url::uts46_fold_codepoint(0xFF3B) == 0xFF3B);

    // #719: non-canonical Punycode ACE labels (uppercase, NFD, multi-map, fullwidth) must fail.
    assert(!url::validate_punycode_label("xn--wca"));        // U+00DC 'Ü'
    assert(!url::validate_punycode_label("xn--tca"));        // uppercase Latin-1
    assert(!url::validate_punycode_label("xn--bucher-xyd")); // NFD "bu\u0308cher"
    assert(!url::validate_punycode_label("xn--bfa"));        // U+0130 'İ' (multi-map)
    assert(!url::validate_punycode_label("xn--oh7c"));       // U+FF20 '＠'
    let bad_ace_u, bad_ace_err = url::parse("https://xn--wca.com/");
    assert(!bad_ace_u.valid && bad_ace_err != url::ParseError.None);
    let bad_i_dot_u, bad_i_dot_err = url::parse("https://xn--bfa.com/");
    assert(!bad_i_dot_u.valid && bad_i_dot_err != url::ParseError.None);

    // Canonical lowercase NFC ACE labels still pass (including U+01F0 whose multi-map recomposes).
    assert(url::validate_punycode_label("xn--ska"));        // U+01F0 'ǰ'
    let good_j_caron_u, good_j_caron_err = url::parse("https://xn--ska.com/");
    assert(good_j_caron_u.valid && good_j_caron_err == url::ParseError.None);
    assert(url::validate_punycode_label("xn--tda"));        // U+00FC 'ü'
    assert(url::validate_punycode_label("xn--bcher-kva"));  // NFC "bücher"
    assert(url::validate_punycode_label("xn--fiqs8s"));     // "中国"
    assert(url::validate_punycode_label("xn---1-jtb3d1b")); // "тест-1"
    let good_ace_u, good_ace_err = url::parse("https://xn--tda.com/");
    assert(good_ace_u.valid && good_ace_err == url::ParseError.None);
    print("idna_718_719: ok");
}

fn test_psl_two_level_flags() {
    // #720: PSL exception (!www.ck) and wildcard (*.ck) flags must be respected.
    assert(!url::is_known_two_level_suffix("www.ck"));
    assert(url::is_known_two_level_suffix("foo.ck"));
    assert(url::is_known_two_level_suffix("co.uk"));
    assert(url::is_known_two_level_suffix("state.us"));
    assert(!url::is_known_two_level_suffix("foo.com"));
    assert(!url::is_known_two_level_suffix("foo.bar"));
    assert(url::is_known_one_level_suffix("ck"));
    assert(url::is_known_one_level_suffix("com"));
    assert(!url::is_known_one_level_suffix("zz"));
    print("psl_720: ok");
}

fn test_base64_zeroize_on_rollback() {
    // #724: overflow rollback must zeroize partial encoded bytes in slack capacity.
    // CorkBuffer exposes backing storage directly so the check does not mask slack via resize fill.
    let base = core::CORK_BUFFER_CAP - 8;
    var cb = core::new_cork_buffer();
    cb.storage[base - 1] = 0xAA;
    cb.len = base;
    assert(!core::try_base64_encode("secret-key", cb));
    assert(cb.len == base && cb.storage[base - 1] == 0xAA);
    for i in base..core::CORK_BUFFER_CAP {
        assert(cb.storage[i] == 0);
    }

    var out_pref: u8[..8] = "XY";
    assert(!core::try_base64_encode("secret-key", out_pref));
    assert(out_pref.len == 2 && out_pref[..] == "XY");

    var dec: u8[..16] = [];
    assert(core::base64_decode("YWJjZGVm", dec) && dec[..] == "abcdef");
    print("base64_724: ok");
}

fn test_pool_fifo_no_cycle() {
    // #725: duplicate enqueues and cross-queue pushes must not create cycles or sever nodes.
    var items: TestFifoNode[>..] = [];
    for i in 3 {
        items.push(TestFifoNode { next_idx: -1, tag: (i as i32) + 10 });
    }
    var h1: i64 = -1;
    var t1: i64 = -1;
    var h2: i64 = -1;
    var t2: i64 = -1;
    core::fifo_push(items, h1, t1, 0);
    core::fifo_push(items, h1, t1, 1);
    core::fifo_push(items, h1, t1, 2);
    core::fifo_push(items, h1, t1, 2); // duplicate tail
    core::fifo_push(items, h1, t1, 0); // duplicate head
    core::fifo_push(items, h1, t1, 1); // duplicate middle
    core::fifo_push(items, h2, t2, 2); // cross-queue push of queued tail
    assert(h2 == -1 && t2 == -1);

    let p0 = core::fifo_pop(items, h1, t1);
    let p1 = core::fifo_pop(items, h1, t1);
    let p2 = core::fifo_pop(items, h1, t1);
    let p3 = core::fifo_pop(items, h1, t1);
    assert(p0 == 0 && p1 == 1 && p2 == 2 && p3 == -1);
    assert(h1 == -1 && t1 == -1);

    // After pop, node 2 is detached (-1) and can be pushed cleanly again.
    core::fifo_push(items, h2, t2, 2);
    assert(core::fifo_pop(items, h2, t2) == 2 && h2 == -1 && t2 == -1);

    // Corrupted (head >= 0, tail == -1) must not silently overwrite head.
    var bad_h: i64 = 0;
    var bad_t: i64 = -1;
    core::fifo_push(items, bad_h, bad_t, 1);
    assert(bad_h == 0 && bad_t == -1 && items[1].next_idx == -1);
    print("pool_fifo_725: ok");
}

fn test_json_escape_atomic() {
    // #726: control-byte escape must not leave truncated "\u00" prefix on short buffer.
    var out4: u8[..6] = "ab";
    assert(!goose_core::try_escape_json_byte(0x01, out4));
    assert(out4[..] == "ab");

    var out5: u8[..7] = "ab";
    assert(!goose_core::try_escape_json_byte(0x1F, out5));
    assert(out5[..] == "ab");

    var out6: u8[..8] = "ab";
    assert(goose_core::try_escape_json_byte(0x1F, out6));
    assert(out6[..] == "ab\\u001f");
    print("json_esc_726: ok");
}

fn test_format_http_target_uri_tx() {
    // #727: capacity check must account for out.len and preserve existing contents on failure.
    let view, err = url::parse_view("https://EXAMPLE.com:8443/a/b/../c");
    assert(err == url::ParseError.None);
    // Formatted URI is "https://example.com:8443/a/c" (28 bytes).
    // Buffer cap 30 >= 28, but 7 + 28 = 35 > 30: must fail without clearing "PREFIX:".
    var tight: u8[..30] = "PREFIX:";
    assert(!url::format_http_target_uri(true, view, tight));
    assert(tight[..] == "PREFIX:");

    var bad_view = view;
    bad_view.port = 99999;
    var big: u8[..64] = "PREFIX:";
    assert(!url::format_http_target_uri(true, bad_view, big));
    assert(big[..] == "PREFIX:");

    assert(url::format_http_target_uri(true, view, big));
    assert(big[..] == "PREFIX:https://example.com:8443/a/c");
    print("target_uri_727: ok");
}

fn main() {
    test_idna_fullwidth_and_canonical_ace();
    test_psl_two_level_flags();
    test_base64_zeroize_on_rollback();
    test_pool_fifo_no_cycle();
    test_json_escape_atomic();
    test_format_http_target_uri_tx();
}

// CHECK: idna_718_719: ok
// CHECK-NEXT: psl_720: ok
// CHECK-NEXT: base64_724: ok
// CHECK-NEXT: pool_fifo_725: ok
// CHECK-NEXT: json_esc_726: ok
// CHECK-NEXT: target_uri_727: ok

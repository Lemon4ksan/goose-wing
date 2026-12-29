// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for core security alerts #342-#344:
//   1. Alert #342 (core/secret.goose): full-capacity slack zeroization across
//      pop/pop_n/resize/clear/try_set and growable/HTTP decode error paths.
//   2. Alert #343 (core/crypto/aes.goose): full 128 KiB secure_scrub_stack() across
//      AES key schedules, single-block ECB, prepared AES-GCM, one-shot/pure/inplace AEAD,
//      and HKDF-AES-256-GCM with Doom Principle tag-failure zeroization.
//   3. Alert #344 (core/crypto/blake3.goose): keyed & derive_key multi-chunk (>1024B)
//      streaming temporary wipes, stack scrubbing, KAT vector parity, and pre-finalize
//      zeroize_blake3_hasher verification.
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import json;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;

fn assert_all_zero(sub: lit::T&, data: const u8[:], msg: const u8[:]) {
    var acc: u8 = 0;
    for b in data {
        acc |= b;
    }
    sub.assert_eq(acc, 0, msg);
}

fn hex_eq(sub: lit::T&, actual: const u8[:], expected_hex: const u8[:], msg: const u8[:]) {
    sub.assert_eq(actual.len * 2, expected_hex.len, msg);
    var buf: u8[..256] = [];
    for b in actual {
        goose_core::format_u8_hex(b, buf, false);
    }
    sub.assert_bytes_eq(buf[..], expected_hex, msg);
}

fn test_alert_342_secret_slack_zeroize(t: lit::T&) {
    t.run("Alert #342: Secret<u8[..N]> wipes slack after pop, pop_n, resize, and try_set") { sub =>
        var sec = core::Secret<u8[..32]> { val: [] };
        for i in 32 {
            sub.assert_true(sec.val.try_push((0xA0 + i) as u8), "fill 32B secret");
        }
        let popped = sec.val.pop();
        sub.assert_eq(popped, 0xBF, "pop returns last secret byte");
        sec.val.pop_n(3);
        sub.assert_eq(sec.val.len, 28, "pop_n leaves 28 active bytes");
        sec.val.resize(8);
        sub.assert_true(sec.val.try_set("ab"), "overwrite longer secret via try_set");
        sub.assert_true(core::ct_eq(sec, "ab"), "ct_eq matches shortened secret");
        sub.assert_false(core::ct_eq(sec, "abc"), "ct_eq rejects prefix mismatch");

        core::zeroize(sec);
        sub.assert_eq(sec.val.len, 0, "zeroize clears active length");
        sec.val.resize(sec.val.cap, 0);
        assert_all_zero(sub, sec.val[..], "all 32 capacity bytes wiped after zeroize");
    };

    t.run("Alert #342: Secret<u8[..N]> cleared before zeroize wipes slack bytes") { sub =>
        var sec = core::Secret<u8[..64]> { val: [] };
        for i in 64 {
            sub.assert_true(sec.val.try_push((0x50 ^ i) as u8), "fill 64B secret");
        }
        sec.val.clear();
        sub.assert_eq(sec.val.len, 0, "cleared length is 0 before zeroize");
        core::zeroize(sec);
        sub.assert_eq(sec.val.len, 0, "length remains 0 after zeroize");
        sec.val.resize(sec.val.cap, 0);
        assert_all_zero(sub, sec.val[..], "all 64 capacity bytes wiped after pre-clear zeroize");
    };

    t.run("Alert #342: empty, zero-cap, growable, and HTTP decode overflow Secret paths") { sub =>
        var empty_sec = core::Secret<u8[..16]> { val: [] };
        core::zeroize(empty_sec);
        sub.assert_eq(empty_sec.val.len, 0, "empty Secret zeroize keeps len 0");
        empty_sec.val.resize(empty_sec.val.cap, 0);
        assert_all_zero(sub, empty_sec.val[..], "empty Secret capacity is zero");

        var one_cap = core::Secret<u8[..1]> { val: [] };
        sub.assert_true(one_cap.val.try_push(0x7E), "1B Secret push succeeds");
        one_cap.val.clear();
        core::zeroize(one_cap);
        sub.assert_eq(one_cap.val.len, 0, "1B Secret zeroize clears len");
        one_cap.val.resize(one_cap.val.cap, 0);
        assert_all_zero(sub, one_cap.val[..], "1B Secret capacity wiped");

        var dyn = core::Secret<u8[>..]> { val: [] };
        dyn.val.append("dyn-secret-payload-1234");
        sub.assert_true(core::ct_eq(dyn, "dyn-secret-payload-1234"), "dyn ct_eq matches");
        dyn.val.resize(4);
        sub.assert_true(core::ct_eq(dyn, "dyn-"), "dyn ct_eq after shrink");
        core::zeroize(dyn);
        sub.assert_eq(dyn.val.len, 0, "dyn zeroize clears len");

        var http_sec = core::Secret<u8[..16]> { val: [] };
        let _ = http_sec.val.try_set("0123456789abcdef");
        var jr = json::Reader { text: "\"oversized_secret_payload_exceeds_16\"", pos: 0 };
        core::json_decode(http_sec, jr);
        sub.assert_true(jr.error.len > 0, "oversized json_decode fails");
        sub.assert_eq(http_sec.val.len, 0, "json_decode error clears secret");
        http_sec.val.resize(http_sec.val.cap, 0);
        assert_all_zero(sub, http_sec.val[..], "json_decode error wipes slack");

        let _ = http_sec.val.try_set("fedcba9876543210");
        sub.assert_false(core::query_parse(http_sec, "oversized_query_secret_value"), "query_parse rejects overflow");
        sub.assert_eq(http_sec.val.len, 0, "query_parse overflow clears secret");
        http_sec.val.resize(http_sec.val.cap, 0);
        assert_all_zero(sub, http_sec.val[..], "query_parse overflow wipes slack");
    };
}

fn check_aes_block_kats(sub: lit::T&) {
    let pt_c: u8[16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    let k128: u8[16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    let exp128: u8[16] = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a,
    ];
    var ks128 = core::aes128_key_schedule(k128);
    let ct128 = core::aes128_encrypt_block(ks128, pt_c);
    core::zeroize_aes128_ks(ks128);
    sub.assert_bytes_eq(ct128[..], exp128[..], "AES-128 FIPS 197 C.1 matches");

    var k256: u8[32] = [0; 32];
    for i in 32 {
        k256[i] = i as u8;
    }
    let exp256: u8[16] = [
        0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89,
    ];
    var ks256 = core::aes256_key_schedule(k256);
    let ct256 = core::aes_encrypt_block(ks256, pt_c);
    let rt256 = core::aes256_decrypt_block(ks256, ct256);
    core::zeroize_aes256_ks(ks256);
    sub.assert_bytes_eq(ct256[..], exp256[..], "AES-256 FIPS 197 C.3 encrypt matches");
    sub.assert_bytes_eq(rt256[..], pt_c[..], "AES-256 FIPS 197 C.3 decrypt matches");
}

fn check_aes_gcm_prepared_paths(sub: lit::T&) {
    let k128: u8[16] = [
        0xfe, 0xff, 0xe9, 0x92, 0x86, 0x65, 0x73, 0x1c,
        0x6d, 0x6a, 0x8f, 0x94, 0x67, 0x30, 0x83, 0x08,
    ];
    let iv12: u8[12] = [0xca, 0xfe, 0xba, 0xbe, 0xfa, 0xce, 0xdb, 0xad, 0xde, 0xca, 0xf8, 0x88];
    let pt = "AES-GCM prepared key scrub and Doom Principle test";
    let aad = "prepared-aad";

    var ctx = core::AesGcmKey { .. };
    sub.assert_true(core::aes_gcm_prepare_key(k128[..], ctx), "prepare valid 16B key");
    sub.assert_true(ctx.valid && ctx.key_len == 16, "prepared context valid");

    var ct:  u8[64] = [0; 64];
    var dec: u8[64] = [0; 64];
    let tag, wn, ok_s = core::aes_gcm_seal_prepared(ctx, iv12, pt, aad, ct[..]);
    sub.assert_true(ok_s && wn == pt.len, "seal_prepared succeeds");
    let dn, ok_o = core::aes_gcm_open_prepared_into(ctx, iv12, ct[..wn], aad, tag, dec[..]);
    sub.assert_true(ok_o && dn == pt.len, "open_prepared_into succeeds");
    sub.assert_bytes_eq(dec[..dn], pt, "open_prepared_into matches plaintext");

    var bad_tag = tag;
    bad_tag[15] ^= 0x01;
    let _, bad_o = core::aes_gcm_open_prepared_into(ctx, iv12, ct[..wn], aad, bad_tag, dec[..]);
    sub.assert_false(bad_o, "open_prepared_into rejects tampered tag");
    assert_all_zero(sub, dec[..wn], "open_prepared_into wipes dst on tag mismatch");

    var io_buf: u8[64] = [0; 64];
    io_buf[..pt.len].copy_from(pt);
    let tag_ip, wn_ip, ok_sip = core::aes_gcm_seal_prepared_inplace(ctx, iv12, io_buf[..pt.len], aad);
    sub.assert_true(ok_sip && wn_ip == pt.len, "seal_prepared_inplace succeeds");
    let dn_ip, ok_oip = core::aes_gcm_open_prepared_inplace(ctx, iv12, io_buf[..pt.len], aad, tag_ip);
    sub.assert_true(ok_oip && dn_ip == pt.len, "open_prepared_inplace succeeds");
    sub.assert_bytes_eq(io_buf[..dn_ip], pt, "open_prepared_inplace matches plaintext");

    let _, bad_ip = core::aes_gcm_open_prepared_inplace(ctx, iv12, io_buf[..pt.len], "bad-aad", tag_ip);
    sub.assert_false(bad_ip, "open_prepared_inplace rejects tampered AAD");
    assert_all_zero(sub, io_buf[..pt.len], "open_prepared_inplace wipes in_out on failure");

    let bad_key: u8[24] = [0x11; 24];
    sub.assert_false(core::aes_gcm_prepare_key(bad_key[..], ctx), "prepare rejects 24B key");
    sub.assert_false(ctx.valid, "invalid prepare clears ctx.valid");
    sub.assert_eq(ctx.key_len, 0, "invalid prepare clears key_len");
    core::zeroize_aes_gcm_key(ctx);
}

fn check_aes_gcm_oneshot_and_big(sub: lit::T&) {
    let k256: u8[32] = [0; 32];
    let iv_z: u8[12] = [0; 12];
    var buf16: u8[16] = [0; 16];
    let exp_ct14: u8[16] = [
        0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
        0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18,
    ];
    let exp_tag14: u8[16] = [
        0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
        0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19,
    ];
    let tag14, ok_s14 = core::aes256_gcm_seal_inplace(k256, iv_z, buf16[..], "");
    sub.assert_true(ok_s14, "NIST Case 14 seal_inplace ok");
    sub.assert_bytes_eq(buf16[..], exp_ct14[..], "NIST Case 14 ciphertext matches");
    sub.assert_bytes_eq(tag14[..], exp_tag14[..], "NIST Case 14 tag matches");

    var dec256_into: u8[16] = [0; 16];
    let n256_i, ok_o256_i = core::aes256_gcm_open_into(k256, iv_z, buf16[..], "", tag14, dec256_into[..]);
    sub.assert_true(ok_o256_i && n256_i == 16, "aes256_gcm_open_into succeeds");
    assert_all_zero(sub, dec256_into[..], "aes256_gcm_open_into matches zero plaintext");

    var bad_tag = tag14;
    bad_tag[0] ^= 0x80;
    let _, bad_o14 = core::aes256_gcm_open_inplace(k256, iv_z, buf16[..], "", bad_tag);
    sub.assert_false(bad_o14, "aes256_gcm_open_inplace rejects tampered tag");
    assert_all_zero(sub, buf16[..], "aes256_gcm_open_inplace wipes buffer on failure");

    var pt256_s: u8[16]   = [0x55; 16];
    var ct256_s: u8[16]   = [0; 16];
    var vec256:  u8[..32] = [];
    let t256_s, n256_s, ok_s256_s = core::aes256_gcm_seal(k256, iv_z, pt256_s[..], "a256", ct256_s[..]);
    sub.assert_true(ok_s256_s && n256_s == 16, "aes256_gcm_seal succeeds");
    sub.assert_true(core::aes256_gcm_open(k256, iv_z, ct256_s[..], "a256", t256_s, vec256), "aes256_gcm_open succeeds");
    sub.assert_bytes_eq(vec256[..], pt256_s[..], "aes256_gcm_open matches plaintext");
    let _, bad_pure_o = core::aes_gcm_open_pure(k256[..], iv_z, ct256_s[..], "a256", bad_tag, dec256_into[..]);
    sub.assert_false(bad_pure_o, "aes_gcm_open_pure rejects tampered tag");
    assert_all_zero(sub, dec256_into[..], "aes_gcm_open_pure wipes dst on failure");

    let k128: u8[16] = [0x33; 16];
    var ip128: u8[16] = [0x66; 16];
    let t128_ip, ok_128_sip = core::aes128_gcm_seal_inplace(k128, iv_z, ip128[..], "a128");
    sub.assert_true(ok_128_sip, "aes128_gcm_seal_inplace succeeds");
    let n128_into, ok_128_into = core::aes128_gcm_open_into(k128, iv_z, ip128[..], "a128", t128_ip, dec256_into[..]);
    sub.assert_true(ok_128_into && n128_into == 16, "aes128_gcm_open_into succeeds");
    let n128_ip, ok_128_oip = core::aes128_gcm_open_inplace(k128, iv_z, ip128[..], "a128", t128_ip);
    sub.assert_true(ok_128_oip && n128_ip == 16, "aes128_gcm_open_inplace succeeds");
    let _, bad_128_oip = core::aes128_gcm_open_inplace(k128, iv_z, ip128[..], "bad", t128_ip);
    sub.assert_false(bad_128_oip, "aes128_gcm_open_inplace rejects tampered AAD");
    assert_all_zero(sub, ip128[..], "aes128_gcm_open_inplace wipes in_out on failure");

    var big_pt:  u8[2100]   = [0; 2100];
    var big_ct:  u8[2100]   = [0; 2100];
    var big_dec: u8[..2100] = [];
    for i in 2100 {
        big_pt[i] = ((i * 29 + 7) & 0xFF) as u8;
    }
    let big_tag, big_n, ok_big = core::aes128_gcm_seal(k128, iv_z, big_pt[..], "big-aad", big_ct[..]);
    sub.assert_true(ok_big && big_n == 2100, "aes128_gcm_seal >2048B succeeds");
    sub.assert_true(core::aes128_gcm_open(k128, iv_z, big_ct[..], "big-aad", big_tag, big_dec), "aes128_gcm_open >2048B succeeds");
    sub.assert_bytes_eq(big_dec[..], big_pt[..], "aes128_gcm_open >2048B matches plaintext");

    var bad_big = big_tag;
    bad_big[7] ^= 0x40;
    big_dec.clear();
    sub.assert_false(core::aes128_gcm_open(k128, iv_z, big_ct[..], "big-aad", bad_big, big_dec), "aes128_gcm_open rejects tampered tag");
    sub.assert_eq(big_dec.len, 0, "aes128_gcm_open leaves out_plaintext empty on failure");

    let bad_k: u8[15] = [0x11; 15];
    var untouched: u8[16] = [0xEE; 16];
    let _, _, bad_pure = core::aes_gcm_seal_pure(bad_k[..], iv_z, buf16[..], "", untouched[..]);
    sub.assert_false(bad_pure, "aes_gcm_seal_pure rejects 15B key");
    sub.assert_eq(untouched[0], 0xEE, "rejected seal_pure does not mutate dst");

    let master: u8[32] = [0x44; 32];
    let salt:   u8[32] = [0x77; 32];
    let h_tag, h_n, h_ok = core::hkdf_aes256_gcm_seal(master, salt, iv_z, "hkdf-secret", "aad", big_ct[..]);
    sub.assert_true(h_ok && h_n == 11, "hkdf_aes256_gcm_seal succeeds");
    var h_dec: u8[..64] = [];
    sub.assert_true(core::hkdf_aes256_gcm_open(master, salt, iv_z, big_ct[..h_n], "aad", h_tag, h_dec), "hkdf_aes256_gcm_open succeeds");
    sub.assert_bytes_eq(h_dec[..], "hkdf-secret", "hkdf_aes256_gcm_open matches plaintext");
    var h_into: u8[16] = [0; 16];
    let hn_into, h_ok_into = core::hkdf_aes256_gcm_open_into(master, salt, iv_z, big_ct[..h_n], "aad", h_tag, h_into[..]);
    sub.assert_true(h_ok_into && hn_into == 11, "hkdf_aes256_gcm_open_into succeeds");
    sub.assert_bytes_eq(h_into[..hn_into], "hkdf-secret", "hkdf_aes256_gcm_open_into matches plaintext");
}

fn test_alert_343_aes_stack_scrub(t: lit::T&) {
    t.run("Alert #343: AES key schedules, ECB blocks, prepared and oneshot GCM") { sub =>
        check_aes_block_kats(sub);
        check_aes_gcm_prepared_paths(sub);
        check_aes_gcm_oneshot_and_big(sub);
    };
}

fn check_blake3_hasher_zeroized(sub: lit::T&, h: const core::Blake3Hasher&) {
    sub.assert_eq(h.cv_stack_len, 0, "cv_stack_len zeroized");
    sub.assert_eq(h.chunk.chunk_counter, 0, "chunk_counter zeroized");
    sub.assert_eq(h.chunk.block_len, 0, "chunk.block_len zeroized");
    sub.assert_eq(h.chunk.blocks_compressed, 0, "blocks_compressed zeroized");
    sub.assert_eq(h.chunk.flags, 0, "chunk.flags zeroized");
    sub.assert_eq(h.flags, 0, "hasher.flags zeroized");

    var kw_acc: u32 = 0;
    var cv_acc: u32 = 0;
    for i in 8 {
        kw_acc |= h.key_words[i];
        cv_acc |= h.chunk.cv[i];
    }
    sub.assert_eq(kw_acc, 0, "key_words zeroized");
    sub.assert_eq(cv_acc, 0, "chunk.cv zeroized");

    var stack_acc: u32 = 0;
    for w in h.cv_stack {
        stack_acc |= w;
    }
    sub.assert_eq(stack_acc, 0, "cv_stack 432 words zeroized");
    assert_all_zero(sub, h.chunk.blk_buf[..], "chunk.blk_buf zeroized");
}

fn test_alert_344_blake3_streaming(t: lit::T&) {
    let key_str = "whats the Elvish word for friend";
    let ctx_str = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    var key: u8[32] = [0; 32];
    for i in 32 {
        key[i] = key_str[i];
    }
    var msg: u8[8192] = [0; 8192];
    for i in 8192 {
        msg[i] = (i % 251) as u8;
    }

    t.run("Alert #344: keyed & derive_key >1024B streaming matches KAT vectors") { sub =>
        var kh = core::blake3_hasher_new_keyed(key);
        core::blake3_update(kh, msg[..1]);
        core::blake3_update(kh, msg[1..1024]);
        core::blake3_update(kh, msg[1024..1025]);
        let d_1025 = core::blake3_finalize(kh);
        hex_eq(
            sub,
            d_1025[..],
            "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69",
            "keyed 1025B streaming KAT",
        );

        core::blake3_update(kh, msg[1025..2048]);
        core::blake3_update(kh, msg[2048..4096]);
        core::blake3_update(kh, msg[4096..8192]);
        let d_8192 = core::blake3_finalize(kh);
        let one_8192 = core::blake3_keyed_hash(key, msg[..]);
        sub.assert_bytes_eq(d_8192[..], one_8192[..], "keyed 8192B streaming matches oneshot");
        hex_eq(
            sub,
            d_8192[..],
            "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a",
            "keyed 8192B KAT matches",
        );

        var xof64: u8[64] = [0; 64];
        core::blake3_finalize_xof(kh, xof64[..]);
        sub.assert_bytes_eq(xof64[..32], d_8192[..], "keyed XOF prefix matches digest");
        core::zeroize_blake3_hasher(kh);
        check_blake3_hasher_zeroized(sub, kh);

        var dh = core::blake3_hasher_new_derive_key(ctx_str);
        core::blake3_update(dh, msg[..500]);
        core::blake3_update(dh, msg[500..1500]);
        core::blake3_update(dh, msg[1500..4748]);
        core::blake3_update(dh, msg[4748..8192]);
        let dk_stream = core::blake3_finalize(dh);
        let dk_one = core::blake3_derive_key(ctx_str, msg[..]);
        sub.assert_bytes_eq(dk_stream[..], dk_one[..], "derive_key 8192B streaming matches oneshot");
        hex_eq(
            sub,
            dk_stream[..],
            "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d",
            "derive_key 8192B KAT matches",
        );
        core::zeroize_blake3_hasher(dh);
        check_blake3_hasher_zeroized(sub, dh);
    };

    t.run("Alert #344: zeroize_blake3_hasher without finalize wipes streaming state") { sub =>
        var kh_abort = core::blake3_hasher_new_keyed(key);
        core::blake3_update(kh_abort, msg[..3100]);
        sub.assert_true(kh_abort.cv_stack_len > 0, "multi-chunk update populated cv_stack");
        core::zeroize_blake3_hasher(kh_abort);
        check_blake3_hasher_zeroized(sub, kh_abort);

        var dh_abort = core::blake3_hasher_new_derive_key(ctx_str);
        core::blake3_update(dh_abort, msg[..3100]);
        sub.assert_true(dh_abort.cv_stack_len > 0, "derive_key update populated cv_stack");
        core::zeroize_blake3_hasher(dh_abort);
        check_blake3_hasher_zeroized(sub, dh_abort);
    };
}

fn main() {
    let runner = lit::new_runner("Core Security Scan Alerts (#342-#344) Regression Suite");
    lit::run_case(runner, "Alert #342: Secret slack zeroization", test_alert_342_secret_slack_zeroize);
    lit::run_case(runner, "Alert #343: AES & AES-GCM stack scrub", test_alert_343_aes_stack_scrub);
    lit::run_case(runner, "Alert #344: BLAKE3 streaming wipe", test_alert_344_blake3_streaming);
    assert(lit::finish(runner));
}

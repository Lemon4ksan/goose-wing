// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// v0.4.0 HTTP review hardening regression suite:
// 1. bind_json abort_early JSON reader sync (no spurious invalid_json desync)
// 2. RFC 9421 @authority default port stripping on origin-form Host / :authority
// 3. HeaderMap get_header_slices empty-value precedence over spill_entries
// 4. Client-Cert-Chain parsing and locked trailing-comma behavior
// 5. OhttpStrikeRegister two-epoch Bloom anti-replay (>256 reqs/epoch, no self-DoS)
//
// RUN: goose build -o %t.exe %s
// RUN: %t.exe
import std;
import json;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";

namespace core = wing_core;
namespace http = wing_http;
namespace http_internal = wing_http_internal;
namespace rfc = wing_rfc;

struct AbortEarlyDto {
    a: i32 = 0,
    b: i32 = 0,
    c: i32 = 0,
}

fn test_bind_json_abort_early_no_desync(t: lit::T&) {
    t.run("bind_json with abort_early skips remaining member values without reader desync") { sub =>
        var dto = AbortEarlyDto { a: 7, b: 8, c: 9 };
        var vp = http::ValidationProblem { abort_early: true, .. };
        let ok = http::bind_json("{\"a\":\"not_an_int\",\"b\":\"also_bad\",\"c\":42}", dto, vp);
        sub.assert_false(ok, "invalid first field fails bind_json");
        sub.assert_eq(vp.errors.len, 1, "abort_early records only first field error (no invalid_json desync)");
        sub.assert_bytes_eq(vp.errors[0].property[..], "a", "only field 'a' recorded");
        sub.assert_true(vp.errors[0].code[..] != "invalid_json", "no spurious invalid_json reader desync");
        sub.assert_eq(dto.a, 7, "dto.a rolled back");
        sub.assert_eq(dto.b, 8, "dto.b rolled back");
        sub.assert_eq(dto.c, 9, "dto.c rolled back");

        // Compare against abort_early = false which records both invalid fields.
        var dto2 = AbortEarlyDto { .. };
        var vp2 = http::ValidationProblem { abort_early: false, .. };
        sub.assert_false(
            http::bind_json("{\"a\":\"not_an_int\",\"b\":\"also_bad\",\"c\":42}", dto2, vp2),
            "abort_early=false also fails",
        );
        sub.assert_eq(vp2.errors.len, 2, "abort_early=false collects both field errors");
    };
}

fn check_sig_authority(
    sub:      lit::T&,
    scheme:   const u8[:],
    host_val: const u8[:],
    use_auth: bool,
    exp_auth: const u8[:],
    label:    const u8[:],
) {
    var req = http::new_get("/orders?id=42");
    if scheme.len > 0 {
        http::set_header(req, ":scheme", scheme);
    }
    if use_auth {
        http::set_header(req, ":authority", host_val);
    } else {
        http::set_header(req, "Host", host_val);
    }
    var out_scheme: u8[..16]   = [];
    var out_auth:   u8[..256]  = [];
    var out_path:   u8[..2048] = [];
    var out_query:  u8[..2048] = [];
    let ok = http_internal::extract_req_url_parts(req, out_scheme, out_auth, out_path, out_query);
    sub.assert_true(ok, label);
    sub.assert_bytes_eq(out_auth[..], exp_auth, label);
}

fn test_sig_authority_default_port_strip(t: lit::T&) {
    t.run("RFC 9421 extract_req_url_parts strips default ports on Host and :authority") { sub =>
        check_sig_authority(sub, "https", "Example.COM:443", false, "example.com", "https Host :443 stripped");
        check_sig_authority(sub, "http", "Example.COM:80", false, "example.com", "http Host :80 stripped");
        check_sig_authority(sub, "https", "example.com:80", false, "example.com:80", "https Host :80 kept");
        check_sig_authority(sub, "http", "example.com:443", false, "example.com:443", "http Host :443 kept");
        check_sig_authority(sub, "https", "[::1]:443", true, "[::1]", "https IPv6 :443 stripped");
        check_sig_authority(sub, "http", "[::1]:80", true, "[::1]", "http IPv6 :80 stripped");
        check_sig_authority(sub, "https", "[::1]", true, "[::1]", "bare IPv6 untouched");
        check_sig_authority(sub, "http", "[::80]", true, "[::80]", "bare IPv6 ending in 80 untouched");
        check_sig_authority(sub, "https", "[::1]:8443", true, "[::1]:8443", "non-default IPv6 port kept");
    };
}

fn test_header_empty_value_precedence_over_spill(t: lit::T&) {
    t.run("get_header_slices returns empty inline value instead of falling through to spill_entries") { sub =>
        var hdrs = http::HeaderMap { .. };
        var arena = http::OverflowArena { .. };

        // Insert an explicit empty value into inline map.entries.
        sub.assert_true(hdrs.append_header("X-Empty", ""), "append empty X-Empty into map.entries");

        // Place a second X-Empty with non-empty value and an X-Only-Spill header in spill_entries.
        let n1_off = arena.spill_raw.len;
        arena.spill_raw.append("X-Empty");
        let n1_end = arena.spill_raw.len;
        let v1_off = arena.spill_raw.len;
        arena.spill_raw.append("from-spill");
        let v1_end = arena.spill_raw.len;
        arena.spill_entries.push(http::HeaderEntry {
            name_begin:   n1_off as u16,
            name_end:     n1_end as u16,
            values_begin: v1_off as u16,
            values_end:   v1_end as u16,
            reserved:     http::HEADER_SRC_ARENA,
            name_hash:    http::hash_header_name("X-Empty"),
            ..
        });

        let n2_off = arena.spill_raw.len;
        arena.spill_raw.append("X-Only-Spill");
        let n2_end = arena.spill_raw.len;
        let v2_off = arena.spill_raw.len;
        arena.spill_raw.append("spill-val");
        let v2_end = arena.spill_raw.len;
        arena.spill_entries.push(http::HeaderEntry {
            name_begin:   n2_off as u16,
            name_end:     n2_end as u16,
            values_begin: v2_off as u16,
            values_end:   v2_end as u16,
            reserved:     http::HEADER_SRC_ARENA,
            name_hash:    http::hash_header_name("X-Only-Spill"),
            ..
        });
        hdrs.bloom.add_header("X-Only-Spill");

        let got_empty = http::get_header_slices(
            hdrs, arena.spill_entries[..], arena.spill_raw[..], "X-Empty",
        );
        sub.assert_eq(got_empty.len, 0, "empty inline X-Empty wins over spill_entries");

        let got_spill = http::get_header_slices(
            hdrs, arena.spill_entries[..], arena.spill_raw[..], "X-Only-Spill",
        );
        sub.assert_bytes_eq(got_spill, "spill-val", "non-inline X-Only-Spill still resolves from spill");
    };
}

fn test_client_cert_chain_behavior(t: lit::T&) {
    t.run("parse_client_cert_chain valid list, locked trailing comma, and malformed rejection") { sub =>
        var certs: u8[..4096][..4] = [];
        sub.assert_true(http::parse_client_cert_chain(":YQ==:, :Yg==:", certs), "valid list parses");
        sub.assert_eq(certs.len, 2, "two certs parsed");
        sub.assert_true(http::parse_client_cert_chain(":YQ==:, :Yg==:,", certs), "trailing comma preserved");
        sub.assert_false(http::parse_client_cert_chain(":YQ==:, , :Yg==:", certs), "double comma rejected");
    };
}

fn test_ohttp_strike_register_high_volume_and_replay(t: lit::T&) {
    t.run("OhttpStrikeRegister handles >300 reqs/epoch without self-DoS and blocks replays") { sub =>
        var reg = http::ohttp_strike_register_init(300);
        sub.assert_true(reg.keyed, "strike register initialized with CSPRNG key");

        // 1. Insert 400 unique enc digests in a single 300s epoch (exceeding 256-slot cap).
        var first_hash: u8[32] = [0; 32];
        var accepted:   i64    = 0;
        for i in 400 {
            var seed: u8[4] = [
                (i & 0xFF) as u8,
                ((i >> 8) & 0xFF) as u8,
                0xA5,
                0x5A,
            ];
            let h = core::sha256(seed[..]);
            if i == 0 {
                first_hash = h;
            }
            if http_internal::ohttp_strike_is_fresh(reg, h, 1700000000) &&
                http_internal::ohttp_strike_record(reg, h, 1700000000) {
                accepted += 1;
            }
        }
        sub.assert_eq(accepted, 400, "all 400 unique digests accepted in one 5-min epoch (no 256-slot DoS)");
        sub.assert_false(
            http_internal::ohttp_strike_is_fresh(reg, first_hash, 1700000050),
            "replay of first digest rejected in current epoch",
        );
        sub.assert_false(
            http_internal::ohttp_strike_is_fresh(reg, first_hash, 1700000300),
            "replay still rejected after 1 epoch rotation (bitmap_previous)",
        );
        sub.assert_false(
            http_internal::ohttp_strike_is_fresh(reg, first_hash, 1699999000),
            "backward clock jump >1 epoch fails closed",
        );
        sub.assert_true(
            http_internal::ohttp_strike_is_fresh(reg, first_hash, 1700000601),
            "digest expires cleanly after 2 epochs",
        );

        // 2. End-to-end ohttp_open_request_strike with real HPKE request + replay rejection.
        var sk_r: u8[32] = [0x42; 32];
        let pk_r = core::x25519_base_scalarmult(sk_r);
        var cfg = http::OhttpKeyConfig {
            key_id:         7,
            kem_id:         rfc::HPKE_KEM_DHKEM_X25519_HKDF_SHA256,
            kdf_id:         rfc::HPKE_KDF_HKDF_SHA256,
            aead_id:        rfc::HPKE_AEAD_AES_128_GCM,
            public_key_len: 32,
            ..
        };
        let _ = cfg.public_key.try_set(pk_r[..]);

        var eph_sk:  u8[32]    = [0x77; 32];
        var enc_req: u8[..512] = [];
        var enc_len: i32       = 0;
        var cli_sess = http::OhttpSession { .. };
        sub.assert_true(
            http::ohttp_seal_request(cfg, eph_sk, "inner-bhttp-payload", enc_req, enc_len, cli_sess),
            "ohttp_seal_request succeeds",
        );

        // Corrupt ciphertext first: decryption fails and MUST NOT pollute strike register.
        var bad_req: u8[..512] = [];
        let _ = bad_req.try_set(enc_req[..enc_len]);
        bad_req[bad_req.len - 1] ^= 0xFF;
        var out_bad:     u8[..512] = [];
        var out_bad_len: i32       = 0;
        var srv_bad = http::OhttpSession { .. };
        sub.assert_false(
            http::ohttp_open_request_strike(
                reg, sk_r[..], bad_req[..], 1700000650, out_bad, out_bad_len, srv_bad,
            ),
            "corrupted OHTTP request rejected",
        );

        // Valid request with same enc now succeeds because failed open did not pollute register.
        var out_ok:     u8[..512] = [];
        var out_ok_len: i32       = 0;
        var srv_ok = http::OhttpSession { .. };
        sub.assert_true(
            http::ohttp_open_request_strike(
                reg, sk_r[..], enc_req[..enc_len], 1700000650, out_ok, out_ok_len, srv_ok,
            ),
            "first valid ohttp_open_request_strike succeeds",
        );
        sub.assert_bytes_eq(out_ok[..out_ok_len], "inner-bhttp-payload", "decrypted payload matches");

        // Immediate replay is rejected fail-closed.
        var out_rep:     u8[..512] = [];
        var out_rep_len: i32       = 0;
        var srv_rep = http::OhttpSession { .. };
        sub.assert_false(
            http::ohttp_open_request_strike(
                reg, sk_r[..], enc_req[..enc_len], 1700000655, out_rep, out_rep_len, srv_rep,
            ),
            "replayed OHTTP request rejected by strike register",
        );
    };
}

fn main() {
    var runner = lit::new_runner("HTTP v0.4.0 Review Hardening Suite");
    lit::run_case(runner, "bind_json abort_early no reader desync", test_bind_json_abort_early_no_desync);
    lit::run_case(runner, "RFC 9421 @authority default port stripping", test_sig_authority_default_port_strip);
    lit::run_case(runner, "HeaderMap empty inline value over spill", test_header_empty_value_precedence_over_spill);
    lit::run_case(runner, "Client-Cert-Chain behavior", test_client_cert_chain_behavior);
    lit::run_case(runner, "OhttpStrikeRegister >256 reqs/epoch & replay", test_ohttp_strike_register_high_volume_and_replay);
    let ok = lit::finish(runner);
    assert(ok);
}

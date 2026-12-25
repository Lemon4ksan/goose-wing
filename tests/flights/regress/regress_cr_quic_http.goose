// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression suite for verified CodeRabbit fixes across wire/, http/, and quic/.

// Folded Wave-1A flight module from tests/regress_cr_quic_http_test.goose.
namespace flight_regress_cr_quic_http;

import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import wing from "../../..";
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

namespace http = wing_http;
namespace quic = wing_quic;
namespace rfc = wing_rfc;
namespace wire = wing_wire;

fn test_wire_te_classification(t: lit::T&) {
    t.run("CR-235 wire classifies chunked and gzip, chunked codings accurately") { sub =>
        sub.assert_eq(wire::classify_stream_te_codings("chunked"), 1, "chunked alone -> mode 1");
        sub.assert_eq(wire::classify_stream_te_codings("gzip, chunked"), 1, "gzip, chunked -> mode 1");
        sub.assert_eq(wire::classify_stream_te_codings("gzip"), -1, "non-chunked gzip -> invalid (-1)");
    };
}

fn test_http_digest_and_negotiate_fixes(t: lit::T&) {
    t.run("CR-076 206 Partial Content guards Repr-Digest unless full representation provided") { sub =>
        var res206 = http::Response { status_code: 206, .. };
        let _ = res206.body.try_append("part");
        sub.assert_true(
            !http::set_response_repr_digest(res206, rfc::DIGEST_ALG_SHA256),
            "206 rejects auto Repr-Digest over partial slice",
        );
        sub.assert_true(
            http::set_response_repr_digest_for(res206, "full payload", rfc::DIGEST_ALG_SHA256),
            "206 allows explicit Repr-Digest over full representation",
        );
        sub.assert_true(res206.has_header(rfc::HEADER_REPR_DIGEST), "Repr-Digest header set");

        var res200 = http::Response { status_code: 200, .. };
        let _ = res200.body.try_append("full payload");
        sub.assert_true(
            http::set_response_repr_digest(res200, rfc::DIGEST_ALG_SHA256),
            "200 allows auto Repr-Digest",
        );
    };

    t.run("CR-083 score_accept_candidate specificity distinguishes >7 params") { sub =>
        let hdr = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9";
        let c8 = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8";
        let c9 = "text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9";
        let _, spec8 = http::score_accept_candidate(hdr, c8);
        let _, spec9 = http::score_accept_candidate(hdr, c9);
        sub.assert_true(spec9 > spec8, "9 matched parameters outscore 8 matched parameters");
    };

    t.run("RFC 8941 sfv_serialize_list and sfv_serialize_dict round-trip") { sub =>
        var sfv_l = http::SfvList { .. };
        sub.assert_true(http::parse_sfv_list("a, b;x=1", sfv_l), "parse_sfv_list succeeds");
        var out_l: u8[..256] = [];
        sub.assert_true(http::sfv_serialize_list(sfv_l, out_l), "sfv_serialize_list succeeds");
        sub.assert_eq(out_l[..], "a, b;x=1", "sfv_serialize_list round-trip");

        var sfv_d = http::SfvDict { .. };
        sub.assert_true(http::parse_sfv_dict("k1=1, k2=?0", sfv_d), "parse_sfv_dict succeeds");
        var out_d: u8[..256] = [];
        sub.assert_true(http::sfv_serialize_dict(sfv_d, out_d), "sfv_serialize_dict succeeds");
        sub.assert_eq(out_d[..], "k1=1, k2=?0", "sfv_serialize_dict round-trip");
    };
}

fn test_quic_cipher_and_endpoint_guards(t: lit::T&) {
    t.run("CR-127 QUIC 0-RTT cipher key length validation") { sub =>
        sub.assert_true(quic::is_valid_quic_cipher_key_lens(0x1301, 16, 16, 12), "AES-128-GCM valid");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1301, 16, 32, 12), "AES-128-GCM rejects 32B key");
        sub.assert_true(quic::is_valid_quic_cipher_key_lens(0x1302, 32, 32, 12), "AES-256-GCM valid");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1302, 16, 32, 12), "AES-256-GCM rejects 16B hp");
        sub.assert_true(!quic::is_valid_quic_cipher_key_lens(0x1301, 16, 16, 8), "rejects short 8B IV");
    };

    t.run("CR-125/CR-138/CR-142 QuicEndpoint key update and new_token guards") { sub =>
        let cfg = quic::QuicEndpointConfig { .. };
        var ep, ok_ep = quic::quic_endpoint_open(cfg);
        sub.assert_true(ok_ep, "endpoint opened");
        sub.assert_true(!quic::quic_endpoint_initiate_key_update(ep, 999), "missing conn key update rejected");
        sub.assert_true(!quic::quic_endpoint_issue_new_token(ep, 999, 1000), "missing conn issue_new_token rejected");
        var tok: u8[..128] = [];
        sub.assert_true(!quic::quic_endpoint_get_new_token(ep, 999, tok), "missing conn get_new_token rejected");
    };
}

fn run() -> i32 {
    var runner = lit::new_runner("CodeRabbit QUIC/HTTP/Wire Regression Suite", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. wire/ TE classification", test_wire_te_classification);
    lit::run_case(runner, "2. http/ 206 Repr-Digest & Accept specificity", test_http_digest_and_negotiate_fixes);
    lit::run_case(runner, "3. quic/ 0-RTT key lens & endpoint guards", test_quic_cipher_and_endpoint_guards);
    let ok = lit::finish(runner);
    return if ok { 0 } else { 1 };
}

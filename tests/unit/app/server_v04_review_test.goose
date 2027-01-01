// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Regression Suite: v0.4.0 Server Review Fixes
// - H1 cached date reuse via g_compat_date with pinned fast_prefix across changing server_name
// - PackedRouter match_packed_route preserving route params when path contains a query string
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
namespace http = wing_http;
namespace server = wing_server;
namespace server_internal = wing_server_internal;

fn test_cached_date_pinned_fast_prefix_across_server_names(t: lit::T&) {
    t.run("try_serialize_http1_headers reuses g_compat_date without corrupting fast_prefix") { sub =>
        var res = http::Response { status_code: 200, .. };
        http::set_header(res, "content-type", "text/plain");
        let _ = res.body.try_set("hello");

        let fixed_sec: i64 = 1700000123;

        var wire_custom: u8[..512] = [];
        let ok_c = server_internal::try_serialize_http1_headers(
            res, "custom-edge/2.0", wire_custom, fixed_sec,
        );
        sub.assert_true(ok_c, "custom server_name serialized");
        sub.assert_true(goose_core::contains(wire_custom[..], "Server: custom-edge/2.0\r\n"), "emits custom Server header");
        sub.assert_true(goose_core::contains(wire_custom[..], "Date: "), "emits Date header");

        var wire_default: u8[..512] = [];
        let ok_d = server_internal::try_serialize_http1_headers(
            res, "goose-wing", wire_default, fixed_sec,
        );
        sub.assert_true(ok_d, "default goose-wing server_name serialized in same second");
        sub.assert_true(
            goose_core::contains(wire_default[..], "Server: goose-wing\r\n"),
            "fast_prefix stays pinned to goose-wing after custom server_name in same second",
        );
        sub.assert_false(
            goose_core::contains(wire_default[..], "custom-edge"),
            "no stale custom server_name leaked into fast_prefix",
        );

        var wire_v1: u8[..512] = [];
        let ok_v1 = server_internal::try_serialize_http1_headers(
            res, "goose-wing/1.0", wire_v1, fixed_sec,
        );
        sub.assert_true(ok_v1, "goose-wing/1.0 serialized in same second");
        sub.assert_true(
            goose_core::contains(wire_v1[..], "Server: goose-wing/1.0\r\n"),
            "fast_prefix_v1 stays pinned to goose-wing/1.0",
        );

        var date_buf: u8[..64] = [];
        server_internal::format_local_http_date(date_buf, fixed_sec);
        sub.assert_true(
            date_buf.len > 6 && goose_core::starts_with(date_buf[..], "Date: "),
            "format_local_http_date populates cached Date header",
        );
    };

    t.run("try_serialize_http1_chunked_response uses cached date and preserves custom server_name") { sub =>
        var res = http::Response { status_code: 200, .. };
        let _ = res.body.try_set("chunk-body");
        var wire_out: u8[..512] = [];
        let ok = server_internal::try_serialize_http1_chunked_response(res, "chunk-srv/3.0", 4, wire_out);
        sub.assert_true(ok, "chunked serialization ok");
        sub.assert_true(goose_core::contains(wire_out[..], "Server: chunk-srv/3.0\r\n"), "chunked emits custom Server");
        sub.assert_true(goose_core::contains(wire_out[..], "Date: "), "chunked emits Date");
    };
}

fn test_packed_router_query_string_preserves_params(t: lit::T&) {
    t.run("match_packed_route preserves params when path includes query string") { sub =>
        var tree = server::new_radix_tree();
        sub.assert_true(server::insert_route(tree, "/users/{id}", 42), "insert /users/{id}");
        sub.assert_true(
            server::insert_route(tree, "/orgs/{org}/repos/{repo}", 43),
            "insert /orgs/{org}/repos/{repo}",
        );

        var arena: server::PackedRoute..[>..] = [];
        let compiled = server::compile_packed_route_tree(tree, arena);
        sub.assert_true(compiled, "compile_packed_route_tree succeeded");

        var params = http::ZeroAllocParams { .. };
        let res1 = server::match_packed_route(arena, "/users/42?active=1", params);
        let hid1 = match res1 {
            Found f => f.handler_id,
            _ => -1,
        };
        sub.assert_eq(hid1, 42, "matched /users/42?active=1");
        let id_val, has_id = http::param_by_name(params, "id", "/users/42?active=1");
        sub.assert_true(has_id, "param id preserved with query string");
        sub.assert_true(goose_core::equal_short(id_val, "42"), "param id equals 42");

        let path2 = "/orgs/acme/repos/wing?branch=main&depth=1#top";
        let res2 = server::match_packed_route(arena, path2, params);
        let hid2 = match res2 {
            Found f => f.handler_id,
            _ => -1,
        };
        sub.assert_eq(hid2, 43, "matched multi-param route with query and fragment");
        let org_val, has_org = http::param_by_name(params, "org", path2);
        let repo_val, has_repo = http::param_by_name(params, "repo", path2);
        sub.assert_true(has_org && goose_core::equal_short(org_val, "acme"), "param org equals acme");
        sub.assert_true(has_repo && goose_core::equal_short(repo_val, "wing"), "param repo equals wing");
    };
}

fn main() {
    var runner = lit::new_runner("Server v0.4.0 Review Regressions", lit::Verbosity.Verbose);
    lit::run_case(runner, "1. Cached HTTP Date & Pinned Fast Prefix", test_cached_date_pinned_fast_prefix_across_server_names);
    lit::run_case(runner, "2. PackedRouter Query-String Param Preservation", test_packed_router_query_string_preserves_params);
    let ok = lit::finish(runner);
    assert(ok);
}

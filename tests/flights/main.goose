// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Unified flight-runner entrypoint for goose-wing (Wave-1A pilot).
// Compiles wing once via clutch shards; run_flights.py executes each flight
// in an isolated OS subprocess via `--flight <name>`.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import json;
import wing from "../..";
import wing.cli.plan;
import wing.cli.args;
import wing.cli.rules;
import wing.cli.term;
import wing.cli.output;
import wing.cli.realtime;
import wing.cli.client;
import wing.h1.transport;
import wing.h1.wire;
import wing.h1.router;
import wing.h1.pipeline;
import wing.h1.client;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";

import regress.anti_cut_corners;
import regress.app_builder;
import regress.client_cli_review;
import regress.core_auth_review;
import regress.core_auth_sec;
import regress.crypto_auth;
import regress.h1_modular;
import regress.h2_window_recv;
import regress.http_h2_fp;
import regress.protocol_smuggler;
import regress.quic_h3_masque;
import regress.quic_http_review;
import regress.review_fixes;
import regress.server_proxy_review;
import regress.tls_shim_review;
import regress.tls_simd;

namespace core = wing_core;

// =============================================================================
// Flight registry and subprocess dispatch:
//   wing_flights --list
//   wing_flights --flight <name>
// =============================================================================

fn write_flight_list() {
    write_stdout("anti_cut_corners\n");
    write_stdout("app_builder\n");
    write_stdout("client_cli_review\n");
    write_stdout("core_auth_review\n");
    write_stdout("core_auth_sec\n");
    write_stdout("crypto_auth\n");
    write_stdout("h1_modular\n");
    write_stdout("h2_window_recv\n");
    write_stdout("http_h2_fp\n");
    write_stdout("protocol_smuggler\n");
    write_stdout("quic_h3_masque\n");
    write_stdout("quic_http_review\n");
    write_stdout("review_fixes\n");
    write_stdout("server_proxy_review\n");
    write_stdout("tls_shim_review\n");
    write_stdout("tls_simd\n");
}

fn dispatch_flight(name: const u8[:]) -> i32, bool {
    if name == "anti_cut_corners" {
        return flight_anti_cut_corners::run(), true;
    }
    if name == "app_builder" {
        return flight_app_builder::run(), true;
    }
    if name == "client_cli_review" {
        return flight_client_cli_review::run(), true;
    }
    if name == "core_auth_review" {
        return flight_core_auth_review::run(), true;
    }
    if name == "core_auth_sec" {
        return flight_core_auth_sec::run(), true;
    }
    if name == "crypto_auth" {
        return flight_crypto_auth::run(), true;
    }
    if name == "h1_modular" {
        return flight_h1_modular::run(), true;
    }
    if name == "h2_window_recv" {
        return flight_h2_window_recv::run(), true;
    }
    if name == "http_h2_fp" {
        return flight_http_h2_fp::run(), true;
    }
    if name == "protocol_smuggler" {
        return flight_protocol_smuggler::run(), true;
    }
    if name == "quic_h3_masque" {
        return flight_quic_h3_masque::run(), true;
    }
    if name == "quic_http_review" {
        return flight_quic_http_review::run(), true;
    }
    if name == "review_fixes" {
        return flight_review_fixes::run(), true;
    }
    if name == "server_proxy_review" {
        return flight_server_proxy_review::run(), true;
    }
    if name == "tls_shim_review" {
        return flight_tls_shim_review::run(), true;
    }
    if name == "tls_simd" {
        return flight_tls_simd::run(), true;
    }
    return 0, false;
}

fn main() {
    let argv = args();
    guard argv.len >= 2 else {
        write_stderr("usage: wing_flights --list | --flight <name>\n");
        exit(2);
    }
    let flag = argv[1];
    if flag == "--list" {
        write_flight_list();
        return;
    }
    var target: const u8[:] = "";
    if flag == "--flight" {
        guard argv.len == 3 else {
            write_stderr("usage: wing_flights --flight <name>\n");
            exit(2);
        }
        target = argv[2];
    } else if goose_core::starts_with(flag, "--flight=") {
        target = flag[9..];
    } else {
        write_stderr("unknown flag: ");
        write_stderr(flag);
        write_stderr("\n");
        exit(2);
    }
    // Copy argv slice to a local stack buffer so borrow checking proves it cannot alias
    // global scratch buffers mutated inside flight runners.
    var target_buf: u8[..128] = [];
    guard target_buf.try_append(target) else {
        write_stderr("unknown flight: ");
        write_stderr(target);
        write_stderr("\n");
        exit(2);
    }
    let rc, found = dispatch_flight(target_buf);
    if !found {
        write_stderr("unknown flight: ");
        write_stderr(target_buf);
        write_stderr("\n");
        exit(2);
    }
    if rc != 0 {
        exit(rc as i64);
    }
}

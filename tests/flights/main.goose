// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Unified flight-runner entrypoint for goose-wing (Wave-1A pilot).
// Compiles wing once via clutch shards; run_flights.py executes each flight
// in an isolated OS subprocess via `--flight <name>`.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import json;
import wing from "../..";
import wing.cli.args;
import wing.cli.rules;
import wing.h1.transport;
import wing.h1.wire;
import wing.h1.router;
import wing.h1.pipeline;
import wing.h1.client;
import lit from "github.com/Lemon4ksan/goose-lit@v0.1.0";

import regress.verify_regression_app_builder_c1;
import regress.verify_regression_app_builder_c2;
import regress.verify_regression_crypto_auth_c1;
import regress.verify_regression_crypto_auth_c2;
import regress.verify_regression_protocol_smuggler_c1;
import regress.verify_regression_protocol_smuggler_c2;
import regress.verify_regression_review_fixes;
import regress.regress_anti_cut_corners;
import regress.regress_core_auth_sec_uncut;
import regress.regress_cr_client_cli;
import regress.regress_cr_core_auth;
import regress.regress_cr_quic_http;
import regress.regress_cr_server_proxy;
import regress.regress_cr_tls_shim;
import regress.regress_h1_uncut;
import regress.regress_h2_window_recv;
import regress.regress_http_h2_fp_uncut;
import regress.regress_quic_h3_masque_uncut;
import regress.regress_tls_simd_uncut;

namespace core = wing_core;

// =============================================================================
// Flight registry and subprocess dispatch:
//   wing_flights --list
//   wing_flights --flight <name>
// =============================================================================

fn write_flight_list() {
    write_stdout("verify_regression_app_builder_c1\n");
    write_stdout("verify_regression_app_builder_c2\n");
    write_stdout("verify_regression_crypto_auth_c1\n");
    write_stdout("verify_regression_crypto_auth_c2\n");
    write_stdout("verify_regression_protocol_smuggler_c1\n");
    write_stdout("verify_regression_protocol_smuggler_c2\n");
    write_stdout("verify_regression_review_fixes\n");
    write_stdout("regress_anti_cut_corners\n");
    write_stdout("regress_core_auth_sec_uncut\n");
    write_stdout("regress_cr_client_cli\n");
    write_stdout("regress_cr_core_auth\n");
    write_stdout("regress_cr_quic_http\n");
    write_stdout("regress_cr_server_proxy\n");
    write_stdout("regress_cr_tls_shim\n");
    write_stdout("regress_h1_uncut\n");
    write_stdout("regress_h2_window_recv\n");
    write_stdout("regress_http_h2_fp_uncut\n");
    write_stdout("regress_quic_h3_masque_uncut\n");
    write_stdout("regress_tls_simd_uncut\n");
}

fn dispatch_flight(name: const u8[:]) -> i32, bool {
    if name == "verify_regression_app_builder_c1" {
        return flight_verify_regression_app_builder_c1::run(), true;
    }
    if name == "verify_regression_app_builder_c2" {
        return flight_verify_regression_app_builder_c2::run(), true;
    }
    if name == "verify_regression_crypto_auth_c1" {
        return flight_verify_regression_crypto_auth_c1::run(), true;
    }
    if name == "verify_regression_crypto_auth_c2" {
        return flight_verify_regression_crypto_auth_c2::run(), true;
    }
    if name == "verify_regression_protocol_smuggler_c1" {
        return flight_verify_regression_protocol_smuggler_c1::run(), true;
    }
    if name == "verify_regression_protocol_smuggler_c2" {
        return flight_verify_regression_protocol_smuggler_c2::run(), true;
    }
    if name == "verify_regression_review_fixes" {
        return flight_verify_regression_review_fixes::run(), true;
    }
    if name == "regress_anti_cut_corners" {
        return flight_regress_anti_cut_corners::run(), true;
    }
    if name == "regress_core_auth_sec_uncut" {
        return flight_regress_core_auth_sec_uncut::run(), true;
    }
    if name == "regress_cr_client_cli" {
        return flight_regress_cr_client_cli::run(), true;
    }
    if name == "regress_cr_core_auth" {
        return flight_regress_cr_core_auth::run(), true;
    }
    if name == "regress_cr_quic_http" {
        return flight_regress_cr_quic_http::run(), true;
    }
    if name == "regress_cr_server_proxy" {
        return flight_regress_cr_server_proxy::run(), true;
    }
    if name == "regress_cr_tls_shim" {
        return flight_regress_cr_tls_shim::run(), true;
    }
    if name == "regress_h1_uncut" {
        return flight_regress_h1_uncut::run(), true;
    }
    if name == "regress_h2_window_recv" {
        return flight_regress_h2_window_recv::run(), true;
    }
    if name == "regress_http_h2_fp_uncut" {
        return flight_regress_http_h2_fp_uncut::run(), true;
    }
    if name == "regress_quic_h3_masque_uncut" {
        return flight_regress_quic_h3_masque_uncut::run(), true;
    }
    if name == "regress_tls_simd_uncut" {
        return flight_regress_tls_simd_uncut::run(), true;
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
    } else if core::starts_with(flag, "--flight=") {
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

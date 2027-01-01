// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Standalone Goose-Wing CLI (`wing`): HTTP/1.1, HTTP/2, HTTP/3, WS, SSE Client & Test Server.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";
import .plan;
import .args;
import .term;
import .client;
import .server;

namespace core = wing_core;

const WING_CLI_VERSION: const u8[:] = "wing cli 0.2.0\n";

fn init_cli_color_default(p: CliPlan&) {
    if !core::is_tty(1) && !core::is_tty(2) {
        p.no_color = true;
    }
}

fn main() {
    let _ = core::disable_core_dumps();
    let argv = args();
    var p = CliPlan { .. };
    defer zeroize_cli_plan(p);
    init_cli_color_default(p);
    if !parse_cli_plan(argv, p) {
        var err_out: u8[>..] = [];
        err_out.append("wing: ");
        sanitize_terminal_text(p.err_msg[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
        zeroize_cli_plan(p);
        exit(2);
    }

    let code: i64 = match p.mode {
        Help => {
            print_help(p.no_color);
            0
        },
        Version => {
            write_stdout(WING_CLI_VERSION);
            0
        },
        Client => execute_cli_plan(p),
        Serve => execute_serve_plan(p),
    };

    zeroize_cli_plan(p);
    if code != 0 {
        exit(code);
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Programmable test server execution engine (`wing serve`) with scenario router & httpbin.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";
import .plan;
import .args;
import .rules;
import .term;

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace security = wing_security;
namespace server = wing_server;
namespace tls = wing_tls;
namespace wire = wing_wire;

fn wing_server::on_server_stage(
    stage: ProgrammableServerStage&,
    phase: wire::ServerHookPhase,
    cfg:   server::ServerPipelineConfig&,
    req:   const http::Request&,
    ctx:   server::ServerStageCtx&,
    res:   http::Response&,
) -> wire::StageVerdict {
    let p_ip = server::peer_ip(cfg, ctx);
    var note: u8[..64] = [];
    let verdict = eval_programmable_server_stage(stage, phase, req, res, note, p_ip);
    if note.len > 0 && !stage.quiet {
        let log_code = if note[..] == "shutdown" { 200 } else { res.status_code };
        log_server_exchange(req.method[..], req.url[..], log_code, note[..], stage.no_color);
    }
    if stage.shutdown_requested || (stage.max_reqs > 0 && stage.served_reqs >= stage.max_reqs) {
        net::request_shutdown();
    }
    return verdict;
}

fn load_serve_tls_paths(
    cert_path: const u8[:],
    key_path:  const u8[:],
    tls_cfg:   tls::ServerHandshakeConfig&,
) -> bool {
    var cert_pem: u8[>..] = [];
    guard read_file(cert_path, cert_pem) else {
        write_stderr(str("wing serve: cannot read --cert file: ", cert_path, "\n"));
        return false;
    }
    var key_pem: u8[>..] = [];
    defer core::secure_zeroize_slice(key_pem[..]);
    guard read_file(key_path, key_pem) else {
        write_stderr(str("wing serve: cannot read --key file: ", key_path, "\n"));
        return false;
    }
    guard tls::load_server_credentials_pem(cert_pem[..], key_pem[..], tls_cfg) else {
        write_stderr("wing serve: failed to parse --cert / --key PEM credentials\n");
        return false;
    }
    return true;
}

fn log_serve_startup(
    bind_host:   const u8[:],
    rule_count:  i64,
    actual_port: u16,
    use_tls:     bool,
) {
    var banner: u8[>..] = [];
    banner.append("READY_PORT:");
    actual_port.format_u64_dec(banner);
    banner.push('\n');
    write_stdout(banner);

    var info: u8[>..] = [];
    info.append(if use_tls { "[serve] listening on https://" } else { "[serve] listening on http://" });
    info.append(bind_host);
    info.push(':');
    actual_port.format_u64_dec(info);
    info.append(" (httpbin + ");
    rule_count.format_i64_dec(info);
    info.append(" custom rules)\n");
    write_stderr(info);
}

fn run_serve_listener(
    bind_host: const u8[:],
    port:      u16,
    max_reqs:  u64,
    cert_path: const u8[:],
    key_path:  const u8[:],
    stage:     ProgrammableServerStage&,
) -> i64 {
    let has_cert = cert_path.len > 0;
    let has_key = key_path.len > 0;
    guard has_cert == has_key else {
        write_stderr("wing serve: --cert and --key must be specified together\n");
        return 2;
    }
    var tls_cfg = tls::ServerHandshakeConfig { .. };
    defer tls::release_server_credentials(tls_cfg);
    if has_cert && !load_serve_tls_paths(cert_path, key_path, tls_cfg) {
        return 1;
    }

    let listener = net::tcp_listen(bind_host, port, 128);
    if listener <= 0 {
        write_stderr(str("wing serve: failed to bind ", bind_host, ":", port, "\n"));
        return 1;
    }
    defer net::tcp_close(listener);

    let actual_port = net::tcp_getsockname_port(listener);
    let quota = security::new_gcra_quota(1000000, wing::secs(1), 1000000);
    var srv = server::new_http_server_with_quota(bind_host, actual_port, quota);
    let _ = srv.server_name.try_set("goose-wing-cli/2.0");
    srv.pipeline.enable_csrf_guard = false;
    srv.shutdown_grace_ns = if max_reqs > 0 { 5000000000 } else { 2000000000 };
    srv.handle_os_signals = true;
    server::init_run_state(srv);

    log_serve_startup(bind_host, stage.rules.len, actual_port, has_cert);
    if has_cert {
        let _ = server::serve_reactor_tls_with_stage(srv, listener, tls_cfg, stage);
    } else {
        let _ = server::serve_reactor_with_stage(srv, listener, stage);
    }
    return 0;
}

// Executes `wing serve` directly from an unbounded `CliPlan`.
fn execute_serve_plan(plan: const CliPlan&) -> i64 {
    guard plan.transfers.len <= 1 else {
        write_stderr("wing serve: --next is not supported in serve mode\n");
        return 2;
    }
    let a = plan.arena[..];
    let first_tr = if plan.transfers.len > 0 { plan.transfers[0] } else { TransferSpec { .. } };
    let quiet = first_tr.silent;
    let cert_path = span_view(a, first_tr.cert_file);
    let key_path = span_view(a, first_tr.key_file);
    var stage = ProgrammableServerStage {
        max_reqs:              plan.max_reqs,
        quiet:                 quiet,
        no_color:              plan.no_color,
        allow_remote_shutdown: plan.allow_remote_shutdown,
        ..
    };
    let sc_path = span_view(a, plan.scenario_file);
    if sc_path.len > 0 {
        var file_bytes: u8[>..] = [];
        guard read_file(sc_path, file_bytes) else {
            write_stderr(str("wing serve: cannot read scenario file: ", sc_path, "\n"));
            return 1;
        }
        let _ = load_scenario_text(file_bytes[..], stage);
    }
    for &sp in plan.inline_routes {
        let line = span_view(a, sp);
        var r = RouteRule { .. };
        guard parse_route_rule_line(line, r) else {
            write_stderr(str("wing serve: invalid --route syntax: ", line, "\n"));
            return 2;
        }
        stage.rules.push(r);
    }
    return run_serve_listener(plan.bind_host[..], plan.port, plan.max_reqs, cert_path, key_path, stage);
}

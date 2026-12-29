// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Live streaming SSE (`--sse`) and WebSocket (`ws://` / `wss://`) execution for `wing` CLI.
// ============================================================================
// CLI Realtime Execution (cli/realtime.goose)
// ----------------------------------------------------------------------------
//   execute_sse_client_cmd -> client::dial_sse -> SafeFileWriter / stdout loop
//   execute_ws_client_cmd  -> client::dial_ws  -> send body -> SafeFileWriter / stdout
//
// Usage:
//   let code = execute_sse_client_cmd(plan, tr, url_str, out_path, sess);
// ============================================================================
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";
import .plan;
import .args;
import .term;

namespace client = wing_client;
namespace core = wing_core;
namespace realtime = wing_realtime;

fn find_plan_header_value(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    name: const u8[:],
) -> const u8[:] {
    let a = plan.arena[..];
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy && h.kind != HeaderOpKind.Remove else { continue; }
        if span_view(a, h.name).eq_ascii_fold(name) {
            return span_view(a, h.value);
        }
    }
    return "";
}

fn format_sse_event_out(
    ev:         const realtime::SseEvent&,
    raw_output: bool,
    out:        u8[>..]&,
) {
    out.clear();
    if ev.id.len > 0 {
        out.append("id: ");
        append_cli_text(ev.id[..], raw_output, out);
        out.push('\n');
    }
    if ev.event.len > 0 && ev.event[..] != "message" {
        out.append("event: ");
        append_cli_text(ev.event[..], raw_output, out);
        out.push('\n');
    }
    out.append("data: ");
    append_cli_text(ev.data[..], raw_output, out);
    out.append("\n\n");
}

// Streams Server-Sent Events via `client::dial_sse` until EOF or error.
fn execute_sse_client_cmd(
    plan:     const CliPlan&,
    tr:       const TransferSpec&,
    url_str:  const u8[:],
    out_path: const u8[:],
    sess:     client::Client&,
) -> i64 {
    let a = plan.arena[..];
    let bearer = span_view(a, tr.bearer_token);
    let last_id = if tr.last_event_id.len > 0 {
        span_view(a, tr.last_event_id)
    } else {
        find_plan_header_value(plan, tr, "Last-Event-ID")
    };

    var sse_conn = client::SseConn { .. };
    guard client::dial_sse(sess, url_str, sse_conn, bearer, last_id) else {
        if !tr.silent || tr.show_error {
            write_stderr("wing: SSE connection/handshake failed\n");
        }
        return 1;
    }
    defer client::sse_close(sse_conn);

    var fw = core::SafeFileWriter {};
    var has_fw = false;
    if out_path.len > 0 {
        let w, ok_w = core::safe_file_writer_open(out_path, core::FileWriteMode.Truncate);
        guard ok_w else {
            if !tr.silent || tr.show_error {
                var err_out: u8[>..] = [];
                err_out.append("wing: failed to open output file: ");
                sanitize_terminal_text(out_path, err_out);
                err_out.push('\n');
                write_stderr(err_out);
            }
            return 23;
        }
        fw = w;
        has_fw = true;
    }
    defer if has_fw { core::safe_file_writer_close(fw); };

    let wait_ms: u32 = if tr.timeout_ms > 0 { min(tr.timeout_ms as! u64, 60000) as u32 } else { 10000 };
    var ev = realtime::SseEvent { .. };
    var out_buf: u8[>..] = [];
    loop {
        let rc = client::sse_recv_event(sse_conn, ev, wait_ms);
        if rc == 0 { return 0; }
        if rc == -2 {
            if !tr.silent || tr.show_error {
                write_stderr("wing: SSE receive timed out\n");
            }
            return 28;
        }
        guard rc == 1 else {
            if !tr.silent || tr.show_error {
                write_stderr("wing: SSE receive failed\n");
            }
            return 56;
        }
        format_sse_event_out(ev, plan.raw_output, out_buf);
        if has_fw {
            guard core::safe_file_writer_write(fw, out_buf[..]) else { return 23; }
        } else {
            write_stdout(out_buf);
        }
    }
    return 0;
}

fn build_ws_auth_header(
    plan:     const CliPlan&,
    tr:       const TransferSpec&,
    auth_hdr: u8[..4112]&,
) {
    let a = plan.arena[..];
    if tr.bearer_token.len > 0 {
        let _ = auth_hdr.try_set("Bearer ");
        let _ = auth_hdr.try_append(span_view(a, tr.bearer_token));
        return;
    }
    let hdr_auth = find_plan_header_value(plan, tr, "Authorization");
    if hdr_auth.len > 0 {
        let _ = auth_hdr.try_set(hdr_auth);
        return;
    }
    if tr.basic_user.len > 0 {
        var cred: u8[..512] = [];
        defer core::secure_zeroize_slice(cred[..]);
        let _ = cred.try_append(span_view(a, tr.basic_user));
        let _ = cred.try_push(':');
        let _ = cred.try_append(span_view(a, tr.basic_pass));
        let _ = auth_hdr.try_set("Basic ");
        core::base64_encode(cred[..], auth_hdr);
    }
}

// Connects a WebSocket (`ws://` or `wss://`), optionally sends `tr.body_span`, and streams
// received frames to stdout or a single persistent `SafeFileWriter`.
fn execute_ws_client_cmd(
    plan:     const CliPlan&,
    tr:       const TransferSpec&,
    url_str:  const u8[:],
    out_path: const u8[:],
    sess:     client::Client&,
) -> i64 {
    var auth_hdr: u8[..4112] = [];
    defer core::secure_zeroize_slice(auth_hdr[..]);
    build_ws_auth_header(plan, tr, auth_hdr);
    let subproto = find_plan_header_value(plan, tr, "Sec-WebSocket-Protocol");

    var ws_conn = realtime::WsConn { .. };
    guard client::dial_ws(sess, url_str, ws_conn, auth_hdr[..], subproto) else {
        if !tr.silent || tr.show_error {
            write_stderr("wing: WebSocket connection/handshake failed\n");
        }
        return 1;
    }
    defer realtime::ws_close(ws_conn);

    if tr.has_body && tr.body_span.len > 0 {
        let body = span_view(plan.arena[..], tr.body_span);
        let ok_tx = if body.validate_utf8() {
            realtime::ws_send_text(ws_conn, body)
        } else {
            realtime::ws_send_binary(ws_conn, body)
        };
        guard ok_tx else {
            if !tr.silent || tr.show_error { write_stderr("wing: WebSocket send failed\n"); }
            return 55;
        }
    }

    var fw = core::SafeFileWriter {};
    var has_fw = false;
    if out_path.len > 0 {
        let w, ok_w = core::safe_file_writer_open(out_path, core::FileWriteMode.Truncate);
        guard ok_w else {
            if !tr.silent || tr.show_error {
                var err_out: u8[>..] = [];
                err_out.append("wing: failed to open output file: ");
                sanitize_terminal_text(out_path, err_out);
                err_out.push('\n');
                write_stderr(err_out);
            }
            return 23;
        }
        fw = w;
        has_fw = true;
    }
    defer if has_fw { core::safe_file_writer_close(fw); };

    let wait_ms: u32 = if tr.timeout_ms > 0 { min(tr.timeout_ms as! u64, 60000) as u32 } else { 2000 };
    var out_op:  u8      = 0;
    var payload: u8[>..] = [];
    var out_buf: u8[>..] = [];
    loop {
        let rc = realtime::ws_recv_frame(ws_conn, out_op, payload, wait_ms);
        if rc == 0 { return 0; }
        guard rc == 1 else {
            if !tr.silent || tr.show_error {
                write_stderr("wing: WebSocket receive failed\n");
            }
            return 56;
        }
        if has_fw {
            guard core::safe_file_writer_write(fw, payload[..]) else { return 23; }
            continue;
        }
        out_buf.clear();
        append_cli_text(payload[..], plan.raw_output, out_buf);
        if out_buf.len > 0 && out_buf[out_buf.len - 1] != '\n' { out_buf.push('\n'); }
        write_stdout(out_buf);
    }
    return 0;
}

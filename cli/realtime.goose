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
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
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
    var found_sp = TextSpan {};
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy else { continue; }
        guard span_view(a, h.name).eq_ascii_fold(name) else { continue; }
        if h.kind == HeaderOpKind.Remove || h.kind == HeaderOpKind.Empty {
            found_sp = TextSpan {};
        } else {
            found_sp = h.value;
        }
    }
    return span_view(a, found_sp);
}

fn is_managed_realtime_header(name: const u8[:], skip_subproto: bool) -> bool {
    if name.eq_ascii_fold("Host") || name.eq_ascii_fold("Authorization") ||
        name.eq_ascii_fold("Last-Event-ID") || name.eq_ascii_fold("Connection") {
        return true;
    }
    return skip_subproto && name.eq_ascii_fold("Sec-WebSocket-Protocol");
}

fn build_realtime_extra_headers(
    plan:          const CliPlan&,
    tr:            const TransferSpec&,
    skip_subproto: bool,
    out:           u8[>..]&,
) {
    out.clear();
    let a = plan.arena[..];
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy else { continue; }
        let name = span_view(a, h.name);
        guard !is_managed_realtime_header(name, skip_subproto) else { continue; }
        var shadowed = false;
        for j in (i + 1)..tr.hdr_count {
            let hj = tr.hdr_start + j;
            guard hj >= 0 && hj < plan.headers.len else { break; }
            let h2 = plan.headers[hj];
            if !h2.is_proxy && span_view(a, h2.name).eq_ascii_fold(name) {
                shadowed = true;
                break;
            }
        }
        if shadowed || h.kind == HeaderOpKind.Remove { continue; }
        let val = if h.kind == HeaderOpKind.Empty { "" } else { span_view(a, h.value) };
        if out.len > 0 { out.append("\r\n"); }
        out.append(name);
        out.append(": ");
        out.append(val);
    }
}

fn realtime_remaining_ms(deadline_ns: u64, fallback_ms: u32) -> u32, bool {
    guard deadline_ns > 0 else { return fallback_ms, true; }
    let now_ns = core::monotonic_now().as_nanos();
    guard now_ns < deadline_ns else { return 0, false; }
    let rem_ms = (deadline_ns - now_ns) / 1000000;
    guard rem_ms > 0 else { return 0, false; }
    return min(rem_ms, 60000) as u32, true;
}

fn realtime_deadline_ns(timeout_ms: i64) -> u64 {
    guard timeout_ms > 0 else { return 0; }
    return goose_core::add_sat_u64(
        core::monotonic_now().as_nanos(),
        goose_core::mul_sat_u64(timeout_ms as! u64, 1000000),
    );
}

fn report_realtime_error(tr: const TransferSpec&, msg: const u8[:]) {
    guard !tr.silent || tr.show_error else { return; }
    write_stderr(msg);
}

struct RealtimeSessionTimeouts {
    timeout_ms:         i64,
    connect_timeout_ms: i64,
    read_timeout_ms:    i64,
}

fn apply_realtime_timeout(sess: client::Client&, timeout_ms: i64) -> RealtimeSessionTimeouts {
    let saved = RealtimeSessionTimeouts {
        timeout_ms:         sess.timeout_ms,
        connect_timeout_ms: sess.connect_timeout_ms,
        read_timeout_ms:    sess.read_timeout_ms,
    };
    if timeout_ms > 0 {
        sess.timeout_ms = timeout_ms;
        if sess.connect_timeout_ms <= 0 || sess.connect_timeout_ms > timeout_ms {
            sess.connect_timeout_ms = timeout_ms;
        }
        if sess.read_timeout_ms <= 0 || sess.read_timeout_ms > timeout_ms {
            sess.read_timeout_ms = timeout_ms;
        }
    }
    return saved;
}

fn restore_realtime_timeout(sess: client::Client&, saved: const RealtimeSessionTimeouts&) {
    sess.timeout_ms = saved.timeout_ms;
    sess.connect_timeout_ms = saved.connect_timeout_ms;
    sess.read_timeout_ms = saved.read_timeout_ms;
}

struct RealtimeOutput {
    writer: core::SafeFileWriter = core::SafeFileWriter {},
    active: bool                 = false,
}

fn open_realtime_output(out_path: const u8[:], tr: const TransferSpec&, out: RealtimeOutput&) -> bool {
    guard out_path.len > 0 else { return true; }
    if tr.create_dirs {
        guard core::ensure_parent_dirs(out_path) else {
            report_realtime_error(tr, "wing: failed to create parent directories\n");
            return false;
        }
    }
    let w, ok_w = core::safe_file_writer_open(out_path, core::FileWriteMode.Truncate);
    guard ok_w else {
        guard !tr.silent || tr.show_error else { return false; }
        var err_out: u8[>..] = [];
        err_out.append("wing: failed to open output file: ");
        sanitize_terminal_text(out_path, err_out);
        err_out.push('\n');
        write_stderr(err_out);
        return false;
    }
    out.writer = w;
    out.active = true;
    return true;
}

fn write_realtime_output(out: RealtimeOutput&, data: const u8[:]) -> bool {
    if out.active { return core::safe_file_writer_write(out.writer, data); }
    write_stdout(data);
    return true;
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
    var rem = ev.data[..];
    if rem.len == 0 {
        out.append("data: \n");
    } else {
        loop {
            let line, tail, has_nl = rem.split_once_byte('\n');
            out.append("data: ");
            append_cli_text(line.trim_end_byte('\r'), raw_output, out);
            out.push('\n');
            guard has_nl else { break; }
            rem = tail;
        }
    }
    out.push('\n');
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
    var extra_hdrs: u8[>..] = [];
    build_realtime_extra_headers(plan, tr, false, extra_hdrs);

    let deadline_ns = realtime_deadline_ns(tr.timeout_ms);
    let saved_timeouts = apply_realtime_timeout(sess, tr.timeout_ms);
    defer restore_realtime_timeout(sess, saved_timeouts);

    var sse_conn = client::SseConn { .. };
    guard client::dial_sse(sess, url_str, sse_conn, bearer, last_id, extra_hdrs[..]) else {
        report_realtime_error(tr, "wing: SSE connection/handshake failed\n");
        return 1;
    }
    defer client::sse_close(sse_conn);

    var output = RealtimeOutput {};
    guard open_realtime_output(out_path, tr, output) else { return 23; }
    defer if output.active { core::safe_file_writer_close(output.writer); };

    var ev = realtime::SseEvent { .. };
    var out_buf: u8[>..] = [];
    loop {
        let wait_ms, has_time = realtime_remaining_ms(deadline_ns, 10000);
        if !has_time {
            report_realtime_error(tr, "wing: SSE receive timed out\n");
            return 28;
        }
        let rc = client::sse_recv_event(sse_conn, ev, wait_ms);
        if rc == 0 { return 0; }
        if rc == -2 {
            let _, still_has_time = realtime_remaining_ms(deadline_ns, 10000);
            if still_has_time { continue; }
            report_realtime_error(tr, "wing: SSE receive timed out\n");
            return 28;
        }
        guard rc == 1 else {
            report_realtime_error(tr, "wing: SSE receive failed\n");
            return 56;
        }
        format_sse_event_out(ev, plan.raw_output, out_buf);
        guard write_realtime_output(output, out_buf[..]) else { return 23; }
    }
    return 0;
}

fn build_ws_auth_header(
    plan:     const CliPlan&,
    tr:       const TransferSpec&,
    auth_hdr: u8[..4112]&,
) -> bool {
    auth_hdr.clear();
    let a = plan.arena[..];
    if tr.bearer_token.len > 0 {
        return auth_hdr.try_set("Bearer ") && auth_hdr.try_append(span_view(a, tr.bearer_token));
    }
    let hdr_auth = find_plan_header_value(plan, tr, "Authorization");
    if hdr_auth.len > 0 {
        return auth_hdr.try_set(hdr_auth);
    }
    if tr.basic_user.len > 0 {
        if tr.auth_mode == AuthMode.Digest {
            report_realtime_error(tr, "wing: Digest authentication is not supported for WebSocket\n");
            return false;
        }
        var cred: u8[..512] = [];
        defer core::secure_zeroize_slice(cred[..]);
        guard cred.try_append(span_view(a, tr.basic_user)) &&
            cred.try_push(':') &&
            cred.try_append(span_view(a, tr.basic_pass)) else {
            return false;
        }
        let b64_need = ((cred.len + 2) / 3) * 4;
        guard auth_hdr.try_set("Basic ") && b64_need <= auth_hdr.cap - auth_hdr.len else {
            auth_hdr.clear();
            return false;
        }
        core::base64_encode(cred[..], auth_hdr);
    }
    return true;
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
    guard build_ws_auth_header(plan, tr, auth_hdr) else { return 2; }
    let subproto = find_plan_header_value(plan, tr, "Sec-WebSocket-Protocol");
    var extra_hdrs: u8[>..] = [];
    build_realtime_extra_headers(plan, tr, true, extra_hdrs);

    let deadline_ns = realtime_deadline_ns(tr.timeout_ms);
    let saved_timeouts = apply_realtime_timeout(sess, tr.timeout_ms);
    defer restore_realtime_timeout(sess, saved_timeouts);

    var ws_conn = realtime::WsConn { .. };
    guard client::dial_ws(sess, url_str, ws_conn, auth_hdr[..], subproto, "", extra_hdrs[..]) else {
        report_realtime_error(tr, "wing: WebSocket connection/handshake failed\n");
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
            report_realtime_error(tr, "wing: WebSocket send failed\n");
            return 55;
        }
    }

    var output = RealtimeOutput {};
    guard open_realtime_output(out_path, tr, output) else { return 23; }
    defer if output.active { core::safe_file_writer_close(output.writer); };

    var out_op:  u8      = 0;
    var payload: u8[>..] = [];
    var out_buf: u8[>..] = [];
    loop {
        let wait_ms, has_time = realtime_remaining_ms(deadline_ns, 2000);
        if !has_time {
            report_realtime_error(tr, "wing: WebSocket receive timed out\n");
            return 28;
        }
        let rc = realtime::ws_recv_frame(ws_conn, out_op, payload, wait_ms);
        if rc == 0 { return 0; }
        if rc == -2 {
            if deadline_ns > 0 {
                let _, still_has_time = realtime_remaining_ms(deadline_ns, 2000);
                if still_has_time { continue; }
            }
            report_realtime_error(tr, "wing: WebSocket receive timed out\n");
            return 28;
        }
        guard rc == 1 else {
            report_realtime_error(tr, "wing: WebSocket receive failed\n");
            return 56;
        }
        if output.active {
            guard core::safe_file_writer_write(output.writer, payload[..]) else { return 23; }
            continue;
        }
        out_buf.clear();
        append_cli_text(payload[..], plan.raw_output, out_buf);
        if out_buf.len > 0 && out_buf[out_buf.len - 1] != '\n' { out_buf.push('\n'); }
        write_stdout(out_buf);
    }
    return 0;
}

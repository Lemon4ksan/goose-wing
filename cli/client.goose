// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Client command execution engine (`wing <URL>`) over `client::Client`.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";
import args;
import rules;
import term;

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace realtime = wing_realtime;
namespace rfc = wing_rfc;

fn apply_resolve_overrides(sess: client::Client&, cfg: const CliConfig&) -> bool {
    for &r in cfg.resolves {
        guard sess.add_resolve_override(r.host[..], r.port, r.ip[..]) else {
            if !cfg.silent || cfg.show_error {
                write_stderr("wing: invalid or too many --resolve overrides\n");
            }
            return false;
        }
    }
    return true;
}

fn apply_cli_no_proxy_rules(sess: client::Client&, cfg: const CliConfig&) -> bool {
    guard cfg.no_proxy.len > 0 else { return true; }
    var tok = goose_core::make_byte_tokenizer(cfg.no_proxy[..], ',');
    loop {
        let item, has_item = goose_core::token_next(tok);
        guard has_item else { break; }
        let clean = item.trim_ascii_space();
        guard clean.len > 0 else { continue; }
        guard sess.add_no_proxy(clean) else {
            if !cfg.silent || cfg.show_error {
                write_stderr("wing: invalid or too many --noproxy rules\n");
            }
            return false;
        }
    }
    return true;
}

fn load_cli_cacert(sess: client::Client&, cfg: const CliConfig&) -> bool {
    guard cfg.cacert_file.len > 0 else { return true; }
    let count, ok_ca = sess.load_trust_anchors_pem_file(cfg.cacert_file[..]);
    if !ok_ca || count <= 0 || !sess.set_tls_ca_file(cfg.cacert_file[..]) {
        if !cfg.silent || cfg.show_error {
            var err_out: u8[>..] = [];
            err_out.append("wing: invalid or unreadable cacert PEM file: ");
            sanitize_terminal_text(cfg.cacert_file[..], err_out);
            err_out.push('\n');
            write_stderr(err_out);
        }
        return false;
    }
    if cfg.insecure_tls {
        sess.insecure_skip_verify = true;
    }
    return true;
}

fn infer_upload_mime_type(filename: const u8[:], explicit_ct: const u8[:]) -> const u8[:] {
    if explicit_ct.len > 0 { return explicit_ct; }
    if filename.ends_with_fold(".json") { return "application/json"; }
    if filename.ends_with_fold(".txt") || filename.ends_with_fold(".md") { return "text/plain"; }
    if filename.ends_with_fold(".html") || filename.ends_with_fold(".htm") { return "text/html"; }
    if filename.ends_with_fold(".png") { return "image/png"; }
    if filename.ends_with_fold(".jpg") || filename.ends_with_fold(".jpeg") { return "image/jpeg"; }
    return "application/octet-stream";
}

fn append_multipart_field_part(
    f:      const FormFieldSpec&,
    silent: bool,
    mw:     http::MultipartWriter&,
) -> bool {
    if f.is_file {
        var f_bytes: u8[>..] = [];
        let ok_read = if f.value[..] == "-" {
            read_stdin(f_bytes);
            true
        } else {
            read_file(f.value[..], f_bytes)
        };
        guard ok_read else {
            if !silent {
                write_stderr(str("wing: cannot read form file: ", f.value[..], "\n"));
            }
            return false;
        }
        let fname = if f.filename.len > 0 { f.filename[..] } else { "file" };
        let ct = infer_upload_mime_type(fname, f.content_type[..]);
        return http::write_file(mw, f.name[..], fname, ct, f_bytes[..]);
    }
    return http::write_field(mw, f.name[..], f.value[..], f.content_type[..]);
}

fn build_multipart_form_body(cfg: const CliConfig&, req: http::Request&) -> bool {
    var mw, ok_mw = http::new_multipart_writer();
    guard ok_mw else { return false; }
    for &f in cfg.form_fields {
        guard append_multipart_field_part(f, cfg.silent && !cfg.show_error, mw) else { return false; }
    }
    guard http::finish(mw) else { return false; }
    let ct_hdr = http::multipart_content_type(mw);
    guard ct_hdr.len > 0 else { return false; }
    req.set_header("Content-Type", ct_hdr[..]);
    req.set_stream_body(mw.body[..], true);
    return true;
}

fn apply_range_and_referer_headers(cfg: const CliConfig&, req: http::Request&, out_resume_off: i64&) {
    out_resume_off = cfg.resume_from;
    if cfg.auto_resume && cfg.output_file.len > 0 && file_exists(cfg.output_file[..]) {
        let mf, ok_mf = core::mmap_file_open(cfg.output_file[..]);
        if ok_mf {
            defer core::mmap_file_close(mf);
            out_resume_off = min(mf.size, 0x7FFFFFFFFFFFFFFF) as i64;
        }
    }

    if out_resume_off > 0 {
        var r_hdr: u8[..64] = "bytes=";
        out_resume_off.format_i64_dec(r_hdr);
        let _ = r_hdr.try_push('-');
        req.set_header("Range", r_hdr[..]);
    } else if cfg.range_spec.len > 0 {
        var r_hdr: u8[..160] = [];
        if cfg.range_spec[..].starts_with_fold("bytes=") {
            let _ = r_hdr.try_set(cfg.range_spec[..]);
        } else {
            let _ = r_hdr.try_set("bytes=");
            let _ = r_hdr.try_append(cfg.range_spec[..]);
        }
        req.set_header("Range", r_hdr[..]);
    }

    if cfg.referer.len > 0 {
        req.set_header("Referer", cfg.referer[..]);
    }
}

fn build_cli_request(cfg: const CliConfig&, req: http::Request&, out_resume_off: i64&) -> bool {
    req = http::new_request(cfg.method[..], cfg.url[..]);
    if cfg.bearer_token.len > 0 {
        req.bearer(cfg.bearer_token[..]);
    }
    if cfg.form_fields.len > 0 {
        guard build_multipart_form_body(cfg, req) else { return false; }
    } else if cfg.has_body {
        req.text(cfg.body[..]);
    }
    if cfg.user_agent.len > 0 {
        req.set_header("User-Agent", cfg.user_agent[..]);
    }
    if cfg.cookie_header.len > 0 {
        req.set_header("Cookie", cfg.cookie_header[..]);
    }
    apply_range_and_referer_headers(cfg, req, out_resume_off);
    for &h in cfg.headers {
        req.set_header(h.name[..], h.value[..]);
    }
    return true;
}

fn report_cli_error(cfg: const CliConfig&, err: const http::Error&) {
    if !cfg.silent || cfg.show_error {
        var err_out: u8[>..] = [];
        err_out.append("wing: (");
        sanitize_terminal_text(err.stage[..], err_out);
        err_out.append(") ");
        sanitize_terminal_text(err.message[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
}

fn write_cli_output_file(cfg: const CliConfig&, res: const http::Response&, resume_off: i64) -> bool {
    let skip_fail_body = cfg.fail_on_error && !cfg.fail_with_body && res.status_code >= 400;
    guard cfg.output_file.len > 0 && !skip_fail_body else {
        return true;
    }
    if resume_off > 0 && res.status_code == 206 {
        if core::write_file_nofollow(cfg.output_file[..], res.body[..], true) {
            return true;
        }
        if !cfg.silent || cfg.show_error {
            var err_out: u8[>..] = [];
            err_out.append("wing: failed to append to output file: ");
            sanitize_terminal_text(cfg.output_file[..], err_out);
            err_out.push('\n');
            write_stderr(err_out);
        }
        return false;
    }
    if resume_off > 0 && res.status_code != 200 {
        return res.status_code == 416 || res.status_code >= 400;
    }
    if core::write_file_nofollow(cfg.output_file[..], res.body[..], false) {
        return true;
    }
    if !cfg.silent || cfg.show_error {
        var err_out: u8[>..] = [];
        err_out.append("wing: failed to write output file: ");
        sanitize_terminal_text(cfg.output_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
    return false;
}

fn write_dump_headers_file(cfg: const CliConfig&, res: const http::Response&) -> bool {
    guard cfg.dump_header_file.len > 0 else { return true; }
    let to_stdout = cfg.dump_header_file[..] == "-";
    var dump: u8[>..] = [];
    if to_stdout {
        append_cli_text(res.protocol[..], cfg.raw_output, dump);
    } else {
        dump.append(res.protocol[..]);
    }
    dump.push(' ');
    res.status_code.format_i64_dec(dump);
    dump.push(' ');
    dump.append(rfc::status_phrase(res.status_code));
    dump.append("\r\n");
    for &e in res.headers.entries {
        let h_name = res.headers.entry_name(e);
        let h_val = res.headers.entry_value(e);
        if to_stdout {
            append_cli_text(h_name, cfg.raw_output, dump);
            dump.append(": ");
            if is_redacted_diag_resp_header(h_name) {
                dump.append("<redacted>");
            } else {
                append_cli_text(h_val, cfg.raw_output, dump);
            }
        } else {
            dump.append(h_name);
            dump.append(": ");
            dump.append(h_val);
        }
        dump.append("\r\n");
    }
    dump.append("\r\n");
    if to_stdout {
        write_stdout(dump);
        return true;
    }
    return core::write_file_nofollow(cfg.dump_header_file[..], dump[..], false);
}

fn load_and_save_cookie_jars(sess: client::Client&, cfg: const CliConfig&, save_phase: bool) -> bool {
    if save_phase {
        guard cfg.cookie_jar_out.len > 0 else { return true; }
        var out_jar: u8[>..] = [];
        sess.jar.export_netscape(out_jar);
        if cfg.cookie_jar_out[..] == "-" {
            write_stdout(out_jar);
            return true;
        }
        guard core::write_file_nofollow(cfg.cookie_jar_out[..], out_jar[..], false) else {
            if !cfg.silent || cfg.show_error {
                var err_out: u8[>..] = [];
                err_out.append("wing: failed to save cookie jar: ");
                sanitize_terminal_text(cfg.cookie_jar_out[..], err_out);
                err_out.push('\n');
                write_stderr(err_out);
            }
            return false;
        }
        return true;
    }
    let now_us = client::effective_clock_us(sess);
    if cfg.cookie_jar_in.len > 0 && file_exists(cfg.cookie_jar_in[..]) {
        var raw_jar: u8[>..] = [];
        if read_file(cfg.cookie_jar_in[..], raw_jar) {
            let _ = sess.jar.import_netscape(raw_jar[..], now_us);
        }
    }
    seed_inline_cookies_to_jar(sess.jar, cfg.url[..], cfg.cookie_header[..], now_us);
    for &h in cfg.headers {
        if h.name[..].eq_ascii_fold("Cookie") {
            seed_inline_cookies_to_jar(sess.jar, cfg.url[..], h.value[..], now_us);
        }
    }
    return true;
}

fn configure_cli_session(cfg: const CliConfig&, sess: client::Client&) -> i64 {
    guard apply_cli_no_proxy_rules(sess, cfg) else { return 2; }
    if cfg.ssrf_guard {
        sess.ssrf_guard.enabled = true;
        sess.set_allow_loopback_ssrf(cfg.allow_loopback);
    } else {
        sess.ssrf_guard.enabled = false;
        sess.set_allow_loopback_ssrf(true);
    }
    sess.max_redirects = cfg.max_redirects;
    if cfg.insecure_tls { sess.enable_hsts = false; }
    guard load_cli_cacert(sess, cfg) else { return 77; }

    if cfg.cert_file.len > 0 || cfg.key_file.len > 0 {
        guard cfg.cert_file.len > 0 && cfg.key_file.len > 0 &&
            sess.set_tls_client_cert(cfg.cert_file[..], cfg.key_file[..]) else {
            if !cfg.silent || cfg.show_error {
                write_stderr("wing: invalid --cert / --key client certificate configuration\n");
            }
            return 77;
        }
    }
    if cfg.http1_1_only || cfg.http1_0 {
        let _ = sess.set_tls_alpn("http/1.1");
    } else if cfg.http2 && !cfg.http2_prior {
        let _ = sess.set_tls_alpn("h2,http/1.1");
    }
    if !cfg.compressed { sess.set_auto_decompress(false); }
    if cfg.enable_doh {
        let ep = if cfg.doh_url.len > 0 { cfg.doh_url[..] } else { "https://cloudflare-dns.com/dns-query" };
        client::enable_doh(sess, ep);
    }
    if cfg.enable_dot { client::enable_dot(sess, cfg.dot_host[..], cfg.dot_host[..]); }
    if cfg.enable_ech { client::enable_ech(sess, true); }

    guard apply_resolve_overrides(sess, cfg) else { return 2; }
    let _ = load_and_save_cookie_jars(sess, cfg, false);
    if cfg.max_retries > 0 { let _ = sess.add_app_retry(cfg.max_retries, true); }
    if cfg.basic_user.len > 0 { sess.set_credentials(cfg.basic_user[..], cfg.basic_pass[..]); }
    return 0;
}

fn find_cli_header_value(cfg: const CliConfig&, name: const u8[:]) -> const u8[:] {
    for &h in cfg.headers {
        if h.name[..].eq_ascii_fold(name) {
            return h.value[..];
        }
    }
    return "";
}

fn execute_ws_client_cmd(cfg: const CliConfig&, sess: client::Client&) -> i64 {
    var auth_hdr: u8[..4112] = [];
    defer core::secure_zeroize_slice(auth_hdr[..]);
    if cfg.bearer_token.len > 0 {
        let _ = auth_hdr.try_set("Bearer ");
        let _ = auth_hdr.try_append(cfg.bearer_token[..]);
    } else {
        let hdr_auth = find_cli_header_value(cfg, "Authorization");
        let _ = auth_hdr.try_set(hdr_auth);
    }
    let subproto = find_cli_header_value(cfg, "Sec-WebSocket-Protocol");

    var ws_conn = realtime::WsConn { .. };
    guard client::dial_ws(sess, cfg.url[..], ws_conn, auth_hdr[..], subproto) else {
        if !cfg.silent || cfg.show_error {
            write_stderr("wing: WebSocket connection/handshake failed\n");
        }
        return 1;
    }
    defer realtime::ws_close(ws_conn);

    if cfg.has_body && cfg.body.len > 0 {
        let ok_tx = if cfg.body[..].validate_utf8() {
            realtime::ws_send_text(ws_conn, cfg.body[..])
        } else {
            realtime::ws_send_binary(ws_conn, cfg.body[..])
        };
        guard ok_tx else {
            if !cfg.silent || cfg.show_error { write_stderr("wing: WebSocket send failed\n"); }
            return 1;
        }
    }

    let wait_ms: u32 = if cfg.timeout_ms > 0 { min(cfg.timeout_ms as! u64, 60000) as u32 } else { 2000 };
    var out_op:  u8      = 0;
    var payload: u8[>..] = [];
    var out_buf: u8[>..] = [];
    var wrote_file = false;
    loop {
        let rc = realtime::ws_recv_frame(ws_conn, out_op, payload, wait_ms);
        if rc == 0 { return 0; }
        guard rc == 1 else {
            if !cfg.silent || cfg.show_error {
                write_stderr("wing: WebSocket receive failed\n");
            }
            return 1;
        }
        if cfg.output_file.len == 0 {
            out_buf.clear();
            append_cli_text(payload[..], cfg.raw_output, out_buf);
            if out_buf.len > 0 && out_buf[out_buf.len - 1] != '\n' { out_buf.push('\n'); }
            write_stdout(out_buf);
            continue;
        }
        guard core::write_file_nofollow(cfg.output_file[..], payload[..], wrote_file) else {
            if !cfg.silent || cfg.show_error {
                var err_out: u8[>..] = [];
                err_out.append("wing: failed to write output file: ");
                sanitize_terminal_text(cfg.output_file[..], err_out);
                err_out.push('\n');
                write_stderr(err_out);
            }
            return 1;
        }
        wrote_file = true;
    }
    return 0;
}

fn stream_open_final_response(
    sess:          client::Client&,
    req:           const http::Request&,
    stream:        client::ResponseStream&,
    out_redirects: i32&,
) -> http::Error {
    out_redirects = 0;
    let sig = client::AbortSignal { .. };
    let err = client::open_response_stream(sess, req, sig, stream);
    guard err.ok() else { return err; }
    out_redirects = stream.redirect_count;
    return http::Error { .. };
}

fn stream_download_chunks_to_file(
    cfg:         const CliConfig&,
    sess:        client::Client&,
    stream:      client::ResponseStream&,
    append_init: bool,
    out_bytes:   i64&,
) -> bool, bool {
    defer client::close_response_stream(sess, stream);
    out_bytes = 0;
    let sig = client::AbortSignal { .. };
    var chunk: u8[65536] = [0; 65536];
    var append_flag = append_init;
    loop {
        let n, st = client::read_response_stream_chunk(sess, stream, chunk[..], sig);
        if st == client::ResponseStreamReadStatus.Data && n > 0 && n <= chunk.len {
            guard core::write_file_nofollow(cfg.output_file[..], chunk[..n], append_flag) else {
                client::close_response_stream(sess, stream);
                return true, false;
            }
            append_flag = true;
            let rem_bytes = 0x7FFFFFFFFFFFFFFF - out_bytes;
            out_bytes = if n > rem_bytes { 0x7FFFFFFFFFFFFFFF } else { out_bytes + n };
            continue;
        }
        if st == client::ResponseStreamReadStatus.Eof {
            if out_bytes == 0 && !append_init {
                guard core::write_file_nofollow(cfg.output_file[..], "", false) else { return true, false; }
            }
            return true, true;
        }
        return false, false;
    }
    return true, true;
}

fn try_streaming_output_download(
    cfg:          const CliConfig&,
    sess:         client::Client&,
    req:          const http::Request&,
    resume_off:   i64,
    out_res:      http::Response&,
    out_dl_bytes: i64&,
    out_err:      http::Error&,
) -> bool, bool {
    out_dl_bytes = -1;
    out_err = http::Error { .. };
    let can_stream = cfg.output_file.len > 0 && !cfg.head_only && !cfg.http3 &&
        cfg.basic_user.len == 0 && cfg.max_retries == 0 && cfg.upload_file.len == 0;
    guard can_stream else { return false, true; }

    var stream = client::ResponseStream { .. };
    var redirects: i32 = 0;
    out_err = stream_open_final_response(sess, req, stream, redirects);
    guard out_err.ok() else { return true, false; }

    let has_ce = http::get_header(stream.headers, "Content-Encoding").len > 0;
    if cfg.compressed && has_ce {
        client::close_response_stream(sess, stream);
        return false, true;
    }

    out_res = http::Response {
        status_code:    stream.status_code,
        redirect_count: redirects,
        ..
    };
    let _ = out_res.protocol.try_set(stream.protocol[..]);
    let _ = out_res.effective_url.try_set(stream.effective_url[..]);
    http::copy_headers(stream.headers, out_res.headers);

    let skip_fail_body = cfg.fail_on_error && !cfg.fail_with_body && stream.status_code >= 400;
    if skip_fail_body || (resume_off > 0 && stream.status_code != 200 && stream.status_code != 206) {
        client::close_response_stream(sess, stream);
        out_dl_bytes = 0;
        return true, skip_fail_body || stream.status_code == 416 || stream.status_code >= 400;
    }

    let ok_net, ok_file = stream_download_chunks_to_file(
        cfg, sess, stream, resume_off > 0 && stream.status_code == 206, out_dl_bytes,
    );
    if !ok_net {
        out_err = http::make_error(502, "stream", "stream download interrupted");
    } else if !ok_file && (!cfg.silent || cfg.show_error) {
        var err_out: u8[>..] = [];
        err_out.append("wing: failed to write output file: ");
        sanitize_terminal_text(cfg.output_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
    return true, ok_net && ok_file;
}

fn measure_upload_file_bytes(path: const u8[:]) -> i64 {
    let mf, ok_mf = core::mmap_file_open(path);
    guard ok_mf else { return -1; }
    defer core::mmap_file_close(mf);
    return min(mf.size, 0x7FFFFFFFFFFFFFFF) as i64;
}

fn execute_client_cmd(cfg: const CliConfig&) -> i64 {
    var sess = client::new_client(client::Config {
        profile:                   if cfg.raw_profile { fingerprint::Profile.None } else { fingerprint::Profile.Wing },
        proxy_url:                 cfg.proxy_url[..],
        use_env_proxy:             true,
        timeout_ms:                cfg.timeout_ms,
        connect_timeout_ms:        cfg.connect_timeout_ms,
        follow_redirects:          cfg.follow_redirects,
        cookie_jar:                true,
        insecure_skip_verify:      cfg.insecure_tls,
        http1_0:                   cfg.http1_0,
        http3_only:                cfg.http3,
        disable_accept_encoding:   !cfg.compressed,
        auto_decompress:           cfg.compressed,
        http2_prior_knowledge:     cfg.http2_prior,
        ip_family:                 cfg.ip_family,
        unlimited_response_stream: cfg.output_file.len > 0,
        ..
    });
    defer sess.close();
    defer sess.zeroize_auth();

    let cfg_rc = configure_cli_session(cfg, sess);
    if cfg_rc != 0 { return cfg_rc; }
    if cfg.url[..].starts_with_fold("ws://") || cfg.url[..].starts_with_fold("wss://") {
        return execute_ws_client_cmd(cfg, sess);
    }

    var req = http::Request { .. };
    var resume_off: i64 = 0;
    guard build_cli_request(cfg, req, resume_off) else { return 2; }
    if cfg.fail_with_body && resume_off > 0 && cfg.output_file.len > 0 {
        if !cfg.silent || cfg.show_error {
            write_stderr("wing: --fail-with-body cannot be combined with nonzero resume offset\n");
        }
        return 2;
    }
    if cfg.verbose && (!cfg.silent || cfg.show_error) {
        print_client_verbose_request(cfg, req);
    }

    let is_file_upload = cfg.upload_file.len > 0 && cfg.upload_file[..] != "-";
    let ul_bytes = if is_file_upload { measure_upload_file_bytes(cfg.upload_file[..]) } else { -1 };
    var dl_bytes: i64 = -1;
    var res = http::Response { .. };
    var err = http::Error { .. };

    let t0_ns = core::monotonic_now().as_nanos();
    let streamed, ok_stream = try_streaming_output_download(cfg, sess, req, resume_off, res, dl_bytes, err);
    if streamed {
        if !err.ok() { report_cli_error(cfg, err); return 1; }
        if !ok_stream { return 1; }
    } else if is_file_upload {
        res, err = client::execute_file_upload(sess, req, cfg.upload_file[..]);
        if !err.ok() { report_cli_error(cfg, err); return 1; }
    } else {
        res, err = sess.do(req);
        if !err.ok() { report_cli_error(cfg, err); return 1; }
    }
    let t1_ns = core::monotonic_now().as_nanos();
    let delta_ns = (goose_core::sub_sat_u64(t1_ns, t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
    let elapsed_ms = max(0, core::nanos(delta_ns).as_millis()) as u64;

    let ok_jar = load_and_save_cookie_jars(sess, cfg, true);
    if !write_dump_headers_file(cfg, res) && (!cfg.silent || cfg.show_error) {
        var err_out: u8[>..] = [];
        err_out.append("wing: failed to write dump header file: ");
        sanitize_terminal_text(cfg.dump_header_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
    if !streamed {
        guard write_cli_output_file(cfg, res, resume_off) else { return 1; }
    }
    let skip_fail_body = cfg.fail_on_error && !cfg.fail_with_body && res.status_code >= 400;
    print_client_response(cfg, sess, req, res, elapsed_ms, skip_fail_body, dl_bytes, ul_bytes);
    if !ok_jar { return 1; }
    return if cfg.fail_on_error && res.status_code >= 400 { 22 } else { 0 };
}

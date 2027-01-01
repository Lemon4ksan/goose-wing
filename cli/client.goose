// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Multi-transfer HTTP client execution engine over `client::Client` with streaming I/O,
// `-Z/--parallel` H2 batching, `.netrc`, `--connect-to`, HAR 1.2 export, and curl exit codes.
// ============================================================================
// CLI Client Execution Engine (cli/client.goose)
// ----------------------------------------------------------------------------
//   execute_cli_plan(plan)
//     -> configure_transfer_session (profile, TLS, PQ, keylog, CRL, OCSP,
//        DPoP, RFC 9421, HSTS, cache, DoH/DoT/ECH, proxy-user, connect-to)
//     -> -Z parallel (client::send_batch) | sequential loop (shared session)
//     -> try_streaming_transfer (SafeFileWriter / -N stdout / --max-filesize /
//        --limit-rate / ProgressState / -J Content-Disposition)
//     -> fallback execute_request_with_arena
//     -> HAR 1.2 archive + HSTS save + cookie jar save + curl exit code
//
// Usage:
//   let exit_code = execute_cli_plan(plan);
// ============================================================================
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
import .rules;
import .term;
import .output;
import .realtime;

namespace client = wing_client;
namespace core = wing_core;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace net = wing_net;
namespace rfc = wing_rfc;

// ---- Curl Exit Code Mapping ------------------------------------------------

// Maps `http::Error` to standard curl exit codes (3, 6, 7, 28, 35, 47, 56, 60, 1).
fn map_http_error_to_curl_exit(err: const http::Error&) -> i64 {
    let stage = err.stage[..];
    let msg = err.message[..];
    if err.kind == http::ErrorKind.InvalidUrl { return 3; }
    if err.kind == http::ErrorKind.Timeout { return 28; }
    if err.kind == http::ErrorKind.Redirect {
        if goose_core::contains(msg, "maximum redirect") ||
            goose_core::contains(msg, "TOO_MANY_REDIRECTS") {
            return 47;
        }
        return 47;
    }
    if err.kind == http::ErrorKind.Tls {
        let is_cert = goose_core::contains(msg, "cert") || goose_core::contains(msg, "CA") ||
            goose_core::contains(msg, "OCSP") || goose_core::contains(msg, "CRL") ||
            goose_core::contains(msg, "verify") || goose_core::contains(msg, "trust");
        return if is_cert { 60 } else { 35 };
    }
    if stage.eq_ascii_fold("dns") || goose_core::contains(msg, "DNS resolution") {
        return 6;
    }
    if err.kind == http::ErrorKind.Transport {
        return 7;
    }
    if err.code == rfc::STATUS_CONTENT_TOO_LARGE { return 63; }
    if err.kind == http::ErrorKind.Stream || err.kind == http::ErrorKind.Protocol {
        return 56;
    }
    return 1;
}

fn report_cli_error(tr: const TransferSpec&, err: const http::Error&) {
    if !tr.silent || tr.show_error {
        var err_out: u8[>..] = [];
        err_out.append("wing: (");
        sanitize_terminal_text(err.stage[..], err_out);
        err_out.append(") ");
        sanitize_terminal_text(err.message[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
}

fn report_cli_msg(tr: const TransferSpec&, msg: const u8[:], arg: const u8[:] = "") {
    if !tr.silent || tr.show_error {
        var err_out: u8[>..] = [];
        err_out.append("wing: ");
        err_out.append(msg);
        if arg.len > 0 {
            err_out.append(": ");
            sanitize_terminal_text(arg, err_out);
        }
        err_out.push('\n');
        write_stderr(err_out);
    }
}

// ---- Key & Proxy Credential Helpers ----------------------------------------

// Decodes a 32-byte raw key or 64-char hex key file into `out_key` and zeroizes scratch bytes.
fn load_32b_key_file(path: const u8[:], out_key: u8[32]&) -> bool {
    guard path.len > 0 else { return false; }
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard read_file(path, raw) else { return false; }
    if raw.len == 32 {
        for i in 32 {
            out_key[i] = raw[i];
        }
        return true;
    }
    let trimmed = raw[..].trim_end_bytes("\r\n");
    if trimmed.len == 64 {
        for i in 32 {
            let hi = goose_core::hex_digit_to_val(trimmed[i * 2]);
            let lo = goose_core::hex_digit_to_val(trimmed[i * 2 + 1]);
            guard hi >= 0 && lo >= 0 else { return false; }
            out_key[i] = ((hi << 4) | lo) as u8;
        }
        return true;
    }
    return false;
}

fn build_effective_proxy_url(
    plan:      const CliPlan&,
    tr:        const TransferSpec&,
    out_proxy: u8[..256]&,
) -> bool {
    out_proxy.clear();
    let a = plan.arena[..];
    let raw_proxy = span_view(a, tr.proxy_url);
    guard raw_proxy.len > 0 else { return true; }
    if tr.proxy_user.len == 0 {
        return out_proxy.try_set(raw_proxy);
    }
    let sep_idx = goose_core::find(raw_proxy, "://");
    let scheme_end = sep_idx + 3;
    guard sep_idx > 0 && scheme_end >= 0 && scheme_end <= raw_proxy.len else {
        return out_proxy.try_set(raw_proxy);
    }
    let scheme = raw_proxy[..scheme_end];
    let rest = raw_proxy[scheme_end..];
    guard out_proxy.try_set(scheme) else { return false; }
    var enc_u: u8[>..] = [];
    var enc_p: u8[>..] = [];
    defer core::secure_zeroize_slice(enc_u[..]);
    defer core::secure_zeroize_slice(enc_p[..]);
    append_percent_encoded(span_view(a, tr.proxy_user), enc_u);
    append_percent_encoded(span_view(a, tr.proxy_pass), enc_p);
    guard out_proxy.try_append(enc_u[..]) && out_proxy.try_push(':') &&
        out_proxy.try_append(enc_p[..]) && out_proxy.try_push('@') &&
        out_proxy.try_append(rest) else {
        core::secure_zeroize_slice(out_proxy[..]);
        out_proxy.clear();
        return false;
    }
    return true;
}

fn map_cli_profile(kind: CliProfile) -> fingerprint::Profile {
    return match kind {
        Wing => fingerprint::Profile.Wing,
        None => fingerprint::Profile.None,
    };
}

// ---- Session Configuration -------------------------------------------------

fn apply_plan_resolve_and_connect_to(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    sess: client::Client&,
) -> bool {
    for i in tr.resolve_count {
        let ri = tr.resolve_start + i;
        guard ri >= 0 && ri < plan.resolves.len else { break; }
        let r = plan.resolves[ri];
        guard sess.add_resolve_override(r.host[..], r.port, r.ip[..], 0) else {
            report_cli_msg(tr, "invalid or too many --resolve overrides");
            return false;
        }
    }
    let a = plan.arena[..];
    for i in tr.connect_to_count {
        let ci = tr.connect_to_start + i;
        guard ci >= 0 && ci < plan.connect_tos.len else { break; }
        let ct = plan.connect_tos[ci];
        let src_h = span_view(a, ct.src_host);
        let dst_h = span_view(a, ct.dst_host);
        guard src_h.len > 0 && dst_h.len > 0 else { continue; }
        var target_ip: u8[..64] = [];
        let _, is_ip = url::parse_ip_addr(dst_h);
        if is_ip {
            let _ = target_ip.try_set(dst_h);
        } else {
            var ips: u8[..64][..16] = [];
            guard net::resolve_host_ips(dst_h, ips, tr.ip_family) && ips.len > 0 else {
                report_cli_msg(tr, "cannot resolve --connect-to host", dst_h);
                return false;
            }
            for &first_ip in ips {
                let _ = target_ip.try_set(first_ip[..]);
                break;
            }
        }
        guard sess.add_resolve_override(src_h, ct.src_port, target_ip[..], ct.dst_port) else {
            report_cli_msg(tr, "invalid --connect-to override", dst_h);
            return false;
        }
    }
    return true;
}

fn apply_plan_no_proxy(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    sess: client::Client&,
) -> bool {
    let raw = span_view(plan.arena[..], tr.no_proxy);
    guard raw.len > 0 else { return true; }
    var tok = goose_core::make_byte_tokenizer(raw, ',');
    loop {
        let item, has_item = goose_core::token_next(tok);
        guard has_item else { break; }
        let clean = item.trim_ascii_space();
        guard clean.len > 0 else { continue; }
        guard sess.add_no_proxy(clean) else {
            report_cli_msg(tr, "invalid or too many --noproxy rules");
            return false;
        }
    }
    return true;
}

fn load_plan_cookie_jar(
    plan:       const CliPlan&,
    tr:         const TransferSpec&,
    url_str:    const u8[:],
    sess:       client::Client&,
    save_phase: bool,
) -> bool {
    let a = plan.arena[..];
    if save_phase {
        let out_path = span_view(a, tr.cookie_jar_out);
        guard out_path.len > 0 else { return true; }
        var out_jar: u8[>..] = [];
        sess.jar.export_netscape(out_jar);
        if out_path == "-" {
            write_stdout(out_jar);
            return true;
        }
        var fw, ok_fw = core::safe_file_writer_open(out_path, core::FileWriteMode.Truncate);
        guard ok_fw else {
            report_cli_msg(tr, "failed to save cookie jar", out_path);
            return false;
        }
        defer core::safe_file_writer_close(fw);
        return core::safe_file_writer_write(fw, out_jar[..]);
    }
    let now_us = client::effective_clock_us(sess);
    let in_path = span_view(a, tr.cookie_jar_in);
    if in_path.len > 0 && file_exists(in_path) {
        var raw_jar: u8[>..] = [];
        if read_file(in_path, raw_jar) {
            let _ = sess.jar.import_netscape(raw_jar[..], now_us);
        }
    }
    seed_inline_cookies_to_jar(sess.jar, url_str, span_view(a, tr.cookie_header), now_us);
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy && h.kind != HeaderOpKind.Remove else { continue; }
        if span_view(a, h.name).eq_ascii_fold("Cookie") {
            seed_inline_cookies_to_jar(sess.jar, url_str, span_view(a, h.value), now_us);
        }
    }
    return true;
}

fn load_and_save_hsts_file(
    plan:       const CliPlan&,
    tr:         const TransferSpec&,
    sess:       client::Client&,
    save_phase: bool,
) {
    let hsts_path = span_view(plan.arena[..], tr.hsts_file);
    guard hsts_path.len > 0 else { return; }
    if save_phase {
        var buf: u8[>..] = [];
        let _ = sess.export_hsts(buf);
        var fw, ok_fw = core::safe_file_writer_open(hsts_path, core::FileWriteMode.Truncate);
        if ok_fw {
            defer core::safe_file_writer_close(fw);
            let _ = core::safe_file_writer_write(fw, buf[..]);
        }
        return;
    }
    if file_exists(hsts_path) {
        var raw: u8[>..] = [];
        if read_file(hsts_path, raw) {
            let _ = sess.import_hsts(raw[..]);
        }
    }
}

fn configure_tls_and_crypto(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    sess: client::Client&,
) -> i64 {
    let a = plan.arena[..];
    let cacert = span_view(a, tr.cacert_file);
    if cacert.len > 0 {
        let cnt, ok_ca = sess.load_trust_anchors_pem_file(cacert);
        if !ok_ca || cnt <= 0 || !sess.set_tls_ca_file(cacert) {
            report_cli_msg(tr, "invalid or unreadable cacert PEM file", cacert);
            return 77;
        }
        if tr.insecure_tls { sess.insecure_skip_verify = true; }
    }
    let cert_p = span_view(a, tr.cert_file);
    let key_p = span_view(a, tr.key_file);
    if cert_p.len > 0 || key_p.len > 0 {
        guard cert_p.len > 0 && key_p.len > 0 && sess.set_tls_client_cert(cert_p, key_p) else {
            report_cli_msg(tr, "invalid --cert / --key configuration");
            return 77;
        }
    }
    let crl_p = span_view(a, tr.crl_file);
    if crl_p.len > 0 && !sess.set_tls_crl_file(crl_p) {
        report_cli_msg(tr, "invalid --crlfile path", crl_p);
        return 77;
    }
    let dpop_p = span_view(a, tr.dpop_key_file);
    if dpop_p.len > 0 {
        var dpop_k: u8[32] = [0; 32];
        defer core::secure_zeroize_slice(dpop_k[..]);
        guard load_32b_key_file(dpop_p, dpop_k) &&
            sess.set_dpop_credentials(dpop_k, span_view(a, tr.bearer_token)) else {
            report_cli_msg(tr, "invalid --dpop-key (need 32B raw or 64-hex)", dpop_p);
            return 77;
        }
    }
    let sig_p = span_view(a, tr.http_sig_key);
    if sig_p.len > 0 {
        var sig_k: u8[32] = [0; 32];
        defer core::secure_zeroize_slice(sig_k[..]);
        let kid = span_view(a, tr.http_sig_key_id);
        guard load_32b_key_file(sig_p, sig_k) &&
            sess.set_http_signature_keys(kid, sig_k[..], "") else {
            report_cli_msg(tr, "invalid --http-sig-key", sig_p);
            return 77;
        }
    }
    return 0;
}

fn apply_plan_header_removals_and_hooks(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    sess: client::Client&,
) {
    let a = plan.arena[..];
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy && h.kind == HeaderOpKind.Remove else { continue; }
        let hn = span_view(a, h.name);
        http::remove_header_by_name(sess.default_headers, hn);
        if hn.eq_ascii_fold("accept-encoding") {
            sess.disable_accept_encoding = true;
        }
    }
    if tr.traceparent.len > 0 { let _ = sess.add_app_traceparent("01"); }
    if tr.request_id_prefix.len > 0 { let _ = sess.add_app_request_id(span_view(a, tr.request_id_prefix)); }
}

fn configure_transfer_session(
    plan:      const CliPlan&,
    tr:        const TransferSpec&,
    first_url: const u8[:],
    sess:      client::Client&,
) -> i64 {
    let a = plan.arena[..];
    guard apply_plan_no_proxy(plan, tr, sess) else { return 2; }
    if tr.ssrf_guard {
        sess.ssrf_guard.enabled = true;
        sess.set_allow_loopback_ssrf(tr.allow_loopback);
    } else {
        sess.ssrf_guard.enabled = false;
        sess.set_allow_loopback_ssrf(true);
    }
    sess.max_redirects = tr.max_redirects;
    if tr.insecure_tls { sess.enable_hsts = false; }
    if tr.location_trusted { let _ = sess.trust_location_host("*"); }

    let tls_rc = configure_tls_and_crypto(plan, tr, sess);
    if tls_rc != 0 { return tls_rc; }

    if !tr.no_alpn {
        if tr.http1_1_only || tr.http1_0 {
            let _ = sess.set_tls_alpn("http/1.1");
        } else if tr.http2 && !tr.http2_prior {
            let _ = sess.set_tls_alpn("h2,http/1.1");
        }
    }
    if !tr.compressed { sess.set_auto_decompress(false); }
    if tr.enable_doh {
        let ep = if tr.doh_url.len > 0 {
            span_view(a, tr.doh_url)
        } else {
            "https://cloudflare-dns.com/dns-query"
        };
        client::enable_doh(sess, ep);
    }
    if tr.enable_dot {
        let dh = span_view(a, tr.dot_host);
        client::enable_dot(sess, dh, dh);
    }
    if tr.enable_ech { client::enable_ech(sess, true); }

    apply_plan_header_removals_and_hooks(plan, tr, sess);
    guard apply_plan_resolve_and_connect_to(plan, tr, sess) else { return 2; }
    let _ = load_plan_cookie_jar(plan, tr, first_url, sess, false);
    load_and_save_hsts_file(plan, tr, sess, false);
    sess.retry_all_errors = tr.retry_all_errors;
    sess.retry_max_time_ms = tr.retry_max_time_ms;
    if tr.max_retries > 0 {
        let _ = sess.add_app_retry(tr.max_retries, true);
        if tr.retry_delay_ms > 0 {
            sess.backoff_config.base_ms = tr.retry_delay_ms;
        }
    }
    if tr.basic_user.len > 0 {
        let digest_only = tr.auth_mode == AuthMode.Digest;
        let _ = sess.set_credentials(span_view(a, tr.basic_user), span_view(a, tr.basic_pass), digest_only);
    }
    return 0;
}

// ---- Request Construction --------------------------------------------------

fn infer_upload_mime_type(filename: const u8[:], explicit_ct: const u8[:]) -> const u8[:] {
    if explicit_ct.len > 0 { return explicit_ct; }
    if filename.ends_with_fold(".json") { return "application/json"; }
    if filename.ends_with_fold(".txt") || filename.ends_with_fold(".md") { return "text/plain"; }
    if filename.ends_with_fold(".html") || filename.ends_with_fold(".htm") { return "text/html"; }
    if filename.ends_with_fold(".png") { return "image/png"; }
    if filename.ends_with_fold(".jpg") || filename.ends_with_fold(".jpeg") { return "image/jpeg"; }
    return "application/octet-stream";
}

fn build_plan_multipart_body(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    req:  http::Request&,
) -> bool {
    let a = plan.arena[..];
    var mw, ok_mw = http::new_multipart_writer();
    guard ok_mw else { return false; }
    var f_bytes: u8[>..] = [];
    for i in tr.form_count {
        let fi = tr.form_start + i;
        guard fi >= 0 && fi < plan.forms.len else { break; }
        let f = plan.forms[fi];
        let fn_name = span_view(a, f.name);
        let fv = span_view(a, f.value);
        let fct = span_view(a, f.content_type);
        if f.is_file {
            f_bytes.clear();
            let ok_rd = if fv == "-" { read_stdin(f_bytes); true } else { read_file(fv, f_bytes) };
            guard ok_rd else {
                report_cli_msg(tr, "cannot read form file", fv);
                return false;
            }
            let fdisp = if f.filename.len > 0 { span_view(a, f.filename) } else { "file" };
            let ct = infer_upload_mime_type(fdisp, fct);
            guard http::write_file(mw, fn_name, fdisp, ct, f_bytes[..]) else { return false; }
        } else {
            guard http::write_field(mw, fn_name, fv, fct) else { return false; }
        }
    }
    guard http::finish(mw) else { return false; }
    let ct_hdr = http::multipart_content_type(mw);
    guard ct_hdr.len > 0 else { return false; }
    req.set_header("Content-Type", ct_hdr[..]);
    req.set_stream_body(mw.body[..], true);
    return true;
}

fn apply_plan_range_and_resume(
    plan:           const CliPlan&,
    tr:             const TransferSpec&,
    out_path:       const u8[:],
    req:            http::Request&,
    out_resume_off: i64&,
) -> bool {
    out_resume_off = tr.resume_from;
    if tr.auto_resume && out_path.len > 0 && file_exists(out_path) {
        let mf, ok_mf = core::mmap_file_open(out_path);
        if ok_mf {
            defer core::mmap_file_close(mf);
            out_resume_off = min(mf.size, 0x7FFFFFFFFFFFFFFF) as i64;
        }
    }
    if out_resume_off > 0 {
        var r_hdr: u8[..64] = "bytes=";
        out_resume_off.format_i64_dec(r_hdr);
        guard r_hdr.try_push('-') else {
            report_cli_msg(tr, "resume offset exceeds Range header capacity");
            return false;
        }
        req.set_header("Range", r_hdr[..]);
        return true;
    }
    let rs = span_view(plan.arena[..], tr.range_spec);
    if rs.len > 0 {
        var r_hdr: u8[..160] = [];
        let ok_r = if rs.starts_with_fold("bytes=") {
            r_hdr.try_set(rs)
        } else {
            r_hdr.try_set("bytes=") && r_hdr.try_append(rs)
        };
        guard ok_r else {
            report_cli_msg(tr, "range specification exceeds header capacity", rs);
            return false;
        }
        req.set_header("Range", r_hdr[..]);
    }
    return true;
}

fn plan_has_header(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    name: const u8[:],
) -> bool {
    let a = plan.arena[..];
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy else { continue; }
        if span_view(a, h.name).eq_ascii_fold(name) { return true; }
    }
    return false;
}

fn apply_netrc_for_url(
    plan:    const CliPlan&,
    tr:      const TransferSpec&,
    url_str: const u8[:],
    sess:    client::Client&,
    req:     http::Request&,
) -> bool {
    guard tr.netrc_mode != NetrcMode.Off && tr.basic_user.len == 0 else { return true; }
    // Defense(netrc-cross-host-isolation): Wipe prior URL's .netrc credentials from the shared
    // Client before resolving the next host so unmatched hosts never inherit stale creds on 401.
    sess.clear_credentials();
    let u, _ = url::parse(url_str);
    guard u.valid && u.hostname().len > 0 else { return true; }
    var path_buf: u8[>..] = [];
    if tr.netrc_file.len > 0 {
        path_buf.append(span_view(plan.arena[..], tr.netrc_file));
    } else if !resolve_default_netrc_path(path_buf) {
        return tr.netrc_mode != NetrcMode.Required;
    }
    var n_user: u8[>..] = [];
    var n_pass: u8[>..] = [];
    defer core::secure_zeroize_slice(n_user[..]);
    defer core::secure_zeroize_slice(n_pass[..]);
    if lookup_netrc_credentials(path_buf[..], u.hostname(), n_user, n_pass) {
        let _ = sess.set_credentials(n_user[..], n_pass[..], tr.auth_mode == AuthMode.Digest);
        if tr.auth_mode == AuthMode.Basic {
            let _ = req.basic_auth(n_user[..], n_pass[..]);
        }
        return true;
    }
    return true;
}

fn build_transfer_request(
    plan:           const CliPlan&,
    tr:             const TransferSpec&,
    url_str:        const u8[:],
    out_path:       const u8[:],
    sess:           client::Client&,
    req:            http::Request&,
    out_resume_off: i64&,
) -> bool {
    let a = plan.arena[..];
    req = http::new_request(tr.method[..], url_str);
    if tr.bearer_token.len > 0 {
        let _ = req.bearer(span_view(a, tr.bearer_token));
    }
    if tr.auth_mode == AuthMode.Basic && tr.basic_user.len > 0 {
        let _ = req.basic_auth(span_view(a, tr.basic_user), span_view(a, tr.basic_pass));
    }
    guard apply_netrc_for_url(plan, tr, url_str, sess, req) else {
        report_cli_msg(tr, "missing .netrc credentials file");
        return false;
    }
    if tr.form_count > 0 {
        guard build_plan_multipart_body(plan, tr, req) else { return false; }
    } else if tr.has_body {
        let body = span_view(a, tr.body_span);
        http::set_request_body(req, body);
        if tr.body_default_ct.len > 0 && !plan_has_header(plan, tr, "Content-Type") {
            req.set_header("Content-Type", span_view(a, tr.body_default_ct));
        }
        if tr.json_mode && !plan_has_header(plan, tr, "Accept") {
            req.set_header("Accept", "application/json");
        }
    }
    if tr.user_agent.len > 0 { req.set_header("User-Agent", span_view(a, tr.user_agent)); }
    if tr.referer.len > 0 { req.set_header("Referer", span_view(a, tr.referer)); }
    if tr.cookie_header.len > 0 { req.set_header("Cookie", span_view(a, tr.cookie_header)); }
    guard apply_plan_range_and_resume(plan, tr, out_path, req, out_resume_off) else {
        return false;
    }
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        guard !h.is_proxy else { continue; }
        let hn = span_view(a, h.name);
        if h.kind == HeaderOpKind.Remove {
            let _ = req.remove_header(hn);
        } else if h.kind == HeaderOpKind.Empty {
            req.set_header(hn, "");
        } else {
            req.set_header(hn, span_view(a, h.value));
        }
    }
    return true;
}

// ---- Output & Dump Header Writers ------------------------------------------

fn write_dump_headers_spill(
    plan:  const CliPlan&,
    tr:    const TransferSpec&,
    res:   const http::Response&,
    arena: const http::OverflowArena&,
) -> bool {
    let dump_path = span_view(plan.arena[..], tr.dump_header_file);
    guard dump_path.len > 0 else { return true; }
    let to_stdout = dump_path == "-";
    var dump: u8[>..] = [];
    if to_stdout {
        append_cli_text(res.protocol[..], plan.raw_output, dump);
    } else {
        dump.append(res.protocol[..]);
    }
    dump.push(' ');
    res.status_code.format_i64_dec(dump);
    dump.push(' ');
    dump.append(rfc::status_phrase(res.status_code));
    dump.append("\r\n");
    let total = http::header_count_spill(res.headers, arena);
    for i in total {
        let e, ok = http::header_entry_at_spill(res.headers, arena, i);
        guard ok else { continue; }
        let h_name = http::entry_name_spill(res.headers, arena, e);
        let h_val = http::entry_value_spill(res.headers, arena, e);
        if to_stdout {
            append_cli_text(h_name, plan.raw_output, dump);
            dump.append(": ");
            if is_redacted_diag_resp_header(h_name) {
                dump.append("<redacted>");
            } else {
                append_cli_text(h_val, plan.raw_output, dump);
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
    var fw, ok_fw = core::safe_file_writer_open(dump_path, core::FileWriteMode.Truncate);
    guard ok_fw else { return false; }
    defer core::safe_file_writer_close(fw);
    return core::safe_file_writer_write(fw, dump[..]);
}

fn write_buffered_output_file(
    tr:         const TransferSpec&,
    out_path:   const u8[:],
    res:        const http::Response&,
    resume_off: i64,
) -> bool {
    let skip_fail_body = tr.fail_on_error && !tr.fail_with_body && res.status_code >= 400;
    guard out_path.len > 0 && !skip_fail_body else { return true; }
    if resume_off > 0 && res.status_code != 206 && res.status_code != 200 {
        return res.status_code == 416 || res.status_code >= 400;
    }
    let wmode = if resume_off > 0 && res.status_code == 206 {
        core::FileWriteMode.Append
    } else {
        core::FileWriteMode.Truncate
    };
    if tr.create_dirs {
        guard core::ensure_parent_dirs(out_path) else {
            report_cli_msg(tr, "failed to create parent directories", out_path);
            return false;
        }
    }
    var fw, ok_fw = core::safe_file_writer_open(out_path, wmode);
    guard ok_fw else {
        report_cli_msg(tr, "failed to open output file", out_path);
        return false;
    }
    defer core::safe_file_writer_close(fw);
    guard core::safe_file_writer_write(fw, res.body[..]) else {
        report_cli_msg(tr, "failed to write output file", out_path);
        return false;
    }
    return true;
}

fn resolve_response_output_path(
    tr:          const TransferSpec&,
    explicit_op: const u8[:],
    url_str:     const u8[:],
    res_headers: const http::HeaderMap&,
    out_path:    u8[>..]&,
) {
    out_path.clear();
    if explicit_op.len > 0 {
        out_path.append(explicit_op);
        return;
    }
    if tr.remote_header_name {
        let cd = http::get_header(res_headers, "Content-Disposition");
        let fname, ok_cd = extract_content_disposition_filename(cd);
        if ok_cd && fname.len > 0 {
            out_path.append(fname[..]);
            return;
        }
    }
    if tr.remote_name {
        let fname = extract_remote_filename(url_str);
        out_path.append(fname[..]);
    }
}

// ---- Streaming Download Path -----------------------------------------------

fn throttle_download_rate(
    start_ns:    u64,
    total_bytes: i64,
    limit_rate:  i64,
    max_time_ms: i64,
) {
    guard limit_rate > 0 && total_bytes > 0 else { return; }
    let target_ms = (total_bytes * 1000) / limit_rate;
    let cap_ms = if max_time_ms > 0 && max_time_ms < target_ms { max_time_ms } else { target_ms };
    loop {
        let now_ns = core::monotonic_now().as_nanos();
        let elapsed_ms = if now_ns > start_ns { ((now_ns - start_ns) / 1000000) as i64 } else { 0 };
        guard elapsed_ms < cap_ms else { break; }
        let wait_ms = min(cap_ms - elapsed_ms, 1000);
        core::sleep(core::Duration { nanos: wait_ms * 1000000 });
    }
}

fn apply_stream_decompression_policy(
    tr:      const TransferSpec&,
    sess:    const client::Client&,
    res:     http::Response&,
    out_err: http::Error&,
) -> i64 {
    let strict_dec = sess.strict_content_decoding || sess.verify_content_digest ||
        tr.strict_decoding || tr.verify_digest;
    if strict_dec && http::has_header(res.headers, rfc::HEADER_CONTENT_DIGEST) &&
        !http::verify_response_content_digest(res) {
        res.body.clear();
        out_err = http::make_error(
            rfc::STATUS_BAD_GATEWAY,
            "protocol",
            "ERR_CONTENT_DECODING_FAILED: response content digest verification failed",
        );
        report_cli_error(tr, out_err);
        return map_http_error_to_curl_exit(out_err);
    }
    if tr.compressed {
        let max_decomp = if sess.max_response_body_bytes > 0 { sess.max_response_body_bytes } else { 16777216 };
        let now_sec = div_euclid(client::effective_clock_us(sess), 1000000);
        let ok_dec, limit_hit = http::decode_body_with_dictionary_checked(
            res, sess.dict_cache, now_sec, max_decomp,
        );
        if limit_hit {
            res.body.clear();
            out_err = http::make_error(
                rfc::STATUS_CONTENT_TOO_LARGE,
                "protocol",
                "ERR_RESPONSE_BODY_TOO_LARGE: response body exceeds max_response_body_bytes",
            );
            report_cli_error(tr, out_err);
            return 63;
        }
        if !ok_dec && strict_dec {
            res.body.clear();
            out_err = http::make_error(
                rfc::STATUS_BAD_GATEWAY,
                "protocol",
                "ERR_CONTENT_DECODING_FAILED: content-encoding decompression failed",
            );
            report_cli_error(tr, out_err);
            return map_http_error_to_curl_exit(out_err);
        }
    }
    if strict_dec && http::has_header(res.headers, rfc::HEADER_REPR_DIGEST) &&
        !http::verify_response_repr_digest(res) {
        res.body.clear();
        out_err = http::make_error(
            rfc::STATUS_BAD_GATEWAY,
            "protocol",
            "ERR_CONTENT_DECODING_FAILED: response digest verification failed",
        );
        report_cli_error(tr, out_err);
        return map_http_error_to_curl_exit(out_err);
    }
    return 0;
}

fn drain_compressed_stream(
    tr:         const TransferSpec&,
    sess:       client::Client&,
    stream:     client::ResponseStream&,
    out_path:   const u8[:],
    resume_off: i64,
    res:        http::Response&,
    out_bytes:  i64&,
    out_err:    http::Error&,
) -> i64 {
    defer client::close_response_stream(sess, stream);
    out_bytes = 0;
    let max_wire_buf = if sess.max_response_body_bytes > 0 { sess.max_response_body_bytes } else { 16777216 };
    let sig = client::AbortSignal { .. };
    var chunk: u8[65536] = [0; 65536];
    let t0_ns = core::monotonic_now().as_nanos();
    res.body.clear();
    loop {
        let n, st = client::read_response_stream_chunk(sess, stream, chunk[..], sig);
        if st == client::ResponseStreamReadStatus.Eof { break; }
        guard st == client::ResponseStreamReadStatus.Data && n > 0 && n <= chunk.len else {
            return 56;
        }
        let rem = 0x7FFFFFFFFFFFFFFF - out_bytes;
        out_bytes = if n > rem { 0x7FFFFFFFFFFFFFFF } else { out_bytes + n };
        if tr.max_filesize > 0 && out_bytes > tr.max_filesize {
            report_cli_msg(tr, "maximum file size exceeded");
            return 63;
        }
        // Defense(cli-compressed-stream-cap): Enforce the buffered body cap while draining raw
        // compressed chunks because -o/-O/-J/-N sets unlimited_response_stream=true on the socket.
        if out_bytes > max_wire_buf {
            res.body.clear();
            out_err = http::make_error(
                rfc::STATUS_CONTENT_TOO_LARGE,
                "protocol",
                "ERR_RESPONSE_BODY_TOO_LARGE: response body exceeds max_response_body_bytes",
            );
            report_cli_error(tr, out_err);
            return 63;
        }
        res.body.append(chunk[..n]);
        throttle_download_rate(t0_ns, out_bytes, tr.limit_rate, tr.timeout_ms);
    }
    let dec_rc = apply_stream_decompression_policy(tr, sess, res, out_err);
    if dec_rc != 0 { return dec_rc; }
    out_bytes = res.body.len;
    if tr.max_filesize > 0 && res.body.len > tr.max_filesize {
        report_cli_msg(tr, "maximum file size exceeded");
        return 63;
    }
    if out_path.len > 0 {
        guard write_buffered_output_file(tr, out_path, res, resume_off) else { return 23; }
    }
    return 0;
}

fn stream_pump_chunks(
    plan:       const CliPlan&,
    tr:         const TransferSpec&,
    sess:       client::Client&,
    stream:     client::ResponseStream&,
    out_path:   const u8[:],
    append_ini: bool,
    cl_bytes:   i64,
    out_bytes:  i64&,
) -> i64 {
    defer client::close_response_stream(sess, stream);
    out_bytes = 0;
    var fw = core::SafeFileWriter {};
    var has_fw = false;
    if out_path.len > 0 {
        if tr.create_dirs {
            guard core::ensure_parent_dirs(out_path) else {
                report_cli_msg(tr, "failed to create parent directories", out_path);
                return 23;
            }
        }
        let wm = if append_ini { core::FileWriteMode.Append } else { core::FileWriteMode.Truncate };
        let w, ok_w = core::safe_file_writer_open(out_path, wm);
        guard ok_w else {
            report_cli_msg(tr, "failed to open output file", out_path);
            return 23;
        }
        fw = w;
        has_fw = true;
    }
    defer if has_fw { core::safe_file_writer_close(fw); };

    let sig = client::AbortSignal { .. };
    var chunk: u8[65536] = [0; 65536];
    var prog = progress_start(tr, out_path.len > 0, cl_bytes);
    let t0_ns = core::monotonic_now().as_nanos();
    defer progress_finish(prog);

    var out_b: u8[>..] = [];
    loop {
        let n, st = client::read_response_stream_chunk(sess, stream, chunk[..], sig);
        if st == client::ResponseStreamReadStatus.Eof {
            return 0;
        }
        guard st == client::ResponseStreamReadStatus.Data && n > 0 && n <= chunk.len else {
            return 56;
        }
        let rem = 0x7FFFFFFFFFFFFFFF - out_bytes;
        out_bytes = if n > rem { 0x7FFFFFFFFFFFFFFF } else { out_bytes + n };
        if tr.max_filesize > 0 && out_bytes > tr.max_filesize {
            report_cli_msg(tr, "maximum file size exceeded");
            return 63;
        }
        if has_fw {
            guard core::safe_file_writer_write(fw, chunk[..n]) else {
                report_cli_msg(tr, "failed to write output file", out_path);
                return 23;
            }
        } else {
            out_b.clear();
            append_cli_text(chunk[..n], plan.raw_output, out_b);
            write_stdout(out_b);
        }
        progress_update(prog, out_bytes);
        throttle_download_rate(t0_ns, out_bytes, tr.limit_rate, tr.timeout_ms);
    }
    return 0;
}

fn check_stream_content_length(
    tr:      const TransferSpec&,
    headers: const http::HeaderMap&,
) -> i64, bool {
    let cl_hdr = http::get_header(headers, "Content-Length");
    guard cl_hdr.len > 0 else { return -1, true; }
    let parsed_cl, ok_cl = cl_hdr.parse_u64_dec();
    guard ok_cl && parsed_cl <= 0x7FFFFFFFFFFFFFFF else { return -1, true; }
    let cl_bytes = parsed_cl as i64;
    if tr.max_filesize > 0 && cl_bytes > tr.max_filesize {
        report_cli_msg(tr, "maximum file size exceeded");
        return cl_bytes, false;
    }
    return cl_bytes, true;
}

fn try_streaming_transfer(
    plan:             const CliPlan&,
    tr:               const TransferSpec&,
    sess:             client::Client&,
    req:              const http::Request&,
    url_str:          const u8[:],
    explicit_op:      const u8[:],
    resume_off:       i64,
    out_path:         u8[>..]&,
    out_res:          http::Response&,
    out_bytes:        i64&,
    out_err:          http::Error&,
    out_emit_decoded: bool&,
) -> bool, i64 {
    out_bytes = -1;
    out_err = http::Error { .. };
    out_emit_decoded = false;
    let want_stream = explicit_op.len > 0 || tr.remote_name || tr.remote_header_name || tr.no_buffer;
    // Defense(cli-stream-digest-bypass): Route digest and strict-decoding requests through the
    // buffered pipeline so raw stream pumping never writes unverified bytes to disk or stdout.
    let can_stream = want_stream && !tr.head_only && tr.basic_user.len == 0 &&
        !sess.creds.has_credentials && tr.max_retries == 0 &&
        tr.upload_file.len == 0 && !tr.show_headers &&
        !tr.verify_digest && !tr.strict_decoding &&
        !sess.verify_content_digest && !sess.strict_content_decoding;
    guard can_stream else { return false, 0; }

    var stream = client::ResponseStream { .. };
    let sig = client::AbortSignal { .. };
    out_err = client::open_response_stream(sess, req, sig, stream);
    guard out_err.ok() else { return true, map_http_error_to_curl_exit(out_err); }

    out_res = http::Response {
        status_code:    stream.status_code,
        redirect_count: stream.redirect_count,
        ..
    };
    let _ = out_res.protocol.try_set(stream.protocol[..]);
    let _ = out_res.effective_url.try_set(stream.effective_url[..]);
    let _ = out_res.final_method.try_set(req.method[..]);
    http::copy_headers(stream.headers, out_res.headers);

    let cl_bytes, ok_cl = check_stream_content_length(tr, stream.headers);
    if !ok_cl {
        client::close_response_stream(sess, stream);
        return true, 63;
    }

    resolve_response_output_path(tr, explicit_op, url_str, stream.headers, out_path);
    let skip_fail_body = tr.fail_on_error && !tr.fail_with_body && stream.status_code >= 400;
    if skip_fail_body || (resume_off > 0 && stream.status_code != 200 && stream.status_code != 206) {
        client::close_response_stream(sess, stream);
        out_bytes = 0;
        let code = if skip_fail_body && tr.fail_on_error { 22 } else { 0 };
        return true, code;
    }

    let has_ce = http::get_header(stream.headers, "Content-Encoding").len > 0;
    if tr.compressed && has_ce {
        let d_rc = drain_compressed_stream(
            tr, sess, stream, out_path[..], resume_off, out_res, out_bytes, out_err,
        );
        if d_rc == 0 && out_path.len == 0 { out_emit_decoded = true; }
        return true, d_rc;
    }
    let rc = stream_pump_chunks(
        plan, tr, sess, stream, out_path[..], resume_off > 0 && stream.status_code == 206, cl_bytes, out_bytes,
    );
    if rc == 56 {
        out_err = http::make_error(502, "stream", "stream download interrupted");
    }
    return true, rc;
}

// ---- Single URL Execution --------------------------------------------------

fn measure_upload_file_bytes(path: const u8[:]) -> i64 {
    let mf, ok_mf = core::mmap_file_open(path);
    guard ok_mf else { return -1; }
    defer core::mmap_file_close(mf);
    return min(mf.size, 0x7FFFFFFFFFFFFFFF) as i64;
}

enum BodyOutputMode {
    EmitBody,
    Streamed,
    SkipFailBody,
}

fn emit_transfer_output(
    plan:     const CliPlan&,
    tr:       const TransferSpec&,
    sess:     const client::Client&,
    req:      const http::Request&,
    res:      const http::Response&,
    arena:    const http::OverflowArena&,
    metrics:  const TransferMetrics&,
    out_path: const u8[:],
    bmode:    BodyOutputMode,
) {
    var out: u8[>..] = [];
    if tr.show_headers {
        let hopts = HeaderDisplayOpts {
            no_color:   plan.no_color,
            raw_output: plan.raw_output,
            verbose:    tr.verbose,
            show_err:   !tr.silent || tr.show_error,
        };
        append_client_response_headers(hopts, sess, res, arena, metrics.elapsed_ms, metrics.dl_bytes, out);
    }
    if bmode == BodyOutputMode.EmitBody && out_path.len == 0 && !tr.head_only && res.body.len > 0 {
        append_cli_text(res.body[..], plan.raw_output, out);
        if out.len > 0 && out[out.len - 1] != '\n' { out.push('\n'); }
    }
    if tr.write_out.len > 0 {
        format_write_out_ext(
            span_view(plan.arena[..], tr.write_out),
            sess, req, res, arena, metrics, plan.raw_output, out, tr.write_out_preloaded,
        );
    }
    if out.len > 0 { write_stdout(out); }
}

fn build_transfer_metrics(
    url_str:    const u8[:],
    out_path:   const u8[:],
    res:        const http::Response&,
    err:        const http::Error&,
    elapsed_ms: u64,
    dl_bytes:   i64,
    ul_bytes:   i64,
    exit_code:  i64,
    url_num:    i64,
) -> TransferMetrics {
    let pu, _ = url::parse(res.effective_url[..]);
    let eff_port = if pu.valid && pu.effective_port() > 0 { pu.effective_port() as u16 } else { 0 };
    return TransferMetrics {
        elapsed_ms:         elapsed_ms,
        dl_bytes:           dl_bytes,
        ul_bytes:           ul_bytes,
        exit_code:          exit_code,
        url_num:            url_num,
        remote_port:        eff_port,
        ssl_verify_result:  0,
        effective_filename: out_path,
        req_url:            url_str,
        err_msg:            err.message[..],
    };
}

fn finalize_single_error(
    plan:       const CliPlan&,
    tr:         const TransferSpec&,
    sess:       const client::Client&,
    req:        const http::Request&,
    res:        const http::Response&,
    arena:      const http::OverflowArena&,
    url_str:    const u8[:],
    out_path:   const u8[:],
    err:        const http::Error&,
    elapsed_ms: u64,
    dl_bytes:   i64,
    ul_bytes:   i64,
    exit_code:  i64,
    url_num:    i64,
) -> i64 {
    let m = build_transfer_metrics(
        url_str, out_path, res, err, elapsed_ms, dl_bytes, ul_bytes, exit_code, url_num,
    );
    emit_transfer_output(plan, tr, sess, req, res, arena, m, out_path, BodyOutputMode.SkipFailBody);
    return exit_code;
}

fn execute_single_http_url(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    sess:        client::Client&,
    url_str:     const u8[:],
    explicit_op: const u8[:],
    url_num:     i64,
    har_entries: u8[>..]&,
) -> i64 {
    var req = http::Request { .. };
    var resume_off: i64     = 0;
    var out_path:   u8[>..] = [];
    out_path.append(explicit_op);
    if out_path.len == 0 && tr.remote_name {
        let fn_tmp = extract_remote_filename(url_str);
        out_path.append(fn_tmp[..]);
    }
    guard build_transfer_request(plan, tr, url_str, out_path[..], sess, req, resume_off) else {
        return 2;
    }
    if tr.fail_with_body && resume_off > 0 && out_path.len > 0 {
        report_cli_msg(tr, "--fail-with-body cannot be combined with nonzero resume offset");
        return 2;
    }
    if tr.verbose && (!tr.silent || tr.show_error) {
        print_client_verbose_request(plan.no_color, req);
    }

    let up_path = span_view(plan.arena[..], tr.upload_file);
    let is_file_up = up_path.len > 0 && up_path != "-";
    let ul_bytes = if is_file_up { measure_upload_file_bytes(up_path) } else { -1 };
    var dl_bytes: i64 = -1;
    var res = http::Response { .. };
    var err = http::Error { .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);

    let start_us = client::effective_clock_us(sess);
    let t0_ns = core::monotonic_now().as_nanos();
    var emit_decoded = false;
    let streamed, st_rc = try_streaming_transfer(
        plan, tr, sess, req, url_str, explicit_op, resume_off, out_path, res, dl_bytes, err, emit_decoded,
    );
    var exit_code: i64 = 0;
    if streamed {
        if !err.ok() {
            report_cli_error(tr, err);
            let dt_e = (goose_core::sub_sat_u64(core::monotonic_now().as_nanos(), t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
            let ec = map_http_error_to_curl_exit(err);
            return finalize_single_error(
                plan, tr, sess, req, res, arena, url_str, out_path[..], err,
                max(0, core::nanos(dt_e).as_millis()) as u64, dl_bytes, ul_bytes, ec, url_num,
            );
        }
        if st_rc != 0 && st_rc != 22 {
            let dt_e = (goose_core::sub_sat_u64(core::monotonic_now().as_nanos(), t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
            return finalize_single_error(
                plan, tr, sess, req, res, arena, url_str, out_path[..], err,
                max(0, core::nanos(dt_e).as_millis()) as u64, dl_bytes, ul_bytes, st_rc, url_num,
            );
        }
        exit_code = st_rc;
    } else if is_file_up {
        res, err = client::execute_file_upload(sess, req, up_path);
        if !err.ok() {
            report_cli_error(tr, err);
            let dt_e = (goose_core::sub_sat_u64(core::monotonic_now().as_nanos(), t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
            let ec = map_http_error_to_curl_exit(err);
            return finalize_single_error(
                plan, tr, sess, req, res, arena, url_str, out_path[..], err,
                max(0, core::nanos(dt_e).as_millis()) as u64, dl_bytes, ul_bytes, ec, url_num,
            );
        }
    } else {
        res, err = client::execute_request_with_arena(sess, req, arena);
        if !err.ok() {
            report_cli_error(tr, err);
            let dt_e = (goose_core::sub_sat_u64(core::monotonic_now().as_nanos(), t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
            let ec = map_http_error_to_curl_exit(err);
            return finalize_single_error(
                plan, tr, sess, req, res, arena, url_str, out_path[..], err,
                max(0, core::nanos(dt_e).as_millis()) as u64, dl_bytes, ul_bytes, ec, url_num,
            );
        }
    }
    if !streamed && tr.limit_rate > 0 && res.body.len > 0 {
        throttle_download_rate(t0_ns, res.body.len, tr.limit_rate, tr.timeout_ms);
    }
    let t1_ns = core::monotonic_now().as_nanos();
    let dt_ns = (goose_core::sub_sat_u64(t1_ns, t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
    let elapsed_ms = max(0, core::nanos(dt_ns).as_millis()) as u64;

    if !streamed && tr.max_filesize > 0 && res.body.len > tr.max_filesize {
        report_cli_msg(tr, "maximum file size exceeded");
        return finalize_single_error(
            plan, tr, sess, req, res, arena, url_str, out_path[..], err,
            elapsed_ms, dl_bytes, ul_bytes, 63, url_num,
        );
    }
    if !streamed {
        resolve_response_output_path(tr, explicit_op, url_str, res.headers, out_path);
        guard write_buffered_output_file(tr, out_path[..], res, resume_off) else {
            return finalize_single_error(
                plan, tr, sess, req, res, arena, url_str, out_path[..], err,
                elapsed_ms, dl_bytes, ul_bytes, 23, url_num,
            );
        }
    }
    if !write_dump_headers_spill(plan, tr, res, arena) {
        report_cli_msg(tr, "failed to write dump header file");
    }
    if tr.fail_on_error && res.status_code >= 400 { exit_code = 22; }
    let metrics = build_transfer_metrics(
        url_str, out_path[..], res, err, elapsed_ms, dl_bytes, ul_bytes, exit_code, url_num,
    );
    let skip_body = tr.fail_on_error && !tr.fail_with_body && res.status_code >= 400;
    let bmode = if streamed && !emit_decoded {
        BodyOutputMode.Streamed
    } else if skip_body {
        BodyOutputMode.SkipFailBody
    } else {
        BodyOutputMode.EmitBody
    };
    emit_transfer_output(plan, tr, sess, req, res, arena, metrics, out_path[..], bmode);
    append_har_entry_from_transfer(req, res, arena, url_str, start_us, elapsed_ms, dl_bytes, har_entries);
    return exit_code;
}

// ---- Parallel Batch Execution (-Z) -----------------------------------------

fn follow_parallel_redirect(
    tr:        const TransferSpec&,
    sess:      client::Client&,
    u_str:     const u8[:],
    sent_req:  const client::BatchRequest&,
    res:       http::Response&,
    out_arena: http::OverflowArena&,
    out_err:   http::Error&,
) -> bool {
    guard tr.follow_redirects && res.status_code >= 300 && res.status_code < 400 &&
        sess.max_redirects > 0 else {
        return true;
    }
    let loc = res.header("Location");
    guard loc.len > 0 else { return true; }
    let rinfo = client::compute_redirect_info(
        sent_req.method[..],
        res.status_code,
        u_str,
        loc,
        client::ReferrerPolicy.StrictOriginWhenCrossOrigin,
        "",
        client::RedirectOptions { post_redirect_keep_mask: tr.post_redirect_keep_mask, .. },
    );
    guard rinfo.error == client::RedirectError.None && rinfo.new_url.valid else {
        out_err = http::make_error(rfc::STATUS_BAD_REQUEST, "redirect", "invalid redirect");
        return false;
    }
    let untrusted_cross = (rinfo.is_cross_origin && !tr.location_trusted) || rinfo.is_scheme_downgrade;
    var red_req = http::new_request(rinfo.new_method[..], rinfo.new_url.href[..]);
    http::copy_headers(sent_req.headers, red_req.headers);
    client::sanitize_headers_on_redirect(
        red_req.headers,
        rinfo,
        client::RedirectSanitizeOptions {
            cors_mode:                   false,
            tainted_origin:              untrusted_cross,
            enable_referer:              sess.enable_referer,
            trusted_location_forwarding: tr.location_trusted && !rinfo.is_scheme_downgrade,
        },
    );
    client::apply_custom_redirect_strip(
        red_req.headers,
        rinfo.is_cross_origin,
        sess.custom_redirect_strip_policy,
    );
    let orig_u, _ = url::parse(u_str);
    if orig_u.valid {
        red_req.has_initiator = true;
        red_req.initiator = url::origin(orig_u);
    }
    red_req.has_site_for_cookies = true;
    red_req.site_for_cookies = copy(rinfo.new_site_for_cookies);
    red_req.tainted_origin = rinfo.is_cross_origin || rinfo.is_scheme_downgrade;
    if !rinfo.clear_body && sent_req.body.len > 0 {
        http::set_request_body(red_req, sent_req.body);
    }
    // Defense(parallel-redirect-creds): Clear shared session creds across untrusted cross-origin hops
    // so a different host cannot receive Basic/Digest auth via execute_request_with_arena.
    let saved_has_creds = sess.creds.has_credentials;
    if untrusted_cross { sess.creds.has_credentials = false; }
    let saved_max = sess.max_redirects;
    sess.max_redirects = max(0, saved_max - 1);
    defer {
        sess.max_redirects = saved_max;
        sess.creds.has_credentials = saved_has_creds;
    };
    http::reset_overflow_arena(out_arena);
    let next_res, next_err = client::execute_request_with_arena(sess, red_req, out_arena);
    out_err = next_err;
    res = copy(next_res);
    if res.final_method.len == 0 {
        let _ = res.final_method.try_set(rinfo.new_method[..]);
    }
    res.redirect_count += 1;
    return out_err.ok();
}

fn consume_parallel_item(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    sess:        client::Client&,
    result:      const client::BatchResult&,
    sent_req:    const client::BatchRequest&,
    resume_off:  i64,
    start_us:    i64,
    k:           i64,
    u_idx:       i64,
    har_entries: u8[>..]&,
) -> i64 {
    let a = plan.arena[..];
    let ui = tr.url_start + u_idx;
    guard ui >= 0 && ui < plan.urls.len else { return 0; }
    let u_str = span_view(a, plan.urls[ui]);
    let oi = tr.output_start + u_idx;
    let exp_op = if u_idx < tr.output_count && oi >= 0 && oi < plan.outputs.len {
        span_view(a, plan.outputs[oi])
    } else {
        ""
    };
    guard k < result.items.len else { return 0; }
    let item = result.items[k];
    var empty_req = http::new_request(sent_req.method[..], u_str);
    var res = http::Response { status_code: item.status_code, .. };
    var arena = http::OverflowArena { .. };
    defer http::reset_overflow_arena(arena);
    var out_path: u8[>..] = [];
    if !item.err.ok() {
        report_cli_error(tr, item.err);
        let ec = map_http_error_to_curl_exit(item.err);
        return finalize_single_error(
            plan, tr, sess, empty_req, res, arena, u_str, out_path[..], item.err, 0, -1, -1, ec, u_idx,
        );
    }
    let _ = res.protocol.try_set(item.protocol[..]);
    let _ = res.effective_url.try_set(item.effective_url[..]);
    let _ = res.final_method.try_set(sent_req.method[..]);
    http::copy_headers(item.headers, res.headers);
    res.body.append(client::batch_body(result, k));

    var red_err = http::Error { .. };
    if !follow_parallel_redirect(tr, sess, u_str, sent_req, res, arena, red_err) {
        report_cli_error(tr, red_err);
        let ec = map_http_error_to_curl_exit(red_err);
        return finalize_single_error(
            plan, tr, sess, empty_req, res, arena, u_str, out_path[..], red_err, 0, -1, -1, ec, u_idx,
        );
    }
    // Defense(cli-parallel-egress): send_batch returns raw wire bytes without running the
    // decompression/digest stage; skip only when follow_parallel_redirect already ran it.
    if res.redirect_count == 0 {
        let dec_rc = apply_stream_decompression_policy(tr, sess, res, red_err);
        if dec_rc != 0 {
            return finalize_single_error(
                plan, tr, sess, empty_req, res, arena, u_str, out_path[..], red_err, 0, -1, -1, dec_rc, u_idx,
            );
        }
    }
    if tr.limit_rate > 0 && res.body.len > 0 {
        throttle_download_rate(core::monotonic_now().as_nanos(), res.body.len, tr.limit_rate, tr.timeout_ms);
    }
    if tr.max_filesize > 0 && res.body.len > tr.max_filesize {
        report_cli_msg(tr, "maximum file size exceeded");
        return finalize_single_error(
            plan, tr, sess, empty_req, res, arena, u_str, out_path[..], red_err,
            0, res.body.len, -1, 63, u_idx,
        );
    }
    resolve_response_output_path(tr, exp_op, u_str, res.headers, out_path);
    guard write_buffered_output_file(tr, out_path[..], res, resume_off) else {
        return finalize_single_error(
            plan, tr, sess, empty_req, res, arena, u_str, out_path[..], red_err,
            0, res.body.len, -1, 23, u_idx,
        );
    }
    let rc: i64 = if tr.fail_on_error && res.status_code >= 400 { 22 } else { 0 };
    let bmode = if rc == 22 && !tr.fail_with_body {
        BodyOutputMode.SkipFailBody
    } else {
        BodyOutputMode.EmitBody
    };
    let m = build_transfer_metrics(
        u_str, out_path[..], res, red_err, 0, res.body.len, -1, rc, u_idx,
    );
    emit_transfer_output(plan, tr, sess, empty_req, res, arena, m, out_path[..], bmode);
    append_har_entry_from_transfer(empty_req, res, arena, u_str, start_us, 0, res.body.len, har_entries);
    return rc;
}

fn execute_parallel_batch_window(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    sess:        client::Client&,
    offset:      i64,
    count:       i64,
    result:      client::BatchResult&,
    har_entries: u8[>..]&,
) -> i64 {
    let a = plan.arena[..];
    var first_err:   i64                       = 0;
    var reqs:        client::BatchRequest[>..] = [];
    var body_arena:  u8[>..]                   = [];
    var body_spans:  TextSpan[>..]             = [];
    var resume_offs: i64[>..]                  = [];
    var out_p:       u8[>..]                   = [];
    for k in count {
        let ui = tr.url_start + offset + k;
        guard ui >= 0 && ui < plan.urls.len else { break; }
        let u_str = span_view(a, plan.urls[ui]);
        let oi = tr.output_start + offset + k;
        out_p.clear();
        if offset + k < tr.output_count && oi >= 0 && oi < plan.outputs.len {
            out_p.append(span_view(a, plan.outputs[oi]));
        } else if tr.remote_name {
            let ft = extract_remote_filename(u_str);
            out_p.append(ft[..]);
        }
        var built_req = http::Request { .. };
        var resume_off: i64 = 0;
        guard build_transfer_request(plan, tr, u_str, out_p[..], sess, built_req, resume_off) else {
            return 2;
        }
        var br = client::new_batch_request(built_req.method[..], u_str, "");
        br.timeout_ms = tr.timeout_ms;
        http::copy_headers(built_req.headers, br.headers);
        let bsp = arena_put(body_arena, built_req.body[..]);
        body_spans.push(bsp);
        resume_offs.push(resume_off);
        reqs.push(br);
    }
    for k in reqs.len {
        if k >= 0 && k < body_spans.len {
            reqs[k].body = span_view(body_arena[..], body_spans[k]);
        }
    }
    result.items.clear();
    result.body_arena.clear();
    let start_us = client::effective_clock_us(sess);
    let _ = client::send_batch(sess, reqs[..], result);
    for k in reqs.len {
        let r_off = if k >= 0 && k < resume_offs.len { resume_offs[k] } else { 0 };
        guard k >= 0 && k < reqs.len else { break; }
        let rc = consume_parallel_item(
            plan, tr, sess, result, reqs[k], r_off, start_us, k, offset + k, har_entries,
        );
        if rc != 0 && first_err == 0 { first_err = rc; }
    }
    return first_err;
}

fn execute_parallel_transfer(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    sess:        client::Client&,
    har_entries: u8[>..]&,
) -> i64 {
    var first_err: i64 = 0;
    let batch_cap = max(1, plan.parallel_max as i64);
    var offset: i64 = 0;
    var result = client::BatchResult { .. };
    while offset < tr.url_count {
        let count = min(batch_cap, tr.url_count - offset);
        let rc = execute_parallel_batch_window(plan, tr, sess, offset, count, result, har_entries);
        if rc != 0 && first_err == 0 { first_err = rc; }
        offset += count;
    }
    return first_err;
}

// ---- Top-Level Plan Execution ----------------------------------------------

fn make_transfer_client_config(
    tr:         const TransferSpec&,
    proxy_str:  const u8[:],
    keylog_str: const u8[:],
    bind_addr:  const u8[:],
    has_out:    bool,
) -> client::Config {
    return client::Config {
        profile:                    map_cli_profile(tr.profile),
        proxy_url:                  proxy_str,
        timeout_ms:                 tr.timeout_ms,
        connect_timeout_ms:         tr.connect_timeout_ms,
        tls_handshake_timeout_ms:   tr.tls_timeout_ms,
        read_timeout_ms:            tr.read_timeout_ms,
        write_timeout_ms:           tr.write_timeout_ms,
        http1_0:                    tr.http1_0,
        http3_only:                 tr.http3,
        disable_accept_encoding:    !tr.compressed,
        follow_redirects:           tr.follow_redirects,
        https_only:                 tr.https_only,
        cookie_jar:                 true,
        enable_cache:               tr.enable_cache,
        enable_altsvc:              tr.enable_altsvc,
        enable_protocol_racing:     tr.enable_quic_race,
        quic_race_delay_ms:         tr.quic_race_delay_ms,
        enable_compression_dict:    tr.enable_compression_dict,
        http2_prior_knowledge:      tr.http2_prior,
        auto_decompress:            tr.compressed,
        unlimited_response_stream:  has_out,
        strict_content_decoding:    tr.strict_decoding,
        verify_content_digest:      tr.verify_digest,
        enable_early_data:          tr.early_data,
        enable_har_telemetry:       tr.har_file.len > 0,
        insecure_skip_verify:       tr.insecure_tls,
        tls_backend:                tr.tls_backend,
        tls_min_version:            tr.tls_min_version,
        tls_enable_pq_hybrid:       tr.pq_hybrid,
        tls_disable_alpn:           tr.no_alpn,
        tls_enable_session_tickets: !tr.no_sessionid,
        tls_require_ocsp_stapling:  tr.cert_status,
        tls_keylog_file:            keylog_str,
        enable_ktls_offload:        tr.ktls,
        ip_family:                  tr.ip_family,
        local_bind_addr:            bind_addr,
        tcp_nodelay:                tr.tcp_nodelay,
        tcp_keepalive_idle_sec:     tr.keepalive_time_sec,
        disable_keepalive:          tr.no_keepalive,
        use_env_proxy:              true,
        post_redirect_keep_mask:    tr.post_redirect_keep_mask,
        ..
    };
}

fn execute_sequential_transfer(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    sess:        client::Client&,
    har_entries: u8[>..]&,
) -> i64 {
    let a = plan.arena[..];
    var first_err: i64 = 0;
    for u_i in tr.url_count {
        let ui = tr.url_start + u_i;
        guard ui >= 0 && ui < plan.urls.len else { break; }
        let u_str = span_view(a, plan.urls[ui]);
        let oi = tr.output_start + u_i;
        let exp_op = if u_i < tr.output_count && oi >= 0 && oi < plan.outputs.len {
            span_view(a, plan.outputs[oi])
        } else {
            ""
        };
        let rc: i64 = if u_str.starts_with_fold("ws://") || u_str.starts_with_fold("wss://") {
            execute_ws_client_cmd(plan, tr, u_str, exp_op, sess)
        } else if tr.sse_mode {
            execute_sse_client_cmd(plan, tr, u_str, exp_op, sess)
        } else {
            execute_single_http_url(plan, tr, sess, u_str, exp_op, u_i, har_entries)
        };
        if rc != 0 && first_err == 0 { first_err = rc; }
    }
    return first_err;
}

fn execute_one_transfer(
    plan:        const CliPlan&,
    tr:          const TransferSpec&,
    har_entries: u8[>..]&,
) -> i64 {
    let a = plan.arena[..];
    guard tr.url_count > 0 else { return 2; }
    var proxy_buf: u8[..256] = [];
    defer core::secure_zeroize_slice(proxy_buf[..]);
    guard build_effective_proxy_url(plan, tr, proxy_buf) else {
        report_cli_msg(tr, "proxy URL or credentials exceed capacity");
        return 2;
    }
    var env_keylog: u8[>..] = [];
    let keylog_str = if tr.keylog_file.len > 0 {
        span_view(a, tr.keylog_file)
    } else if env("SSLKEYLOGFILE", env_keylog) && env_keylog.len > 0 {
        env_keylog[..]
    } else {
        ""
    };
    let u0 = tr.url_start;
    guard u0 >= 0 && u0 < plan.urls.len else { return 2; }
    let first_url = span_view(a, plan.urls[u0]);
    let has_out = tr.output_count > 0 || tr.remote_name || tr.remote_header_name || tr.no_buffer;
    let c_cfg = make_transfer_client_config(
        tr, proxy_buf[..], keylog_str, span_view(a, tr.local_bind_addr), has_out,
    );
    var sess = client::new_client(c_cfg);
    defer sess.close();
    defer sess.zeroize_auth();

    let cfg_rc = configure_transfer_session(plan, tr, first_url, sess);
    if cfg_rc != 0 { return cfg_rc; }

    let can_parallel = plan.parallel && tr.url_count > 1 && !tr.sse_mode &&
        tr.netrc_mode == NetrcMode.Off &&
        tr.upload_file.len == 0 && !first_url.starts_with_fold("ws://") &&
        !first_url.starts_with_fold("wss://");
    var first_err: i64 = if can_parallel {
        execute_parallel_transfer(plan, tr, sess, har_entries)
    } else {
        execute_sequential_transfer(plan, tr, sess, har_entries)
    };

    if !load_plan_cookie_jar(plan, tr, first_url, sess, true) && first_err == 0 {
        first_err = 23;
    }
    load_and_save_hsts_file(plan, tr, sess, true);
    return first_err;
}

// Executes all transfers in `plan`, writing any requested HAR 1.2 archive at the end.
fn execute_cli_plan(plan: const CliPlan&) -> i64 {
    var first_err:   i64     = 0;
    var har_entries: u8[>..] = [];
    var har_path:    u8[>..] = [];
    for &tr in plan.transfers {
        if har_path.len == 0 && tr.har_file.len > 0 {
            har_path.append(span_view(plan.arena[..], tr.har_file));
        }
        let rc = execute_one_transfer(plan, tr, har_entries);
        if rc != 0 && first_err == 0 { first_err = rc; }
    }
    if har_path.len > 0 && !write_har_archive(har_path[..], har_entries[..]) {
        var dummy_tr = TransferSpec { .. };
        report_cli_msg(dummy_tr, "failed to write HAR file", har_path[..]);
        if first_err == 0 { first_err = 23; }
    }
    return first_err;
}

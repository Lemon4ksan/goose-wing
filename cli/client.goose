// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Client command execution engine (`wing <URL>`) over `client::Client`.
import std;
import crypto from "SorinS/goose-crypto@v0.9.8";
import os;
import wing from "..";
import args;
import rules;
import term;

namespace client = wing_client;
namespace core = wing_core;
namespace dns = wing_dns;
namespace fingerprint = wing_fingerprint;
namespace http = wing_http;
namespace rfc = wing_rfc;
namespace tls = wing_tls;

fn apply_resolve_overrides(sess: client::Client&, cfg: const CliConfig&) {
    let now_sec = core::micros(max(0, client::effective_clock_us(sess))).as_secs();
    for &r in cfg.resolves {
        let ip4, ok_ip = parse_ipv4_be_u32(r.ip[..]);
        if ok_ip {
            var entry = dns::CacheEntry {
                qtype:           rfc::DNS_QTYPE_A,
                inserted_at_sec: now_sec,
                ttl_sec:         3600,
                valid:           true,
                ..
            };
            let _ = entry.domain.try_set(r.host[..]);
            let _ = entry.ipv4_hints.try_push(ip4);
            sess.dns_cache.insert(entry);
        }
    }
}

fn apply_cli_no_proxy_rules(sess: client::Client&, cfg: const CliConfig&) -> bool {
    guard cfg.no_proxy.len > 0 else { return true; }
    var tok = core::make_byte_tokenizer(cfg.no_proxy[..], ',');
    loop {
        let item, has_item = core::token_next(tok);
        guard has_item else { break; }
        let clean = item.trim_ascii_space();
        if clean.len > 0 {
            guard sess.add_no_proxy(clean) else {
                if !cfg.silent { write_stderr("wing: invalid or too many --noproxy rules\n"); }
                return false;
            }
        }
    }
    return true;
}

fn load_cli_cacert(sess: client::Client&, cfg: const CliConfig&) -> bool {
    guard cfg.cacert_file.len > 0 else { return true; }
    var ca_pem: u8[>..] = [];
    guard read_file(cfg.cacert_file[..], ca_pem) else {
        var err_out: u8[>..] = [];
        err_out.append("wing: cannot read cacert file: ");
        sanitize_terminal_text(cfg.cacert_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
        return false;
    }
    let _, ok_ca = tls::add_trust_anchors_pem(sess.trust_store, ca_pem[..]);
    guard ok_ca else {
        var err_out: u8[>..] = [];
        err_out.append("wing: invalid CA PEM bundle: ");
        sanitize_terminal_text(cfg.cacert_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
        return false;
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
        guard append_multipart_field_part(f, cfg.silent, mw) else { return false; }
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
        var existing: u8[>..] = [];
        if read_file(cfg.output_file[..], existing) {
            out_resume_off = existing.len;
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

fn apply_basic_auth_header(cfg: const CliConfig&, req: http::Request&) {
    var raw_cred: u8[..160] = [];
    let _ = raw_cred.try_set(cfg.basic_user[..]);
    let _ = raw_cred.try_push(':');
    let _ = raw_cred.try_append(cfg.basic_pass[..]);
    var b64_cred: u8[..256] = [];
    core::base64_encode(raw_cred[..], b64_cred);
    core::secure_zeroize_slice(raw_cred[..]);
    var auth_hdr: u8[..320] = "Basic ";
    let _ = auth_hdr.try_append(b64_cred[..]);
    core::secure_zeroize_slice(b64_cred[..]);
    req.sensitive_header("Authorization", auth_hdr[..]);
    core::secure_zeroize_slice(auth_hdr[..]);
}

fn build_cli_request(cfg: const CliConfig&, req: http::Request&, out_resume_off: i64&) -> bool {
    req = http::new_request(cfg.method[..], cfg.url[..]);
    if cfg.bearer_token.len > 0 {
        req.bearer(cfg.bearer_token[..]);
    } else if cfg.basic_user.len > 0 {
        apply_basic_auth_header(cfg, req);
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
    if !cfg.silent {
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
    guard cfg.output_file.len > 0 && !(cfg.fail_on_error && res.status_code >= 400) else {
        return true;
    }
    if resume_off > 0 && res.status_code == 206 {
        if core::write_file_nofollow(cfg.output_file[..], res.body[..], true) {
            return true;
        }
        if !cfg.silent {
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
    if !cfg.silent {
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

fn load_and_save_cookie_jars(sess: client::Client&, cfg: const CliConfig&, save_phase: bool) {
    if save_phase {
        guard cfg.cookie_jar_out.len > 0 else { return; }
        var out_jar: u8[>..] = [];
        sess.jar.export_netscape(out_jar);
        if cfg.cookie_jar_out[..] == "-" {
            write_stdout(out_jar);
        } else {
            let _ = write_file(cfg.cookie_jar_out[..], out_jar);
        }
        return;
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
}

fn execute_client_cmd(cfg: const CliConfig&) -> i64 {
    var sess = client::new_client(client::Config {
        profile:              if cfg.raw_profile { fingerprint::Profile.None } else { fingerprint::Profile.Wing },
        proxy_url:            cfg.proxy_url[..],
        use_env_proxy:        true,
        timeout_ms:           cfg.timeout_ms,
        follow_redirects:     cfg.follow_redirects,
        cookie_jar:           true,
        insecure_skip_verify: cfg.insecure_tls,
        ..
    });
    defer sess.close();
    defer sess.zeroize_auth();
    guard apply_cli_no_proxy_rules(sess, cfg) else { return 2; }
    let real_now_us = core::now().unix_micro();
    if real_now_us > 0 {
        sess.virtual_clock_us = real_now_us;
    }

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
    sess.http2_prior_knowledge = cfg.http2_prior;
    if cfg.http1_1_only {
        let _ = sess.set_tls_alpn("http/1.1");
    }
    if !cfg.compressed {
        let _ = sess.default_headers.remove_header("Accept-Encoding");
        sess.profile_spec.accept_encoding.clear();
    }

    apply_resolve_overrides(sess, cfg);
    load_and_save_cookie_jars(sess, cfg, false);

    if cfg.max_retries > 0 {
        let _ = sess.add_app_retry(cfg.max_retries, true);
    }
    if cfg.basic_user.len > 0 {
        sess.set_credentials(cfg.basic_user[..], cfg.basic_pass[..]);
    }

    var req = http::Request { .. };
    var resume_off: i64 = 0;
    guard build_cli_request(cfg, req, resume_off) else { return 2; }

    if cfg.verbose && !cfg.silent {
        print_client_verbose_request(cfg, sess, req);
    }

    let t0_ns = core::monotonic_now().as_nanos();
    let res, err = sess.do(req);
    let t1_ns = core::monotonic_now().as_nanos();
    let delta_ns = (core::sub_sat_u64(t1_ns, t0_ns) & 0x7FFFFFFFFFFFFFFF) as i64;
    let elapsed_ms = max(0, core::nanos(delta_ns).as_millis()) as u64;

    if !err.ok() {
        report_cli_error(cfg, err);
        return 1;
    }

    load_and_save_cookie_jars(sess, cfg, true);
    if !write_dump_headers_file(cfg, res) && !cfg.silent {
        var err_out: u8[>..] = [];
        err_out.append("wing: failed to write dump header file: ");
        sanitize_terminal_text(cfg.dump_header_file[..], err_out);
        err_out.push('\n');
        write_stderr(err_out);
    }
    guard write_cli_output_file(cfg, res, resume_off) else { return 1; }

    print_client_response(cfg, req, res, elapsed_ms);

    if cfg.fail_on_error && res.status_code >= 400 {
        return 22;
    }
    return 0;
}

// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Streaming ANSI terminal formatter for HTTP status lines, headers, and server logs.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";
import args;

namespace client = wing_client;
namespace http = wing_http;
namespace rfc = wing_rfc;

const ANSI_RESET:  const u8[:] = "\x1b[0m";
const ANSI_BOLD:   const u8[:] = "\x1b[1m";
const ANSI_DIM:    const u8[:] = "\x1b[2m";
const ANSI_GREEN:  const u8[:] = "\x1b[32m";
const ANSI_YELLOW: const u8[:] = "\x1b[33m";
const ANSI_RED:    const u8[:] = "\x1b[31m";
const ANSI_CYAN:   const u8[:] = "\x1b[36m";
const ANSI_BLUE:   const u8[:] = "\x1b[34m";

fn status_color(code: i32, no_color: bool) -> const u8[:] {
    if no_color { return ""; }
    if code >= 200 && code < 300 { return ANSI_GREEN; }
    if code >= 300 && code < 400 { return ANSI_YELLOW; }
    if code >= 400 { return ANSI_RED; }
    return ANSI_CYAN;
}

fn c_seq(seq: const u8[:], no_color: bool) -> const u8[:] {
    return if no_color { "" } else { seq };
}

inline fn is_escaped_terminal_codepoint(cp: i64) -> bool {
    if cp >= 0x80 && cp <= 0x9F { return true; }
    if cp >= 0x200E && cp <= 0x200F { return true; }
    if cp >= 0x202A && cp <= 0x202E { return true; }
    if cp >= 0x2066 && cp <= 0x2069 { return true; }
    return cp >= 0xE0000 && cp <= 0xE007F;
}

inline fn append_escaped_hex_bytes<B>(bytes: const u8[:], out: B&) {
    for &b in bytes {
        out.append("\\x");
        goose_core::format_u8_hex(b, out, true);
    }
}

// Escapes C0 controls (except `\n` and `\t`), `DEL`, `ESC`, C1 controls (`0x80..0x9F`),
// Unicode Bidi controls (`U+200E..U+200F`, `U+202A..U+202E`, `U+2066..U+2069`), and Tag
// characters (`U+E0000..U+E007F`) as `\xHH` while keeping safe text intact.
//
// Example:
//   input = "hi\x1b]52;c;AA\x07"
//   appends: "hi\\x1B]52;c;AA\\x07"
fn sanitize_terminal_text<B>(input: const u8[:], out: B&) {
    var rem = input;
    while rem.len > 0 {
        let b = rem[0];
        if b < 0x80 {
            if b == '\n' || b == '\t' || (b >= 0x20 && b != 0x7F) {
                out.push(b);
            } else {
                out.append("\\x");
                goose_core::format_u8_hex(b, out, true);
            }
            rem = rem[1..];
            continue;
        }
        let cp, size, valid = goose_core::decode_utf8(rem);
        let step = max(1, min(size, rem.len));
        guard step >= 1 && step <= rem.len else { break; }
        let seq = rem[..step];
        if !valid || is_escaped_terminal_codepoint(cp) {
            append_escaped_hex_bytes(seq, out);
        } else {
            out.append(seq);
        }
        rem = rem[step..];
    }
}

inline fn append_cli_text<B>(src: const u8[:], raw_output: bool, out: B&) {
    if raw_output {
        out.append(src);
    } else {
        sanitize_terminal_text(src, out);
    }
}

inline fn is_redacted_verbose_req_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("authorization") ||
           name.eq_ascii_fold("proxy-authorization") ||
           name.eq_ascii_fold("cookie");
}

inline fn is_redacted_diag_resp_header(name: const u8[:]) -> bool {
    return name.eq_ascii_fold("set-cookie") || is_redacted_verbose_req_header(name);
}

fn print_help(no_color: bool) {
    var out: u8[>..] = [];
    out.append(c_seq(ANSI_BOLD, no_color));
    out.append("wing");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append(" - Goose-Wing HTTP/1.1, HTTP/2, TLS 1.3 Client & Programmable Test Server\n\n");

    out.append(c_seq(ANSI_CYAN, no_color));
    out.append("CLIENT USAGE (curl-compatible flags):\n");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append("  wing [FLAGS] <URL>\n\n");
    out.append("  -X, --request <METHOD>     HTTP method (default: GET, POST with -d/-F, PUT with -T)\n");
    out.append("  -G, --get                  Put -d / --data-urlencode parameters into URL query string\n");
    out.append("  -I, --head                 Send HEAD request and display response headers only\n");
    out.append("  -H, --header <H: V|@FILE>  Add request header or load header lines from @file\n");
    out.append("  -A, --user-agent <UA>      Override User-Agent header\n");
    out.append("  -e, --referer <URL>        Set Referer header\n");
    out.append("  -b, --cookie <DATA|FILE>   Send Cookie string ('k=v') or load Netscape cookie jar\n");
    out.append("  -c, --cookie-jar <FILE>    Write session cookies to Netscape cookie jar file\n");
    out.append("  -d, --data <BODY|@FILE|@-> Send request body inline, from @file, or from @- (stdin)\n");
    out.append("      --data-raw <DATA>      Send request body literally without '@' file expansion\n");
    out.append("      --data-urlencode <VAL> URL-encode data parameter (name=val, =val, name@file)\n");
    out.append("  -F, --form <NAME=VAL>      Send multipart/form-data (supports @file;type=...;filename=...)\n");
    out.append("  -T, --upload-file <FILE>   PUT file contents (or @- from stdin) to target URL\n");
    out.append("      --json <JSON|@FILE>    Send JSON body with Content-Type & Accept headers\n");
    out.append("  -r, --range <RANGE>        Send byte range request (e.g. 0-499, 500-, -256)\n");
    out.append("  -C, --continue-at <OFF|->  Resume partial download at byte offset or '-' (file size)\n");
    out.append("  -o, --output <FILE>        Write response body to file instead of stdout\n");
    out.append("  -O, --remote-name          Write response body to file named after URL tail\n");
    out.append("  -D, --dump-header <FILE>   Write received HTTP response headers to file\n");
    out.append("      --bearer <TOKEN>       Set Authorization: Bearer <TOKEN>\n");
    out.append("      --bearer-file <FILE>   Read Bearer token from file (trailing CR/LF trimmed)\n");
    out.append("  -u, --user <USER:PASS>     Set RFC 7616 Digest / Basic credentials\n");
    out.append("      --user-file <FILE>     Read USER:PASS credentials from file (CR/LF trimmed)\n");
    out.append("  -x, --proxy <URL>          Use HTTP CONNECT or SOCKS5/5h proxy (or HTTPS_PROXY env)\n");
    out.append("      --noproxy <HOSTS>      Comma-separated proxy bypass list (or NO_PROXY env)\n");
    out.append("      --resolve <H:P:IP>     Pin host:port to IPv4/IPv6 in wing's in-memory DNS cache\n");
    out.append("  -m, --max-time <SEC>       Maximum transfer timeout in seconds (--timeout for ms)\n");
    out.append("      --connect-timeout <S>  Maximum connection/handshake phase timeout in seconds\n");
    out.append("      --max-redirs <N>       Maximum number of redirects to follow (default: 10)\n");
    out.append("      --retry <N>            Enable automatic retry on 5xx / transient errors\n");
    out.append("  -0, --http1.0              Use HTTP/1.0\n");
    out.append("      --http1.1              Force HTTP/1.1 ALPN negotiation\n");
    out.append("      --http2                Use HTTP/2 (ALPN over TLS or h2c)\n");
    out.append("      --h2c                  Use HTTP/2 Prior Knowledge (RFC 9113)\n");
    out.append("      --http3                Use HTTP/3 over QUIC (RFC 9114)\n");
    out.append("  -4, --ipv4                 Resolve target hosts to IPv4 addresses only\n");
    out.append("  -6, --ipv6                 Resolve target hosts to IPv6 addresses only\n");
    out.append("      --doh <URL>            Resolve DNS using DNS-over-HTTPS (RFC 8484)\n");
    out.append("      --dot <HOST>           Resolve DNS using DNS-over-TLS (RFC 7858)\n");
    out.append("      --ech                  Enable TLS Encrypted Client Hello (ECH)\n");
    out.append("      --compressed           Request compressed response (zstd, br, gzip; default)\n");
    out.append("      --no-compressed        Disable Accept-Encoding and automatic decompression\n");
    out.append("      --ssrf-guard           Enable SSRF guard (use --allow-loopback for localhost)\n");
    out.append("      --allow-loopback       Allow loopback targets when --ssrf-guard is enabled\n");
    out.append("  -k, --insecure             Skip TLS certificate verification\n");
    out.append("      --cacert <FILE>        CA certificate PEM file to verify peer against\n");
    out.append("      --cert <FILE>          Client/server certificate PEM file (mTLS or serve TLS)\n");
    out.append("      --key <FILE>           Private key PEM file paired with --cert\n");
    out.append("  -L, --location             Follow redirects (default; use --no-follow to disable)\n");
    out.append("  -f, --fail                 Fail silently (no body) with exit code 22 on HTTP >= 400\n");
    out.append("      --fail-with-body       Return exit code 22 on HTTP >= 400 while outputting body\n");
    out.append("  -s, --silent               Suppress progress/error diagnostics\n");
    out.append("  -S, --show-error           Show errors even when -s/--silent is enabled (-sS)\n");
    out.append("  -w, --write-out <FMT>      Print metadata (%{http_code}, %{size_download}, %{size_upload},\n");
    out.append("                             %{time_namelookup}, %{time_connect}, %{time_appconnect},\n");
    out.append("                             %{time_pretransfer}, %{time_starttransfer}, %{time_redirect},\n");
    out.append("                             %{time_total}, %{url_effective}, %{redirect_url}, %{scheme})\n");
    out.append("  -i, --include              Print response status line and headers\n");
    out.append("  -v, --verbose              Print request, actual wire/TLS state, timings, and headers\n");
    out.append("      --raw                  Disable terminal control/Bidi escaping on output\n");
    out.append("      --no-color             Disable ANSI colors (or set NO_COLOR=1)\n\n");

    out.append(c_seq(ANSI_CYAN, no_color));
    out.append("SERVER USAGE (Built-in httpbin + Scenario Router):\n");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append("  wing serve [FLAGS]\n\n");
    out.append("  -p, --port <PORT>          Listen port (default: 8080, use 0 for auto-port)\n");
    out.append("      --host <IP>            Bind address (default: 127.0.0.1)\n");
    out.append("      --cert <FILE>          Enable HTTPS/TLS 1.3 with server certificate PEM\n");
    out.append("      --key <FILE>           Server private key PEM paired with --cert\n");
    out.append("      --allow-remote-shutdown Allow /shutdown from non-loopback peers\n");
    out.append("  -r, --route <RULE>         Add programmable route rule (repeatable):\n");
    out.append("                               \"GET /ping -> 200 'PONG'\"\n");
    out.append("                               \"GET /flaky -> 503x2, 200 'RECOVERED'\"\n");
    out.append("                               \"GET /old -> 302 Location=/new 'Moved'\"\n");
    out.append("  -f, --file <PATH>          Load route rules from scenario file\n");
    out.append("  -n, --max-reqs <N>         Serve N requests and exit cleanly\n\n");
    out.append("  Built-in httpbin endpoints:\n");
    out.append("    /get, /post, /put, /delete, /anything, /echo, /headers, /ip, /user-agent,\n");
    out.append("    /status/:code, /redirect/:n, /flaky/:fails, /cookies, /bytes/:n, /range/:n,\n");
    out.append("    /basic-auth/:user/:pass, /bearer, /sse, /shutdown\n");
    write_stdout(out);
}

fn print_client_verbose_request(
    cfg: const CliConfig&,
    req: const http::Request&,
) {
    var out: u8[>..] = [];
    let nc = cfg.no_color;
    out.append(c_seq(ANSI_DIM, nc));
    out.append("> ");
    sanitize_terminal_text(req.method[..], out);
    out.push(' ');
    sanitize_terminal_text(req.url[..], out);
    out.push('\n');
    for &e in req.headers.entries {
        let h_name = req.headers.entry_name(e);
        out.append("> ");
        sanitize_terminal_text(h_name, out);
        out.append(": ");
        if http::is_sensitive(e) || is_redacted_verbose_req_header(h_name) {
            out.append("<redacted>");
        } else {
            sanitize_terminal_text(req.headers.entry_value(e), out);
        }
        out.push('\n');
    }
    out.append(c_seq(ANSI_RESET, nc));
    write_stderr(out);
}

// Formats a microsecond duration as curl-compatible decimal seconds (`0.001234`).
//
// Example:
//   us = 1234 -> appends "0.001234"
fn append_us_as_seconds<B>(us: i64, out: B&) {
    let clamped: u64 = if us > 0 { us as! u64 } else { 0 };
    let secs = clamped / 1000000;
    let frac = clamped % 1000000;
    secs.format_u64_dec(out);
    out.push('.');
    var div = 100000 as u64;
    while div > 0 {
        let d = ((frac / div) % 10) as u8;
        out.push(('0' + d) as u8);
        div = div / 10;
    }
}

fn resolve_write_out_timing_us(
    var_name:   const u8[:],
    sess:       const client::Client&,
    elapsed_ms: u64,
) -> i64, bool {
    let t = sess.last_timings;
    let dns = max(t.dns_us, 0);
    let conn = goose_core::add_sat_i64(dns, max(t.connect_us, 0));
    let app = goose_core::add_sat_i64(conn, max(t.ssl_us, 0));
    let pre = goose_core::add_sat_i64(app, max(t.blocked_us, 0));
    let send_wait = goose_core::add_sat_i64(max(t.send_us, 0), max(t.wait_us, 0));
    let ttfb = goose_core::add_sat_i64(pre, send_wait);
    if var_name == "time_namelookup" { return dns, true; }
    if var_name == "time_connect" { return conn, true; }
    if var_name == "time_appconnect" { return app, true; }
    if var_name == "time_pretransfer" { return pre, true; }
    if var_name == "time_starttransfer" { return ttfb, true; }
    if var_name == "time_redirect" { return max(sess.last_redirect_us, 0), true; }
    if var_name == "time_total" {
        let fallback_us = goose_core::mul_sat_u64(elapsed_ms, 1000) as i64;
        return if sess.last_total_us > 0 { sess.last_total_us } else { fallback_us }, true;
    }
    return 0, false;
}

fn append_write_out_numeric_var<B>(
    var_name:          const u8[:],
    sess:              const client::Client&,
    req:               const http::Request&,
    res:               const http::Response&,
    elapsed_ms:        u64,
    dl_bytes_override: i64,
    ul_bytes_override: i64,
    out:               B&,
) {
    if var_name == "http_code" || var_name == "response_code" {
        res.status_code.format_i64_dec(out);
    } else if var_name == "size_download" {
        let dl_sz = if dl_bytes_override >= 0 { dl_bytes_override } else { res.body.len };
        dl_sz.format_i64_dec(out);
    } else if var_name == "size_upload" {
        let ul_sz = if ul_bytes_override >= 0 { ul_bytes_override } else { req.body.len };
        ul_sz.format_i64_dec(out);
    } else if var_name == "size_header" {
        res.headers.raw_buf.len.format_i64_dec(out);
    } else if var_name == "num_redirects" {
        res.redirect_count.format_i64_dec(out);
    } else if var_name == "num_headers" {
        res.headers.entries.len.format_i64_dec(out);
    } else {
        let t_us, ok_t = resolve_write_out_timing_us(var_name, sess, elapsed_ms);
        if ok_t {
            append_us_as_seconds(t_us, out);
        }
    }
}

// Formats curl-compatible `-w / --write-out` template variables into `out`.
//
// Example:
//   fmt = "code=%{http_code} bytes=%{size_download}\n"
//   appends: "code=200 bytes=572\n"
fn append_write_out_var<B>(
    var_name:          const u8[:],
    sess:              const client::Client&,
    req:               const http::Request&,
    res:               const http::Response&,
    elapsed_ms:        u64,
    dl_bytes_override: i64,
    ul_bytes_override: i64,
    raw_output:        bool,
    out:               B&,
) {
    append_write_out_numeric_var(
        var_name, sess, req, res, elapsed_ms, dl_bytes_override, ul_bytes_override, out,
    );
    if var_name == "url_effective" {
        append_cli_text(res.effective_url[..], raw_output, out);
    } else if var_name == "redirect_url" {
        append_cli_text(res.header("location"), raw_output, out);
    } else if var_name == "http_version" {
        append_cli_text(res.protocol[..], raw_output, out);
    } else if var_name == "content_type" {
        append_cli_text(res.header("content-type"), raw_output, out);
    } else if var_name == "remote_ip" {
        append_cli_text(sess.last_remote_ip[..], raw_output, out);
    } else if var_name == "scheme" {
        let pu, _ = url::parse(res.effective_url[..]);
        append_cli_text(pu.scheme(), raw_output, out);
    }
}

fn format_write_out<B>(
    fmt:               const u8[:],
    sess:              const client::Client&,
    req:               const http::Request&,
    res:               const http::Response&,
    elapsed_ms:        u64,
    dl_bytes_override: i64,
    ul_bytes_override: i64,
    raw_output:        bool,
    out:               B&,
) {
    var rem = fmt;
    while rem.len > 0 {
        let after_nl, is_nl = rem.strip_prefix("\\n");
        if is_nl {
            out.push('\n');
            rem = after_nl;
            continue;
        }
        let after_tab, is_tab = rem.strip_prefix("\\t");
        if is_tab {
            out.push('\t');
            rem = after_tab;
            continue;
        }
        let after_open, is_var = rem.strip_prefix("%{");
        guard is_var else {
            out.push(rem[0]);
            rem = rem[1..];
            continue;
        }
        let var_name, after_brace, has_close = after_open.split_once_byte('}');
        if has_close && var_name.len > 0 {
            append_write_out_var(
                var_name, sess, req, res, elapsed_ms, dl_bytes_override, ul_bytes_override, raw_output, out,
            );
            rem = after_brace;
            continue;
        }
        out.push(rem[0]);
        rem = rem[1..];
    }
}

fn append_verbose_wire_summary(
    cfg:  const CliConfig&,
    sess: const client::Client&,
    res:  const http::Response&,
    out:  u8[>..]&,
) {
    out.append(c_seq(ANSI_DIM, cfg.no_color));
    out.append("* Wire: ");
    if sess.last_remote_ip.len > 0 {
        append_cli_text(sess.last_remote_ip[..], cfg.raw_output, out);
        out.append(" | ");
    }
    append_cli_text(res.protocol[..], cfg.raw_output, out);
    if sess.last_tls_used {
        let alpn = if sess.last_tls_alpn.len > 0 { sess.last_tls_alpn[..] } else { "none" };
        out.append(" | TLS (ALPN: ");
        append_cli_text(alpn, cfg.raw_output, out);
        out.append(", Profile JA4: ");
        let ja4_fp = sess.ja4();
        sanitize_terminal_text(ja4_fp[..], out);
        out.push(')');
    } else {
        out.append(" | TLS: none");
    }
    if res.protocol[..].starts_with_fold("HTTP/2") {
        let ak_hash = sess.akamai_hash();
        out.append(" | Profile Akamai-H2: ");
        sanitize_terminal_text(ak_hash[..], out);
    }
    out.append(c_seq(ANSI_RESET, cfg.no_color));
    out.push('\n');
}

fn append_client_response_headers(
    cfg:               const CliConfig&,
    sess:              const client::Client&,
    res:               const http::Response&,
    elapsed_ms:        u64,
    dl_bytes_override: i64,
    out:               u8[>..]&,
) {
    if cfg.verbose && (!cfg.silent || cfg.show_error) {
        append_verbose_wire_summary(cfg, sess, res, out);
    }
    let nc = cfg.no_color;
    let sc_col = status_color(res.status_code, nc);
    out.append(c_seq(ANSI_BOLD, nc));
    append_cli_text(res.protocol[..], cfg.raw_output, out);
    out.push(' ');
    out.append(sc_col);
    res.status_code.format_i64_dec(out);
    out.push(' ');
    out.append(rfc::status_phrase(res.status_code));
    out.append(c_seq(ANSI_RESET, nc));

    if cfg.verbose {
        let dl_sz = if dl_bytes_override >= 0 { dl_bytes_override } else { res.body.len };
        out.append(c_seq(ANSI_DIM, nc));
        out.append(" (");
        elapsed_ms.format_u64_dec(out);
        out.append(" ms, ");
        dl_sz.format_i64_dec(out);
        out.append(" B");
        if res.redirect_count > 0 {
            out.append(", redirects: ");
            res.redirect_count.format_i64_dec(out);
        }
        out.push(')');
        out.append(c_seq(ANSI_RESET, nc));
    }
    out.push('\n');

    for &e in res.headers.entries {
        let h_name = res.headers.entry_name(e);
        let h_val = res.headers.entry_value(e);
        out.append(c_seq(ANSI_CYAN, nc));
        append_cli_text(h_name, cfg.raw_output, out);
        out.append(c_seq(ANSI_RESET, nc));
        out.append(": ");
        if cfg.verbose && is_redacted_diag_resp_header(h_name) {
            out.append("<redacted>");
        } else {
            append_cli_text(h_val, cfg.raw_output, out);
        }
        out.push('\n');
    }
    out.push('\n');
}

fn print_client_response(
    cfg:               const CliConfig&,
    sess:              const client::Client&,
    req:               const http::Request&,
    res:               const http::Response&,
    elapsed_ms:        u64,
    skip_body:         bool = false,
    dl_bytes_override: i64  = -1,
    ul_bytes_override: i64  = -1,
) {
    var out: u8[>..] = [];
    if cfg.show_headers {
        append_client_response_headers(cfg, sess, res, elapsed_ms, dl_bytes_override, out);
    }

    if !skip_body && cfg.output_file.len == 0 && !cfg.head_only && res.body.len > 0 {
        append_cli_text(res.body[..], cfg.raw_output, out);
        if out.len > 0 && out[out.len - 1] != '\n' { out.push('\n'); }
    }

    if cfg.write_out.len > 0 {
        format_write_out(
            cfg.write_out[..], sess, req, res, elapsed_ms, dl_bytes_override, ul_bytes_override, cfg.raw_output, out,
        );
    }
    if out.len > 0 { write_stdout(out); }
}

fn log_server_exchange(
    method:   const u8[:],
    url:      const u8[:],
    status:   i32,
    note:     const u8[:],
    no_color: bool,
) {
    var out: u8[>..] = [];
    out.append(c_seq(ANSI_DIM, no_color));
    out.append("[serve] ");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append(c_seq(ANSI_BOLD, no_color));
    sanitize_terminal_text(method, out);
    out.append(c_seq(ANSI_RESET, no_color));
    out.push(' ');
    sanitize_terminal_text(url, out);
    out.append(" -> ");
    out.append(status_color(status, no_color));
    status.format_i64_dec(out);
    out.push(' ');
    out.append(rfc::status_phrase(status));
    out.append(c_seq(ANSI_RESET, no_color));
    if note.len > 0 {
        out.append(c_seq(ANSI_DIM, no_color));
        out.append(" (");
        sanitize_terminal_text(note, out);
        out.push(')');
        out.append(c_seq(ANSI_RESET, no_color));
    }
    out.push('\n');
    write_stderr(out);
}

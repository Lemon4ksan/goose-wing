// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Streaming ANSI terminal formatter for HTTP status lines, headers, help text, and server logs.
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

fn append_help_client_core(out: u8[>..]&, no_color: bool) {
    out.append(c_seq(ANSI_CYAN, no_color));
    out.append("CLIENT USAGE (curl-compatible flags):\n");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append("  wing [FLAGS] <URL> [URL...]\n\n");
    out.append("  -X, --request <METHOD>     HTTP method (GET default; POST with -d/-F; PUT with -T)\n");
    out.append("  -G, --get                  Append -d / --data-urlencode data to URL query string\n");
    out.append("  -I, --head                 Send HEAD request and show response headers only\n");
    out.append("  -H, --header <H:V|H:|H;|@F> Set, remove (H:), send empty (H;), or load from @file\n");
    out.append("      --proxy-header <H: V>  Add header sent only to HTTP proxy\n");
    out.append("  -A, --user-agent <UA>      Override User-Agent header\n");
    out.append("  -e, --referer <URL>        Set Referer header\n");
    out.append("  -b, --cookie <DATA|FILE>   Send Cookie string ('k=v') or load Netscape cookie jar\n");
    out.append("  -c, --cookie-jar <FILE>    Write session cookies to Netscape cookie jar file\n");
    out.append("  -d, --data <BODY|@FILE|@-> Send body (strips CR/LF from @file; form-urlencoded)\n");
    out.append("      --data-binary <DATA>   Send body verbatim without stripping CR/LF\n");
    out.append("      --data-raw <DATA>      Send body literally without '@' file expansion\n");
    out.append("      --data-urlencode <VAL> URL-encode parameter (name=val, =val, name@file)\n");
    out.append("  -F, --form <NAME=VAL>      Send multipart/form-data (@file;type=...;filename=...)\n");
    out.append("      --form-string <N=V>    Send literal multipart/form-data field\n");
    out.append("  -T, --upload-file <FILE>   PUT file contents (or - from stdin) to target URL\n");
    out.append("      --json <JSON|@FILE>    Send JSON body with Content-Type & Accept headers\n");
    out.append("  -r, --range <RANGE>        Send byte range request (e.g. 0-499, 500-, -256)\n");
    out.append("  -C, --continue-at <OFF|->  Resume partial download at byte offset or '-' (size)\n");
    out.append("  -o, --output <FILE>        Write response body to file instead of stdout\n");
    out.append("  -O, --remote-name          Write response body to file named after URL tail\n");
    out.append("  -J, --remote-header-name   Use safe Content-Disposition filename when saving\n");
    out.append("  -D, --dump-header <FILE>   Write received HTTP response headers to file\n");
    out.append("      --max-filesize <N[kMG]> Abort with exit 63 if response exceeds byte limit\n");
    out.append("      --limit-rate <N[kMG]>  Throttle download rate in bytes/sec\n");
    out.append("  -N, --no-buffer            Stream response body directly to stdout unbuffered\n");
    out.append("  -#, --progress-bar         Show TTY progress bar on stderr\n");
    out.append("  -g, --globoff              Disable URL globbing ({a,b}, [1-10], [a-z])\n");
    out.append("  -:, --next                 Start a fresh transfer specification\n");
    out.append("  -K, --config <FILE|->      Read options from config file (or stdin '-')\n");
    out.append("  -q, --disable              Ignore ~/.wingrc default config file (first arg)\n");
    out.append("  -Z, --parallel             Execute multiple HTTP URLs concurrently (H2 mux)\n");
    out.append("      --parallel-max <N>     Maximum concurrent transfers for -Z (default: 50)\n\n");
}

fn append_help_auth_tls_engine(out: u8[>..]&, no_color: bool) {
    out.append(c_seq(ANSI_CYAN, no_color));
    out.append("AUTH, PROXY, PROTOCOL & ENGINE FLAGS:\n");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append("      --bearer <TOKEN>       Set Authorization: Bearer <TOKEN> (--oauth2-bearer)\n");
    out.append("      --bearer-file <FILE>   Read Bearer token from file (CR/LF trimmed)\n");
    out.append("  -u, --user <USER[:PASS]>   Set Digest / Basic credentials (--basic / --digest)\n");
    out.append("      --user-file <FILE>     Read USER:PASS credentials from file\n");
    out.append("  -n, --netrc                Read credentials from ~/.netrc (--netrc-optional)\n");
    out.append("      --netrc-file <FILE>    Specify alternate .netrc file\n");
    out.append("      --dpop-key <FILE>      Enable RFC 9449 DPoP proof signing (32B raw/64-hex)\n");
    out.append("      --http-sig-key <ID:F>  Enable RFC 9421 Ed25519 HTTP Message Signatures\n");
    out.append("  -x, --proxy <URL>          Use HTTP CONNECT or SOCKS5/5h proxy\n");
    out.append("  -U, --proxy-user <U[:P]>   Proxy authentication credentials\n");
    out.append("      --noproxy <HOSTS>      Comma-separated proxy bypass list\n");
    out.append("      --resolve <H:P:IP>     Pin host:port to IPv4/IPv6 in DNS cache\n");
    out.append("      --connect-to <H:P:H:P> Remap TCP connect host/port keeping Host & SNI\n");
    out.append("      --interface <IP>       Bind outbound sockets to local IP address\n");
    out.append("  -m, --max-time <SEC>       Total transfer timeout (--connect/tls/read/write)\n");
    out.append("      --max-redirs <N>       Maximum redirects to follow (default: 10)\n");
    out.append("      --location-trusted     Forward credentials across cross-origin redirects\n");
    out.append("      --post301/302/303      Preserve POST method across 301/302/303 redirects\n");
    out.append("      --retry <N>            Retry on 5xx / transient errors (--retry-delay <S>)\n");
    out.append("  -0, --http1.0 / --http1.1 / --http2 / --h2c / --http3\n");
    out.append("  -4, --ipv4 / -6, --ipv6    Restrict DNS address family\n");
    out.append("      --doh <URL> / --dot <HOST> / --ech\n");
    out.append("      --impersonate <NAME>   Browser profile: wing|chrome|firefox|safari|none\n");
    out.append("      --tlsv1.2 / --tlsv1.3 / --tls-backend <auto|pure|system>\n");
    out.append("      --pq-hybrid            Enable post-quantum hybrid key exchange\n");
    out.append("      --keylog <FILE>        Write TLS keylog (or SSLKEYLOGFILE env)\n");
    out.append("      --crlfile <FILE>       Check server cert revocation against CRL\n");
    out.append("      --cert-status          Require OCSP stapling response\n");
    out.append("      --early-data / --ktls / --no-sessionid / --no-alpn / --https-only\n");
    out.append("  -k, --insecure / --cacert <FILE> / --cert <FILE> / --key <FILE>\n");
    out.append("      --har <FILE|->         Export HAR 1.2 waterfall log JSON\n");
    out.append("      --hsts <FILE>          Load/save RFC 6797 HSTS cache\n");
    out.append("      --cache / --verify-digest / --strict-decoding\n");
    out.append("      --no-altsvc / --no-quic-race / --no-compression-dict / --no-keepalive\n");
    out.append("      --traceparent / --request-id <PREFIX>\n");
    out.append("      --sse                  Stream Server-Sent Events (--last-event-id <ID>)\n");
    out.append("  -L, --location / --no-follow / -f, --fail / --fail-with-body\n");
    out.append("  -s, --silent / -S, --show-error / -i, --include / -v, --verbose\n");
    out.append("  -w, --write-out <FMT|@F>   %{http_code}, %{json}, %{header_json}, %header{k},\n");
    out.append("                             %{speed_download}, %{ja4}, %{tls_alpn}, %{time_*}\n");
    out.append("      --raw / --no-color\n\n");
}

fn print_help(no_color: bool) {
    var out: u8[>..] = [];
    out.append(c_seq(ANSI_BOLD, no_color));
    out.append("wing");
    out.append(c_seq(ANSI_RESET, no_color));
    out.append(" - Goose-Wing HTTP/1.1, HTTP/2, HTTP/3, WS, SSE Client & Test Server\n\n");
    append_help_client_core(out, no_color);
    append_help_auth_tls_engine(out, no_color);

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
    no_color: bool,
    req:      const http::Request&,
) {
    var out: u8[>..] = [];
    out.append(c_seq(ANSI_DIM, no_color));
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
    out.append(c_seq(ANSI_RESET, no_color));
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

struct HeaderDisplayOpts {
    no_color:   bool = false,
    raw_output: bool = false,
    verbose:    bool = false,
    show_err:   bool = false,
}

fn append_verbose_timings_line(
    sess:       const client::Client&,
    elapsed_ms: u64,
    out:        u8[>..]&,
) {
    out.append("\n* Timings: dns=");
    append_us_as_seconds(max(sess.last_timings.dns_us, 0), out);
    out.append("s conn=");
    append_us_as_seconds(max(sess.last_timings.connect_us, 0), out);
    out.append("s tls=");
    append_us_as_seconds(max(sess.last_timings.ssl_us, 0), out);
    out.append("s ttfb=");
    append_us_as_seconds(max(sess.last_timings.wait_us, 0), out);
    out.append("s total=");
    let tot_us = if sess.last_total_us > 0 {
        sess.last_total_us
    } else {
        goose_core::mul_sat_u64(elapsed_ms, 1000) as i64
    };
    append_us_as_seconds(tot_us, out);
    out.push('s');
}

fn append_verbose_wire_summary(
    opts:       HeaderDisplayOpts,
    sess:       const client::Client&,
    res:        const http::Response&,
    elapsed_ms: u64,
    out:        u8[>..]&,
) {
    let no_color = opts.no_color;
    let raw_output = opts.raw_output;
    out.append(c_seq(ANSI_DIM, no_color));
    out.append("* Wire: ");
    if sess.last_remote_ip.len > 0 {
        append_cli_text(sess.last_remote_ip[..], raw_output, out);
        out.append(" | ");
    }
    append_cli_text(res.protocol[..], raw_output, out);
    if sess.last_tls_used {
        let alpn = if sess.last_tls_alpn.len > 0 { sess.last_tls_alpn[..] } else { "none" };
        out.append(" | TLS (ALPN: ");
        append_cli_text(alpn, raw_output, out);
        out.append(", JA4: ");
        let ja4_fp = sess.ja4();
        sanitize_terminal_text(ja4_fp[..], out);
        out.push(')');
    } else {
        out.append(" | TLS: none");
    }
    if res.protocol[..].starts_with_fold("HTTP/2") {
        let ak_hash = sess.akamai_hash();
        out.append(" | Akamai-H2: ");
        sanitize_terminal_text(ak_hash[..], out);
    }
    append_verbose_timings_line(sess, elapsed_ms, out);
    out.append(c_seq(ANSI_RESET, no_color));
    out.push('\n');
}

fn append_response_header_lines(
    opts:  HeaderDisplayOpts,
    res:   const http::Response&,
    arena: const http::OverflowArena&,
    out:   u8[>..]&,
) {
    let total = http::header_count_spill(res.headers, arena);
    for i in total {
        let e, ok = http::header_entry_at_spill(res.headers, arena, i);
        guard ok else { continue; }
        let h_name = http::entry_name_spill(res.headers, arena, e);
        let h_val = http::entry_value_spill(res.headers, arena, e);
        out.append(c_seq(ANSI_CYAN, opts.no_color));
        append_cli_text(h_name, opts.raw_output, out);
        out.append(c_seq(ANSI_RESET, opts.no_color));
        out.append(": ");
        if opts.verbose && is_redacted_diag_resp_header(h_name) {
            out.append("<redacted>");
        } else {
            append_cli_text(h_val, opts.raw_output, out);
        }
        out.push('\n');
    }
}

fn append_client_response_headers(
    opts:              HeaderDisplayOpts,
    sess:              const client::Client&,
    res:               const http::Response&,
    arena:             const http::OverflowArena&,
    elapsed_ms:        u64,
    dl_bytes_override: i64,
    out:               u8[>..]&,
) {
    let no_color = opts.no_color;
    let raw_output = opts.raw_output;
    let verbose = opts.verbose;
    if verbose && opts.show_err {
        append_verbose_wire_summary(opts, sess, res, elapsed_ms, out);
    }
    let sc_col = status_color(res.status_code, no_color);
    out.append(c_seq(ANSI_BOLD, no_color));
    append_cli_text(res.protocol[..], raw_output, out);
    out.push(' ');
    out.append(sc_col);
    res.status_code.format_i64_dec(out);
    out.push(' ');
    out.append(rfc::status_phrase(res.status_code));
    out.append(c_seq(ANSI_RESET, no_color));

    if verbose {
        let dl_sz = if dl_bytes_override >= 0 { dl_bytes_override } else { res.body.len };
        out.append(c_seq(ANSI_DIM, no_color));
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
        out.append(c_seq(ANSI_RESET, no_color));
    }
    out.push('\n');

    append_response_header_lines(opts, res, arena, out);
    out.push('\n');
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

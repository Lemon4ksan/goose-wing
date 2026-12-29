// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Command-line argument structures and parser for the standalone wing CLI.
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.0";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;

// Top-level execution mode selected from the leading CLI arguments in parse_cli_args.
// Default in CliConfig is Help, which prints usage when argv has no command or -h/--help.
enum CliMode {
    // Print CLI usage text and exit without opening sockets. Also the default mode.
    Help,
    // Print build/version information and exit (triggered by "version", "-V", or "--version").
    Version,
    // Perform an outbound HTTP/HTTPS/WS request (default whenever the first arg is not a built-in verb).
    Client,
    // Run the local HTTP server using --route/--file rules (triggered by "serve" or "server").
    Serve,
}

struct HeaderPair {
    name:  u8[..128]  = [],
    value: u8[..1024] = [],
}

struct ResolveEntry {
    host: u8[..128] = [],
    port: u16       = 0,
    ip:   u8[..64]  = [],
}

struct FormFieldSpec {
    name:         u8[..128]  = [],
    value:        u8[..1024] = [],
    filename:     u8[..256]  = [],
    content_type: u8[..128]  = [],
    is_file:      bool       = false,
}

struct CliConfig {
    mode:                  CliMode             = CliMode.Help,
    method:                u8[..16]            = "GET",
    has_explicit_m:        bool                = false,
    get_query_mode:        bool                = false,
    head_only:             bool                = false,
    fail_on_error:         bool                = false,
    fail_with_body:        bool                = false,
    silent:                bool                = false,
    show_error:            bool                = false,
    url:                   u8[..2048]          = [],
    has_body:              bool                = false,
    upload_file:           u8[..512]           = [],
    output_file:           u8[..512]           = [],
    dump_header_file:      u8[..512]           = [],
    remote_name:           bool                = false,
    user_agent:            u8[..256]           = [],
    referer:               u8[..512]           = [],
    range_spec:            u8[..128]           = [],
    resume_from:           i64                 = 0,
    auto_resume:           bool                = false,
    cookie_header:         u8[..1024]          = [],
    cookie_jar_in:         u8[..512]           = [],
    cookie_jar_out:        u8[..512]           = [],
    cacert_file:           u8[..512]           = [],
    cert_file:             u8[..512]           = [],
    key_file:              u8[..512]           = [],
    doh_url:               u8[..512]           = [],
    dot_host:              u8[..256]           = [],
    write_out:             u8[..256]           = [],
    headers:               HeaderPair[..16]    = [],
    resolves:              ResolveEntry[..8]   = [],
    form_fields:           FormFieldSpec[..16] = [],
    bearer_token:          u8[..4096]          = [],
    basic_user:            u8[..64]            = [],
    basic_pass:            u8[..64]            = [],
    proxy_url:             u8[..256]           = [],
    no_proxy:              u8[..512]           = [],
    timeout_ms:            i64                 = 10000,
    connect_timeout_ms:    i64                 = 0,
    max_redirects:         i64                 = 10,
    max_retries:           i32                 = 0,
    follow_redirects:      bool                = true,
    insecure_tls:          bool                = false,
    http1_0:               bool                = false,
    http2:                 bool                = false,
    http2_prior:           bool                = false,
    http1_1_only:          bool                = false,
    http3:                 bool                = false,
    ip_family:             net::IpFamily       = net::IpFamily.Auto,
    enable_doh:            bool                = false,
    enable_dot:            bool                = false,
    enable_ech:            bool                = false,
    compressed:            bool                = true,
    show_headers:          bool                = false,
    verbose:               bool                = false,
    no_color:              bool                = false,
    raw_profile:           bool                = false,
    raw_output:            bool                = false,
    ssrf_guard:            bool                = false,
    allow_loopback:        bool                = false,
    allow_remote_shutdown: bool                = false,
    bind_host:             u8[..64]            = "127.0.0.1",
    port:                  u16                 = 8080,
    max_reqs:              u64                 = 0,
    scenario_file:         u8[..512]           = [],
    inline_routes:         u8[..512][..32]     = [],
    err_msg:               u8[..256]           = [],
    body:                  u8[>..]             = [],
}

fn set_cli_error(cfg: CliConfig&, msg: const u8[:], arg: const u8[:] = "") -> bool {
    let _ = cfg.err_msg.try_set(msg);
    let mark = cfg.err_msg.len;
    if arg.len > 0 && !(cfg.err_msg.try_append(": ") && cfg.err_msg.try_append(arg)) {
        cfg.err_msg.resize(mark);
    }
    return false;
}

// Parses a `-H / --header "Name: Value"` argument into `cfg.headers`.
//
// Example:
//   raw = "Accept: application/json"
//   returns: true, pushes HeaderPair { name: "Accept", value: "application/json" }
fn parse_header_flag(raw: const u8[:], cfg: CliConfig&) -> bool {
    let raw_name, raw_val, has_col = raw.split_once_byte(':');
    guard has_col && raw_name.len > 0 else {
        return set_cli_error(cfg, "invalid header format, expected 'Name: Value'");
    }
    let name = raw_name.trim_lws();
    let val = raw_val.trim_lws();
    guard http::is_valid_header_name(name) && http::is_valid_header_value(val) else {
        return set_cli_error(cfg, "invalid header name or value");
    }
    var pair = HeaderPair { .. };
    guard pair.name.try_set(name) && pair.value.try_set(val) else {
        return set_cli_error(cfg, "header name or value exceeds buffer capacity");
    }
    guard cfg.headers.try_push(pair) else {
        return set_cli_error(cfg, "too many -H headers (max 16)");
    }
    return true;
}

fn load_headers_from_text(content: const u8[:], cfg: CliConfig&) -> bool {
    var tok = goose_core::make_byte_tokenizer(content, '\n');
    loop {
        let line, has_more = goose_core::token_next(tok);
        guard has_more else { break; }
        let trimmed = line.trim_end_byte('\r').trim_lws();
        if trimmed.len > 0 && trimmed[0] != '#' {
            guard parse_header_flag(trimmed, cfg) else { return false; }
        }
    }
    return true;
}

// Loads `-H @filename` header lines or a single inline `Name: Value` header.
fn apply_header_or_file_flag(raw: const u8[:], cfg: CliConfig&) -> bool {
    if raw.len > 1 && raw[0] == '@' {
        let path = raw[1..];
        var content: u8[>..] = [];
        guard read_file(path, content) else {
            return set_cli_error(cfg, "cannot read header file", path);
        }
        return load_headers_from_text(content[..], cfg);
    }
    return parse_header_flag(raw, cfg);
}

// Parses a `-u / --user "user:password"` Basic/Digest Auth argument into `cfg`.
//
// Example:
//   raw = "admin:secret123"
//   returns: true, sets cfg.basic_user = "admin", cfg.basic_pass = "secret123"
fn parse_user_flag(raw: const u8[:], cfg: CliConfig&) -> bool {
    let user, pass, has_col = raw.split_once_byte(':');
    guard has_col && user.len > 0 else {
        return set_cli_error(cfg, "invalid -u credentials, expected 'user:password'");
    }
    guard cfg.basic_user.try_set(user) && cfg.basic_pass.try_set(pass) else {
        return set_cli_error(cfg, "credentials exceed capacity");
    }
    return true;
}

fn load_secret_file(path: const u8[:], out: u8[>..]&, cfg: CliConfig&) -> bool {
    out.clear();
    guard path.len > 0 && read_file(path, out) else {
        return set_cli_error(cfg, "cannot read secret file", path);
    }
    return true;
}

fn normalize_noproxy_host(raw: const u8[:]) -> const u8[:] {
    var h = raw.trim_lws();
    if h.len >= 2 && h[0] == '[' {
        let close_br = h.index_of_byte(']');
        if close_br > 1 {
            h = h[1..close_br];
        }
    } else {
        let host_part, port_part, has_col = h.split_once_byte(':');
        if has_col && host_part.len > 0 && !port_part.contains_byte(':') {
            h = host_part;
        }
    }
    return h.trim_end_byte('.');
}

fn host_matches_noproxy_token(host: const u8[:], token: const u8[:]) -> bool {
    let clean = token.trim_lws();
    guard clean.len > 0 else { return false; }
    if clean == "*" { return true; }
    let raw_dom = if clean[0] == '.' { clean[1..] } else { clean };
    let dom = normalize_noproxy_host(raw_dom);
    let norm_host = normalize_noproxy_host(host);
    guard dom.len > 0 && norm_host.len > 0 else { return false; }
    if norm_host.eq_ascii_fold(dom) { return true; }
    if norm_host.len > dom.len {
        let suffix_start = goose_core::sub_sat_i64(norm_host.len, dom.len);
        let dot_pos = goose_core::sub_sat_i64(suffix_start, 1);
        if norm_host[dot_pos] == '.' && norm_host[suffix_start..].eq_ascii_fold(dom) {
            return true;
        }
    }
    return false;
}

// Splits the leading `host:` or `[host]:` prefix from a `--resolve` value.
//
// Example:
//   raw = "[::1]:443:127.0.0.1"
//   returns: "::1", "443:127.0.0.1", true
fn split_resolve_host(raw: const u8[:]) -> const u8[:], const u8[:], bool {
    if raw.len >= 3 && raw[0] == '[' {
        let host_part, after_br, has_br = raw[1..].split_once_byte(']');
        guard has_br && host_part.len > 0 && after_br.len >= 2 && after_br[0] == ':' else {
            return "", "", false;
        }
        return host_part, after_br[1..], true;
    }
    let host_part, rest, has_c1 = raw.split_once_byte(':');
    guard has_c1 && host_part.len > 0 && rest.len > 0 else { return "", "", false; }
    return host_part, rest, true;
}

// Parses curl-style `--resolve host:port:ip` entry (supports IPv4 and IPv6).
//
// Example:
//   raw = "example.com:443:[::1]"
//   returns: true, pushes ResolveEntry { host: "example.com", port: 443, ip: "::1" }
fn parse_resolve_flag(raw: const u8[:], cfg: CliConfig&) -> bool {
    let host_part, rest, has_host = split_resolve_host(raw);
    guard has_host else {
        return set_cli_error(cfg, "invalid --resolve format, expected 'host:port:ip'", raw);
    }
    let port_part, ip_part, has_c2 = rest.split_once_byte(':');
    guard has_c2 && port_part.len > 0 && ip_part.len > 0 else {
        return set_cli_error(cfg, "invalid --resolve format, expected 'host:port:ip'", raw);
    }
    let port_u64, ok_p = port_part.parse_u64_dec();
    let _, ok_ip = url::parse_ip_addr(ip_part);
    guard ok_p && port_u64 > 0 && port_u64 <= 65535 && ok_ip else {
        return set_cli_error(cfg, "invalid port or IP address in --resolve", raw);
    }
    let ip_clean = if ip_part.len >= 2 && ip_part[0] == '[' && ip_part[ip_part.len - 1] == ']' {
        ip_part[1..ip_part.len - 1]
    } else {
        ip_part
    };
    var entry = ResolveEntry { port: port_u64 as u16, .. };
    guard entry.host.try_set(host_part) && entry.ip.try_set(ip_clean) else {
        return set_cli_error(cfg, "--resolve host or IP exceeds capacity");
    }
    guard cfg.resolves.try_push(entry) else {
        return set_cli_error(cfg, "too many --resolve entries (max 8)");
    }
    return true;
}

fn apply_form_modifiers(modifiers: const u8[:], field: FormFieldSpec&) -> bool {
    var rem_mod = modifiers;
    while rem_mod.len > 0 {
        let item, tail, _ = rem_mod.split_once_byte(';');
        rem_mod = tail;
        let trimmed = item.trim_lws();
        if trimmed.starts_with_fold("type=") && trimmed.len >= 5 {
            let ct_val = trimmed[5..];
            guard http::is_valid_header_value(ct_val) && field.content_type.try_set(ct_val) else {
                return false;
            }
        } else if trimmed.starts_with_fold("filename=") && trimmed.len >= 9 {
            let fn_val = trimmed[9..];
            guard http::is_valid_header_value(fn_val) && field.filename.try_set(fn_val) else {
                return false;
            }
        }
    }
    return true;
}

// Parses a curl-style `-F / --form` specification (`name=value` or `name=@file;type=...;filename=...`).
//
// Example:
//   raw = "avatar=@photo.png;type=image/png;filename=avatar.png"
//   returns: true, pushes FormFieldSpec { name: "avatar", value: "photo.png", is_file: true, ... }
fn parse_form_flag(raw: const u8[:], cfg: CliConfig&, literal_only: bool = false) -> bool {
    let name_part, rhs_raw, has_eq = raw.split_once_byte('=');
    guard has_eq && name_part.len > 0 else {
        return set_cli_error(cfg, "invalid -F form field, expected 'name=value'", raw);
    }

    var field = FormFieldSpec { .. };
    guard field.name.try_set(name_part) else {
        return set_cli_error(cfg, "-F field name too long");
    }

    var rhs = rhs_raw;
    var modifiers = rhs[rhs.len..];
    if !literal_only {
        let lhs, mod_tail, has_semi = rhs.split_once_byte(';');
        if has_semi {
            rhs = lhs;
            modifiers = mod_tail;
        }
    }

    if !literal_only && rhs.len > 0 && rhs[0] == '@' {
        field.is_file = true;
        let fpath = rhs[1..];
        let base_fn = extract_path_basename(fpath);
        guard fpath.len > 0 && field.value.try_set(fpath) && field.filename.try_set(base_fn[..]) else {
            return set_cli_error(cfg, "-F file path invalid or too long");
        }
    } else {
        guard field.value.try_set(rhs) else {
            return set_cli_error(cfg, "-F value too long");
        }
    }

    guard apply_form_modifiers(modifiers, field) else {
        return set_cli_error(cfg, "invalid -F modifier");
    }
    guard cfg.form_fields.try_push(field) else {
        return set_cli_error(cfg, "too many -F form fields (max 16)");
    }
    if !cfg.has_explicit_m {
        let _ = cfg.method.try_set("POST");
    }
    return true;
}

fn read_source_bytes(raw: const u8[:], allow_at_file: bool, out: u8[>..]&, cfg: CliConfig&) -> bool {
    out.clear();
    if allow_at_file && raw.len > 0 && raw[0] == '@' {
        let path = raw[1..];
        guard path.len > 0 else {
            return set_cli_error(cfg, "empty payload file path");
        }
        if path == "-" {
            read_stdin(out);
            return true;
        }
        guard read_file(path, out) else {
            return set_cli_error(cfg, "cannot read payload file", path);
        }
        return true;
    }
    out.append(raw);
    return true;
}

fn load_data_arg(raw: const u8[:], allow_at_file: bool, cfg: CliConfig&) -> bool {
    var chunk: u8[>..] = [];
    guard read_source_bytes(raw, allow_at_file, chunk, cfg) else { return false; }
    if cfg.has_body && cfg.body.len > 0 {
        cfg.body.push('&');
    }
    cfg.body.append(chunk[..]);
    cfg.has_body = true;
    return true;
}

fn append_percent_encoded_bytes<B>(src: const u8[:], out: B&) {
    for &b in src {
        if goose_core::is_uri_unreserved(b) {
            out.push(b);
        } else {
            out.push('%');
            goose_core::format_u8_hex(b, out, true);
        }
    }
}

// Encodes a `--data-urlencode` item (`name=val`, `=val`, `name@file`, `@file`) into `cfg.body`.
fn apply_data_urlencode_arg(raw: const u8[:], cfg: CliConfig&) -> bool {
    var prefix_name = raw[..0];
    var source_part = raw;
    var is_file_ref = false;

    let eq_idx = raw.index_of_byte('=');
    let at_idx = raw.index_of_byte('@');

    if eq_idx >= 0 && eq_idx <= raw.len && (at_idx < 0 || eq_idx < at_idx) {
        let eq_next = eq_idx + 1;
        guard eq_next >= 0 && eq_next <= raw.len else { return false; }
        prefix_name = raw[0..eq_idx];
        source_part = raw[eq_next..];
    } else if at_idx >= 0 && at_idx <= raw.len {
        prefix_name = raw[0..at_idx];
        source_part = raw[at_idx..];
        is_file_ref = true;
    }

    var raw_bytes: u8[>..] = [];
    guard read_source_bytes(source_part, is_file_ref, raw_bytes, cfg) else { return false; }

    if cfg.has_body && cfg.body.len > 0 {
        cfg.body.push('&');
    }
    if prefix_name.len > 0 {
        cfg.body.append(prefix_name);
        cfg.body.push('=');
    }
    append_percent_encoded_bytes(raw_bytes[..], cfg.body);
    cfg.has_body = true;
    if !cfg.has_explicit_m && !cfg.get_query_mode {
        let _ = cfg.method.try_set("POST");
    }
    return true;
}

// Single-pass URL percent-decoder rejecting raw NULs, `%00`, and malformed `%XX` escapes.
//
// Example:
//   raw = "dir%2Fhello%20world.txt", out = []
//   returns: true, out = "dir/hello world.txt"
fn single_percent_decode_strict<B>(raw: const u8[:], out: B&) -> bool {
    out.clear();
    var rem = raw;
    while rem.len > 0 {
        let b = rem[0];
        guard b != 0 else {
            out.clear();
            return false;
        }
        if b == '%' {
            guard rem.len >= 3 else {
                out.clear();
                return false;
            }
            let hi = goose_core::hex_digit_to_val(rem[1]);
            let lo = goose_core::hex_digit_to_val(rem[2]);
            guard hi >= 0 && lo >= 0 else {
                out.clear();
                return false;
            }
            let dec = ((hi << 4) | lo) as u8;
            guard dec != 0 && out.try_push(dec) else {
                out.clear();
                return false;
            }
            rem = rem[3..];
            continue;
        }
        guard out.try_push(b) else {
            out.clear();
            return false;
        }
        rem = rem[1..];
    }
    return true;
}

fn is_safe_basename_segment(seg: const u8[:]) -> bool {
    guard seg.len > 0 && seg[0] != '.' && seg[0] != ' ' else { return false; }
    return goose_path::validate_out_vfs_segment(seg, 256) == goose_path::Error.Ok;
}

// Decodes `%XX` once, strips directories up to the last `/` or `\`, and validates the basename.
//
// Example:
//   clean = "dir%2F..%2Fnotes.txt"
//   returns: "notes.txt"
fn extract_path_basename(clean: const u8[:]) -> u8[..256] {
    var fallback: u8[..256] = "index.html";
    guard clean.len > 0 && !goose_core::ends_with(clean, "/") && !goose_core::ends_with(clean, "\\") else {
        return fallback;
    }
    var decoded: u8[..512] = [];
    guard single_percent_decode_strict(clean, decoded) else {
        return fallback;
    }
    let dec_view = decoded[..];
    guard dec_view.len > 0 && !goose_core::ends_with(dec_view, "/") && !goose_core::ends_with(dec_view, "\\") else {
        return fallback;
    }
    for &b in decoded {
        if b == '\\' { b = '/'; }
    }
    let seg = goose_path::basename(decoded[..]);
    var out: u8[..256] = [];
    guard is_safe_basename_segment(seg) && out.try_set(seg) else {
        return fallback;
    }
    return out;
}

// Extracts a safe local filename from a URL or path for `-O / --remote-name`.
//
// Example:
//   url = "https://raw.githubusercontent.com/github/gitignore/main/Go.gitignore?raw=1"
//   returns: "Go.gitignore"
fn extract_remote_filename(url: const u8[:]) -> u8[..256] {
    let clean_q, _, _ = url.split_once_byte('?');
    let clean_h, _, _ = clean_q.split_once_byte('#');
    var clean = clean_h;

    let _, after_scheme, has_scheme = clean.split_once("://");
    if has_scheme {
        let _, path_part, has_slash = after_scheme.split_once_byte('/');
        if !has_slash {
            var fallback: u8[..256] = "index.html";
            return fallback;
        }
        clean = path_part;
    }
    return extract_path_basename(clean);
}

fn apply_cli_output_bool_flag(tok: const cli::Token&, cfg: CliConfig&) -> bool {
    if cli::match_flag(tok, "verbose", 'v') {
        cfg.verbose = true;
        cfg.show_headers = true;
        return true;
    }
    if cli::match_flag(tok, "include", 'i') {
        cfg.show_headers = true;
        return true;
    }
    if cli::match_flag(tok, "head", 'I') {
        cfg.head_only = true;
        cfg.show_headers = true;
        if !cfg.has_explicit_m { let _ = cfg.method.try_set("HEAD"); }
        return true;
    }
    if cli::match_flag(tok, "silent", 's') {
        cfg.silent = true;
        return true;
    }
    if cli::match_flag(tok, "show-error", 'S') {
        cfg.show_error = true;
        return true;
    }
    if (cfg.mode == CliMode.Client && cli::match_flag(tok, "", 'f')) ||
        cli::match_flag(tok, "fail") {
        cfg.fail_on_error = true;
        cfg.fail_with_body = false;
        return true;
    }
    if cli::match_flag(tok, "fail-with-body") {
        cfg.fail_on_error = true;
        cfg.fail_with_body = true;
        return true;
    }
    return false;
}

fn apply_cli_protocol_bool_flag(tok: const cli::Token&, cfg: CliConfig&) -> bool {
    if cli::match_flag(tok, "insecure", 'k') {
        cfg.insecure_tls = true;
        return true;
    }
    if cli::match_flag(tok, "h2c") || cli::match_flag(tok, "http2-prior-knowledge") {
        cfg.http2_prior = true;
        cfg.http2 = true;
        cfg.http1_0 = false;
        cfg.http1_1_only = false;
        cfg.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http2") {
        cfg.http2 = true;
        cfg.http2_prior = false;
        cfg.http1_0 = false;
        cfg.http1_1_only = false;
        cfg.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http1.1") {
        cfg.http1_1_only = true;
        cfg.http1_0 = false;
        cfg.http2 = false;
        cfg.http2_prior = false;
        cfg.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http1.0", '0') {
        cfg.http1_0 = true;
        cfg.http1_1_only = false;
        cfg.http2 = false;
        cfg.http2_prior = false;
        cfg.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http3") || cli::match_flag(tok, "http3-only") {
        cfg.http3 = true;
        cfg.http1_0 = false;
        cfg.http1_1_only = false;
        cfg.http2 = false;
        cfg.http2_prior = false;
        return true;
    }
    if cli::match_flag(tok, "ipv4", '4') {
        cfg.ip_family = net::IpFamily.Ipv4Only;
        return true;
    }
    if cli::match_flag(tok, "ipv6", '6') {
        cfg.ip_family = net::IpFamily.Ipv6Only;
        return true;
    }
    if cli::match_flag(tok, "ech") {
        cfg.enable_ech = true;
        return true;
    }
    if cli::match_flag(tok, "compressed") || cli::match_flag(tok, "no-compressed") {
        cfg.compressed = cli::match_flag(tok, "compressed");
        return true;
    }
    if cli::match_flag(tok, "location", 'L') || cli::match_flag(tok, "no-follow") ||
        cli::match_flag(tok, "no-location") {
        cfg.follow_redirects = cli::match_flag(tok, "location", 'L');
        return true;
    }
    return false;
}

fn apply_cli_behavior_bool_flag(tok: const cli::Token&, cfg: CliConfig&) -> bool {
    if cli::match_flag(tok, "get", 'G') {
        cfg.get_query_mode = true;
        if !cfg.has_explicit_m { let _ = cfg.method.try_set("GET"); }
        return true;
    }
    if cli::match_flag(tok, "remote-name", 'O') {
        cfg.remote_name = true;
        return true;
    }
    if cli::match_flag(tok, "no-color") {
        cfg.no_color = true;
        return true;
    }
    if cli::match_flag(tok, "raw-profile") {
        cfg.raw_profile = true;
        return true;
    }
    if cli::match_flag(tok, "raw") {
        cfg.raw_output = true;
        return true;
    }
    if cli::match_flag(tok, "ssrf-guard") {
        cfg.ssrf_guard = true;
        return true;
    }
    if cli::match_flag(tok, "allow-loopback") {
        cfg.allow_loopback = true;
        return true;
    }
    if cli::match_flag(tok, "allow-remote-shutdown") {
        cfg.allow_remote_shutdown = true;
        return true;
    }
    return false;
}

fn apply_cli_boolean_flag(tok: const cli::Token&, cfg: CliConfig&) -> bool, bool {
    if !apply_cli_output_bool_flag(tok, cfg) &&
        !apply_cli_protocol_bool_flag(tok, cfg) &&
        !apply_cli_behavior_bool_flag(tok, cfg) {
        return false, false;
    }
    if cli::expect_no_value(tok) != cli::Error.Ok {
        return true, set_cli_error(cfg, "unexpected value for flag", tok.raw);
    }
    return true, true;
}

fn take_cli_opt_value<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> const u8[:], bool {
    let val, err = cli::take_value(sc, argv);
    if err == cli::Error.Ok { return val, true; }
    let msg = if err == cli::Error.MissingValue {
        "missing value for option"
    } else {
        "invalid value for option"
    };
    let _ = set_cli_error(cfg, msg, tok.raw);
    return "", false;
}

fn take_cli_str_opt<S, B>(
    sc:      cli::Scanner&,
    argv:    const S[:],
    tok:     const cli::Token&,
    cfg:     CliConfig&,
    dst:     B&,
    err_msg: const u8[:],
) -> bool, bool {
    let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
    guard ok else { return true, false; }
    return true, dst.try_set(val) || set_cli_error(cfg, err_msg);
}

fn apply_cookie_arg(val: const u8[:], cfg: CliConfig&) -> bool {
    if val.contains_byte('=') {
        if cfg.cookie_header.len > 0 {
            guard cfg.cookie_header.try_append("; ") else {
                return set_cli_error(cfg, "cookie header string too long");
            }
        }
        guard cfg.cookie_header.try_append(val) else {
            return set_cli_error(cfg, "cookie header string too long");
        }
        return true;
    }
    return cfg.cookie_jar_in.try_set(val) || set_cli_error(cfg, "cookie jar path too long");
}

fn apply_cli_io_string_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    if cli::match_flag(tok, "output", 'o') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.output_file, "output path too long");
    }
    if cli::match_flag(tok, "dump-header", 'D') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.dump_header_file, "dump-header path too long");
    }
    if cli::match_flag(tok, "cookie", 'b') {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        return true, ok && apply_cookie_arg(val, cfg);
    }
    if cli::match_flag(tok, "cookie-jar", 'c') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.cookie_jar_out, "cookie-jar path too long");
    }
    if cli::match_flag(tok, "write-out", 'w') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.write_out, "write-out format too long");
    }
    return false, false;
}

fn apply_cli_req_meta_string_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    if cli::match_flag(tok, "user-agent", 'A') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.user_agent, "User-Agent too long");
    }
    if cli::match_flag(tok, "referer", 'e') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.referer, "Referer too long");
    }
    if (cfg.mode == CliMode.Client && cli::match_flag(tok, "", 'r')) ||
        cli::match_flag(tok, "range") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.range_spec, "Range spec too long");
    }
    if cli::match_flag(tok, "resolve") {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        return true, ok && parse_resolve_flag(val, cfg);
    }
    if cli::match_flag(tok, "request", 'X') {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        guard ok else { return true, false; }
        guard cfg.method.try_set(val) else { return true, set_cli_error(cfg, "method too long"); }
        cfg.has_explicit_m = true;
        return true, true;
    }
    return false, false;
}

fn apply_cli_secret_file_opt(is_bearer: bool, val: const u8[:], cfg: CliConfig&) -> bool {
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard load_secret_file(val, raw, cfg) else { return false; }
    let trimmed = raw[..].trim_end_bytes("\r\n");
    if is_bearer {
        guard trimmed.len > 0 else { return set_cli_error(cfg, "bearer token file is empty"); }
        return cfg.bearer_token.try_set(trimmed) || set_cli_error(cfg, "token too long");
    }
    return parse_user_flag(trimmed, cfg);
}

fn apply_cli_auth_or_serve_string_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    if cli::match_flag(tok, "header", 'H') {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        return true, ok && apply_header_or_file_flag(val, cfg);
    }
    if cli::match_flag(tok, "bearer") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.bearer_token, "token too long");
    }
    if cli::match_flag(tok, "bearer-file") || cli::match_flag(tok, "user-file") {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        return true, ok && apply_cli_secret_file_opt(cli::match_flag(tok, "bearer-file"), val, cfg);
    }
    if cli::match_flag(tok, "user", 'u') {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        return true, ok && parse_user_flag(val, cfg);
    }
    if cli::match_flag(tok, "proxy", 'x') {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.proxy_url, "proxy URL too long");
    }
    if cli::match_flag(tok, "noproxy") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.no_proxy, "noproxy list too long");
    }
    if cli::match_flag(tok, "cacert") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.cacert_file, "cacert path too long");
    }
    if cli::match_flag(tok, "cert") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.cert_file, "cert path too long");
    }
    if cli::match_flag(tok, "key") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.key_file, "key path too long");
    }
    if cli::match_flag(tok, "doh") {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        guard ok else { return true, false; }
        cfg.enable_doh = true;
        guard val.len > 0 && val.len <= 256 else {
            return true, set_cli_error(cfg, "DoH URL invalid or exceeds 256 bytes");
        }
        return true, cfg.doh_url.try_set(val) || set_cli_error(cfg, "DoH URL too long");
    }
    if cli::match_flag(tok, "dot") {
        let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
        guard ok else { return true, false; }
        cfg.enable_dot = true;
        guard val.len > 0 && val.len <= 128 else {
            return true, set_cli_error(cfg, "DoT host invalid or exceeds 128 bytes");
        }
        return true, cfg.dot_host.try_set(val) || set_cli_error(cfg, "DoT host too long");
    }
    if cli::match_flag(tok, "host") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.bind_host, "host too long");
    }
    if (cfg.mode == CliMode.Serve && cli::match_flag(tok, "", 'f')) ||
        cli::match_flag(tok, "file") {
        return take_cli_str_opt(sc, argv, tok, cfg, cfg.scenario_file, "file path too long");
    }
    return false, false;
}

fn apply_cli_string_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    let m1, ok1 = apply_cli_io_string_opt(sc, argv, tok, cfg);
    if m1 { return true, ok1; }
    let m2, ok2 = apply_cli_req_meta_string_opt(sc, argv, tok, cfg);
    if m2 { return true, ok2; }
    return apply_cli_auth_or_serve_string_opt(sc, argv, tok, cfg);
}

fn apply_cli_data_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    let is_data = cli::match_flag(tok, "data", 'd') || cli::match_flag(tok, "data-ascii") ||
        cli::match_flag(tok, "data-binary");
    let is_raw = cli::match_flag(tok, "data-raw");
    let is_enc = cli::match_flag(tok, "data-urlencode");
    let is_json = cli::match_flag(tok, "json");
    guard is_data || is_raw || is_enc || is_json else { return false, false; }
    let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
    guard ok else { return true, false; }
    if is_enc { return true, apply_data_urlencode_arg(val, cfg); }
    guard load_data_arg(val, !is_raw, cfg) else { return true, false; }
    if !cfg.has_explicit_m && (is_json || !cfg.get_query_mode) {
        let _ = cfg.method.try_set("POST");
    }
    if is_json {
        return true, parse_header_flag("Content-Type: application/json", cfg) &&
            parse_header_flag("Accept: application/json", cfg);
    }
    return true, true;
}

fn apply_upload_file_opt(val: const u8[:], cfg: CliConfig&) -> bool {
    let clean_val = val.trim_start_byte('@');
    guard clean_val.len > 0 && cfg.upload_file.try_set(clean_val) else {
        return set_cli_error(cfg, "upload-file path invalid or too long");
    }
    if clean_val == "-" {
        guard load_data_arg("@-", true, cfg) else { return false; }
    }
    if !cfg.has_explicit_m { let _ = cfg.method.try_set("PUT"); }
    return true;
}

fn apply_route_opt(val: const u8[:], cfg: CliConfig&) -> bool {
    var r_buf: u8[..512] = [];
    guard r_buf.try_set(val) else {
        return set_cli_error(cfg, "route rule exceeds 512 chars");
    }
    guard cfg.inline_routes.try_push(r_buf) else {
        return set_cli_error(cfg, "too many --route definitions (max 32)");
    }
    return true;
}

fn apply_cli_upload_or_route_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    let is_form = cli::match_flag(tok, "form", 'F') || cli::match_flag(tok, "form-string");
    let is_upload = cli::match_flag(tok, "upload-file", 'T');
    let is_route = (cfg.mode == CliMode.Serve && cli::match_flag(tok, "", 'r')) ||
        cli::match_flag(tok, "route");
    guard is_form || is_upload || is_route else { return false, false; }
    let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
    guard ok else { return true, false; }
    if is_form { return true, parse_form_flag(val, cfg, cli::match_flag(tok, "form-string")); }
    if is_upload { return true, apply_upload_file_opt(val, cfg); }
    return true, apply_route_opt(val, cfg);
}

fn apply_cli_payload_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    let m1, ok1 = apply_cli_data_opt(sc, argv, tok, cfg);
    if m1 { return true, ok1; }
    return apply_cli_upload_or_route_opt(sc, argv, tok, cfg);
}

// Parses positive decimal seconds (`"2"`, `"2.5"`, `"0.25"`) into milliseconds (`1..i64::MAX`).
//
// Example:
//   val = "2.5"
//   returns: 2500, true
fn parse_seconds_to_ms(val: const u8[:]) -> i64, bool {
    let int_part, frac_part, has_dot = val.split_once_byte('.');
    if !has_dot {
        let secs, err = cli::parse_u64_range(val, 1, 9223372036854775);
        guard err == cli::Error.Ok else { return 0, false; }
        return (secs as i64) * 1000, true;
    }
    guard frac_part.len > 0 else { return 0, false; }
    var secs: i64 = 0;
    if int_part.len > 0 {
        let parsed, err = cli::parse_u64_range(int_part, 0, 9223372036854775);
        guard err == cli::Error.Ok else { return 0, false; }
        secs = parsed as i64;
    }
    var frac_ms: i64 = 0;
    var scale:   i64 = 100;
    for b in frac_part {
        guard goose_core::is_ascii_digit(b) else { return 0, false; }
        if scale > 0 {
            frac_ms += (b - '0') * scale;
            scale /= 10;
        }
    }
    let ms = secs * 1000 + frac_ms;
    guard ms > 0 else { return 0, false; }
    return ms, true;
}

fn apply_continue_at_opt(val: const u8[:], cfg: CliConfig&) -> bool {
    if val == "-" {
        cfg.auto_resume = true;
        cfg.resume_from = 0;
        return true;
    }
    let off, err = cli::parse_u64_range(val, 0, 0x7FFFFFFFFFFFFFFF);
    guard err == cli::Error.Ok else {
        return set_cli_error(cfg, "invalid -C offset", val);
    }
    cfg.auto_resume = false;
    cfg.resume_from = off as i64;
    return true;
}

fn apply_parsed_numeric_val(tok: const cli::Token&, val: const u8[:], cfg: CliConfig&) -> bool {
    if cli::match_flag(tok, "continue-at", 'C') {
        return apply_continue_at_opt(val, cfg);
    }
    if cli::match_flag(tok, "max-time", 'm') || cli::match_flag(tok, "connect-timeout") {
        let ms, ok = parse_seconds_to_ms(val);
        guard ok else { return set_cli_error(cfg, "invalid timeout value", val); }
        if cli::match_flag(tok, "connect-timeout") {
            cfg.connect_timeout_ms = ms;
        } else {
            cfg.timeout_ms = ms;
        }
        return true;
    }
    let num, err = cli::parse_u64(val);
    guard err == cli::Error.Ok else { return set_cli_error(cfg, "invalid numeric option", val); }
    if cli::match_flag(tok, "timeout") {
        guard num > 0 && num <= 0x7FFFFFFFFFFFFFFF else {
            return set_cli_error(cfg, "invalid timeout value", val);
        }
        cfg.timeout_ms = num as i64;
        return true;
    }
    if cli::match_flag(tok, "retry") {
        guard num <= 16 else { return set_cli_error(cfg, "invalid retry count (0..16)", val); }
        cfg.max_retries = num as i32;
        return true;
    }
    if cli::match_flag(tok, "max-redirs") {
        guard num <= 64 else { return set_cli_error(cfg, "invalid --max-redirs (0..64)", val); }
        cfg.max_redirects = num as i64;
        return true;
    }
    if cli::match_flag(tok, "port", 'p') {
        guard num <= 65535 else { return set_cli_error(cfg, "invalid port (0..65535)", val); }
        cfg.port = num as u16;
        return true;
    }
    cfg.max_reqs = num;
    return true;
}

fn is_numeric_cli_flag(tok: const cli::Token&) -> bool {
    if cli::match_flag(tok, "continue-at", 'C') || cli::match_flag(tok, "timeout") ||
        cli::match_flag(tok, "max-time", 'm') || cli::match_flag(tok, "connect-timeout") {
        return true;
    }
    if cli::match_flag(tok, "retry") || cli::match_flag(tok, "max-redirs") {
        return true;
    }
    return cli::match_flag(tok, "port", 'p') || cli::match_flag(tok, "max-reqs", 'n');
}

fn apply_cli_numeric_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    cfg:  CliConfig&,
) -> bool, bool {
    guard is_numeric_cli_flag(tok) else { return false, false; }
    let val, ok = take_cli_opt_value(sc, argv, tok, cfg);
    guard ok else { return true, false; }
    return true, apply_parsed_numeric_val(tok, val, cfg);
}

fn assign_positional_url(arg: const u8[:], cfg: CliConfig&) -> bool {
    guard cfg.url.len == 0 else {
        return set_cli_error(cfg, "unexpected positional argument", arg);
    }
    let has_scheme = arg.starts_with_fold("http://") || arg.starts_with_fold("https://") ||
        arg.starts_with_fold("ws://") || arg.starts_with_fold("wss://");
    let prefix = if has_scheme { "" } else { "http://" };
    guard cfg.url.try_set(prefix) && cfg.url.try_append(arg) else {
        cfg.url.clear();
        return set_cli_error(cfg, "URL exceeds maximum length");
    }
    return true;
}

// Consumes one CLI option (and its value if paired) or positional URL from `sc`, returning `(done, ok)`.
//
// Example:
//   argv = ["wing", "-X", "POST", "https://example.com"], sc = new_scanner(1)
//   returns: false, true, cfg.method = "POST"
fn step_cli_arg<S>(sc: cli::Scanner&, argv: const S[:], cfg: CliConfig&) -> bool, bool {
    let tok = cli::next(sc, argv);
    if tok.kind == cli::TokenKind.End { return true, true; }
    if tok.kind == cli::TokenKind.Error {
        return true, set_cli_error(cfg, "invalid argument", tok.raw);
    }
    if tok.kind == cli::TokenKind.Positional {
        return false, assign_positional_url(tok.raw, cfg);
    }
    if cli::match_flag(tok, "help", 'h') {
        if cli::expect_no_value(tok) != cli::Error.Ok {
            return true, set_cli_error(cfg, "unexpected value for flag", tok.raw);
        }
        cfg.mode = CliMode.Help;
        return true, true;
    }
    let matched_b, ok_b = apply_cli_boolean_flag(tok, cfg);
    if matched_b { return false, ok_b; }
    let matched_s, ok_s = apply_cli_string_opt(sc, argv, tok, cfg);
    if matched_s { return false, ok_s; }
    let matched_p, ok_p = apply_cli_payload_opt(sc, argv, tok, cfg);
    if matched_p { return false, ok_p; }
    let matched_n, ok_n = apply_cli_numeric_opt(sc, argv, tok, cfg);
    if matched_n { return false, ok_n; }
    return true, set_cli_error(cfg, "unknown flag", tok.raw);
}

fn finalize_get_query_mode(cfg: CliConfig&) -> bool {
    guard cfg.get_query_mode else { return true; }
    if !cfg.has_explicit_m {
        let _ = cfg.method.try_set("GET");
    }
    if cfg.upload_file.len > 0 {
        if cfg.upload_file[..] != "-" {
            var up_bytes: u8[>..] = [];
            guard read_file(cfg.upload_file[..], up_bytes) else {
                return set_cli_error(cfg, "cannot read upload file", cfg.upload_file[..]);
            }
            if cfg.has_body && cfg.body.len > 0 && up_bytes.len > 0 {
                cfg.body.push('&');
            }
            cfg.body.append(up_bytes[..]);
            cfg.has_body = true;
        }
        cfg.upload_file.clear();
    }
    guard cfg.has_body && cfg.body.len > 0 else {
        cfg.has_body = false;
        return true;
    }
    let url_slice = cfg.url[..];
    let h_idx = url_slice.index_of_byte('#');
    let base_end = if h_idx >= 0 && h_idx <= url_slice.len { h_idx } else { url_slice.len };
    guard base_end >= 0 && base_end <= url_slice.len else { return false; }
    let sep: u8 = if url_slice[0..base_end].contains_byte('?') { '&' } else { '?' };
    let frag = if h_idx >= 0 && h_idx <= url_slice.len { url_slice[h_idx..] } else { "" };
    var rebuilt: u8[..2048] = [];
    guard rebuilt.try_set(url_slice[0..base_end]) && rebuilt.try_push(sep) &&
        rebuilt.try_append(cfg.body[..]) && rebuilt.try_append(frag) else {
        return set_cli_error(cfg, "URL + query string exceeds maximum length");
    }
    let _ = cfg.url.try_set(rebuilt[..]);
    cfg.body.clear();
    cfg.has_body = false;
    return true;
}

fn finalize_cli_config(cfg: CliConfig&) -> bool {
    if cfg.mode == CliMode.Client && cfg.url.len == 0 {
        return set_cli_error(cfg, "missing target URL (try 'wing --help')");
    }
    guard finalize_get_query_mode(cfg) else { return false; }
    if cfg.http2 && !cfg.http2_prior && cfg.url[..].starts_with_fold("http://") {
        cfg.http2_prior = true;
    }

    if cfg.remote_name && cfg.output_file.len == 0 && cfg.url.len > 0 {
        let fname = extract_remote_filename(cfg.url[..]);
        let _ = cfg.output_file.try_set(fname[..]);
    }
    return true;
}

// Parses command-line `argv` into `cfg`, selecting `Client`, `Serve`, `Help`, or `Version` mode.
//
// Example:
//   argv = ["wing", "-i", "https://api.github.com/zen"]
//   returns: true, cfg.mode = CliMode.Client, cfg.show_headers = true, cfg.url = "https://api.github.com/zen"
fn parse_cli_args<S>(argv: const S[:], cfg: CliConfig&) -> bool {
    if argv.len <= 1 {
        cfg.mode = CliMode.Help;
        return true;
    }

    var env_nc: u8[>..] = [];
    if env("NO_COLOR", env_nc) && env_nc.len > 0 {
        cfg.no_color = true;
    }

    var start_idx: i64 = 1;
    let first = argv[1];
    if first == "help" || first == "-h" || first == "--help" {
        cfg.mode = CliMode.Help;
        return true;
    }
    if first == "version" || first == "--version" || first == "-V" {
        cfg.mode = CliMode.Version;
        return true;
    }
    if first == "serve" || first == "server" {
        cfg.mode = CliMode.Serve;
        start_idx = 2;
    } else {
        cfg.mode = CliMode.Client;
    }

    var sc = cli::new_scanner(start_idx);
    var done = false;
    while !done {
        let step_done, ok = step_cli_arg(sc, argv, cfg);
        guard ok else { return false; }
        done = step_done;
    }
    return finalize_cli_config(cfg);
}

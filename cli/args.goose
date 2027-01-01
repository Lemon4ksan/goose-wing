// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Command-line argument parser populating unbounded `CliPlan` and compatibility `CliConfig`.
// ============================================================================
// CLI Argument Parser (cli/args.goose)
// ----------------------------------------------------------------------------
//   parse_cli_plan(argv, plan) -> [~/.wingrc] -> cli::Scanner -> TransferSpec[]
//     +-- --config / -K (depth <= 4, stdin '-')
//     +-- --next / -:   (starts isolated TransferSpec)
//     +-- URL globbing  ({a,b}, [01-05:step], [a-z]; skipped with -g/--globoff)
//   parse_cli_args(argv, cfg) -> parse_cli_plan(no_rc=true) -> project to CliConfig
//
// Usage:
//   var plan = CliPlan { .. };
//   defer zeroize_cli_plan(plan);
//   let ok = parse_cli_plan(argv, plan);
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

namespace core = wing_core;
namespace http = wing_http;
namespace net = wing_net;
namespace tls = wing_tls;

struct HeaderPair {
    name:  u8[..128]  = [],
    value: u8[..4096] = [],
}

struct FormFieldSpec {
    name:         u8[..128]  = [],
    value:        u8[..1024] = [],
    filename:     u8[..256]  = [],
    content_type: u8[..128]  = [],
    is_file:      bool       = false,
}

root struct CliConfig {
    mode:                  CliMode            = CliMode.Help,
    method:                u8[..16]           = "GET",
    has_explicit_m:        bool               = false,
    get_query_mode:        bool               = false,
    head_only:             bool               = false,
    fail_on_error:         bool               = false,
    fail_with_body:        bool               = false,
    silent:                bool               = false,
    show_error:            bool               = false,
    url:                   u8[..2048]         = [],
    has_body:              bool               = false,
    upload_file:           u8[..512]          = [],
    output_file:           u8[..512]          = [],
    dump_header_file:      u8[..512]          = [],
    remote_name:           bool               = false,
    user_agent:            u8[..256]          = [],
    referer:               u8[..512]          = [],
    range_spec:            u8[..128]          = [],
    resume_from:           i64                = 0,
    auto_resume:           bool               = false,
    cookie_header:         u8[..1024]         = [],
    cookie_jar_in:         u8[..512]          = [],
    cookie_jar_out:        u8[..512]          = [],
    cacert_file:           u8[..512]          = [],
    cert_file:             u8[..512]          = [],
    key_file:              u8[..512]          = [],
    doh_url:               u8[..512]          = [],
    dot_host:              u8[..256]          = [],
    write_out:             u8[..256]          = [],
    bearer_token:          u8[..4096]         = [],
    basic_user:            u8[..128]          = [],
    basic_pass:            u8[..128]          = [],
    proxy_url:             u8[..256]          = [],
    no_proxy:              u8[..512]          = [],
    timeout_ms:            i64                = DEFAULT_CLI_TIMEOUT_MS,
    connect_timeout_ms:    i64                = 0,
    max_redirects:         i64                = 10,
    max_retries:           i32                = 0,
    follow_redirects:      bool               = true,
    insecure_tls:          bool               = false,
    http1_0:               bool               = false,
    http2:                 bool               = false,
    http2_prior:           bool               = false,
    http1_1_only:          bool               = false,
    http3:                 bool               = false,
    ip_family:             net::IpFamily      = net::IpFamily.Auto,
    enable_doh:            bool               = false,
    enable_dot:            bool               = false,
    enable_ech:            bool               = false,
    compressed:            bool               = true,
    show_headers:          bool               = false,
    verbose:               bool               = false,
    no_color:              bool               = false,
    raw_profile:           bool               = false,
    raw_output:            bool               = false,
    ssrf_guard:            bool               = false,
    allow_loopback:        bool               = false,
    allow_remote_shutdown: bool               = false,
    bind_host:             u8[..64]           = "127.0.0.1",
    port:                  u16                = 8080,
    max_reqs:              u64                = 0,
    scenario_file:         u8[..512]          = [],
    err_msg:               u8[..256]          = [],
    headers:               HeaderPair[>..]    = [],
    resolves:              ResolveEntry[>..]  = [],
    form_fields:           FormFieldSpec[>..] = [],
    inline_routes:         u8[..512][>..]     = [],
    body:                  u8[>..]            = [],
}

root struct ParseCtx {
    cur:              TransferSpec  = TransferSpec { .. },
    pending_cfg_path: TextSpan      = TextSpan {},
    has_data_mode:    bool          = false,
    raw_urls:         TextSpan[>..] = [],
    raw_outputs:      TextSpan[>..] = [],
    body_buf:         u8[>..]       = [],
}

// ---- Shared Filename & Percent-Decoding Helpers ----------------------------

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

// ---- Timing & Credential Helpers -------------------------------------------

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
    let base_ms = secs * 1000;
    guard frac_ms <= goose_core::I64_MAX - base_ms else { return 0, false; }
    let ms = base_ms + frac_ms;
    guard ms > 0 else { return 0, false; }
    return ms, true;
}

// Splits the leading `host:` or `[host]:` prefix from a `--resolve` / `--connect-to` value.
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

// Splits `host:port` allowing optional empty host or port (`""`, `"443"`, `"[::1]:8443"`).
//
// Example:
//   raw = "[::1]:8443" -> returns "::1", 8443, true
fn split_host_and_opt_port(raw: const u8[:]) -> const u8[:], u16, bool {
    if raw.len == 0 { return "", 0, true; }
    if raw[0] == '[' {
        let host_part, after_br, has_br = raw[1..].split_once_byte(']');
        guard has_br && host_part.len > 0 else { return "", 0, false; }
        if after_br.len == 0 { return host_part, 0, true; }
        guard after_br[0] == ':' else { return "", 0, false; }
        if after_br.len == 1 { return host_part, 0, true; }
        let p_u64, ok_p = after_br[1..].parse_u64_dec();
        guard ok_p && p_u64 <= 65535 else { return "", 0, false; }
        return host_part, p_u64 as u16, true;
    }
    let host_part, port_part, has_col = raw.split_once_byte(':');
    if !has_col { return raw, 0, true; }
    if port_part.len == 0 { return host_part, 0, true; }
    let p_u64, ok_p = port_part.parse_u64_dec();
    guard ok_p && p_u64 <= 65535 else { return "", 0, false; }
    return host_part, p_u64 as u16, true;
}

// ---- Header, Form, Resolve, Connect-To, Data Parsers for CliPlan -----------

// Parses a `-H / --header` specification supporting `Name: Value`, `Name:` (remove),
// and `Name;` (send empty value), appending into `plan.headers`.
//
// Example:
//   raw = "User-Agent:" -> appends HeaderOp { name: "User-Agent", kind: HeaderOpKind.Remove }
fn parse_plan_header_flag(
    raw:      const u8[:],
    plan:     CliPlan&,
    is_proxy: bool,
) -> bool {
    let col_idx = raw.index_of_byte(':');
    if col_idx >= 0 && col_idx < raw.len {
        let name = raw[..col_idx].trim_lws();
        let val = raw[col_idx + 1..].trim_lws();
        guard name.len > 0 && http::is_valid_header_name(name) else {
            return set_plan_error(plan, "invalid header name", raw);
        }
        if val.len == 0 {
            plan.headers.push(HeaderOp {
                name:     arena_put(plan.arena, name),
                value:    TextSpan {},
                kind:     HeaderOpKind.Remove,
                is_proxy: is_proxy,
            });
            return true;
        }
        guard http::is_valid_header_value(val) else {
            return set_plan_error(plan, "invalid header value");
        }
        let is_secret = name.eq_ascii_fold("authorization") ||
            name.eq_ascii_fold("proxy-authorization") ||
            name.eq_ascii_fold("cookie");
        let val_sp = if is_secret {
            arena_put_secret(plan.arena, plan.secret_spans, val)
        } else {
            arena_put(plan.arena, val)
        };
        plan.headers.push(HeaderOp {
            name:     arena_put(plan.arena, name),
            value:    val_sp,
            kind:     HeaderOpKind.Set,
            is_proxy: is_proxy,
        });
        return true;
    }
    if goose_core::ends_with(raw, ";") && raw.len > 1 {
        let name = raw[..raw.len - 1].trim_lws();
        guard name.len > 0 && http::is_valid_header_name(name) else {
            return set_plan_error(plan, "invalid header name", raw);
        }
        plan.headers.push(HeaderOp {
            name:     arena_put(plan.arena, name),
            value:    TextSpan {},
            kind:     HeaderOpKind.Empty,
            is_proxy: is_proxy,
        });
        return true;
    }
    return set_plan_error(plan, "invalid header format, expected 'Name: Value'");
}

fn load_plan_headers_from_text(
    content:  const u8[:],
    plan:     CliPlan&,
    is_proxy: bool,
) -> bool {
    var tok = goose_core::make_byte_tokenizer(content, '\n');
    loop {
        let line, has_more = goose_core::token_next(tok);
        guard has_more else { break; }
        let trimmed = line.trim_end_byte('\r').trim_lws();
        if trimmed.len > 0 && trimmed[0] != '#' {
            guard parse_plan_header_flag(trimmed, plan, is_proxy) else { return false; }
        }
    }
    return true;
}

fn apply_plan_header_opt(
    raw:      const u8[:],
    plan:     CliPlan&,
    is_proxy: bool,
) -> bool {
    if raw.len > 1 && raw[0] == '@' {
        let path = raw[1..];
        var content: u8[>..] = [];
        guard read_file(path, content) else {
            return set_plan_error(plan, "cannot read header file", path);
        }
        return load_plan_headers_from_text(content[..], plan, is_proxy);
    }
    return parse_plan_header_flag(raw, plan, is_proxy);
}

// Parses `-u / --user` (`user:password` or `user` with empty password).
//
// Example:
//   raw = "alice:secret" -> sets basic_user="alice", basic_pass="secret"
fn parse_plan_user_flag(
    raw:     const u8[:],
    plan:    CliPlan&,
    is_prxy: bool,
    cur:     TransferSpec&,
) -> bool {
    guard raw.len > 0 else {
        return set_plan_error(plan, "invalid credentials, expected 'user[:password]'");
    }
    let user, pass, has_col = raw.split_once_byte(':');
    let eff_user = if has_col { user } else { raw };
    let eff_pass = if has_col { pass } else { "" };
    guard eff_user.len > 0 else {
        return set_plan_error(plan, "invalid credentials, empty username");
    }
    let u_sp = arena_put_secret(plan.arena, plan.secret_spans, eff_user);
    let p_sp = arena_put_secret(plan.arena, plan.secret_spans, eff_pass);
    if is_prxy {
        cur.proxy_user = u_sp;
        cur.proxy_pass = p_sp;
    } else {
        cur.basic_user = u_sp;
        cur.basic_pass = p_sp;
    }
    return true;
}

// Parses curl-style `--resolve host:port:ip` (supports IPv4 and bracketed IPv6).
//
// Example:
//   raw = "example.com:443:[::1]" -> appends ResolveEntry { host: "example.com", port: 443, ip: "::1" }
fn parse_plan_resolve_flag(raw: const u8[:], plan: CliPlan&) -> bool {
    let host_part, rest, has_host = split_resolve_host(raw);
    guard has_host else {
        return set_plan_error(plan, "invalid --resolve format, expected 'host:port:ip'", raw);
    }
    let port_part, ip_part, has_c2 = rest.split_once_byte(':');
    guard has_c2 && port_part.len > 0 && ip_part.len > 0 else {
        return set_plan_error(plan, "invalid --resolve format, expected 'host:port:ip'", raw);
    }
    let port_u64, ok_p = port_part.parse_u64_dec();
    let _, ok_ip = url::parse_ip_addr(ip_part);
    guard ok_p && port_u64 > 0 && port_u64 <= 65535 && ok_ip else {
        return set_plan_error(plan, "invalid port or IP address in --resolve", raw);
    }
    let ip_clean = if ip_part.len >= 2 && ip_part[0] == '[' && ip_part[ip_part.len - 1] == ']' {
        ip_part[1..ip_part.len - 1]
    } else {
        ip_part
    };
    var entry = ResolveEntry { port: port_u64 as u16, .. };
    guard entry.host.try_set(host_part) && entry.ip.try_set(ip_clean) else {
        return set_plan_error(plan, "--resolve host or IP exceeds capacity");
    }
    plan.resolves.push(entry);
    return true;
}

// Parses curl `--connect-to HOST1:PORT1:HOST2:PORT2`.
//
// Example:
//   raw = "api.test:443:127.0.0.1:8443" -> appends ConnectToEntry
fn parse_connect_to_flag(raw: const u8[:], plan: CliPlan&) -> bool {
    let src_host, r1, ok1 = split_resolve_host(raw);
    var s_host = src_host;
    var rest = r1;
    if !ok1 {
        let h_raw, tail, has_c = raw.split_once_byte(':');
        guard has_c else {
            return set_plan_error(plan, "invalid --connect-to, expected 'H1:P1:H2:P2'", raw);
        }
        s_host = h_raw;
        rest = tail;
    }
    let sp_raw, dst_raw, has_c2 = rest.split_once_byte(':');
    guard has_c2 else {
        return set_plan_error(plan, "invalid --connect-to, expected 'H1:P1:H2:P2'", raw);
    }
    var src_port: u16 = 0;
    if sp_raw.len > 0 {
        let p_u, ok_p = sp_raw.parse_u64_dec();
        guard ok_p && p_u <= 65535 else {
            return set_plan_error(plan, "invalid source port in --connect-to", raw);
        }
        src_port = p_u as u16;
    }
    let dst_host, dst_port, ok_d = split_host_and_opt_port(dst_raw);
    guard ok_d && (dst_host.len > 0 || dst_port > 0) else {
        return set_plan_error(plan, "invalid target in --connect-to", raw);
    }
    plan.connect_tos.push(ConnectToEntry {
        src_host: arena_put(plan.arena, s_host),
        src_port: src_port,
        dst_host: arena_put(plan.arena, dst_host),
        dst_port: dst_port,
    });
    return true;
}

// Parses semicolon-delimited `-F` modifiers (`type=...;filename=...`) into `field`.
//
// Example:
//   modifiers = "type=image/png;filename=a.png" -> returns true, sets content_type & filename
fn parse_plan_form_modifiers(
    modifiers: const u8[:],
    plan:      CliPlan&,
    field:     PlanFormField&,
) -> bool {
    var rem_mod = modifiers;
    while rem_mod.len > 0 {
        let item, tail, _ = rem_mod.split_once_byte(';');
        rem_mod = tail;
        let trimmed = item.trim_lws();
        if trimmed.starts_with_fold("type=") && trimmed.len >= 5 {
            let ct_val = trimmed[5..];
            guard http::is_valid_header_value(ct_val) else { return false; }
            field.content_type = arena_put(plan.arena, ct_val);
        } else if trimmed.starts_with_fold("filename=") && trimmed.len >= 9 {
            let fn_val = trimmed[9..];
            guard http::is_valid_header_value(fn_val) else { return false; }
            field.filename = arena_put(plan.arena, fn_val);
        }
    }
    return true;
}

// Parses `-F / --form` or `--form-string` into `plan.forms`.
//
// Example:
//   raw = "avatar=@photo.png;type=image/png" -> pushes PlanFormField { is_file: true, ... }
fn parse_plan_form_flag(
    raw:          const u8[:],
    plan:         CliPlan&,
    cur:          TransferSpec&,
    literal_only: bool,
) -> bool {
    let name_part, rhs_raw, has_eq = raw.split_once_byte('=');
    guard has_eq && name_part.len > 0 else {
        return set_plan_error(plan, "invalid -F form field, expected 'name=value'", raw);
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
    var field = PlanFormField { name: arena_put(plan.arena, name_part), .. };
    if !literal_only && rhs.len > 0 && rhs[0] == '@' {
        field.is_file = true;
        let fpath = rhs[1..];
        guard fpath.len > 0 else {
            return set_plan_error(plan, "-F file path invalid");
        }
        let base_fn = extract_path_basename(fpath);
        field.value = arena_put(plan.arena, fpath);
        field.filename = arena_put(plan.arena, base_fn[..]);
    } else {
        field.value = arena_put(plan.arena, rhs);
    }
    guard parse_plan_form_modifiers(modifiers, plan, field) else {
        return set_plan_error(plan, "invalid -F modifier");
    }
    plan.forms.push(field);
    if !cur.has_explicit_m {
        let _ = cur.method.try_set("POST");
    }
    return true;
}

enum ReadDataPolicy {
    InlineOnly,
    FileVerbatim,
    FileStripCrlf,
}

fn read_data_source_bytes(
    raw:    const u8[:],
    policy: ReadDataPolicy,
    out:    u8[>..]&,
    plan:   CliPlan&,
) -> bool {
    out.clear();
    let allow_at_file = policy != ReadDataPolicy.InlineOnly;
    let strip_crlf = policy == ReadDataPolicy.FileStripCrlf;
    if allow_at_file && raw.len > 0 && raw[0] == '@' {
        let path = raw[1..];
        guard path.len > 0 else {
            return set_plan_error(plan, "empty payload file path");
        }
        var raw_file: u8[>..] = [];
        if path == "-" {
            read_stdin(raw_file);
        } else {
            guard read_file(path, raw_file) else {
                return set_plan_error(plan, "cannot read payload file", path);
            }
        }
        if !strip_crlf {
            out.append(raw_file[..]);
            return true;
        }
        for &b in raw_file {
            if b != '\r' && b != '\n' {
                out.push(b);
            }
        }
        return true;
    }
    out.append(raw);
    return true;
}

fn append_percent_encoded(src: const u8[:], out: u8[>..]&) {
    for &b in src {
        if goose_core::is_uri_unreserved(b) {
            out.push(b);
        } else {
            out.push('%');
            goose_core::format_u8_hex(b, out, true);
        }
    }
}

fn apply_plan_data_opt(
    val:  const u8[:],
    mode: DataMode,
    plan: CliPlan&,
    ctx:  ParseCtx&,
) -> bool {
    var chunk: u8[>..] = [];
    if mode == DataMode.UrlEncode {
        var prefix_name = val[..0];
        var source_part = val;
        var is_file_ref = false;
        let eq_idx = val.index_of_byte('=');
        let at_idx = val.index_of_byte('@');
        if eq_idx >= 0 && eq_idx < val.len && (at_idx < 0 || eq_idx < at_idx) {
            let next_eq = eq_idx + 1;
            guard next_eq >= 0 && next_eq <= val.len else { return false; }
            prefix_name = val[0..eq_idx];
            source_part = val[next_eq..];
        } else if at_idx >= 0 && at_idx <= val.len {
            prefix_name = val[0..at_idx];
            source_part = val[at_idx..];
            is_file_ref = true;
        }
        var raw_b: u8[>..] = [];
        let rp = if is_file_ref { ReadDataPolicy.FileVerbatim } else { ReadDataPolicy.InlineOnly };
        guard read_data_source_bytes(source_part, rp, raw_b, plan) else {
            return false;
        }
        if prefix_name.len > 0 {
            chunk.append(prefix_name);
            chunk.push('=');
        }
        append_percent_encoded(raw_b[..], chunk);
    } else {
        let rp = if mode == DataMode.Raw {
            ReadDataPolicy.InlineOnly
        } else if mode == DataMode.Ascii {
            ReadDataPolicy.FileStripCrlf
        } else {
            ReadDataPolicy.FileVerbatim
        };
        guard read_data_source_bytes(val, rp, chunk, plan) else {
            return false;
        }
    }

    if mode == DataMode.Json {
        ctx.body_buf.append(chunk[..]);
        ctx.cur.json_mode = true;
        ctx.cur.body_default_ct = arena_put(plan.arena, "application/json");
    } else {
        if ctx.cur.has_body && ctx.body_buf.len > 0 {
            ctx.body_buf.push('&');
        }
        ctx.body_buf.append(chunk[..]);
        if ctx.cur.body_default_ct.len == 0 {
            ctx.cur.body_default_ct = arena_put(plan.arena, "application/x-www-form-urlencoded");
        }
    }
    ctx.cur.has_body = true;
    if !ctx.cur.has_explicit_m && (mode == DataMode.Json || !ctx.cur.get_query_mode) {
        let _ = ctx.cur.method.try_set("POST");
    }
    return true;
}

// ---- Finalize Transfer & Assign URLs ---------------------------------------

fn finalize_transfer_query_mode(plan: CliPlan&, ctx: ParseCtx&) -> bool {
    guard ctx.cur.get_query_mode else { return true; }
    if !ctx.cur.has_explicit_m {
        let _ = ctx.cur.method.try_set("GET");
    }
    if ctx.cur.upload_file.len > 0 {
        var up_path: u8[>..] = [];
        up_path.append(span_view(plan.arena[..], ctx.cur.upload_file));
        if up_path[..] != "-" {
            var up_bytes: u8[>..] = [];
            guard read_file(up_path[..], up_bytes) else {
                return set_plan_error(plan, "cannot read upload file", up_path[..]);
            }
            if ctx.cur.has_body && ctx.body_buf.len > 0 && up_bytes.len > 0 {
                ctx.body_buf.push('&');
            }
            ctx.body_buf.append(up_bytes[..]);
            ctx.cur.has_body = true;
        }
        ctx.cur.upload_file = TextSpan {};
    }
    guard ctx.cur.has_body && ctx.body_buf.len > 0 else {
        ctx.cur.has_body = false;
        ctx.body_buf.clear();
        return true;
    }
    var rebuilt: u8[>..] = [];
    for idx in ctx.cur.url_count {
        let u_idx = ctx.cur.url_start + idx;
        guard u_idx >= 0 && u_idx < plan.urls.len else { break; }
        let u_str = span_view(plan.arena[..], plan.urls[u_idx]);
        let h_idx = u_str.index_of_byte('#');
        let base_end = if h_idx >= 0 && h_idx <= u_str.len { h_idx } else { u_str.len };
        let sep: u8 = if u_str[0..base_end].contains_byte('?') { '&' } else { '?' };
        let frag = if h_idx >= 0 && h_idx <= u_str.len { u_str[h_idx..] } else { "" };
        rebuilt.clear();
        rebuilt.append(u_str[0..base_end]);
        rebuilt.push(sep);
        rebuilt.append(ctx.body_buf[..]);
        rebuilt.append(frag);
        plan.urls[u_idx] = arena_put(plan.arena, rebuilt[..]);
    }
    ctx.body_buf.clear();
    ctx.cur.body_span = TextSpan {};
    ctx.cur.has_body = false;
    return true;
}

// RFC 3986 Section 3.1: Scheme - Checks for `ALPHA *(ALPHA / DIGIT / "+" / "-" / ".") "://"` at start.
fn has_leading_url_scheme(s: const u8[:]) -> bool {
    guard s.len >= 4 && goose_core::is_ascii_alpha(s[0]) else { return false; }
    var i: i64 = 1;
    let n = s.len;
    while i >= 0 && i < n {
        let b = s[i];
        if b == ':' {
            return i + 2 < n && s[i + 1] == '/' && s[i + 2] == '/';
        }
        let ok_ch = goose_core::is_ascii_alpha(b) || goose_core::is_ascii_digit(b) ||
            b == '+' || b == '-' || b == '.';
        guard ok_ch else { return false; }
        i += 1;
    }
    return false;
}

fn expand_deferred_transfer_urls(plan: CliPlan&, ctx: ParseCtx&) -> bool {
    ctx.cur.url_start = plan.urls.len;
    ctx.cur.output_start = plan.outputs.len;
    var full:     u8[>..] = [];
    var out_tmpl: u8[>..] = [];
    let proto = ctx.cur.proto_default[..];
    for &u_sp, i in ctx.raw_urls {
        let raw_arg = span_view(plan.arena[..], u_sp);
        full.clear();
        if !has_leading_url_scheme(raw_arg) {
            full.append(if proto.len > 0 { proto } else { "http" });
            full.append("://");
        }
        full.append(raw_arg);
        out_tmpl.clear();
        if i >= 0 && i < ctx.raw_outputs.len {
            out_tmpl.append(span_view(plan.arena[..], ctx.raw_outputs[i]));
        }
        guard expand_url_glob_with_outputs(
            full[..], out_tmpl[..], plan.urls, plan.outputs, plan.arena, ctx.cur.globoff,
        ) else {
            return set_plan_error(plan, "URL glob expansion exceeded limit", raw_arg);
        }
    }
    ctx.cur.url_count = plan.urls.len - ctx.cur.url_start;
    ctx.cur.output_count = plan.outputs.len - ctx.cur.output_start;
    return true;
}

fn finalize_current_transfer(plan: CliPlan&, ctx: ParseCtx&) -> bool {
    guard expand_deferred_transfer_urls(plan, ctx) else { return false; }
    ctx.cur.hdr_count = plan.headers.len - ctx.cur.hdr_start;
    ctx.cur.form_count = plan.forms.len - ctx.cur.form_start;
    ctx.cur.resolve_count = plan.resolves.len - ctx.cur.resolve_start;
    ctx.cur.connect_to_count = plan.connect_tos.len - ctx.cur.connect_to_start;
    if plan.mode == CliMode.Client && ctx.cur.url_count == 0 {
        return set_plan_error(plan, "missing target URL (try 'wing --help')");
    }
    guard finalize_transfer_query_mode(plan, ctx) else { return false; }
    if ctx.cur.has_body && ctx.body_buf.len > 0 {
        ctx.cur.body_span = arena_put(plan.arena, ctx.body_buf[..]);
    }
    ctx.body_buf.clear();
    if ctx.cur.http2 && !ctx.cur.http2_prior && ctx.cur.url_count > 0 {
        let u0 = ctx.cur.url_start;
        if u0 >= 0 && u0 < plan.urls.len {
            let first_url = span_view(plan.arena[..], plan.urls[u0]);
            if first_url.starts_with_fold("http://") {
                ctx.cur.http2_prior = true;
            }
        }
    }
    plan.transfers.push(ctx.cur);
    return true;
}

fn reset_next_transfer(plan: CliPlan&, ctx: ParseCtx&) {
    ctx.raw_urls.clear();
    ctx.raw_outputs.clear();
    ctx.body_buf.clear();
    ctx.cur = TransferSpec {
        url_start:        plan.urls.len,
        output_start:     plan.outputs.len,
        hdr_start:        plan.headers.len,
        form_start:       plan.forms.len,
        resolve_start:    plan.resolves.len,
        connect_to_start: plan.connect_tos.len,
        ..
    };
}

fn assign_plan_url(arg: const u8[:], plan: CliPlan&, ctx: ParseCtx&) -> bool {
    ctx.raw_urls.push(arena_put(plan.arena, arg));
    return true;
}

// ---- Flag Dispatchers ------------------------------------------------------

fn apply_plan_bool_output_or_behavior(
    tok:  const cli::Token&,
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool {
    if cli::match_flag(tok, "verbose", 'v') {
        cur.verbose = true;
        cur.show_headers = true;
        return true;
    }
    if cli::match_flag(tok, "include", 'i') {
        cur.show_headers = true;
        return true;
    }
    if cli::match_flag(tok, "head", 'I') {
        cur.head_only = true;
        cur.show_headers = true;
        if !cur.has_explicit_m { let _ = cur.method.try_set("HEAD"); }
        return true;
    }
    if cli::match_flag(tok, "silent", 's') { cur.silent = true; return true; }
    if cli::match_flag(tok, "show-error", 'S') { cur.show_error = true; return true; }
    if (plan.mode == CliMode.Client && cli::match_flag(tok, "", 'f')) || cli::match_flag(tok, "fail") {
        cur.fail_on_error = true;
        cur.fail_with_body = false;
        return true;
    }
    if cli::match_flag(tok, "fail-with-body") {
        cur.fail_on_error = true;
        cur.fail_with_body = true;
        return true;
    }
    if cli::match_flag(tok, "get", 'G') {
        cur.get_query_mode = true;
        if !cur.has_explicit_m { let _ = cur.method.try_set("GET"); }
        return true;
    }
    if cli::match_flag(tok, "remote-name", 'O') { cur.remote_name = true; return true; }
    if cli::match_flag(tok, "remote-header-name", 'J') { cur.remote_header_name = true; return true; }
    if cli::match_flag(tok, "create-dirs") { cur.create_dirs = true; return true; }
    if cli::match_flag(tok, "no-buffer", 'N') { cur.no_buffer = true; return true; }
    if cli::match_flag(tok, "progress-bar", '#') { cur.progress_bar = true; return true; }
    if cli::match_flag(tok, "globoff", 'g') { cur.globoff = true; return true; }
    if cli::match_flag(tok, "parallel", 'Z') { plan.parallel = true; return true; }
    if cli::match_flag(tok, "parallel-immediate") { plan.parallel_immediate = true; return true; }
    if cli::match_flag(tok, "no-color") { plan.no_color = true; return true; }
    if cli::match_flag(tok, "raw") { plan.raw_output = true; return true; }
    if cli::match_flag(tok, "disable", 'q') { plan.no_rc_file = true; return true; }
    if cli::match_flag(tok, "raw-profile") { cur.profile = CliProfile.None; return true; }
    if cli::match_flag(tok, "ssrf-guard") { cur.ssrf_guard = true; return true; }
    if cli::match_flag(tok, "allow-loopback") { cur.allow_loopback = true; return true; }
    if cli::match_flag(tok, "allow-remote-shutdown") { plan.allow_remote_shutdown = true; return true; }
    return false;
}

fn apply_plan_bool_proto_or_tls(tok: const cli::Token&, plan: CliPlan&, cur: TransferSpec&) -> bool {
    if cli::match_flag(tok, "insecure", 'k') { cur.insecure_tls = true; return true; }
    if cli::match_flag(tok, "h2c") || cli::match_flag(tok, "http2-prior-knowledge") {
        cur.http2_prior = true;
        cur.http2 = true;
        cur.http1_0 = false;
        cur.http1_1_only = false;
        cur.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http2") {
        cur.http2 = true;
        cur.http2_prior = false;
        cur.http1_0 = false;
        cur.http1_1_only = false;
        cur.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http1.1") {
        cur.http1_1_only = true;
        cur.http1_0 = false;
        cur.http2 = false;
        cur.http2_prior = false;
        cur.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http1.0", '0') {
        cur.http1_0 = true;
        cur.http1_1_only = false;
        cur.http2 = false;
        cur.http2_prior = false;
        cur.http3 = false;
        return true;
    }
    if cli::match_flag(tok, "http3") || cli::match_flag(tok, "http3-only") {
        cur.http3 = true;
        cur.http1_0 = false;
        cur.http1_1_only = false;
        cur.http2 = false;
        cur.http2_prior = false;
        return true;
    }
    if cli::match_flag(tok, "ipv4", '4') { cur.ip_family = net::IpFamily.Ipv4Only; return true; }
    if cli::match_flag(tok, "ipv6", '6') { cur.ip_family = net::IpFamily.Ipv6Only; return true; }
    if cli::match_flag(tok, "ech") { cur.enable_ech = true; return true; }
    if cli::match_flag(tok, "compressed") || cli::match_flag(tok, "no-compressed") {
        cur.compressed = cli::match_flag(tok, "compressed");
        return true;
    }
    if cli::match_flag(tok, "location", 'L') || cli::match_flag(tok, "no-follow") ||
        cli::match_flag(tok, "no-location") {
        cur.follow_redirects = cli::match_flag(tok, "location", 'L');
        return true;
    }
    if cli::match_flag(tok, "location-trusted") {
        cur.follow_redirects = true;
        cur.location_trusted = true;
        return true;
    }
    if cli::match_flag(tok, "post301") { cur.post_redirect_keep_mask |= 1; return true; }
    if cli::match_flag(tok, "post302") { cur.post_redirect_keep_mask |= 2; return true; }
    if cli::match_flag(tok, "post303") { cur.post_redirect_keep_mask |= 4; return true; }
    if cli::match_flag(tok, "basic") { cur.auth_mode = AuthMode.Basic; return true; }
    if cli::match_flag(tok, "digest") { cur.auth_mode = AuthMode.Digest; return true; }
    if cli::match_flag(tok, "anyauth") { cur.auth_mode = AuthMode.Auto; return true; }
    if (plan.mode == CliMode.Client && cli::match_flag(tok, "", 'n')) || cli::match_flag(tok, "netrc") {
        cur.netrc_mode = NetrcMode.Required;
        return true;
    }
    if cli::match_flag(tok, "netrc-optional") { cur.netrc_mode = NetrcMode.Optional; return true; }
    if cli::match_flag(tok, "no-keepalive") { cur.no_keepalive = true; return true; }
    if cli::match_flag(tok, "tcp-nodelay") { cur.tcp_nodelay = true; return true; }
    if cli::match_flag(tok, "no-tcp-nodelay") { cur.tcp_nodelay = false; return true; }
    if cli::match_flag(tok, "retry-all-errors") { cur.retry_all_errors = true; return true; }
    if cli::match_flag(tok, "https-only") { cur.https_only = true; return true; }
    if cli::match_flag(tok, "tlsv1.2") { cur.tls_min_version = tls::TlsMinVersion.Tls12; return true; }
    if cli::match_flag(tok, "tlsv1.3") { cur.tls_min_version = tls::TlsMinVersion.Tls13; return true; }
    if cli::match_flag(tok, "pq-hybrid") { cur.pq_hybrid = true; return true; }
    if cli::match_flag(tok, "cert-status") { cur.cert_status = true; return true; }
    if cli::match_flag(tok, "early-data") { cur.early_data = true; return true; }
    if cli::match_flag(tok, "ktls") { cur.ktls = true; return true; }
    if cli::match_flag(tok, "no-sessionid") { cur.no_sessionid = true; return true; }
    if cli::match_flag(tok, "no-alpn") { cur.no_alpn = true; return true; }
    if cli::match_flag(tok, "cache") { cur.enable_cache = true; return true; }
    if cli::match_flag(tok, "no-altsvc") { cur.enable_altsvc = false; return true; }
    if cli::match_flag(tok, "no-quic-race") { cur.enable_quic_race = false; return true; }
    if cli::match_flag(tok, "no-compression-dict") { cur.enable_compression_dict = false; return true; }
    if cli::match_flag(tok, "verify-digest") { cur.verify_digest = true; return true; }
    if cli::match_flag(tok, "strict-decoding") { cur.strict_decoding = true; return true; }
    if cli::match_flag(tok, "sse") { cur.sse_mode = true; return true; }
    return false;
}

fn apply_plan_bool_flag(tok: const cli::Token&, plan: CliPlan&, cur: TransferSpec&) -> bool, bool {
    if !apply_plan_bool_output_or_behavior(tok, plan, cur) &&
        !apply_plan_bool_proto_or_tls(tok, plan, cur) {
        return false, false;
    }
    if cli::expect_no_value(tok) != cli::Error.Ok {
        return true, set_plan_error(plan, "unexpected value for flag", tok.raw);
    }
    return true, true;
}

fn take_plan_opt_value<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
) -> const u8[:], bool {
    let val, err = cli::take_value(sc, argv);
    if err == cli::Error.Ok { return val, true; }
    let msg = if err == cli::Error.MissingValue {
        "missing value for option"
    } else {
        "invalid value for option"
    };
    let _ = set_plan_error(plan, msg, tok.raw);
    return "", false;
}

fn apply_plan_cookie_val(val: const u8[:], plan: CliPlan&, cur: TransferSpec&) -> bool {
    if val.contains_byte('=') {
        let sp = arena_concat(plan.arena, cur.cookie_header, "; ", val);
        plan.secret_spans.push(sp);
        cur.cookie_header = sp;
        return true;
    }
    cur.cookie_jar_in = arena_put(plan.arena, val);
    return true;
}

fn apply_plan_secret_file(
    is_bearer: bool,
    path:      const u8[:],
    plan:      CliPlan&,
    cur:       TransferSpec&,
) -> bool {
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard path.len > 0 && read_file(path, raw) else {
        return set_plan_error(plan, "cannot read secret file", path);
    }
    let trimmed = raw[..].trim_end_bytes("\r\n");
    if is_bearer {
        guard trimmed.len > 0 else { return set_plan_error(plan, "bearer token file is empty"); }
        cur.bearer_token = arena_put_secret(plan.arena, plan.secret_spans, trimmed);
        return true;
    }
    return parse_plan_user_flag(trimmed, plan, false, cur);
}

fn apply_plan_profile(val: const u8[:], plan: CliPlan&, cur: TransferSpec&) -> bool {
    if val.eq_ascii_fold("wing") {
        cur.profile = CliProfile.Wing;
    } else if val.eq_ascii_fold("none") || val.eq_ascii_fold("raw") {
        cur.profile = CliProfile.None;
    } else {
        return set_plan_error(plan, "unknown --profile (wing|none)", val);
    }
    return true;
}

fn apply_plan_tls_backend(val: const u8[:], plan: CliPlan&, cur: TransferSpec&) -> bool {
    if val.eq_ascii_fold("auto") {
        cur.tls_backend = tls::TlsBackendKind.Auto;
    } else if val.eq_ascii_fold("pure") || val.eq_ascii_fold("puregoose") {
        cur.tls_backend = tls::TlsBackendKind.PureGoose;
    } else if val.eq_ascii_fold("system") {
        cur.tls_backend = tls::TlsBackendKind.SystemOnly;
    } else {
        return set_plan_error(plan, "unknown --tls-backend (auto|pure|system)", val);
    }
    return true;
}

fn apply_plan_http_sig_key(val: const u8[:], plan: CliPlan&, cur: TransferSpec&) -> bool {
    let kid, key_path, has_col = val.split_once_byte(':');
    if has_col && kid.len > 0 && key_path.len > 0 {
        cur.http_sig_key_id = arena_put(plan.arena, kid);
        cur.http_sig_key = arena_put(plan.arena, key_path);
        return true;
    }
    guard val.len > 0 else { return set_plan_error(plan, "invalid --http-sig-key", val); }
    cur.http_sig_key_id = arena_put(plan.arena, "cli");
    cur.http_sig_key = arena_put(plan.arena, val);
    return true;
}

fn apply_plan_str_io_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    ctx:  ParseCtx&,
) -> bool, bool {
    if cli::match_flag(tok, "output", 'o') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.raw_outputs.push(arena_put(plan.arena, val));
        return true, true;
    }
    if cli::match_flag(tok, "url") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && assign_plan_url(val, plan, ctx);
    }
    if cli::match_flag(tok, "dump-header", 'D') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.cur.dump_header_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "cookie", 'b') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_cookie_val(val, plan, ctx.cur);
    }
    if cli::match_flag(tok, "cookie-jar", 'c') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.cur.cookie_jar_out = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "write-out", 'w') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        guard val.len > 1 && val[0] == '@' else {
            ctx.cur.write_out = arena_put(plan.arena, val);
            ctx.cur.write_out_preloaded = false;
            return true, true;
        }
        let p = val[1..];
        var tmpl: u8[>..] = [];
        if p == "-" {
            read_stdin(tmpl);
        } else {
            guard read_file(p, tmpl) else {
                return true, set_plan_error(plan, "cannot read write-out template", p);
            }
        }
        ctx.cur.write_out = arena_put(plan.arena, tmpl[..]);
        ctx.cur.write_out_preloaded = true;
        return true, true;
    }
    if cli::match_flag(tok, "user-agent", 'A') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.cur.user_agent = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "referer", 'e') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.cur.referer = arena_put(plan.arena, val);
        return true, true;
    }
    if (plan.mode == CliMode.Client && cli::match_flag(tok, "", 'r')) || cli::match_flag(tok, "range") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.cur.range_spec = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "request", 'X') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        guard ctx.cur.method.try_set(val) else { return true, set_plan_error(plan, "method too long"); }
        ctx.cur.has_explicit_m = true;
        return true, true;
    }
    return false, false;
}

fn apply_plan_str_net_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool, bool {
    if cli::match_flag(tok, "header", 'H') || cli::match_flag(tok, "proxy-header") {
        let is_prxy = cli::match_flag(tok, "proxy-header");
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_header_opt(val, plan, is_prxy);
    }
    if cli::match_flag(tok, "bearer") || cli::match_flag(tok, "oauth2-bearer") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.bearer_token = arena_put_secret(plan.arena, plan.secret_spans, val);
        return true, true;
    }
    if cli::match_flag(tok, "bearer-file") || cli::match_flag(tok, "user-file") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_secret_file(cli::match_flag(tok, "bearer-file"), val, plan, cur);
    }
    if cli::match_flag(tok, "user", 'u') || cli::match_flag(tok, "proxy-user", 'U') {
        let is_prxy = cli::match_flag(tok, "proxy-user", 'U');
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && parse_plan_user_flag(val, plan, is_prxy, cur);
    }
    if cli::match_flag(tok, "netrc-file") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.netrc_mode = NetrcMode.Required;
        cur.netrc_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "proxy", 'x') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.proxy_url = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "noproxy") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.no_proxy = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "resolve") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && parse_plan_resolve_flag(val, plan);
    }
    if cli::match_flag(tok, "connect-to") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && parse_connect_to_flag(val, plan);
    }
    if cli::match_flag(tok, "interface") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.local_bind_addr = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "proto-default") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        guard cur.proto_default.try_set(val) else {
            return true, set_plan_error(plan, "proto-default too long");
        }
        return true, true;
    }
    return false, false;
}

fn apply_plan_str_tls_engine_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool, bool {
    if cli::match_flag(tok, "cacert") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.cacert_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "cert") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.cert_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "key") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.key_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "crlfile") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.crl_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "keylog") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.keylog_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "doh") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        guard val.len > 0 && val.len <= 256 else {
            return true, set_plan_error(plan, "DoH URL invalid or exceeds 256 bytes");
        }
        cur.enable_doh = true;
        cur.doh_url = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "dot") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        guard val.len > 0 && val.len <= 128 else {
            return true, set_plan_error(plan, "DoT host invalid or exceeds 128 bytes");
        }
        cur.enable_dot = true;
        cur.dot_host = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "profile") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_profile(val, plan, cur);
    }
    if cli::match_flag(tok, "tls-backend") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_tls_backend(val, plan, cur);
    }
    if cli::match_flag(tok, "har") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.har_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "hsts") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.hsts_file = arena_put(plan.arena, val);
        return true, true;
    }
    return false, false;
}

fn apply_plan_str_misc_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool, bool {
    if cli::match_flag(tok, "dpop-key") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.dpop_key_file = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "http-sig-key") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_http_sig_key(val, plan, cur);
    }
    if cli::match_flag(tok, "traceparent") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.traceparent = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "request-id") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.request_id_prefix = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "last-event-id") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        cur.last_event_id = arena_put(plan.arena, val);
        return true, true;
    }
    if cli::match_flag(tok, "host") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        return true, plan.bind_host.try_set(val) || set_plan_error(plan, "host too long");
    }
    if (plan.mode == CliMode.Serve && cli::match_flag(tok, "", 'f')) || cli::match_flag(tok, "file") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        plan.scenario_file = arena_put(plan.arena, val);
        return true, true;
    }
    return false, false;
}

fn apply_plan_payload_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    ctx:  ParseCtx&,
) -> bool, bool {
    var mode = DataMode.Ascii;
    var matched_data = false;
    if cli::match_flag(tok, "data", 'd') || cli::match_flag(tok, "data-ascii") {
        mode = DataMode.Ascii;
        matched_data = true;
    } else if cli::match_flag(tok, "data-binary") {
        mode = DataMode.Binary;
        matched_data = true;
    } else if cli::match_flag(tok, "data-raw") {
        mode = DataMode.Raw;
        matched_data = true;
    } else if cli::match_flag(tok, "data-urlencode") {
        mode = DataMode.UrlEncode;
        matched_data = true;
    } else if cli::match_flag(tok, "json") {
        mode = DataMode.Json;
        matched_data = true;
    }
    if matched_data {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && apply_plan_data_opt(val, mode, plan, ctx);
    }
    let is_form = cli::match_flag(tok, "form", 'F') || cli::match_flag(tok, "form-string");
    if is_form {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        return true, ok && parse_plan_form_flag(val, plan, ctx.cur, cli::match_flag(tok, "form-string"));
    }
    if cli::match_flag(tok, "upload-file", 'T') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        let clean_val = val.trim_start_byte('@');
        guard clean_val.len > 0 else { return true, set_plan_error(plan, "upload-file path invalid"); }
        ctx.cur.upload_file = arena_put(plan.arena, clean_val);
        if clean_val == "-" {
            guard apply_plan_data_opt("@-", DataMode.Binary, plan, ctx) else { return true, false; }
        }
        if !ctx.cur.has_explicit_m { let _ = ctx.cur.method.try_set("PUT"); }
        return true, true;
    }
    if (plan.mode == CliMode.Serve && cli::match_flag(tok, "", 'r')) || cli::match_flag(tok, "route") {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        plan.inline_routes.push(arena_put(plan.arena, val));
        return true, true;
    }
    return false, false;
}

fn apply_plan_numeric_timeout_or_size(
    tok:  const cli::Token&,
    val:  const u8[:],
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool, bool {
    if cli::match_flag(tok, "continue-at", 'C') {
        if val == "-" {
            cur.auto_resume = true;
            cur.resume_from = 0;
            return true, true;
        }
        let off, err = cli::parse_u64_range(val, 0, 0x7FFFFFFFFFFFFFFF);
        guard err == cli::Error.Ok else { return true, set_plan_error(plan, "invalid -C offset", val); }
        cur.auto_resume = false;
        cur.resume_from = off as i64;
        return true, true;
    }
    if cli::match_flag(tok, "max-filesize") || cli::match_flag(tok, "limit-rate") {
        let sz, ok = parse_byte_size_spec(val);
        guard ok && sz > 0 else { return true, set_plan_error(plan, "invalid byte size", val); }
        if cli::match_flag(tok, "max-filesize") { cur.max_filesize = sz; } else { cur.limit_rate = sz; }
        return true, true;
    }
    let is_sec_timeout = cli::match_flag(tok, "max-time", 'm') ||
        cli::match_flag(tok, "connect-timeout") ||
        cli::match_flag(tok, "tls-timeout") ||
        cli::match_flag(tok, "read-timeout") ||
        cli::match_flag(tok, "write-timeout") ||
        cli::match_flag(tok, "retry-delay") ||
        cli::match_flag(tok, "retry-max-time");
    if is_sec_timeout {
        let ms, ok = parse_seconds_to_ms(val);
        guard ok else { return true, set_plan_error(plan, "invalid timeout value", val); }
        if cli::match_flag(tok, "max-time", 'm') { cur.timeout_ms = ms; }
        else if cli::match_flag(tok, "connect-timeout") { cur.connect_timeout_ms = ms; }
        else if cli::match_flag(tok, "tls-timeout") { cur.tls_timeout_ms = ms; }
        else if cli::match_flag(tok, "read-timeout") { cur.read_timeout_ms = ms; }
        else if cli::match_flag(tok, "write-timeout") { cur.write_timeout_ms = ms; }
        else if cli::match_flag(tok, "retry-delay") { cur.retry_delay_ms = ms; }
        else { cur.retry_max_time_ms = ms; }
        return true, true;
    }
    return false, false;
}

fn is_plan_numeric_flag(tok: const cli::Token&) -> bool {
    if cli::match_flag(tok, "continue-at", 'C') || cli::match_flag(tok, "max-filesize") ||
        cli::match_flag(tok, "limit-rate") || cli::match_flag(tok, "max-time", 'm') ||
        cli::match_flag(tok, "connect-timeout") || cli::match_flag(tok, "tls-timeout") ||
        cli::match_flag(tok, "read-timeout") || cli::match_flag(tok, "write-timeout") ||
        cli::match_flag(tok, "retry-delay") || cli::match_flag(tok, "retry-max-time") {
        return true;
    }
    if cli::match_flag(tok, "timeout") || cli::match_flag(tok, "retry") ||
        cli::match_flag(tok, "max-redirs") || cli::match_flag(tok, "parallel-max") ||
        cli::match_flag(tok, "keepalive-time") || cli::match_flag(tok, "quic-race-delay") {
        return true;
    }
    return cli::match_flag(tok, "port", 'p') || cli::match_flag(tok, "max-reqs", 'n');
}

fn apply_plan_numeric_opt<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    tok:  const cli::Token&,
    plan: CliPlan&,
    cur:  TransferSpec&,
) -> bool, bool {
    guard is_plan_numeric_flag(tok) else { return false, false; }
    let val, ok = take_plan_opt_value(sc, argv, tok, plan);
    guard ok else { return true, false; }
    let m_t, ok_t = apply_plan_numeric_timeout_or_size(tok, val, plan, cur);
    if m_t { return true, ok_t; }
    let num, err = cli::parse_u64(val);
    guard err == cli::Error.Ok else { return true, set_plan_error(plan, "invalid numeric option", val); }
    if cli::match_flag(tok, "timeout") {
        guard num > 0 && num <= 0x7FFFFFFFFFFFFFFF else {
            return true, set_plan_error(plan, "invalid timeout value", val);
        }
        cur.timeout_ms = num as i64;
    } else if cli::match_flag(tok, "retry") {
        guard num <= 64 else { return true, set_plan_error(plan, "invalid retry count (0..64)", val); }
        cur.max_retries = num as i32;
    } else if cli::match_flag(tok, "max-redirs") {
        guard num <= 256 else { return true, set_plan_error(plan, "invalid --max-redirs (0..256)", val); }
        cur.max_redirects = num as i64;
    } else if cli::match_flag(tok, "parallel-max") {
        guard num >= 1 && num <= 1024 else {
            return true, set_plan_error(plan, "invalid --parallel-max (1..1024)", val);
        }
        plan.parallel_max = num as i32;
    } else if cli::match_flag(tok, "keepalive-time") {
        guard num <= 86400 else { return true, set_plan_error(plan, "invalid --keepalive-time", val); }
        cur.keepalive_time_sec = num as i32;
    } else if cli::match_flag(tok, "quic-race-delay") {
        guard num <= 60000 else { return true, set_plan_error(plan, "invalid --quic-race-delay", val); }
        cur.quic_race_delay_ms = num as i64;
    } else if cli::match_flag(tok, "port", 'p') {
        guard num <= 65535 else { return true, set_plan_error(plan, "invalid port (0..65535)", val); }
        plan.port = num as u16;
    } else {
        plan.max_reqs = num;
    }
    return true, true;
}

fn read_config_file_text(path: const u8[:], out_raw: u8[>..]&, plan: CliPlan&) -> bool {
    out_raw.clear();
    if path == "-" {
        read_stdin(out_raw);
        return true;
    }
    guard read_file(path, out_raw) else {
        return set_plan_error(plan, "cannot read config file", path);
    }
    return true;
}

fn match_config_include_token(
    toks:  const TextSpan[:],
    arena: const u8[:],
    idx:   i64,
    out_p: u8[>..]&,
) -> bool, i64 {
    out_p.clear();
    guard idx >= 0 && idx < toks.len else { return false, 0; }
    let tv = span_view(arena, toks[idx]);
    if tv == "-K" || tv == "--config" {
        guard idx + 1 < toks.len else { return false, 0; }
        out_p.append(span_view(arena, toks[idx + 1]));
        return true, 2;
    }
    let after_eq, is_eq = tv.strip_prefix("--config=");
    if is_eq && after_eq.len > 0 {
        out_p.append(after_eq);
        return true, 1;
    }
    return false, 0;
}

fn config_opt_takes_separate_value(tv: const u8[:]) -> bool {
    if tv.len < 2 || tv[0] != '-' || tv.contains_byte('=') { return false; }
    if tv == "-o" || tv == "-D" || tv == "-b" || tv == "-c" || tv == "-w" || tv == "-A" ||
        tv == "-e" || tv == "-r" || tv == "-X" || tv == "-H" || tv == "-u" || tv == "-U" ||
        tv == "-x" || tv == "-d" || tv == "-F" || tv == "-T" || tv == "-C" || tv == "-m" ||
        tv == "-p" || tv == "-f" || tv == "-E" || tv == "-K" {
        return true;
    }
    return tv == "--output" || tv == "--url" || tv == "--dump-header" || tv == "--cookie" ||
        tv == "--cookie-jar" || tv == "--write-out" || tv == "--user-agent" || tv == "--referer" ||
        tv == "--range" || tv == "--request" || tv == "--header" || tv == "--proxy-header" ||
        tv == "--user" || tv == "--proxy-user" || tv == "--proxy" || tv == "--noproxy" ||
        tv == "--resolve" || tv == "--connect-to" || tv == "--interface" || tv == "--oauth2-bearer" ||
        tv == "--netrc-file" || tv == "--proto-default" || tv == "--cacert" || tv == "--cert" ||
        tv == "--key" || tv == "--crlfile" || tv == "--keylog" || tv == "--doh-url" ||
        tv == "--dot" || tv == "--profile" || tv == "--tls-backend" || tv == "--har" ||
        tv == "--hsts" || tv == "--dpop-key" || tv == "--http-sig-key" || tv == "--traceparent" ||
        tv == "--request-id" || tv == "--last-event-id" || tv == "--host" || tv == "--file" ||
        tv == "--data" || tv == "--data-ascii" || tv == "--data-binary" || tv == "--data-raw" ||
        tv == "--data-urlencode" || tv == "--json" || tv == "--form" || tv == "--form-string" ||
        tv == "--upload-file" || tv == "--route" || tv == "--max-time" || tv == "--connect-timeout" ||
        tv == "--tls-timeout" || tv == "--read-timeout" || tv == "--write-timeout" ||
        tv == "--max-redirs" || tv == "--retry" || tv == "--retry-delay" || tv == "--retry-max-time" ||
        tv == "--continue-at" || tv == "--max-filesize" || tv == "--limit-rate" ||
        tv == "--parallel-max" || tv == "--keepalive-time" || tv == "--quic-race-delay" ||
        tv == "--port" || tv == "--max-reqs";
}

fn expand_config_pass_once(
    in_toks:   const TextSpan[:],
    in_arena:  const u8[:],
    plan:      CliPlan&,
    out_toks:  TextSpan[>..]&,
    out_arena: u8[>..]&,
    expanded:  bool&,
) -> bool {
    out_toks.clear();
    out_arena.clear();
    expanded = false;
    var inc_path: u8[>..] = [];
    var inc_raw:  u8[>..] = [];
    var after_dd = false;
    var skip_next = false;
    var i: i64 = 0;
    let tok_n = in_toks.len;
    while i >= 0 && i < tok_n {
        let tv = span_view(in_arena, in_toks[i]);
        if after_dd || skip_next {
            skip_next = false;
            out_toks.push(arena_put(out_arena, tv));
            i += 1;
            continue;
        }
        if tv == "--" {
            after_dd = true;
            out_toks.push(arena_put(out_arena, tv));
            i += 1;
            continue;
        }
        let is_inc, step = match_config_include_token(in_toks, in_arena, i, inc_path);
        if !is_inc {
            skip_next = config_opt_takes_separate_value(tv);
            out_toks.push(arena_put(out_arena, tv));
            i += 1;
            continue;
        }
        guard read_config_file_text(inc_path[..], inc_raw, plan) else { return false; }
        guard parse_config_file_tokens(inc_raw[..], out_toks, out_arena) else {
            return set_plan_error(plan, "invalid syntax in config file", inc_path[..]);
        }
        expanded = true;
        i += step;
    }
    return true;
}

fn copy_token_table(
    src_toks:  const TextSpan[:],
    src_arena: const u8[:],
    dst_toks:  TextSpan[>..]&,
    dst_arena: u8[>..]&,
) {
    dst_toks.clear();
    dst_arena.clear();
    for &sp in src_toks {
        dst_toks.push(arena_put(dst_arena, span_view(src_arena, sp)));
    }
}

fn expand_config_tokens_iterative(
    root_path: const u8[:],
    plan:      CliPlan&,
    out_toks:  TextSpan[>..]&,
    out_arena: u8[>..]&,
) -> bool {
    out_toks.clear();
    out_arena.clear();
    var raw: u8[>..] = [];
    guard read_config_file_text(root_path, raw, plan) else { return false; }
    guard parse_config_file_tokens(raw[..], out_toks, out_arena) else {
        return set_plan_error(plan, "invalid syntax in config file", root_path);
    }

    var next_toks:  TextSpan[>..] = [];
    var next_arena: u8[>..]       = [];
    var expanded = false;
    for _ in MAX_CONFIG_INCLUDE {
        guard expand_config_pass_once(
            out_toks[..], out_arena[..], plan, next_toks, next_arena, expanded,
        ) else {
            return false;
        }
        if !expanded { return true; }
        copy_token_table(next_toks[..], next_arena[..], out_toks, out_arena);
    }

    var check_path: u8[>..] = [];
    for idx in out_toks.len {
        let still_inc, _ = match_config_include_token(out_toks[..], out_arena[..], idx, check_path);
        if still_inc {
            return set_plan_error(plan, "config file include depth exceeded (max 4)");
        }
    }
    return true;
}

// Forward-scans tokens from a `-K / --config` file (or `~/.wingrc`) into `plan` iteratively.
fn apply_config_file_to_plan(path: const u8[:], plan: CliPlan&, ctx: ParseCtx&) -> bool {
    var tokens:    TextSpan[>..] = [];
    var tok_arena: u8[>..]       = [];
    guard expand_config_tokens_iterative(path, plan, tokens, tok_arena) else { return false; }
    var synth_argv: (const u8[:])[>..] = [];
    for &sp in tokens {
        synth_argv.push(span_view(tok_arena[..], sp));
    }
    var sc = cli::new_scanner(0);
    var done = false;
    while !done {
        let step_done, ok = step_plan_arg(sc, synth_argv[..], plan, ctx);
        guard ok else { return false; }
        done = step_done;
    }
    return true;
}

fn step_plan_arg<S>(
    sc:   cli::Scanner&,
    argv: const S[:],
    plan: CliPlan&,
    ctx:  ParseCtx&,
) -> bool, bool {
    let tok = cli::next(sc, argv);
    if tok.kind == cli::TokenKind.End { return true, true; }
    if tok.kind == cli::TokenKind.Error {
        return true, set_plan_error(plan, "invalid argument", tok.raw);
    }
    if tok.kind == cli::TokenKind.Positional {
        return false, assign_plan_url(tok.raw, plan, ctx);
    }
    if cli::match_flag(tok, "help", 'h') {
        if cli::expect_no_value(tok) != cli::Error.Ok {
            return true, set_plan_error(plan, "unexpected value for flag", tok.raw);
        }
        plan.mode = CliMode.Help;
        return true, true;
    }
    if cli::match_flag(tok, "next", ':') {
        if cli::expect_no_value(tok) != cli::Error.Ok {
            return true, set_plan_error(plan, "unexpected value for flag", tok.raw);
        }
        guard plan.mode != CliMode.Serve else {
            return true, set_plan_error(plan, "--next is not supported in serve mode");
        }
        guard finalize_current_transfer(plan, ctx) else { return true, false; }
        reset_next_transfer(plan, ctx);
        return false, true;
    }
    if cli::match_flag(tok, "config", 'K') {
        let val, ok = take_plan_opt_value(sc, argv, tok, plan);
        guard ok else { return true, false; }
        ctx.pending_cfg_path = arena_put(plan.arena, val);
        return false, true;
    }
    let mb, okb = apply_plan_bool_flag(tok, plan, ctx.cur);
    if mb { return false, okb; }
    let m1, ok1 = apply_plan_str_io_opt(sc, argv, tok, plan, ctx);
    if m1 { return false, ok1; }
    let m2, ok2 = apply_plan_str_net_opt(sc, argv, tok, plan, ctx.cur);
    if m2 { return false, ok2; }
    let m3, ok3 = apply_plan_str_tls_engine_opt(sc, argv, tok, plan, ctx.cur);
    if m3 { return false, ok3; }
    let m4, ok4 = apply_plan_str_misc_opt(sc, argv, tok, plan, ctx.cur);
    if m4 { return false, ok4; }
    let mp, okp = apply_plan_payload_opt(sc, argv, tok, plan, ctx);
    if mp { return false, okp; }
    let mn, okn = apply_plan_numeric_opt(sc, argv, tok, plan, ctx.cur);
    if mn { return false, okn; }
    return true, set_plan_error(plan, "unknown flag", tok.raw);
}

// Parses command-line `argv` into an unbounded `CliPlan` (multi-transfer, globbing, `-K`, `~/.wingrc`).
//
// Example:
//   argv = ["wing", "-i", "https://api.github.com/zen"]
//   returns: true, plan.mode = CliMode.Client, plan.transfers.len = 1
fn parse_cli_plan<S>(argv: const S[:], plan: CliPlan&) -> bool {
    if argv.len <= 1 {
        plan.mode = CliMode.Help;
        return true;
    }
    var env_nc: u8[>..] = [];
    if env("NO_COLOR", env_nc) && env_nc.len > 0 {
        plan.no_color = true;
    }
    var env_norc: u8[>..] = [];
    if env("WING_NO_RC", env_norc) && env_norc.len > 0 {
        plan.no_rc_file = true;
    }

    var start_idx: i64 = 1;
    let first = argv[1];
    if first == "help" || first == "-h" || first == "--help" {
        plan.mode = CliMode.Help;
        return true;
    }
    if first == "version" || first == "--version" || first == "-V" {
        plan.mode = CliMode.Version;
        return true;
    }
    if first == "serve" || first == "server" {
        plan.mode = CliMode.Serve;
        start_idx = 2;
    } else {
        plan.mode = CliMode.Client;
        if first == "-q" || first == "--disable" {
            plan.no_rc_file = true;
            start_idx = 2;
        }
    }

    var ctx = ParseCtx { .. };
    var inc_path: u8[>..] = [];
    if plan.mode == CliMode.Client && !plan.no_rc_file {
        if resolve_default_rc_path(inc_path) {
            guard apply_config_file_to_plan(inc_path[..], plan, ctx) else { return false; }
        }
    }

    var sc = cli::new_scanner(start_idx);
    var done = false;
    while !done {
        let step_done, ok = step_plan_arg(sc, argv, plan, ctx);
        guard ok else { return false; }
        if ctx.pending_cfg_path.len > 0 {
            inc_path.clear();
            inc_path.append(span_view(plan.arena[..], ctx.pending_cfg_path));
            ctx.pending_cfg_path = TextSpan {};
            guard apply_config_file_to_plan(inc_path[..], plan, ctx) else { return false; }
        }
        done = step_done;
    }
    if plan.mode == CliMode.Help {
        return true;
    }
    return finalize_current_transfer(plan, ctx);
}

// ---- Compatibility Projection to `CliConfig` -------------------------------

fn project_plan_collections_to_config(
    plan: const CliPlan&,
    tr:   const TransferSpec&,
    cfg:  CliConfig&,
) -> bool {
    let a = plan.arena[..];
    for &sp in plan.inline_routes {
        var rb: u8[..512] = [];
        guard rb.try_set(span_view(a, sp)) else { return false; }
        cfg.inline_routes.push(rb);
    }
    var has_ct = false;
    var has_acc = false;
    for i in tr.hdr_count {
        let hi = tr.hdr_start + i;
        guard hi >= 0 && hi < plan.headers.len else { break; }
        let h = plan.headers[hi];
        let hname = span_view(a, h.name);
        if !h.is_proxy && hname.eq_ascii_fold("Content-Type") { has_ct = true; }
        if !h.is_proxy && hname.eq_ascii_fold("Accept") { has_acc = true; }
        var hp = HeaderPair { .. };
        guard hp.name.try_set(hname) && hp.value.try_set(span_view(a, h.value)) else {
            return false;
        }
        cfg.headers.push(hp);
    }
    if tr.json_mode {
        if !has_ct {
            var hp_ct = HeaderPair { .. };
            let _ = hp_ct.name.try_set("Content-Type");
            let _ = hp_ct.value.try_set("application/json");
            cfg.headers.push(hp_ct);
        }
        if !has_acc {
            var hp_acc = HeaderPair { .. };
            let _ = hp_acc.name.try_set("Accept");
            let _ = hp_acc.value.try_set("application/json");
            cfg.headers.push(hp_acc);
        }
    }
    for i in tr.resolve_count {
        let ri = tr.resolve_start + i;
        guard ri >= 0 && ri < plan.resolves.len else { break; }
        cfg.resolves.push(plan.resolves[ri]);
    }
    for i in tr.form_count {
        let fi = tr.form_start + i;
        guard fi >= 0 && fi < plan.forms.len else { break; }
        let f = plan.forms[fi];
        var fs = FormFieldSpec { is_file: f.is_file, .. };
        guard fs.name.try_set(span_view(a, f.name)) &&
            fs.value.try_set(span_view(a, f.value)) &&
            fs.filename.try_set(span_view(a, f.filename)) &&
            fs.content_type.try_set(span_view(a, f.content_type)) else {
            return false;
        }
        cfg.form_fields.push(fs);
    }
    return true;
}

fn project_plan_to_config(plan: const CliPlan&, cfg: CliConfig&) -> bool {
    let a = plan.arena[..];
    cfg.mode = plan.mode;
    cfg.no_color = plan.no_color;
    cfg.raw_output = plan.raw_output;
    cfg.allow_remote_shutdown = plan.allow_remote_shutdown;
    guard cfg.bind_host.try_set(plan.bind_host[..]) else { return false; }
    cfg.port = plan.port;
    cfg.max_reqs = plan.max_reqs;
    guard cfg.scenario_file.try_set(span_view(a, plan.scenario_file)) else { return false; }
    guard plan.transfers.len > 0 else {
        var empty_tr = TransferSpec { .. };
        return project_plan_collections_to_config(plan, empty_tr, cfg);
    }
    let tr = plan.transfers[0];
    guard cfg.method.try_set(tr.method[..]) else { return false; }
    cfg.has_explicit_m = tr.has_explicit_m;
    cfg.get_query_mode = tr.get_query_mode;
    cfg.head_only = tr.head_only;
    cfg.fail_on_error = tr.fail_on_error;
    cfg.fail_with_body = tr.fail_with_body;
    cfg.silent = tr.silent;
    cfg.show_error = tr.show_error;
    cfg.has_body = tr.has_body;
    cfg.body.clear();
    cfg.body.append(span_view(a, tr.body_span));
    let us = tr.url_start;
    let ulen = plan.urls.len;
    if tr.url_count > 0 && us >= 0 && us < ulen {
        guard cfg.url.try_set(span_view(a, plan.urls[us])) else { return false; }
    }
    let oi = tr.output_start;
    let olen = plan.outputs.len;
    if tr.output_count > 0 && oi >= 0 && oi < olen {
        guard cfg.output_file.try_set(span_view(a, plan.outputs[oi])) else { return false; }
    } else if tr.remote_name && cfg.url.len > 0 {
        let fname = extract_remote_filename(cfg.url[..]);
        guard cfg.output_file.try_set(fname[..]) else { return false; }
    }
    guard cfg.upload_file.try_set(span_view(a, tr.upload_file)) &&
        cfg.dump_header_file.try_set(span_view(a, tr.dump_header_file)) &&
        cfg.user_agent.try_set(span_view(a, tr.user_agent)) &&
        cfg.referer.try_set(span_view(a, tr.referer)) &&
        cfg.range_spec.try_set(span_view(a, tr.range_spec)) &&
        cfg.cookie_header.try_set(span_view(a, tr.cookie_header)) &&
        cfg.cookie_jar_in.try_set(span_view(a, tr.cookie_jar_in)) &&
        cfg.cookie_jar_out.try_set(span_view(a, tr.cookie_jar_out)) &&
        cfg.cacert_file.try_set(span_view(a, tr.cacert_file)) &&
        cfg.cert_file.try_set(span_view(a, tr.cert_file)) &&
        cfg.key_file.try_set(span_view(a, tr.key_file)) &&
        cfg.doh_url.try_set(span_view(a, tr.doh_url)) &&
        cfg.dot_host.try_set(span_view(a, tr.dot_host)) &&
        cfg.write_out.try_set(span_view(a, tr.write_out)) &&
        cfg.bearer_token.try_set(span_view(a, tr.bearer_token)) &&
        cfg.basic_user.try_set(span_view(a, tr.basic_user)) &&
        cfg.basic_pass.try_set(span_view(a, tr.basic_pass)) &&
        cfg.proxy_url.try_set(span_view(a, tr.proxy_url)) &&
        cfg.no_proxy.try_set(span_view(a, tr.no_proxy)) else {
        return false;
    }
    cfg.remote_name = tr.remote_name;
    cfg.resume_from = tr.resume_from;
    cfg.auto_resume = tr.auto_resume;
    cfg.timeout_ms = tr.timeout_ms;
    cfg.connect_timeout_ms = tr.connect_timeout_ms;
    cfg.max_redirects = tr.max_redirects;
    cfg.max_retries = tr.max_retries;
    cfg.follow_redirects = tr.follow_redirects;
    cfg.insecure_tls = tr.insecure_tls;
    cfg.http1_0 = tr.http1_0;
    cfg.http2 = tr.http2;
    cfg.http2_prior = tr.http2_prior;
    cfg.http1_1_only = tr.http1_1_only;
    cfg.http3 = tr.http3;
    cfg.ip_family = tr.ip_family;
    cfg.enable_doh = tr.enable_doh;
    cfg.enable_dot = tr.enable_dot;
    cfg.enable_ech = tr.enable_ech;
    cfg.compressed = tr.compressed;
    cfg.show_headers = tr.show_headers;
    cfg.verbose = tr.verbose;
    cfg.raw_profile = tr.profile == CliProfile.None;
    cfg.ssrf_guard = tr.ssrf_guard;
    cfg.allow_loopback = tr.allow_loopback;
    return project_plan_collections_to_config(plan, tr, cfg);
}

// Parses command-line `argv` into compatibility `CliConfig` (with `~/.wingrc` disabled for determinism).
//
// Example:
//   argv = ["wing", "-i", "https://api.github.com/zen"]
//   returns: true, cfg.mode = CliMode.Client, cfg.show_headers = true
fn parse_cli_args<S>(argv: const S[:], cfg: CliConfig&) -> bool {
    var p = CliPlan { no_rc_file: true, .. };
    defer zeroize_cli_plan(p);
    guard parse_cli_plan(argv, p) else {
        let _ = cfg.err_msg.try_set(p.err_msg[..]);
        return false;
    }
    guard project_plan_to_config(p, cfg) else {
        cfg.url.clear();
        let _ = cfg.err_msg.try_set("option exceeds CliConfig compatibility capacity");
        return false;
    }
    return true;
}

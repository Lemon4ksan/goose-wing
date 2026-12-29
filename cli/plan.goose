// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Unbounded arena-backed CLI execution plan, URL globbing, config file lexer, and .netrc parser.
// ============================================================================
// CLI Plan & Parsers (cli/plan.goose)
// ----------------------------------------------------------------------------
//   CliPlan (root struct; single u8[>..] arena + typed [>..] tables)
//     +-- transfers: TransferSpec[>..] (ranges into urls/outputs/headers/forms)
//     +-- secret_spans: TextSpan[>..]  (zeroized on exit via zeroize_cli_plan)
//   expand_url_glob: {a,b} / [01-05:step] / [a-z] with #1..#N output substitution
//   parse_config_file_tokens: curl -K / ~/.wingrc lexer with quoted strings
//   lookup_netrc_credentials: machine/default/login/password with zeroization
//
// Usage:
//   var plan = CliPlan { .. };
//   defer zeroize_cli_plan(plan);
//   let sp = arena_put(plan.arena, "https://example.com");
// ============================================================================
import std;
import crypto from "SorinS/goose-crypto@v1.0.0";
import goose_core from "Lemon4ksan/goose-core@v0.1.2";
import url from "Lemon4ksan/goose-url@v0.1.0";
import goose_path from "Lemon4ksan/goose-path@v0.1.0";
import cli from "Lemon4ksan/goose-cli@v0.1.0";
import os;
import wing from "..";

namespace core = wing_core;
namespace net = wing_net;
namespace tls = wing_tls;

const MAX_GLOB_URLS:          i64 = 10000;
const MAX_CONFIG_INCLUDE:     i64 = 4;
const DEFAULT_PARALLEL_MAX:   i32 = 50;
const DEFAULT_CLI_TIMEOUT_MS: i64 = 10000;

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

enum HeaderOpKind {
    Set,
    Append,
    Remove,
    Empty,
}

enum AuthMode {
    Auto,
    Basic,
    Digest,
}

enum NetrcMode {
    Off,
    Optional,
    Required,
}

enum CliProfile {
    Wing,
    None,
}

enum GlobMatchKind {
    Literal,
    Matched,
    LimitExceeded,
}

enum DataMode {
    Ascii,
    Binary,
    Raw,
    Json,
    UrlEncode,
}

struct TextSpan {
    off: i64 = 0,
    len: i64 = 0,
}

struct HeaderOp {
    name:     TextSpan     = TextSpan {},
    value:    TextSpan     = TextSpan {},
    kind:     HeaderOpKind = HeaderOpKind.Set,
    is_proxy: bool         = false,
}

struct ResolveEntry {
    host: u8[..128] = [],
    port: u16       = 0,
    ip:   u8[..64]  = [],
}

struct ConnectToEntry {
    src_host: TextSpan = TextSpan {},
    src_port: u16      = 0,
    dst_host: TextSpan = TextSpan {},
    dst_port: u16      = 0,
}

struct PlanFormField {
    name:         TextSpan = TextSpan {},
    value:        TextSpan = TextSpan {},
    filename:     TextSpan = TextSpan {},
    content_type: TextSpan = TextSpan {},
    is_file:      bool     = false,
}

struct TransferSpec {
    // Slices into CliPlan tables
    url_start:        i64 = 0,
    url_count:        i64 = 0,
    output_start:     i64 = 0,
    output_count:     i64 = 0,
    hdr_start:        i64 = 0,
    hdr_count:        i64 = 0,
    form_start:       i64 = 0,
    form_count:       i64 = 0,
    resolve_start:    i64 = 0,
    resolve_count:    i64 = 0,
    connect_to_start: i64 = 0,
    connect_to_count: i64 = 0,

    // Method, query & payload
    method:          u8[..16] = "GET",
    has_explicit_m:  bool     = false,
    get_query_mode:  bool     = false,
    head_only:       bool     = false,
    globoff:         bool     = false,
    has_body:        bool     = false,
    body_span:       TextSpan = TextSpan {},
    body_default_ct: TextSpan = TextSpan {},
    json_mode:       bool     = false,
    upload_file:     TextSpan = TextSpan {},

    // Output & diagnostics
    dump_header_file:    TextSpan = TextSpan {},
    remote_name:         bool     = false,
    remote_header_name:  bool     = false,
    create_dirs:         bool     = false,
    write_out:           TextSpan = TextSpan {},
    write_out_from_file: bool     = false,
    write_out_preloaded: bool     = false,
    fail_on_error:       bool     = false,
    fail_with_body:      bool     = false,
    silent:              bool     = false,
    show_error:          bool     = false,
    show_headers:        bool     = false,
    verbose:             bool     = false,
    no_buffer:           bool     = false,
    progress_bar:        bool     = false,

    // Range, resume & transfer limits
    range_spec:   TextSpan = TextSpan {},
    resume_from:  i64      = 0,
    auto_resume:  bool     = false,
    max_filesize: i64      = 0,
    limit_rate:   i64      = 0,

    // Auth, cookies, netrc, signatures
    bearer_token:    TextSpan  = TextSpan {},
    basic_user:      TextSpan  = TextSpan {},
    basic_pass:      TextSpan  = TextSpan {},
    auth_mode:       AuthMode  = AuthMode.Auto,
    netrc_mode:      NetrcMode = NetrcMode.Off,
    netrc_file:      TextSpan  = TextSpan {},
    cookie_header:   TextSpan  = TextSpan {},
    cookie_jar_in:   TextSpan  = TextSpan {},
    cookie_jar_out:  TextSpan  = TextSpan {},
    dpop_key_file:   TextSpan  = TextSpan {},
    http_sig_key_id: TextSpan  = TextSpan {},
    http_sig_key:    TextSpan  = TextSpan {},

    // Proxy & network
    proxy_url:          TextSpan      = TextSpan {},
    proxy_user:         TextSpan      = TextSpan {},
    proxy_pass:         TextSpan      = TextSpan {},
    no_proxy:           TextSpan      = TextSpan {},
    local_bind_addr:    TextSpan      = TextSpan {},
    ip_family:          net::IpFamily = net::IpFamily.Auto,
    no_keepalive:       bool          = false,
    tcp_nodelay:        bool          = true,
    keepalive_time_sec: i32           = 30,

    // Redirects, retries & timeouts
    follow_redirects:        bool = true,
    location_trusted:        bool = false,
    max_redirects:           i64  = 10,
    post_redirect_keep_mask: u8   = 0,
    max_retries:             i32  = 0,
    retry_delay_ms:          i64  = 0,
    retry_max_time_ms:       i64  = 0,
    retry_all_errors:        bool = false,
    timeout_ms:              i64  = DEFAULT_CLI_TIMEOUT_MS,
    connect_timeout_ms:      i64  = 0,
    tls_timeout_ms:          i64  = 0,
    read_timeout_ms:         i64  = 0,
    write_timeout_ms:        i64  = 0,

    // Protocol & DNS
    http1_0:       bool     = false,
    http1_1_only:  bool     = false,
    http2:         bool     = false,
    http2_prior:   bool     = false,
    http3:         bool     = false,
    compressed:    bool     = true,
    https_only:    bool     = false,
    proto_default: u8[..16] = [],
    enable_doh:    bool     = false,
    doh_url:       TextSpan = TextSpan {},
    enable_dot:    bool     = false,
    dot_host:      TextSpan = TextSpan {},
    enable_ech:    bool     = false,

    // TLS & profile
    profile:         CliProfile          = CliProfile.Wing,
    insecure_tls:    bool                = false,
    cacert_file:     TextSpan            = TextSpan {},
    cert_file:       TextSpan            = TextSpan {},
    key_file:        TextSpan            = TextSpan {},
    crl_file:        TextSpan            = TextSpan {},
    keylog_file:     TextSpan            = TextSpan {},
    tls_min_version: tls::TlsMinVersion  = tls::TlsMinVersion.Tls13,
    tls_backend:     tls::TlsBackendKind = tls::TlsBackendKind.Auto,
    pq_hybrid:       bool                = false,
    cert_status:     bool                = false,
    early_data:      bool                = false,
    ktls:            bool                = false,
    no_sessionid:    bool                = false,
    no_alpn:         bool                = false,

    // Modern web & observability
    har_file:                TextSpan = TextSpan {},
    hsts_file:               TextSpan = TextSpan {},
    enable_cache:            bool     = false,
    enable_altsvc:           bool     = true,
    enable_quic_race:        bool     = true,
    quic_race_delay_ms:      i64      = 200,
    enable_compression_dict: bool     = true,
    verify_digest:           bool     = false,
    strict_decoding:         bool     = false,
    traceparent:             TextSpan = TextSpan {},
    request_id_prefix:       TextSpan = TextSpan {},
    ssrf_guard:              bool     = false,
    allow_loopback:          bool     = false,

    // Realtime
    sse_mode:      bool     = false,
    last_event_id: TextSpan = TextSpan {},

    // Active output-filename hint per globbed URL (empty when none)
    user_agent: TextSpan = TextSpan {},
    referer:    TextSpan = TextSpan {},
}

root struct CliPlan {
    mode:                  CliMode             = CliMode.Help,
    parallel:              bool                = false,
    parallel_max:          i32                 = DEFAULT_PARALLEL_MAX,
    parallel_immediate:    bool                = false,
    no_color:              bool                = false,
    raw_output:            bool                = false,
    no_rc_file:            bool                = false,
    bind_host:             u8[..64]            = "127.0.0.1",
    port:                  u16                 = 8080,
    max_reqs:              u64                 = 0,
    scenario_file:         TextSpan            = TextSpan {},
    allow_remote_shutdown: bool                = false,
    err_msg:               u8[..256]           = [],
    transfers:             TransferSpec[>..]   = [],
    urls:                  TextSpan[>..]       = [],
    outputs:               TextSpan[>..]       = [],
    headers:               HeaderOp[>..]       = [],
    forms:                 PlanFormField[>..]  = [],
    resolves:              ResolveEntry[>..]   = [],
    connect_tos:           ConnectToEntry[>..] = [],
    inline_routes:         TextSpan[>..]       = [],
    secret_spans:          TextSpan[>..]       = [],
    arena:                 u8[>..]             = [],
}

// Returns the byte slice addressed by `sp` inside `arena`, or empty on out-of-bounds.
checkfree inline fn span_view(arena: const u8[:], sp: TextSpan) -> const u8[:] {
    let off = sp.off;
    let n = sp.len;
    let alen = arena.len;
    guard n > 0 && off >= 0 && off <= alen && n <= alen - off else {
        return "";
    }
    let end = off + n;
    guard end >= off && end <= alen else { return ""; }
    return arena[off..end];
}

// Appends `s` to `arena` and returns its `TextSpan`.
fn arena_put(arena: u8[>..]&, s: const u8[:]) -> TextSpan {
    guard s.len > 0 else { return TextSpan {}; }
    let off = arena.len;
    arena.append(s);
    return TextSpan { off: off, len: s.len };
}

// Appends sensitive bytes to `arena` and records the span for zeroization on CLI exit.
fn arena_put_secret(
    arena:   u8[>..]&,
    secrets: TextSpan[>..]&,
    s:       const u8[:],
) -> TextSpan {
    guard s.len > 0 else { return TextSpan {}; }
    let sp = arena_put(arena, s);
    secrets.push(sp);
    return sp;
}

// Concatenates existing arena span `a`, `sep`, and `b` into a new arena span.
fn arena_concat(
    arena: u8[>..]&,
    a:     TextSpan,
    sep:   const u8[:],
    b:     const u8[:],
) -> TextSpan {
    guard a.len > 0 else { return arena_put(arena, b); }
    guard b.len > 0 else { return a; }
    let off = arena.len;
    let ao = a.off;
    let al = a.len;
    let cur_len = arena.len;
    if ao >= 0 && al > 0 && ao <= cur_len && al <= cur_len - ao {
        let end = ao + al;
        if end >= ao && end <= arena.len {
            var tmp: u8[>..] = [];
            tmp.append(arena[ao..end]);
            arena.append(tmp[..]);
        }
    }
    arena.append(sep);
    arena.append(b);
    return TextSpan { off: off, len: arena.len - off };
}

// Zeroizes all recorded secret spans inside `plan.arena`.
fn zeroize_cli_plan(plan: CliPlan&) {
    for &sp in plan.secret_spans {
        let off = sp.off;
        let n = sp.len;
        let alen = plan.arena.len;
        guard n > 0 && off >= 0 && off <= alen && n <= alen - off else {
            continue;
        }
        let end = off + n;
        guard end >= off && end <= alen else { continue; }
        core::secure_zeroize_slice(plan.arena[off..end]);
    }
}

// Sets `plan.err_msg` (and optional `: arg`) and returns `false`.
fn set_plan_error(plan: CliPlan&, msg: const u8[:], arg: const u8[:] = "") -> bool {
    let _ = plan.err_msg.try_set(msg);
    let mark = plan.err_msg.len;
    if arg.len > 0 && !(plan.err_msg.try_append(": ") && plan.err_msg.try_append(arg)) {
        plan.err_msg.resize(mark);
    }
    return false;
}

// ---- URL Globbing ({a,b}, [01-05:step], [a-z]) ----------------------------

struct GlobPart {
    // literal slice in raw URL (for kind == 0) or choices in choices_arena
    is_glob: bool = false,
    start:   i64  = 0,
    count:   i64  = 0,
}

fn format_zero_padded_u64(val: i64, width: i64, out: u8[>..]&) {
    var digits: u8[..32] = [];
    val.format_i64_dec(digits);
    var pad_cnt = width - digits.len;
    while pad_cnt > 0 {
        out.push('0');
        pad_cnt -= 1;
    }
    out.append(digits[..]);
}

// Parses a bracket range `[start-end]` or `[start-end:step]` (numeric or ASCII alpha).
//
// Example:
//   inner = "01-05:2"
//   returns: GlobMatchKind.Matched, appends ["01", "03", "05"] into choices
fn parse_glob_range(
    inner:   const u8[:],
    choices: TextSpan[>..]&,
    arena:   u8[>..]&,
    out_cnt: i64&,
) -> GlobMatchKind, bool {
    out_cnt = 0;
    let range_part, step_part, has_step = inner.split_once_byte(':');
    let lo_s, hi_s, has_dash = range_part.split_once_byte('-');
    guard has_dash && lo_s.len > 0 && hi_s.len > 0 else { return GlobMatchKind.Literal, true; }

    var step: i64 = 1;
    if has_step {
        let st_u, ok_st = step_part.parse_u64_dec();
        guard ok_st && st_u > 0 else { return GlobMatchKind.Literal, true; }
        guard st_u <= MAX_GLOB_URLS else { return GlobMatchKind.LimitExceeded, false; }
        step = st_u as i64;
    }

    // Alpha range: [a-z] or [A-Z]
    if lo_s.len == 1 && hi_s.len == 1 && !goose_core::is_ascii_digit(lo_s[0]) {
        let lo_c = lo_s[0];
        let hi_c = hi_s[0];
        let same_case = (lo_c >= 'a' && lo_c <= 'z' && hi_c >= 'a' && hi_c <= 'z') ||
            (lo_c >= 'A' && lo_c <= 'Z' && hi_c >= 'A' && hi_c <= 'Z');
        guard same_case && lo_c <= hi_c else { return GlobMatchKind.Literal, true; }
        var cur = lo_c as i64;
        var tmp: u8[..4] = [];
        while cur <= hi_c {
            guard out_cnt < MAX_GLOB_URLS else { return GlobMatchKind.LimitExceeded, false; }
            tmp.clear();
            tmp.push(cur as u8);
            choices.push(arena_put(arena, tmp[..]));
            out_cnt += 1;
            cur += step;
        }
        let kind = if out_cnt > 0 { GlobMatchKind.Matched } else { GlobMatchKind.Literal };
        return kind, true;
    }

    // Numeric range: [1-10] or [001-010:2]
    let lo_u, ok_lo = lo_s.parse_u64_dec();
    let hi_u, ok_hi = hi_s.parse_u64_dec();
    guard ok_lo && ok_hi && lo_u <= hi_u && hi_u <= 0x7FFFFFFFFFFFFF else {
        return GlobMatchKind.Literal, true;
    }
    let pad_width = if lo_s.len > 1 && lo_s[0] == '0' { lo_s.len } else { 0 };
    var cur_n = lo_u as i64;
    let hi_n = hi_u as i64;
    var num_buf: u8[>..] = [];
    while cur_n <= hi_n {
        guard out_cnt < MAX_GLOB_URLS else { return GlobMatchKind.LimitExceeded, false; }
        num_buf.clear();
        format_zero_padded_u64(cur_n, pad_width, num_buf);
        choices.push(arena_put(arena, num_buf[..]));
        out_cnt += 1;
        guard hi_n - cur_n >= step else { break; }
        cur_n += step;
    }
    let kind = if out_cnt > 0 { GlobMatchKind.Matched } else { GlobMatchKind.Literal };
    return kind, true;
}

// Parses a brace set `{a,b,c}` into `choices` starting at current length, honoring `\,` and `\\`.
//
// Example:
//   inner = "json,yaml,xml"
//   returns: GlobMatchKind.Matched, appends ["json", "yaml", "xml"]
fn parse_glob_set(
    inner:   const u8[:],
    choices: TextSpan[>..]&,
    arena:   u8[>..]&,
    out_cnt: i64&,
) -> GlobMatchKind, bool {
    out_cnt = 0;
    var cur_item: u8[>..] = [];
    var i:        i64     = 0;
    let inner_n = inner.len;
    while i >= 0 && i < inner_n {
        let b = inner[i];
        if b == '\\' && i + 1 < inner_n {
            cur_item.push(inner[i + 1]);
            i += 2;
            continue;
        }
        if b == ',' {
            guard out_cnt < MAX_GLOB_URLS else { return GlobMatchKind.LimitExceeded, false; }
            choices.push(arena_put(arena, cur_item[..]));
            out_cnt += 1;
            cur_item.clear();
            i += 1;
            continue;
        }
        cur_item.push(b);
        i += 1;
    }
    guard out_cnt < MAX_GLOB_URLS else { return GlobMatchKind.LimitExceeded, false; }
    choices.push(arena_put(arena, cur_item[..]));
    out_cnt += 1;
    let kind = if out_cnt > 0 { GlobMatchKind.Matched } else { GlobMatchKind.Literal };
    return kind, true;
}

fn find_closing_glob_delim(s: const u8[:], close_ch: u8) -> i64 {
    var i: i64 = 0;
    let n = s.len;
    while i >= 0 && i < n {
        let b = s[i];
        if b == '\\' && i + 1 < s.len {
            i += 2;
            continue;
        }
        if b == close_ch { return i; }
        i += 1;
    }
    return -1;
}

// Checks whether a slice looks like an IPv6 literal bracket host (`[::1]`).
fn is_ipv6_bracket_prefix(raw: const u8[:], open_pos: i64, close_pos: i64) -> bool {
    let start = open_pos + 1;
    guard open_pos >= 0 && start >= 0 && start < close_pos && close_pos < raw.len else {
        return false;
    }
    let inner = raw[start..close_pos];
    guard inner.contains_byte(':') else { return false; }
    let _, ok_ip = url::parse_ip_addr(inner);
    return ok_ip;
}

fn try_consume_glob_part(
    raw:     const u8[:],
    i:       i64&,
    lit:     u8[>..]&,
    parts:   GlobPart[>..]&,
    choices: TextSpan[>..]&,
    arena:   u8[>..]&,
) -> GlobMatchKind {
    let cur_i = i;
    guard cur_i >= 0 && cur_i < raw.len else { return GlobMatchKind.Literal; }
    let b = raw[cur_i];
    guard b == '{' || b == '[' else { return GlobMatchKind.Literal; }
    let close_ch: u8 = if b == '{' { '}' } else { ']' };
    let start = cur_i + 1;
    guard start >= 0 && start <= raw.len else { return GlobMatchKind.Literal; }
    let rel_end = find_closing_glob_delim(raw[start..], close_ch);
    guard rel_end >= 0 else { return GlobMatchKind.Literal; }
    let close_pos = start + rel_end;
    guard close_pos >= start && close_pos < raw.len else { return GlobMatchKind.Literal; }
    guard !(b == '[' && is_ipv6_bracket_prefix(raw, cur_i, close_pos)) else {
        return GlobMatchKind.Literal;
    }
    let c_start = choices.len;
    var cnt: i64 = 0;
    let inner = raw[start..close_pos];
    var gkind = GlobMatchKind.Literal;
    var ok_glob = true;
    if b == '{' {
        gkind, ok_glob = parse_glob_set(inner, choices, arena, cnt);
    } else {
        gkind, ok_glob = parse_glob_range(inner, choices, arena, cnt);
    }
    if !ok_glob { return GlobMatchKind.LimitExceeded; }
    if gkind != GlobMatchKind.Matched { return gkind; }
    if lit.len > 0 {
        let sp = arena_put(arena, lit[..]);
        parts.push(GlobPart { is_glob: false, start: sp.off, count: sp.len });
        lit.clear();
    }
    parts.push(GlobPart { is_glob: true, start: c_start, count: cnt });
    i = close_pos + 1;
    return GlobMatchKind.Matched;
}

// Tokenizes `raw` URL into literal and glob choice segments.
fn tokenize_url_glob(
    raw:     const u8[:],
    parts:   GlobPart[>..]&,
    choices: TextSpan[>..]&,
    arena:   u8[>..]&,
) -> bool, bool {
    var i:   i64     = 0;
    var lit: u8[>..] = [];
    var saw_glob = false;
    let raw_n = raw.len;
    while i >= 0 && i < raw_n {
        let b = raw[i];
        if b == '\\' && i + 1 < raw.len {
            lit.push(raw[i + 1]);
            i += 2;
            continue;
        }
        let gkind = try_consume_glob_part(raw, i, lit, parts, choices, arena);
        if gkind == GlobMatchKind.LimitExceeded { return false, false; }
        if gkind == GlobMatchKind.Matched {
            saw_glob = true;
            continue;
        }
        lit.push(b);
        i += 1;
    }
    if lit.len > 0 {
        let sp = arena_put(arena, lit[..]);
        parts.push(GlobPart { is_glob: false, start: sp.off, count: sp.len });
    }
    return true, saw_glob;
}

fn expand_glob_output_template(
    tmpl:     const u8[:],
    captures: const TextSpan[:],
    g_arena:  const u8[:],
    out:      u8[>..]&,
) {
    out.clear();
    var i: i64 = 0;
    let n = tmpl.len;
    while i >= 0 && i < n {
        let b = tmpl[i];
        if b == '#' && i + 1 < n && tmpl[i + 1] >= '1' && tmpl[i + 1] <= '9' {
            let cap_idx = (tmpl[i + 1] - '1') as i64;
            if cap_idx >= 0 && cap_idx < captures.len {
                out.append(span_view(g_arena, captures[cap_idx]));
                i += 2;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
}

fn step_glob_odometer(
    glob_idxs: const i64[:],
    parts:     const GlobPart[:],
    cursors:   i64[>..]&,
) {
    var k = glob_idxs.len - 1;
    let max_k = min(glob_idxs.len, cursors.len);
    while k >= 0 && k < max_k {
        let pidx = glob_idxs[k];
        guard pidx >= 0 && pidx < parts.len else { break; }
        cursors[k] += 1;
        if cursors[k] < parts[pidx].count { break; }
        cursors[k] = 0;
        k -= 1;
    }
}

fn expand_url_glob_with_outputs(
    raw:         const u8[:],
    out_tmpl:    const u8[:],
    out_urls:    TextSpan[>..]&,
    out_outputs: TextSpan[>..]&,
    arena:       u8[>..]&,
    globoff:     bool,
) -> bool {
    let want_out = out_tmpl.len > 0;
    if globoff {
        out_urls.push(arena_put(arena, raw));
        if want_out { out_outputs.push(arena_put(arena, out_tmpl)); }
        return true;
    }
    var parts:   GlobPart[>..] = [];
    var choices: TextSpan[>..] = [];
    var g_arena: u8[>..]       = [];
    let ok_tok, saw_glob = tokenize_url_glob(raw, parts, choices, g_arena);
    guard ok_tok else { return false; }
    var built: u8[>..] = [];
    if !saw_glob {
        for &p in parts { built.append(span_view(g_arena[..], TextSpan { off: p.start, len: p.count })); }
        out_urls.push(arena_put(arena, built[..]));
        if want_out { out_outputs.push(arena_put(arena, out_tmpl)); }
        return true;
    }
    var total:     i64      = 1;
    var glob_idxs: i64[>..] = [];
    for &p, pidx in parts {
        guard p.is_glob else { continue; }
        guard p.count > 0 && total <= MAX_GLOB_URLS / p.count else { return false; }
        total = total * p.count;
        glob_idxs.push(pidx);
    }
    var cursors:  i64[>..]      = [];
    var captures: TextSpan[>..] = [];
    var out_name: u8[>..]       = [];
    cursors.resize(glob_idxs.len, 0);
    for _ in total {
        built.clear();
        captures.clear();
        var gpos: i64 = 0;
        for &p in parts {
            if !p.is_glob {
                built.append(span_view(g_arena[..], TextSpan { off: p.start, len: p.count }));
            } else {
                guard gpos >= 0 && gpos < cursors.len else { return false; }
                let cidx = p.start + cursors[gpos];
                guard cidx >= 0 && cidx < choices.len else { return false; }
                captures.push(choices[cidx]);
                built.append(span_view(g_arena[..], choices[cidx]));
                gpos += 1;
            }
        }
        out_urls.push(arena_put(arena, built[..]));
        if want_out {
            expand_glob_output_template(out_tmpl, captures[..], g_arena[..], out_name);
            out_outputs.push(arena_put(arena, out_name[..]));
        }
        step_glob_odometer(glob_idxs[..], parts[..], cursors);
    }
    return true;
}

// Expands curl-style URL globs (`{a,b}`, `[1-5]`, `[01-03:1]`, `[a-c]`) into `out_urls`.
// Respects IPv6 literals (`[::1]`) and backslash escapes. Caps output at `MAX_GLOB_URLS`.
//
// Example:
//   raw = "https://ex.test/{a,b}/[1-2]"
//   returns: true, out_urls = ["https://ex.test/a/1", "https://ex.test/a/2", ...]
fn expand_url_glob(
    raw:      const u8[:],
    out_urls: TextSpan[>..]&,
    arena:    u8[>..]&,
    globoff:  bool,
) -> bool {
    var unused_out: TextSpan[>..] = [];
    return expand_url_glob_with_outputs(raw, "", out_urls, unused_out, arena, globoff);
}

// ---- Config File Lexer (-K / --config, ~/.wingrc) -------------------------

// Scans a single- or double-quoted config token, advancing `pos` past the closing quote.
//
// Example:
//   s = "\"X-A: 1\"", pos = 0 -> returns true, out = "X-A: 1", pos = 8
fn scan_config_quoted_token(s: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    let cur = pos;
    guard cur >= 0 && cur < s.len else { return false; }
    let quote = s[cur];
    var i = cur + 1;
    let s_n = s.len;
    while i >= 0 && i < s_n {
        let b = s[i];
        if b == '\\' && i + 1 < s.len {
            let nxt = s[i + 1];
            if nxt == 'n' {
                out.push('\n');
            } else if nxt == 'r' {
                out.push('\r');
            } else if nxt == 't' {
                out.push('\t');
            } else {
                out.push(nxt);
            }
            i += 2;
            continue;
        }
        if b == quote {
            pos = i + 1;
            return true;
        }
        out.push(b);
        i += 1;
    }
    return false;
}

fn emit_config_option_name(name: const u8[:], out_tokens: TextSpan[>..]&, out_arena: u8[>..]&) {
    if name.len == 0 { return; }
    if name[0] == '-' {
        out_tokens.push(arena_put(out_arena, name));
        return;
    }
    var prefixed: u8[>..] = "--";
    prefixed.append(name);
    out_tokens.push(arena_put(out_arena, prefixed[..]));
}

// Scans one config option value (quoted or unquoted), advancing `pos`.
//
// Example:
//   line = "url \"https://ex.test\"", pos = 3 -> returns true, out = "https://ex.test"
fn scan_config_value_token(line: const u8[:], pos: i64&, out: u8[>..]&) -> bool {
    out.clear();
    var cur = pos;
    let line_n = line.len;
    defer { pos = cur; };
    while cur >= 0 && cur < line_n {
        let ch = line[cur];
        guard ch == ' ' || ch == '\t' else { break; }
        cur += 1;
    }
    guard cur >= 0 && cur < line_n else { return false; }
    if line[cur] == '"' || line[cur] == '\'' {
        return scan_config_quoted_token(line, cur, out);
    }
    let start = cur;
    while cur >= 0 && cur < line_n {
        let ch = line[cur];
        guard ch != ' ' && ch != '\t' else { break; }
        cur += 1;
    }
    guard start >= 0 && start <= cur && cur <= line.len else { return false; }
    out.append(line[start..cur]);
    return true;
}

// Tokenizes curl `-K / --config` text into synthetic argv tokens (`--opt`, `val`).
// Supports `#` comment lines, `opt = "value"`, `opt: value`, `opt value`, and bare flags.
//
// Example:
//   text = "header = \"X-Test: 1\"\nsilent\nurl \"https://ex.test\""
//   returns: true, tokens = ["--header", "X-Test: 1", "--silent", "--url", "https://ex.test"]
fn parse_config_file_tokens(
    text:       const u8[:],
    out_tokens: TextSpan[>..]&,
    out_arena:  u8[>..]&,
) -> bool {
    var tok = goose_core::make_byte_tokenizer(text, '\n');
    var val_buf: u8[>..] = [];
    loop {
        let raw_line, has_more = goose_core::token_next(tok);
        guard has_more else { break; }
        let line = raw_line.trim_end_byte('\r').trim_lws();
        if line.len == 0 || line[0] == '#' { continue; }
        var pos: i64 = 0;
        if line[0] == '"' || line[0] == '\'' {
            guard scan_config_quoted_token(line, pos, val_buf) else { return false; }
            out_tokens.push(arena_put(out_arena, val_buf[..]));
            continue;
        }
        let start = pos;
        let line_n = line.len;
        while pos >= 0 && pos < line_n {
            let b = line[pos];
            if b == ' ' || b == '\t' || b == '=' || b == ':' { break; }
            pos += 1;
        }
        guard start >= 0 && start <= pos && pos <= line_n else { return false; }
        let name = line[start..pos];
        emit_config_option_name(name, out_tokens, out_arena);
        while pos >= 0 && pos < line_n {
            let ch = line[pos];
            guard ch == ' ' || ch == '\t' else { break; }
            pos += 1;
        }
        if pos >= 0 && pos < line.len && (line[pos] == '=' || line[pos] == ':') {
            pos += 1;
        }
        if pos < line.len {
            guard scan_config_value_token(line, pos, val_buf) else { return false; }
            out_tokens.push(arena_put(out_arena, val_buf[..]));
        }
    }
    return true;
}

// ---- .netrc Credential Lookup ----------------------------------------------

// Returns the next whitespace-delimited token from `.netrc` text, advancing `pos`.
//
// Example:
//   src = "machine ex.test login u", pos = 0 -> returns "machine", pos = 7
fn next_netrc_token(src: const u8[:], pos: i64&) -> const u8[:] {
    var cur = pos;
    let src_n = src.len;
    defer { pos = cur; };
    while cur >= 0 && cur < src_n {
        let b = src[cur];
        if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
            cur += 1;
        } else {
            break;
        }
    }
    let start = cur;
    while cur >= 0 && cur < src_n {
        let b = src[cur];
        if b == ' ' || b == '\t' || b == '\r' || b == '\n' { break; }
        cur += 1;
    }
    guard start >= 0 && start <= cur && cur <= src.len else { return ""; }
    return src[start..cur];
}

fn skip_netrc_macdef(src: const u8[:], pos: i64&) {
    let _ = next_netrc_token(src, pos);
    var cur = pos;
    let src_n = src.len;
    defer { pos = cur; };
    // First consume the remainder of the `macdef <name>` declaration line (including its '\n').
    if cur >= 0 && cur < src_n {
        let decl_nl = src[cur..].index_of_byte('\n');
        if decl_nl < 0 {
            cur = src_n;
            return;
        }
        cur = cur + decl_nl + 1;
    }
    while cur >= 0 && cur < src_n {
        let nl = src[cur..].index_of_byte('\n');
        if nl < 0 {
            cur = src_n;
            return;
        }
        let line_start = cur;
        let line_end = cur + nl;
        guard line_start >= 0 && line_start <= line_end && line_end <= src_n else {
            cur = src_n;
            return;
        }
        cur = line_end + 1;
        let line = src[line_start..line_end].trim_end_byte('\r');
        if line.len == 0 { return; }
    }
}

// Parses `.netrc` credentials for `target_host`, matching `machine <host>` or `default`.
//
// Example:
//   text = "machine api.example.com login alice password secret"
//   returns: true, out_user = "alice", out_pass = "secret"
fn parse_netrc_for_host(
    text:        const u8[:],
    target_host: const u8[:],
    out_user:    u8[>..]&,
    out_pass:    u8[>..]&,
) -> bool {
    out_user.clear();
    out_pass.clear();
    var pos: i64 = 0;
    var active_match = false;
    var in_default = false;
    var def_user: u8[>..] = [];
    var def_pass: u8[>..] = [];
    defer core::secure_zeroize_slice(def_user[..]);
    defer core::secure_zeroize_slice(def_pass[..]);

    loop {
        let tok = next_netrc_token(text, pos);
        guard tok.len > 0 else { break; }
        if tok == "machine" {
            if active_match && out_user.len > 0 { return true; }
            let h = next_netrc_token(text, pos);
            active_match = h.eq_ascii_fold(target_host);
            in_default = false;
        } else if tok == "default" {
            if active_match && out_user.len > 0 { return true; }
            active_match = false;
            in_default = true;
            def_user.clear();
            def_pass.clear();
        } else if tok == "login" {
            let v = next_netrc_token(text, pos);
            if active_match {
                out_user.clear();
                out_user.append(v);
            } else if in_default {
                def_user.clear();
                def_user.append(v);
            }
        } else if tok == "password" {
            let v = next_netrc_token(text, pos);
            if active_match {
                out_pass.clear();
                out_pass.append(v);
            } else if in_default {
                def_pass.clear();
                def_pass.append(v);
            }
        } else if tok == "account" {
            let _ = next_netrc_token(text, pos);
        } else if tok == "macdef" {
            skip_netrc_macdef(text, pos);
        }
    }
    if active_match && out_user.len > 0 { return true; }
    if def_user.len > 0 {
        out_user.append(def_user[..]);
        out_pass.append(def_pass[..]);
        return true;
    }
    return false;
}

// Loads a `.netrc` file (zeroizing its raw buffer on return) and looks up `target_host`.
fn lookup_netrc_credentials(
    netrc_path:  const u8[:],
    target_host: const u8[:],
    out_user:    u8[>..]&,
    out_pass:    u8[>..]&,
) -> bool {
    guard netrc_path.len > 0 && target_host.len > 0 && file_exists(netrc_path) else {
        return false;
    }
    var raw: u8[>..] = [];
    defer core::secure_zeroize_slice(raw[..]);
    guard read_file(netrc_path, raw) else { return false; }
    return parse_netrc_for_host(raw[..], target_host, out_user, out_pass);
}

// Resolves default `~/.netrc` (or `%USERPROFILE%/_netrc`) path into `out`.
fn resolve_default_netrc_path(out: u8[>..]&) -> bool {
    out.clear();
    var home: u8[>..] = [];
    if env("HOME", home) && home.len > 0 {
        out.append(home[..]);
        out.append("/.netrc");
        if file_exists(out[..]) { return true; }
        out.clear();
    }
    home.clear();
    if env("USERPROFILE", home) && home.len > 0 {
        out.append(home[..]);
        out.append("/_netrc");
        if file_exists(out[..]) { return true; }
        out.clear();
        out.append(home[..]);
        out.append("/.netrc");
        if file_exists(out[..]) { return true; }
        out.clear();
    }
    return false;
}

// Resolves default `~/.wingrc` (or `%USERPROFILE%/.wingrc`) path into `out`.
fn resolve_default_rc_path(out: u8[>..]&) -> bool {
    out.clear();
    var home: u8[>..] = [];
    if env("HOME", home) && home.len > 0 {
        out.append(home[..]);
        out.append("/.wingrc");
        if file_exists(out[..]) { return true; }
        out.clear();
    }
    home.clear();
    if env("USERPROFILE", home) && home.len > 0 {
        out.append(home[..]);
        out.append("/.wingrc");
        if file_exists(out[..]) { return true; }
        out.clear();
    }
    return false;
}

// Parses byte size strings like "1024", "64k", "4M", "1G" into bytes.
//
// Example:
//   raw = "4k" -> returns 4096, true
fn parse_byte_size_spec(raw: const u8[:]) -> i64, bool {
    let s = raw.trim_lws();
    guard s.len > 0 else { return 0, false; }
    let last = s[s.len - 1];
    var mult: i64 = 1;
    var num_s = s;
    if last == 'k' || last == 'K' {
        mult = 1024;
        num_s = s[..s.len - 1];
    } else if last == 'm' || last == 'M' {
        mult = 1024 * 1024;
        num_s = s[..s.len - 1];
    } else if last == 'g' || last == 'G' {
        mult = 1024 * 1024 * 1024;
        num_s = s[..s.len - 1];
    }
    let val, ok = num_s.parse_u64_dec();
    guard ok && val <= (0x7FFFFFFFFFFFFFFF / (mult as u64)) else { return 0, false; }
    return (val as i64) * mult, true;
}

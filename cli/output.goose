// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Output formatting: extended --write-out (%{json}, %{header_json}, %header{name}),
// HAR 1.2 archive writer, TTY progress meter, and RFC 6266 Content-Disposition filename parser.
// ============================================================================
// CLI Output & Telemetry (cli/output.goose)
// ----------------------------------------------------------------------------
//   format_write_out_ext -> @file / %% / \n\r\t / %{var} / %header{name}
//     -> %{json} (single-line curl-compatible JSON + ja4/tls_alpn)
//     -> %{header_json} (lowercase header name -> JSON array of values)
//   write_har_archive -> {"log":{"version":"1.2","creator":{...},"entries":[...]}}
//   ProgressState -> throttled >=100ms stderr progress bar (TTY only)
//   extract_content_disposition_filename -> RFC 6266 filename* / filename
//
// Usage:
//   format_write_out_ext(fmt, sess, req, res, arena, metrics, false, out);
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
namespace http = wing_http;
namespace rfc = wing_rfc;

struct TransferMetrics {
    elapsed_ms:         u64         = 0,
    dl_bytes:           i64         = -1,
    ul_bytes:           i64         = -1,
    exit_code:          i64         = 0,
    url_num:            i64         = 0,
    remote_port:        u16         = 0,
    ssl_verify_result:  i64         = 0,
    effective_filename: const u8[:] = "",
    req_url:            const u8[:] = "",
    err_msg:            const u8[:] = "",
}

struct ProgressState {
    enabled:     bool = false,
    total_bytes: i64  = -1,
    done_bytes:  i64  = 0,
    start_ns:    u64  = 0,
    last_ns:     u64  = 0,
    spinner_idx: i64  = 0,
}

// ---- RFC 6266 Content-Disposition Filename Extractor -----------------------

// Extracts RFC 5987 `charset'lang'value` value suffix from a `filename*=` parameter.
//
// Example:
//   raw = "UTF-8''report%201.pdf" -> returns "report%201.pdf"
fn extract_rfc5987_value(raw: const u8[:]) -> const u8[:] {
    let v = raw.trim_lws();
    let q1 = v.index_of_byte('\'');
    let p1 = q1 + 1;
    guard q1 >= 0 && p1 >= 0 && p1 < v.len else { return ""; }
    let after1 = v[p1..];
    let q2 = after1.index_of_byte('\'');
    let p2 = q2 + 1;
    guard q2 >= 0 && p2 >= 0 && p2 < after1.len else { return ""; }
    return after1[p2..];
}

// Extracts a safe local filename from an HTTP `Content-Disposition` header value.
// Supports `filename*=UTF-8''...` and `filename="..."` / `filename=...`, passing the
// result through `extract_path_basename` to block traversal and reserved device names.
//
// Example:
//   hdr = "attachment; filename=\"report.pdf\""
//   returns: "report.pdf", true
fn extract_content_disposition_filename(hdr: const u8[:]) -> u8[..256], bool {
    var fallback: u8[..256] = [];
    guard hdr.len > 0 else { return fallback, false; }

    var star_raw = hdr[..0];
    var plain_raw = hdr[..0];
    var rem = hdr;
    while rem.len > 0 {
        let part, tail, _ = rem.split_once_unquoted_byte(';');
        rem = tail;
        let t = part.trim_lws();
        if t.starts_with_fold("filename*=") && t.len > 10 {
            let ext = extract_rfc5987_value(t[10..]);
            if ext.len > 0 { star_raw = ext; }
        } else if t.starts_with_fold("filename=") && t.len > 9 {
            var v = t[9..].trim_lws();
            if v.len >= 2 && v[0] == '"' && v[v.len - 1] == '"' {
                v = v[1..v.len - 1];
            }
            plain_raw = v;
        }
    }
    let chosen = if star_raw.len > 0 { star_raw } else { plain_raw };
    guard chosen.len > 0 else { return fallback, false; }
    var decoded: u8[..512] = [];
    guard single_percent_decode_strict(chosen, decoded) else { return fallback, false; }
    let seg_raw = decoded[..];
    guard seg_raw.len > 0 && !goose_core::ends_with(seg_raw, "/") &&
        !goose_core::ends_with(seg_raw, "\\") else {
        return fallback, false;
    }
    for &b in decoded {
        if b == '\\' { b = '/'; }
    }
    let seg = goose_path::basename(decoded[..]);
    guard is_safe_basename_segment(seg) && fallback.try_set(seg) else {
        return fallback, false;
    }
    return fallback, true;
}

// ---- Extended --write-out Formatter ----------------------------------------

fn compute_bytes_per_sec(bytes: i64, total_us: i64) -> i64 {
    guard bytes > 0 else { return 0; }
    let eff_us = if total_us > 0 { total_us } else { 1000 };
    if bytes > 0x7FFFFFFFFFFFFFFF / 1000000 {
        return bytes / max(1, eff_us / 1000000);
    }
    return (bytes * 1000000) / eff_us;
}

fn effective_transfer_us(sess: const client::Client&, elapsed_ms: u64) -> i64 {
    let fallback_us = goose_core::mul_sat_u64(elapsed_ms, 1000) as i64;
    return if sess.last_total_us > 0 { sess.last_total_us } else { fallback_us };
}

fn has_earlier_header_name(
    res:   const http::Response&,
    arena: const http::OverflowArena&,
    limit: i64,
    name:  const u8[:],
) -> bool {
    for prev in limit {
        let ep, okp = http::header_entry_at_spill(res.headers, arena, prev);
        if okp && http::entry_name_spill(res.headers, arena, ep).eq_ascii_fold(name) {
            return true;
        }
    }
    return false;
}

fn append_header_json<B>(
    res:        const http::Response&,
    arena:      const http::OverflowArena&,
    raw_output: bool,
    out:        B&,
) {
    out.push('{');
    let total = http::header_count_spill(res.headers, arena);
    var low: u8[>..] = [];
    var first_key = true;
    for i in total {
        let e, ok = http::header_entry_at_spill(res.headers, arena, i);
        guard ok else { continue; }
        let raw_name = http::entry_name_spill(res.headers, arena, e);
        if has_earlier_header_name(res, arena, i, raw_name) { continue; }
        low.clear();
        raw_name.to_lower_ascii(low);
        if !first_key { out.push(','); }
        first_key = false;
        goose_core::format_json_key(out, low[..]);
        out.push('[');
        var first_val = true;
        for j in total {
            let ej, okj = http::header_entry_at_spill(res.headers, arena, j);
            guard okj else { continue; }
            let nj = http::entry_name_spill(res.headers, arena, ej);
            guard nj.eq_ascii_fold(raw_name) else { continue; }
            if !first_val { out.push(','); }
            first_val = false;
            let vj = http::entry_value_spill(res.headers, arena, ej);
            let disp = if !raw_output && is_redacted_diag_resp_header(nj) { "<redacted>" } else { vj };
            goose_core::format_json_string(out, disp);
        }
        out.push(']');
    }
    out.push('}');
}

fn append_write_out_json<B>(
    sess:    const client::Client&,
    req:     const http::Request&,
    res:     const http::Response&,
    arena:   const http::OverflowArena&,
    metrics: const TransferMetrics&,
    out:     B&,
) {
    let dl_sz = if metrics.dl_bytes >= 0 { metrics.dl_bytes } else { res.body.len };
    let ul_sz = if metrics.ul_bytes >= 0 { metrics.ul_bytes } else { req.body.len };
    let tot_us = effective_transfer_us(sess, metrics.elapsed_ms);
    let spd_dl = compute_bytes_per_sec(dl_sz, tot_us);
    let spd_ul = compute_bytes_per_sec(ul_sz, tot_us);
    let pu, _ = url::parse(res.effective_url[..]);
    let ja4_fp = sess.ja4();
    let eff_method = if res.status_code > 0 && res.final_method.len > 0 {
        res.final_method[..]
    } else {
        req.method[..]
    };
    let t_dns, _ = resolve_write_out_timing_us("time_namelookup", sess, metrics.elapsed_ms);
    let t_conn, _ = resolve_write_out_timing_us("time_connect", sess, metrics.elapsed_ms);
    let t_app, _ = resolve_write_out_timing_us("time_appconnect", sess, metrics.elapsed_ms);
    let t_pre, _ = resolve_write_out_timing_us("time_pretransfer", sess, metrics.elapsed_ms);
    let t_ttfb, _ = resolve_write_out_timing_us("time_starttransfer", sess, metrics.elapsed_ms);
    let t_red, _ = resolve_write_out_timing_us("time_redirect", sess, metrics.elapsed_ms);

    out.push('{');
    goose_core::format_json_key(out, "content_type");
    goose_core::format_json_string(out, http::header_spill(res, arena, "content-type"));
    out.append(",\"errormsg\":");
    goose_core::format_json_string(out, metrics.err_msg);
    out.append(",\"exitcode\":");
    metrics.exit_code.format_i64_dec(out);
    out.append(",\"filename_effective\":");
    goose_core::format_json_string(out, metrics.effective_filename);
    out.append(",\"http_code\":");
    res.status_code.format_i64_dec(out);
    out.append(",\"http_version\":");
    goose_core::format_json_string(out, res.protocol[..]);
    out.append(",\"ja4\":");
    goose_core::format_json_string(out, ja4_fp[..]);
    out.append(",\"method\":");
    goose_core::format_json_string(out, eff_method);
    out.append(",\"num_headers\":");
    http::header_count_spill(res.headers, arena).format_i64_dec(out);
    out.append(",\"num_redirects\":");
    res.redirect_count.format_i64_dec(out);
    out.append(",\"redirect_url\":");
    goose_core::format_json_string(out, http::header_spill(res, arena, "location"));
    out.append(",\"remote_ip\":");
    goose_core::format_json_string(out, sess.last_remote_ip[..]);
    out.append(",\"remote_port\":");
    metrics.remote_port.format_u64_dec(out);
    out.append(",\"response_code\":");
    res.status_code.format_i64_dec(out);
    out.append(",\"scheme\":");
    goose_core::format_json_string(out, pu.scheme());
    out.append(",\"size_download\":");
    dl_sz.format_i64_dec(out);
    out.append(",\"size_header\":");
    (res.headers.raw_buf.len + arena.spill_raw.len).format_i64_dec(out);
    out.append(",\"size_upload\":");
    ul_sz.format_i64_dec(out);
    out.append(",\"speed_download\":");
    spd_dl.format_i64_dec(out);
    out.append(",\"speed_upload\":");
    spd_ul.format_i64_dec(out);
    out.append(",\"ssl_verify_result\":");
    metrics.ssl_verify_result.format_i64_dec(out);
    out.append(",\"time_appconnect\":");
    append_us_as_seconds(t_app, out);
    out.append(",\"time_connect\":");
    append_us_as_seconds(t_conn, out);
    out.append(",\"time_namelookup\":");
    append_us_as_seconds(t_dns, out);
    out.append(",\"time_pretransfer\":");
    append_us_as_seconds(t_pre, out);
    out.append(",\"time_redirect\":");
    append_us_as_seconds(t_red, out);
    out.append(",\"time_starttransfer\":");
    append_us_as_seconds(t_ttfb, out);
    out.append(",\"time_total\":");
    append_us_as_seconds(tot_us, out);
    out.append(",\"tls_alpn\":");
    goose_core::format_json_string(out, sess.last_tls_alpn[..]);
    out.append(",\"url\":");
    goose_core::format_json_string(out, metrics.req_url);
    out.append(",\"url_effective\":");
    goose_core::format_json_string(out, res.effective_url[..]);
    out.append(",\"urlnum\":");
    metrics.url_num.format_i64_dec(out);
    out.push('}');
}

fn append_write_out_ext_var<B>(
    var_name:   const u8[:],
    sess:       const client::Client&,
    req:        const http::Request&,
    res:        const http::Response&,
    arena:      const http::OverflowArena&,
    metrics:    const TransferMetrics&,
    raw_output: bool,
    out:        B&,
) {
    if var_name == "json" {
        append_write_out_json(sess, req, res, arena, metrics, out);
        return;
    }
    if var_name == "header_json" {
        append_header_json(res, arena, raw_output, out);
        return;
    }
    let dl_sz = if metrics.dl_bytes >= 0 { metrics.dl_bytes } else { res.body.len };
    let ul_sz = if metrics.ul_bytes >= 0 { metrics.ul_bytes } else { req.body.len };
    let tot_us = effective_transfer_us(sess, metrics.elapsed_ms);

    if var_name == "http_code" || var_name == "response_code" {
        res.status_code.format_i64_dec(out);
    } else if var_name == "size_download" {
        dl_sz.format_i64_dec(out);
    } else if var_name == "size_upload" {
        ul_sz.format_i64_dec(out);
    } else if var_name == "size_header" {
        (res.headers.raw_buf.len + arena.spill_raw.len).format_i64_dec(out);
    } else if var_name == "speed_download" {
        compute_bytes_per_sec(dl_sz, tot_us).format_i64_dec(out);
    } else if var_name == "speed_upload" {
        compute_bytes_per_sec(ul_sz, tot_us).format_i64_dec(out);
    } else if var_name == "num_redirects" {
        res.redirect_count.format_i64_dec(out);
    } else if var_name == "num_headers" {
        http::header_count_spill(res.headers, arena).format_i64_dec(out);
    } else if var_name == "exitcode" {
        metrics.exit_code.format_i64_dec(out);
    } else if var_name == "remote_port" {
        metrics.remote_port.format_u64_dec(out);
    } else if var_name == "urlnum" {
        metrics.url_num.format_i64_dec(out);
    } else if var_name == "ssl_verify_result" {
        metrics.ssl_verify_result.format_i64_dec(out);
    } else if var_name == "url_effective" {
        append_cli_text(res.effective_url[..], raw_output, out);
    } else if var_name == "redirect_url" {
        append_cli_text(http::header_spill(res, arena, "location"), raw_output, out);
    } else if var_name == "http_version" {
        append_cli_text(res.protocol[..], raw_output, out);
    } else if var_name == "content_type" {
        append_cli_text(http::header_spill(res, arena, "content-type"), raw_output, out);
    } else if var_name == "remote_ip" {
        append_cli_text(sess.last_remote_ip[..], raw_output, out);
    } else if var_name == "scheme" {
        let pu, _ = url::parse(res.effective_url[..]);
        append_cli_text(pu.scheme(), raw_output, out);
    } else if var_name == "filename_effective" {
        append_cli_text(metrics.effective_filename, raw_output, out);
    } else if var_name == "method" {
        let eff_m = if res.status_code > 0 && res.final_method.len > 0 {
            res.final_method[..]
        } else {
            req.method[..]
        };
        append_cli_text(eff_m, raw_output, out);
    } else if var_name == "url" {
        append_cli_text(metrics.req_url, raw_output, out);
    } else if var_name == "errormsg" {
        append_cli_text(metrics.err_msg, raw_output, out);
    } else if var_name == "tls_alpn" {
        append_cli_text(sess.last_tls_alpn[..], raw_output, out);
    } else if var_name == "ja4" {
        let j = sess.ja4();
        append_cli_text(j[..], raw_output, out);
    } else if var_name == "akamai_hash" {
        let a = sess.akamai_hash();
        append_cli_text(a[..], raw_output, out);
    } else {
        let t_us, ok_t = resolve_write_out_timing_us(var_name, sess, metrics.elapsed_ms);
        if ok_t {
            append_us_as_seconds(t_us, out);
        }
    }
}

fn load_write_out_template(fmt: const u8[:], out_buf: u8[>..]&) -> bool {
    out_buf.clear();
    if fmt.len > 1 && fmt[0] == '@' {
        let path = fmt[1..];
        if path == "-" {
            read_stdin(out_buf);
            return true;
        }
        return read_file(path, out_buf);
    }
    out_buf.append(fmt);
    return true;
}

fn try_consume_header_tmpl<B>(
    after_hdr:  const u8[:],
    res:        const http::Response&,
    arena:      const http::OverflowArena&,
    raw_output: bool,
    out:        B&,
) -> const u8[:], bool {
    let h_name, rest_h, has_c = after_hdr.split_once_byte('}');
    guard has_c && h_name.len > 0 else { return after_hdr, false; }
    let hv = http::header_spill(res, arena, h_name);
    let disp = if !raw_output && is_redacted_diag_resp_header(h_name) { "<redacted>" } else { hv };
    append_cli_text(disp, raw_output, out);
    return rest_h, true;
}

// Formats curl-compatible `-w / --write-out` template (supports `@file`, `%%`, `\n\r\t`,
// `%{var}`, `%{json}`, `%{header_json}`, and `%header{name}`) into `out`.
//
// Example:
//   fmt = "code=%{http_code} ct=%header{content-type}\n"
//   appends: "code=200 ct=text/plain\n"
fn format_write_out_ext<B>(
    fmt:        const u8[:],
    sess:       const client::Client&,
    req:        const http::Request&,
    res:        const http::Response&,
    arena:      const http::OverflowArena&,
    metrics:    const TransferMetrics&,
    raw_output: bool,
    out:        B&,
    preloaded:  bool = false,
) {
    var tmpl_buf: u8[>..] = [];
    if preloaded {
        tmpl_buf.append(fmt);
    } else {
        guard load_write_out_template(fmt, tmpl_buf) else { return; }
    }
    var rem: const u8[:] = tmpl_buf[..];
    while rem.len > 0 {
        let after_nl, is_nl = rem.strip_prefix("\\n");
        if is_nl { out.push('\n'); rem = after_nl; continue; }
        let after_cr, is_cr = rem.strip_prefix("\\r");
        if is_cr { out.push('\r'); rem = after_cr; continue; }
        let after_tab, is_tab = rem.strip_prefix("\\t");
        if is_tab { out.push('\t'); rem = after_tab; continue; }
        let after_pct, is_pct = rem.strip_prefix("%%");
        if is_pct { out.push('%'); rem = after_pct; continue; }

        let after_hdr, is_hdr = rem.strip_prefix("%header{");
        if is_hdr {
            let rest_h, ok_h = try_consume_header_tmpl(after_hdr, res, arena, raw_output, out);
            if ok_h { rem = rest_h; continue; }
        }
        let after_open, is_var = rem.strip_prefix("%{");
        guard is_var else {
            out.push(rem[0]);
            rem = rem[1..];
            continue;
        }
        let var_name, after_brace, has_close = after_open.split_once_byte('}');
        if has_close && var_name.len > 0 {
            append_write_out_ext_var(var_name, sess, req, res, arena, metrics, raw_output, out);
            rem = after_brace;
            continue;
        }
        out.push(rem[0]);
        rem = rem[1..];
    }
}

// ---- HAR 1.2 Archive Writer ------------------------------------------------

fn format_cli_har_iso8601_us(start_us: i64, out: u8[>..]&) {
    var ts: u8[..48] = [];
    let t = core::unix_micro(start_us);
    core::format_rfc3339(ts, t);
    if ts.len > 0 && ts[ts.len - 1] == 'Z' {
        ts.resize(ts.len - 1);
    }
    let ms = div_euclid(max(start_us, 0), 1000) % 1000;
    let _ = ts.try_push('.');
    let _ = ts.try_push(('0' + (div_euclid(ms, 100) as i32)) as u8);
    let _ = ts.try_push(('0' + ((div_euclid(ms, 10) % 10) as i32)) as u8);
    let _ = ts.try_push(('0' + ((ms % 10) as i32)) as u8);
    let _ = ts.try_push('Z');
    goose_core::format_json_string(out, ts[..]);
}

fn append_har_entry_from_transfer(
    req:         const http::Request&,
    res:         const http::Response&,
    arena:       const http::OverflowArena&,
    req_url:     const u8[:],
    start_us:    i64,
    elapsed_ms:  u64,
    dl_bytes:    i64,
    har_entries: u8[>..]&,
) {
    let eff_m = if res.status_code > 0 && res.final_method.len > 0 {
        res.final_method[..]
    } else {
        req.method[..]
    };
    let eff_url = if res.effective_url.len > 0 { res.effective_url[..] } else { req_url };
    let body_sz = if dl_bytes >= 0 { dl_bytes } else { res.body.len };
    let ct = http::header_spill(res, arena, "content-type");
    if har_entries.len > 0 {
        har_entries.push(',');
    }
    har_entries.append("{\"startedDateTime\":");
    format_cli_har_iso8601_us(start_us, har_entries);
    har_entries.append(",\"time\":");
    elapsed_ms.format_u64_dec(har_entries);
    har_entries.append(",\"request\":{\"method\":");
    goose_core::format_json_string(har_entries, eff_m);
    har_entries.append(",\"url\":");
    goose_core::format_json_string(har_entries, eff_url);
    har_entries.append(",\"httpVersion\":");
    goose_core::format_json_string(har_entries, res.protocol[..]);
    har_entries.append(",\"headers\":[],\"bodySize\":");
    req.body.len.format_i64_dec(har_entries);
    har_entries.append("},\"response\":{\"status\":");
    res.status_code.format_i64_dec(har_entries);
    har_entries.append(",\"statusText\":\"\",\"httpVersion\":");
    goose_core::format_json_string(har_entries, res.protocol[..]);
    har_entries.append(",\"headers\":[],\"content\":{\"size\":");
    body_sz.format_i64_dec(har_entries);
    har_entries.append(",\"mimeType\":");
    goose_core::format_json_string(har_entries, ct);
    har_entries.append("},\"bodySize\":");
    body_sz.format_i64_dec(har_entries);
    har_entries.append("},\"cache\":{},\"timings\":{\"send\":0,\"wait\":");
    elapsed_ms.format_u64_dec(har_entries);
    har_entries.append(",\"receive\":0}}");
}

fn write_har_archive(har_path: const u8[:], har_entries: const u8[:]) -> bool {
    guard har_path.len > 0 else { return true; }
    var doc: u8[>..] = [];
    doc.append("{\"log\":{\"version\":\"1.2\",\"creator\":{\"name\":\"wing\",\"version\":\"0.2.0\"},\"entries\":[");
    doc.append(har_entries);
    doc.append("]}}\n");
    if har_path == "-" {
        write_stdout(doc);
        return true;
    }
    var fw, ok_fw = core::safe_file_writer_open(har_path, core::FileWriteMode.Truncate);
    guard ok_fw else { return false; }
    defer core::safe_file_writer_close(fw);
    return core::safe_file_writer_write(fw, doc[..]);
}

// ---- TTY Progress Meter ----------------------------------------------------

fn format_human_bytes(bytes: i64, out: u8[>..]&) {
    let b = max(bytes, 0);
    if b >= 1048576 {
        let whole = b / 1048576;
        let frac = ((b % 1048576) * 100) / 1048576;
        whole.format_i64_dec(out);
        out.push('.');
        if frac < 10 { out.push('0'); }
        frac.format_i64_dec(out);
        out.append(" MiB");
    } else if b >= 1024 {
        let whole = b / 1024;
        let frac = ((b % 1024) * 10) / 1024;
        whole.format_i64_dec(out);
        out.push('.');
        frac.format_i64_dec(out);
        out.append(" KiB");
    } else {
        b.format_i64_dec(out);
        out.append(" B");
    }
}

fn progress_start(
    tr:           const TransferSpec&,
    has_out_file: bool,
    total_bytes:  i64,
) -> ProgressState {
    let show = !tr.silent && core::is_tty(2) && (has_out_file || tr.progress_bar || !core::is_tty(1));
    let now_ns = core::monotonic_now().as_nanos();
    return ProgressState {
        enabled:     show,
        total_bytes: total_bytes,
        done_bytes:  0,
        start_ns:    now_ns,
        last_ns:     0,
        spinner_idx: 0,
    };
}

fn progress_update(st: ProgressState&, done_bytes: i64, force_draw: bool = false) {
    guard st.enabled else { return; }
    st.done_bytes = done_bytes;
    let now_ns = core::monotonic_now().as_nanos();
    let since_last_ns = goose_core::sub_sat_u64(now_ns, st.last_ns);
    if !force_draw && st.last_ns != 0 && since_last_ns < 100000000 {
        return;
    }
    st.last_ns = now_ns;
    let elapsed_ns = goose_core::sub_sat_u64(now_ns, st.start_ns);
    let elapsed_us = max(1, (elapsed_ns / 1000) as i64);
    let speed = compute_bytes_per_sec(done_bytes, elapsed_us);

    var line: u8[>..] = "\r";
    if st.total_bytes > 0 {
        let pct = min(100, (done_bytes * 100) / st.total_bytes);
        let filled = (pct * 20) / 100;
        line.push('[');
        for k in 20 {
            line.push(if k < filled { '#' } else { '-' });
        }
        line.append("] ");
        pct.format_i64_dec(line);
        line.append("% ");
        format_human_bytes(done_bytes, line);
        line.append(" / ");
        format_human_bytes(st.total_bytes, line);
    } else {
        let sidx = (st.spinner_idx as! u64) % 4;
        let ch: u8 = if sidx == 0 {
            '|'
        } else if sidx == 1 {
            '/'
        } else if sidx == 2 {
            '-'
        } else {
            '\\'
        };
        st.spinner_idx += 1;
        line.push(ch);
        line.push(' ');
        format_human_bytes(done_bytes, line);
    }
    line.append("  ");
    format_human_bytes(speed, line);
    line.append("/s   ");
    write_stderr(line);
}

fn progress_finish(st: ProgressState&) {
    guard st.enabled else { return; }
    progress_update(st, st.done_bytes, true);
    write_stderr("\n");
    st.enabled = false;
}

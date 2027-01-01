// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Internal helpers for `http` (http/sig_internal.goose).
// === HTTP Signatures Internal Helpers (http/sig_internal.goose, RFC 9421) ===
//
//   Signature base, component parsing, timestamp checks, header attach,
//   and SFV wire parameter checks (namespace wing_http_internal)
//
// Usage:
//   let spec = http_internal::parse_sig_component_spec("\"@method\"");
// ===
namespace wing_http_internal;

import std;
import goose_core from "Lemon4ksan/goose-core@v0.1.3";
import url from "Lemon4ksan/goose-url@v0.1.0";
import core;
import http.headers;
import http.request;
import http.response;
import http.sfv;
import http.sfv_sig_internal;
import http.signatures;

namespace core = wing_core;
namespace http = wing_http;
namespace rfc = wing_rfc;

// ---- http/signatures.goose internal helpers ----

fn is_default_port(scheme: const u8[:], port: i32) -> bool {
    if port <= 0 { return true; }
    if scheme.eq_ascii_fold("http") && port == 80 { return true; }
    if scheme.eq_ascii_fold("https") && port == 443 { return true; }
    if scheme.eq_ascii_fold("ws") && port == 80 { return true; }
    if scheme.eq_ascii_fold("wss") && port == 443 { return true; }
    return false;
}

inline fn is_valid_derived_sig_component(name: const u8[:]) -> bool {
    return name == "@method" ||
        name == "@target-uri" ||
        name == "@authority" ||
        name == "@scheme" ||
        name == "@request-target" ||
        name == "@path" ||
        name == "@query" ||
        name == "@query-param" ||
        name == "@status";
}

// Parsed RFC 9421 Section 2.1 component identifier and parameter flags.
struct SigComponentSpec {
    base:       const u8[:] = "",
    params_raw: const u8[:] = "",
    has_req:    bool        = false,
    has_sf:     bool        = false,
    has_bs:     bool        = false,
    has_tr:     bool        = false,
    has_key:    bool        = false,
    key_val:    u8[..64]    = [],
    has_name:   bool        = false,
    name_val:   u8[..64]    = [],
    valid:      bool        = false,
}

inline fn is_valid_component_base(base: const u8[:]) -> bool {
    guard base.len > 0 && base != "@signature-params" else { return false; }
    if base[0] == '@' {
        return is_valid_derived_sig_component(base);
    }
    for b in base {
        guard goose_core::is_tchar(b) && !(b >= 'A' && b <= 'Z') else { return false; }
    }
    return true;
}

fn apply_sig_comp_param(spec: SigComponentSpec&, p: const http::SfParameter&) -> bool {
    if p.key == "req" {
        guard p.item.kind == http::SfType.Boolean && p.item.bool_val && !spec.has_req else { return false; }
        spec.has_req = true;
        return true;
    }
    if p.key == "sf" {
        guard p.item.kind == http::SfType.Boolean && p.item.bool_val && !spec.has_sf else { return false; }
        spec.has_sf = true;
        return true;
    }
    if p.key == "bs" {
        guard p.item.kind == http::SfType.Boolean && p.item.bool_val && !spec.has_bs else { return false; }
        spec.has_bs = true;
        return true;
    }
    if p.key == "tr" {
        guard p.item.kind == http::SfType.Boolean && p.item.bool_val && !spec.has_tr else { return false; }
        spec.has_tr = true;
        return true;
    }
    if p.key == "key" {
        guard p.item.kind == http::SfType.String && !spec.has_key &&
              http::sf_unescape_string(p.item.str_val, spec.key_val) else {
            return false;
        }
        spec.has_key = true;
        return true;
    }
    if p.key == "name" {
        guard p.item.kind == http::SfType.String && !spec.has_name &&
              http::sf_unescape_string(p.item.str_val, spec.name_val) else {
            return false;
        }
        spec.has_name = true;
        return true;
    }
    return false;
}

// Parses an RFC 9421 component spec (e.g. `@query-param;name="id";req`, `"example-dict";sf`, `date;sf`).
//
// Example:
//   comp = "\"@query-param\";name=\"id\""
//   returns: valid = true, base = "@query-param", has_name = true, name_val = "id"
fn parse_sig_component_spec(comp: const u8[:]) -> SigComponentSpec {
    var spec = SigComponentSpec { .. };
    if comp.len > 0 && comp[0] == '"' {
        var base_item = http::SfItem { .. };
        var after_base: i64 = 0;
        guard sf_parse_string(comp, 0, base_item, after_base) else { return spec; }
        guard after_base >= 0 && (after_base == comp.len || (after_base < comp.len && comp[after_base] == ';')) else {
            return spec;
        }
        spec.base = base_item.str_val;
        spec.params_raw = if after_base >= 0 && after_base < comp.len { comp[after_base..] } else { "" };
    } else {
        let semi_idx = comp.index_of_byte(';');
        if semi_idx >= 0 && semi_idx <= comp.len {
            spec.base = comp[..semi_idx];
            spec.params_raw = comp[semi_idx..];
        } else {
            spec.base = comp;
        }
    }
    guard is_valid_component_base(spec.base) else { return spec; }
    if spec.params_raw.len > 0 {
        var parsed: http::SfParameter[..8] = [];
        var next_p: i64                    = 0;
        guard sf_parse_parameters(spec.params_raw, 0, parsed, next_p) &&
              next_p == spec.params_raw.len else {
            return spec;
        }
        for &p in parsed {
            guard apply_sig_comp_param(spec, p) else { return spec; }
        }
    }
    if spec.base == "@query-param" {
        guard spec.has_name && !spec.has_sf && !spec.has_bs && !spec.has_tr && !spec.has_key else {
            return spec;
        }
    } else {
        guard !spec.has_name else { return spec; }
    }
    if spec.base.len > 0 && spec.base[0] == '@' {
        guard !spec.has_sf && !spec.has_bs && !spec.has_tr && !spec.has_key else { return spec; }
    }
    let transform_count = count_component_transforms(spec);
    guard transform_count <= 1 else { return spec; }
    spec.valid = true;
    return spec;
}

inline fn count_component_transforms(spec: const SigComponentSpec&) -> i64 {
    return (if spec.has_sf { 1 } else { 0 }) +
           (if spec.has_bs { 1 } else { 0 }) +
           (if spec.has_key { 1 } else { 0 });
}

inline fn expected_comp_param_mask(spec: const SigComponentSpec&) -> u32 {
    return (if spec.has_req { 1 } else { 0 }) |
           (if spec.has_sf { 2 } else { 0 }) |
           (if spec.has_bs { 4 } else { 0 }) |
           (if spec.has_tr { 8 } else { 0 }) |
           (if spec.has_key { 16 } else { 0 }) |
           (if spec.has_name { 32 } else { 0 });
}

fn match_wire_component_params(
    wire_params: const http::SfItemParam[:],
    spec:        const SigComponentSpec&,
) -> bool {
    var seen_mask: u32 = 0;
    for &p in wire_params {
        if p.key[..] == "req" {
            guard spec.has_req && p.kind == http::SfType.Boolean && p.bool_val && (seen_mask & 1) == 0 else {
                return false;
            }
            seen_mask |= 1;
        } else if p.key[..] == "sf" {
            guard spec.has_sf && p.kind == http::SfType.Boolean && p.bool_val && (seen_mask & 2) == 0 else {
                return false;
            }
            seen_mask |= 2;
        } else if p.key[..] == "bs" {
            guard spec.has_bs && p.kind == http::SfType.Boolean && p.bool_val && (seen_mask & 4) == 0 else {
                return false;
            }
            seen_mask |= 4;
        } else if p.key[..] == "tr" {
            guard spec.has_tr && p.kind == http::SfType.Boolean && p.bool_val && (seen_mask & 8) == 0 else {
                return false;
            }
            seen_mask |= 8;
        } else if p.key[..] == "key" {
            guard spec.has_key && p.kind == http::SfType.String && p.str_val[..] == spec.key_val[..] &&
                  (seen_mask & 16) == 0 else {
                return false;
            }
            seen_mask |= 16;
        } else if p.key[..] == "name" {
            guard spec.has_name && p.kind == http::SfType.String && p.str_val[..] == spec.name_val[..] &&
                  (seen_mask & 32) == 0 else {
                return false;
            }
            seen_mask |= 32;
        } else {
            return false;
        }
    }
    let exp_mask = expected_comp_param_mask(spec);
    return seen_mask == exp_mask;
}

// RFC 9421 Section 2.1: HTTP Fields - Component names MUST be lowercase tchar or valid derived identifiers.
fn is_valid_component_name(comp: const u8[:]) -> bool {
    let spec = parse_sig_component_spec(comp);
    return spec.valid;
}

inline fn has_nonzero_bytes(buf: const u8[:]) -> bool {
    var acc: u8 = 0;
    for b in buf {
        acc |= b;
    }
    return acc != 0;
}

inline fn is_valid_rsa_modulus_2048(n_be: const u8[:]) -> bool {
    return n_be.len >= 256 && n_be.len <= 512 && (n_be[0] & 0x80) != 0;
}

inline fn sig_component_specs_equal(a: const SigComponentSpec&, b: const SigComponentSpec&) -> bool {
    return a.base == b.base &&
        a.has_req == b.has_req &&
        a.has_sf == b.has_sf &&
        a.has_bs == b.has_bs &&
        a.has_tr == b.has_tr &&
        a.has_key == b.has_key &&
        (!a.has_key || a.key_val[..] == b.key_val[..]) &&
        a.has_name == b.has_name &&
        (!a.has_name || a.name_val[..] == b.name_val[..]);
}

fn has_duplicate_component_before(
    components: const u8[..96][..16]&,
    limit:      i64,
    spec:       const SigComponentSpec&,
) -> bool {
    for &prev, j in components {
        if j >= limit { break; }
        let ex_spec = parse_sig_component_spec(prev[..]);
        if ex_spec.valid && sig_component_specs_equal(ex_spec, spec) {
            return true;
        }
    }
    return false;
}

// RFC 9421 Section 2.5: Creating the Signature Base - Component identifiers MUST be unique and lowercase.
fn has_valid_unique_components(components: const u8[..96][..16]&) -> bool {
    for &item, i in components {
        let spec = parse_sig_component_spec(item[..]);
        guard spec.valid && !has_duplicate_component_before(components, i, spec) else {
            return false;
        }
    }
    return true;
}

fn format_url_authority<B>(view: const url::UrlView&, out: B&) -> bool {
    guard out.try_append(view.host) else { return false; }
    to_lower(out[..]);
    if view.port > 0 && !is_default_port(view.scheme, view.port) {
        var pbuf: u8[..16] = [];
        view.port.format_i64_dec(pbuf);
        guard out.try_push(':') && out.try_append(pbuf[..]) else { return false; }
    }
    return true;
}

fn format_url_scheme<B>(view: const url::UrlView&, out: B&) -> bool {
    guard out.try_set(view.scheme) else { return false; }
    to_lower(out[..]);
    return true;
}

// Percent-encode-after-encoding per RFC 9421 Section 2.2.8 for @query-param values.
fn append_rfc9421_qparam_encoded<B>(raw_val: const u8[:], out: B&) -> bool {
    const HEX_UP: const u8[16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'A', 'B', 'C', 'D', 'E', 'F',
    ];
    for b in raw_val {
        let safe = goose_core::is_ascii_alphanumeric(b) || b == '-' || b == '.' || b == '_' || b == '*';
        if safe {
            guard out.try_push(b) else { return false; }
        } else {
            guard out.try_push('%' as u8) &&
                  out.try_push(HEX_UP[(b >> 4) & 0x0F]) &&
                  out.try_push(HEX_UP[b & 0x0F]) else {
                return false;
            }
        }
    }
    return true;
}

fn form_decode_query_part<B>(src: const u8[:], out: B&) -> bool {
    out.clear();
    var plus_fixed: u8[..2048] = [];
    for b in src {
        let ch = if b == '+' { ' ' as u8 } else { b };
        guard plus_fixed.try_push(ch) else { return false; }
    }
    return url::percent_decode_query(plus_fixed[..], out);
}

// Extracts and canonicalizes a single @query-param value per RFC 9421 Section 2.2.8.
// Rejects missing or duplicate query parameter names.
//
// Example:
//   raw_query = "?a=1&b=hello%20world", target_name = "b"
//   returns: true, out = "hello%20world"
fn extract_query_param_component<B>(raw_query: const u8[:], target_name: const u8[:], out: B&) -> bool {
    out.clear();
    let q_body, _ = raw_query.strip_prefix("?");
    guard q_body.len > 0 else { return false; }
    var tok = goose_core::make_byte_tokenizer(q_body, '&');
    var found = false;
    var decoded_val: u8[..2048] = [];
    loop {
        let pair, has_next = goose_core::token_next(tok);
        guard has_next else { break; }
        if pair.len == 0 { continue; }
        let k_raw, v_raw, has_eq = pair.split_once_byte('=');
        let name_src = if has_eq { k_raw } else { pair };
        var k_dec: u8[..256] = [];
        var k_enc: u8[..512] = [];
        guard form_decode_query_part(name_src, k_dec) &&
              append_rfc9421_qparam_encoded(k_dec[..], k_enc) else {
            return false;
        }
        if k_enc[..] == target_name {
            guard !found else { return false; }
            found = true;
            if has_eq && v_raw.len > 0 {
                guard form_decode_query_part(v_raw, decoded_val) else { return false; }
            }
        }
    }
    guard found else { return false; }
    return append_rfc9421_qparam_encoded(decoded_val[..], out);
}

// Strips RFC 9421 default ports (`:443` for https, `:80` for http) from lowercased `out_auth`,
// handling bracketed IPv6 literals (`[::1]:443` -> `[::1]`) without modifying bare `[::1]`.
inline fn strip_default_sig_authority_port(scheme: const u8[:], out_auth: u8[..256]&) {
    let def_port: const u8[:] = if scheme == "https" { ":443" } else if scheme == "http" { ":80" } else { "" };
    guard def_port.len > 0 && out_auth.len > def_port.len else { return; }
    let stripped, ok = out_auth[..].strip_suffix(def_port);
    guard ok && stripped.len > 0 else { return; }
    if out_auth[0] == '[' {
        if stripped[stripped.len - 1] == ']' {
            out_auth.resize(stripped.len);
        }
        return;
    }
    if !stripped.contains_byte(':') {
        out_auth.resize(stripped.len);
    }
}

// Resolves origin-form or absolute-form URL parts using `req.url` and `Host`/`:authority`/`:scheme` headers.
//
// Example:
//   req.url = "/orders?id=42", Host = "api.example.com"
//   returns: true, out_scheme="http", out_auth="api.example.com", out_path="/orders", out_query="?id=42"
fn extract_req_url_parts(
    req:        const http::Request&,
    out_scheme: u8[..16]&,
    out_auth:   u8[..256]&,
    out_path:   u8[..2048]&,
    out_query:  u8[..2048]&,
) -> bool {
    out_scheme.clear();
    out_auth.clear();
    out_path.clear();
    out_query.clear();
    let raw_url = req.url[..];
    guard goose_core::swar_find_ctl(raw_url) == raw_url.len else { return false; }
    let view, _ = url::parse_view(raw_url);
    if view.valid && view.host.len > 0 {
        guard format_url_scheme(view, out_scheme) &&
              format_url_authority(view, out_auth) &&
              out_path.try_set(if view.pathname.len > 0 { view.pathname } else { "/" }) &&
              out_query.try_set(if view.search.len > 0 { view.search } else { "?" }) else {
            return false;
        }
        return true;
    }
    guard raw_url.len > 0 && raw_url[0] == '/' else { return false; }
    // Defense(rfc9421-scheme-trust): Derive origin-form @scheme from :scheme or req.is_https
    // rather than untrusted X-Forwarded-Proto headers.
    let sch_hdr = req.headers.get_header(":scheme");
    let sch_src = if sch_hdr.len > 0 {
        sch_hdr.trim_lws()
    } else if req.is_https {
        "https"
    } else {
        "http"
    };
    guard sch_src.eq_ascii_fold("http") || sch_src.eq_ascii_fold("https") else { return false; }
    guard out_scheme.try_set(sch_src) else { return false; }
    to_lower(out_scheme[..]);
    let host_hdr = req.headers.get_header("host");
    let auth_hdr = if host_hdr.len > 0 { host_hdr } else { req.headers.get_header(":authority") };
    if auth_hdr.len > 0 {
        let auth_t = auth_hdr.trim_lws();
        for b in auth_t {
            guard b > 32 && b != 127 && b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' else {
                return false;
            }
        }
        guard out_auth.try_set(auth_t) else { return false; }
        to_lower(out_auth[..]);
        strip_default_sig_authority_port(out_scheme[..], out_auth);
    }
    let before_frag, _, _ = raw_url.partition_byte('#');
    let p_part, _, q_part = before_frag.partition_byte('?');
    guard out_path.try_set(if p_part.len > 0 { p_part } else { "/" }) else { return false; }
    guard out_query.try_push('?' as u8) && (q_part.len == 0 || out_query.try_append(q_part)) else {
        return false;
    }
    return true;
}

inline fn is_valid_sig_request_target(raw_target: const u8[:]) -> bool {
    guard raw_target.len > 0 && goose_core::swar_find_ctl(raw_target) == raw_target.len else { return false; }
    if raw_target == "*" || raw_target[0] == '/' {
        return true;
    }
    let view, _ = url::parse_view(raw_target);
    if view.valid && view.host.len > 0 {
        return true;
    }
    for b in raw_target {
        guard b > 32 && b != 127 && b != '/' && b != '?' && b != '#' && b != '\\' && b != '@' else {
            return false;
        }
    }
    return true;
}

// Extracts derived URL components (@authority, @path, @query, @query-param, @scheme, @request-target, @target-uri).
//
// Example:
//   req.url = "/foo?bar=1", Host = "example.com", spec.base = "@authority"
//   returns: true, out = "example.com"
fn extract_req_derived_component<B>(
    req:  const http::Request&,
    spec: const SigComponentSpec&,
    out:  B&,
) -> bool {
    out.clear();
    if spec.base == "@request-target" {
        let before_frag, _, _ = req.url[..].partition_byte('#');
        guard is_valid_sig_request_target(before_frag) else { return false; }
        return out.try_set(before_frag);
    }
    var scheme: u8[..16]   = [];
    var auth:   u8[..256]  = [];
    var path:   u8[..2048] = [];
    var query:  u8[..2048] = [];
    guard extract_req_url_parts(req, scheme, auth, path, query) else { return false; }
    if spec.base == "@authority" {
        guard auth.len > 0 else { return false; }
        return out.try_set(auth[..]);
    }
    if spec.base == "@scheme" {
        return out.try_set(scheme[..]);
    }
    if spec.base == "@path" {
        return out.try_set(path[..]);
    }
    if spec.base == "@query" {
        return out.try_set(query[..]);
    }
    if spec.base == "@query-param" {
        return extract_query_param_component(query[..], spec.name_val[..], out);
    }
    if spec.base == "@target-uri" {
        guard auth.len > 0 else { return false; }
        let before_frag, _, _ = req.url[..].partition_byte('#');
        let has_q = before_frag.contains_byte('?');
        return out.try_append(scheme[..]) && out.try_append("://") && out.try_append(auth[..]) &&
               out.try_append(path[..]) && (!has_q || out.try_append(query[..]));
    }
    return false;
}

// RFC 9421 Section 2.1: HTTP Fields - Strip leading/trailing OWS and fold obs-fold CRLF+WSP to SP while preserving internal whitespace.
//
// Example:
//   s = "a\r\n   b", start = 1
//   returns: next = 6 (points to 'b'), ok = true
fn consume_obs_fold_wsp(s: const u8[:], start: i64) -> i64, bool {
    let limit = s.len;
    guard start >= 0 && start + 2 < limit else { return start, false; }
    let lf_idx = start + 1;
    let ws_start = start + 2;
    guard s[lf_idx] == '\n' && goose_core::is_lws(s[ws_start]) else {
        return start, false;
    }
    var next = ws_start + 1;
    while next < limit && goose_core::is_lws(s[next]) {
        next += 1;
    }
    return next, true;
}

fn normalize_header_value<B>(val: const u8[:], out: B&) -> bool {
    // RFC 9421 Section 2.1: Strip only OWS (SP/HTAB); trailing bare CR/LF MUST fail closed.
    let trimmed = val.trim_lws();
    let limit = trimmed.len;
    if limit == 0 {
        return true;
    }
    var i: i64 = 0;
    while i < limit {
        guard i >= 0 && i < trimmed.len else { break; }
        let ch = trimmed[i];
        if ch == '\r' {
            let next_i, ok_fold = consume_obs_fold_wsp(trimmed, i);
            guard ok_fold && out.try_push(' ' as u8) else {
                out.clear();
                return false;
            }
            i = next_i;
            continue;
        }
        guard ch != '\n' && out.try_push(ch) else {
            out.clear();
            return false;
        }
        i += 1;
    }
    return true;
}

// Extracts and concatenates comma-separated header field values (RFC 9421 §2.1).
//
// Example:
//   headers = [{"date", "Tue, 20 Apr 2021"}], name = "date"
//   returns: true, out = "Tue, 20 Apr 2021"
fn extract_combined_header_value<B>(headers: const http::HeaderMap&, name: const u8[:], out: B&) -> bool {
    guard is_valid_component_name(name) else {
        out.clear();
        return false;
    }
    var found = false;
    for &e in headers.entries {
        guard http::entry_name(headers, e).eq_ascii_fold(name) else { continue; }
        var norm_buf: u8[..4096] = [];
        guard normalize_header_value(http::entry_value(headers, e), norm_buf) else {
            out.clear();
            return false;
        }
        if found {
            guard out.try_append(", ") else {
                out.clear();
                return false;
            }
        }
        guard out.try_append(norm_buf[..]) else {
            out.clear();
            return false;
        }
        found = true;
    }
    return found;
}

// Encodes repeated header values as an RFC 9421 §2.1.3 byte-sequence list (`:base64:, :base64:`).
//
// Example:
//   headers has "example-dict: a=1", name = "example-dict"
//   returns: true, out = ":YTox:"
fn extract_bs_header_value<B>(headers: const http::HeaderMap&, name: const u8[:], out: B&) -> bool {
    out.clear();
    var found = false;
    for &e in headers.entries {
        guard http::entry_name(headers, e).eq_ascii_fold(name) else { continue; }
        var norm_buf: u8[..2048] = [];
        guard normalize_header_value(http::entry_value(headers, e), norm_buf) else {
            out.clear();
            return false;
        }
        var b64: u8[..3072] = [];
        core::base64_encode(norm_buf[..], b64);
        if found && !out.try_append(", ") {
            out.clear();
            return false;
        }
        guard out.try_push(':' as u8) && out.try_append(b64[..]) && out.try_push(':' as u8) else {
            out.clear();
            return false;
        }
        found = true;
    }
    return found;
}

fn resolve_declared_sf_field_kind(
    field_name: const u8[:],
    sf_types:   const http::SigSfDecl[:],
) -> http::SigSfType {
    for &decl in sf_types {
        if decl.field[..].eq_ascii_fold(field_name) {
            return decl.kind;
        }
    }
    if field_name.eq_ascii_fold("example-dict")
        || field_name.eq_ascii_fold("signature")
        || field_name.eq_ascii_fold("signature-input")
        || field_name.eq_ascii_fold("priority")
        || field_name.eq_ascii_fold("content-digest")
        || field_name.eq_ascii_fold("repr-digest")
        || field_name.eq_ascii_fold("want-content-digest")
        || field_name.eq_ascii_fold("want-repr-digest")
        || field_name.eq_ascii_fold("cache-status")
        || field_name.eq_ascii_fold("proxy-status")
        || field_name.eq_ascii_fold("use-as-dictionary")
        || field_name.eq_ascii_fold("no-vary-search")
        || field_name.eq_ascii_fold("dictionary-available") {
        return http::SigSfType.Dictionary;
    }
    if field_name.eq_ascii_fold("example-list") || field_name.eq_ascii_fold("accept-ch") {
        return http::SigSfType.List;
    }
    if field_name.eq_ascii_fold("example-item")
        || field_name.eq_ascii_fold("available-dictionary")
        || field_name.eq_ascii_fold("dictionary-id")
        || field_name.eq_ascii_fold("capsule-protocol") {
        return http::SigSfType.Item;
    }
    return http::SigSfType.Unknown;
}

fn serialize_sf_field_canonical<B>(raw_val: const u8[:], sf_kind: http::SigSfType, out: B&) -> bool {
    out.clear();
    if sf_kind == http::SigSfType.Dictionary {
        var entries: http::SfDictEntry[..16] = [];
        guard http::parse_sf_dict(raw_val, entries) && entries.len > 0 else { return false; }
        return http::sf_serialize_dict(entries[..], out);
    }
    if sf_kind == http::SigSfType.Item {
        let item, ok_it = http::parse_sf_item(raw_val);
        guard ok_it else { return false; }
        return http::sf_serialize_item(item.item, out) && http::sf_serialize_parameters(item.params[..], out);
    }
    if sf_kind == http::SigSfType.List {
        var items: http::SfParameterizedItem[..16] = [];
        guard http::parse_sf_list(raw_val, items) && items.len > 0 else { return false; }
        return http::sf_serialize_list(items[..], out);
    }
    return false;
}

// Extracts and canonically serializes a single SFV dictionary member by key (RFC 9421 §2.1.2).
//
// Example:
//   raw_val = "a=(1 2), b=3", target_key = "a"
//   returns: true, out = "(1 2)"
fn extract_sf_dict_member_value<B>(raw_val: const u8[:], target_key: const u8[:], out: B&) -> bool {
    out.clear();
    var entries: http::SfDictEntry[..16] = [];
    guard http::parse_sf_dict(raw_val, entries) else { return false; }
    for &e in entries {
        if e.key == target_key {
            let ok_val = if e.is_inner_list {
                http::sf_serialize_inner_list_body(e.inner_items[..], out)
            } else {
                http::sf_serialize_item(e.item, out)
            };
            guard ok_val && http::sf_serialize_parameters(e.params[..], out) else {
                out.clear();
                return false;
            }
            return true;
        }
    }
    return false;
}

// Extracts an HTTP header or trailer value honoring RFC 9421 `;sf`, `;bs`, `;key`, and `;tr` flags.
//
// Example:
//   headers has "x-dict: k=1", spec = parse_sig_component_spec("\"x-dict\";key=\"k\"")
//   returns: true, out = "1"
fn extract_field_with_spec<B>(
    headers:  const http::HeaderMap&,
    trailers: const http::HeaderMap&,
    spec:     const SigComponentSpec&,
    out:      B&,
    sf_types: const http::SigSfDecl[:] = [],
) -> bool {
    out.clear();
    let src_map = if spec.has_tr { trailers } else { headers };
    if spec.has_bs {
        return extract_bs_header_value(src_map, spec.base, out);
    }
    var combined: u8[..4096] = [];
    guard extract_combined_header_value(src_map, spec.base, combined) else { return false; }
    if spec.has_sf {
        let sf_kind = resolve_declared_sf_field_kind(spec.base, sf_types);
        return serialize_sf_field_canonical(combined[..], sf_kind, out);
    }
    if spec.has_key {
        return extract_sf_dict_member_value(combined[..], spec.key_val[..], out);
    }
    return out.try_set(combined[..]);
}

// Extracts component value per RFC 9421 Section 2.
//
// Example:
//   req has method "GET", comp = "@method"
//   returns: true, out populated with "GET"
fn extract_component_value<B>(
    req:      const http::Request&,
    comp:     const u8[:],
    out:      B&,
    sf_types: const http::SigSfDecl[:] = [],
) -> bool {
    out.clear();
    let spec = parse_sig_component_spec(comp);
    guard spec.valid && !spec.has_req else { return false; }
    if spec.base == "@method" {
        guard req.method.len > 0 &&
              http::is_valid_token_swar(req.method[..]) &&
              out.try_set(req.method[..]) else {
            out.clear();
            return false;
        }
        return true;
    }
    if spec.base.len > 0 && spec.base[0] == '@' {
        return extract_req_derived_component(req, spec, out);
    }
    return extract_field_with_spec(req.headers, req.trailers, spec, out, sf_types);
}

// Extracts component value from Response (RFC 9421 §2.2), supporting @status and ";req" parameters.
//
// Example:
//   res has status 200, comp = "@status"
//   returns: true, out populated with "200"
fn extract_response_component_value<B>(
    res:      const http::Response&,
    req:      const http::Request&,
    comp:     const u8[:],
    out:      B&,
    sf_types: const http::SigSfDecl[:] = [],
) -> bool {
    out.clear();
    let spec = parse_sig_component_spec(comp);
    guard spec.valid else { return false; }
    if spec.base == "@status" && !spec.has_req {
        var st_buf: u8[..16] = [];
        res.status_code.format_i64_dec(st_buf);
        return out.try_set(st_buf[..]);
    }
    if spec.has_req {
        if spec.base == "@method" {
            guard req.method.len > 0 && http::is_valid_token_swar(req.method[..]) else { return false; }
            return out.try_set(req.method[..]);
        }
        if spec.base.len > 0 && spec.base[0] == '@' {
            return extract_req_derived_component(req, spec, out);
        }
        return extract_field_with_spec(req.headers, req.trailers, spec, out, sf_types);
    }
    return extract_field_with_spec(res.headers, res.trailers, spec, out, sf_types);
}

fn append_escaped_string_param<B>(s: const u8[:], out: B&) -> bool {
    for b in s {
        guard goose_core::is_ascii_printable(b) else { return false; }
        if (b == '"' || b == '\\') && !out.try_push('\\' as u8) {
            return false;
        }
        guard out.try_push(b) else { return false; }
    }
    return true;
}

fn append_named_sig_int_param<B>(key: const u8[:], val: i64, out: B&) -> bool {
    var ibuf: u8[..24] = [];
    val.format_i64_dec(ibuf);
    return out.try_push(';' as u8) && out.try_append(key) && out.try_push('=' as u8) && out.try_append(ibuf[..]);
}

fn append_named_sig_str_param<B>(key: const u8[:], val: const u8[:], out: B&) -> bool {
    guard out.try_push(';' as u8) && out.try_append(key) && out.try_append("=\"") else { return false; }
    return append_escaped_string_param(val, out) && out.try_push('"' as u8);
}

fn append_signature_meta_params<B>(params: const http::SignatureParams&, out: B&) -> bool {
    if params.created > 0 && !append_named_sig_int_param("created", params.created, out) { return false; }
    if params.expires > 0 && !append_named_sig_int_param("expires", params.expires, out) { return false; }
    if params.key_id.len > 0 && !append_named_sig_str_param("keyid", params.key_id[..], out) { return false; }
    if params.alg.len > 0 && !append_named_sig_str_param("alg", params.alg[..], out) { return false; }
    if params.nonce.len > 0 && !append_named_sig_str_param("nonce", params.nonce[..], out) { return false; }
    return true;
}

fn append_canonical_sig_component_id<B>(spec: const SigComponentSpec&, out: B&) -> bool {
    guard spec.valid &&
          out.try_push('"' as u8) &&
          out.try_append(spec.base) &&
          out.try_push('"' as u8) else {
        return false;
    }
    if spec.params_raw.len == 0 {
        return true;
    }
    var parsed: http::SfParameter[..8] = [];
    var next_p: i64                    = 0;
    guard sf_parse_parameters(spec.params_raw, 0, parsed, next_p) &&
          next_p == spec.params_raw.len else {
        return false;
    }
    return http::sf_serialize_parameters(parsed[..], out);
}

// Formats the "@signature-params" inner-list and parameters (RFC 9421 Section 2.5)
fn format_signature_params<B>(params: const http::SignatureParams&, out: B&) -> bool {
    let saved_len = out.len;
    var committed = false;
    defer if !committed { out.resize(saved_len); };
    guard out.try_push('(' as u8) else { return false; }
    for &comp_buf, idx in params.components {
        if idx > 0 && !out.try_push(' ' as u8) { return false; }
        let spec = parse_sig_component_spec(comp_buf[..]);
        guard append_canonical_sig_component_id(spec, out) else {
            return false;
        }
    }
    guard out.try_push(')' as u8) && append_signature_meta_params(params, out) else { return false; }
    committed = true;
    return true;
}

fn build_signature_base_from_params_line<B>(
    req:             const http::Request&,
    components:      const u8[..96][..16]&,
    sig_params_line: const u8[:],
    out:             B&,
    sf_types:        const http::SigSfDecl[:] = [],
) -> bool {
    out.clear();
    guard has_valid_unique_components(components) else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };
    for &comp_buf in components {
        let comp = comp_buf[..];
        let spec = parse_sig_component_spec(comp);
        guard spec.valid && !spec.has_req else { return false; }
        var val: u8[..4096] = [];
        guard extract_component_value(req, comp, val, sf_types) else { return false; }
        guard append_canonical_sig_component_id(spec, out) &&
              out.try_append(": ") &&
              out.try_append(val[..]) &&
              out.try_push('\n' as u8) else {
            return false;
        }
    }
    guard out.try_append("\"@signature-params\": ") && out.try_append(sig_params_line) else { return false; }
    committed = true;
    return true;
}

fn build_response_signature_base_from_params_line<B>(
    res:             const http::Response&,
    req:             const http::Request&,
    components:      const u8[..96][..16]&,
    sig_params_line: const u8[:],
    out:             B&,
    sf_types:        const http::SigSfDecl[:] = [],
) -> bool {
    out.clear();
    guard has_valid_unique_components(components) else { return false; }
    var committed = false;
    defer if !committed { out.clear(); };
    for &comp_buf in components {
        let comp = comp_buf[..];
        let spec = parse_sig_component_spec(comp);
        guard spec.valid else { return false; }
        var val: u8[..4096] = [];
        guard extract_response_component_value(res, req, comp, val, sf_types) else { return false; }
        guard append_canonical_sig_component_id(spec, out) &&
              out.try_append(": ") &&
              out.try_append(val[..]) &&
              out.try_push('\n' as u8) else {
            return false;
        }
    }
    guard out.try_append("\"@signature-params\": ") && out.try_append(sig_params_line) else { return false; }
    committed = true;
    return true;
}

fn build_response_signature_base<B>(
    res:    const http::Response&,
    req:    const http::Request&,
    params: const http::SignatureParams&,
    out:    B&,
) -> bool {
    out.clear();
    var sp_line: u8[..2048] = [];
    guard format_signature_params(params, sp_line) else { return false; }
    return build_response_signature_base_from_params_line(
        res, req, params.components, sp_line[..], out, params.sf_types[..],
    );
}

fn compute_rsa_raw_signature(
    alg:        const u8[:],
    secret_key: const u8[:],
    sig_base:   const u8[:],
    out_sig:    u8[..512]&,
) -> bool {
    out_sig.clear();
    let klen = secret_key.len;
    guard klen >= 512 && (klen & 1) == 0 else { return false; }
    let half = klen >> 1;
    guard is_valid_rsa_modulus_2048(secret_key[..half]) else { return false; }
    if alg == rfc::SIG_ALG_RSA_V1_5_SHA256 {
        guard core::rsa_pkcs1_sha256_sign(secret_key[..half], secret_key[half..], sig_base, out_sig) else {
            out_sig.clear();
            return false;
        }
        return true;
    }
    if alg == rfc::SIG_ALG_RSA_PSS_SHA512 {
        // RFC 9421 Section 3.3.1 & RFC 8017 Section 9.1.1: 64-byte random PSS salt from CSPRNG.
        var salt64: u8[64] = [0; 64];
        defer core::secure_zeroize_64(salt64);
        let got_rng = if core::sim_rng_is_active() {
            core::sim_rng_fill(salt64[..])
        } else {
            core::csprng_fill(salt64[..])
        };
        guard got_rng else { return false; }
        guard core::rsa_pss_sha512_sign(secret_key[..half], secret_key[half..], salt64[..], sig_base, out_sig) else {
            out_sig.clear();
            return false;
        }
        return true;
    }
    return false;
}

struct SigWireTimestamps {
    created:     i64  = 0,
    expires:     i64  = 0,
    has_created: bool = false,
    has_expires: bool = false,
}

inline fn resolve_sig_verify_now_sec(now_sec: i64) -> i64 {
    if now_sec > 0 { return now_sec; }
    if now_sec < 0 { return -1; }
    return core::now().wall_sec;
}

// Structural timestamp sanity check used at signing time (no wall-clock enforcement).
fn validate_sign_params_timestamps(params: const http::SignatureParams&) -> bool {
    guard params.created >= 0 && params.expires >= 0 && params.max_age_sec >= 0 else { return false; }
    if params.created > 0 && params.expires > 0 {
        guard params.created < params.expires else { return false; }
    }
    return true;
}

// RFC 9421 Section 2.3: Signature Parameters - Enforce created/expires bounds including wire expires=0 (AUTH-07).
fn validate_wire_signature_timestamps(
    ts:                 const SigWireTimestamps&,
    now_sec:            i64,
    max_age_sec:        i64  = 0,
    require_timestamps: bool = false,
) -> bool {
    guard ts.created >= 0 && ts.expires >= 0 && max_age_sec >= 0 else { return false; }
    if require_timestamps || max_age_sec > 0 {
        guard ts.has_created && ts.created > 0 else { return false; }
    }
    if ts.has_created && ts.has_expires {
        guard ts.created < ts.expires else { return false; }
    }
    if !ts.has_created && !ts.has_expires {
        return true;
    }
    let eff_now = resolve_sig_verify_now_sec(now_sec);
    guard eff_now > 0 else { return false; }
    if ts.has_created {
        guard goose_core::add_sat_i64(eff_now, 60) >= ts.created else { return false; }
        if max_age_sec > 0 {
            guard goose_core::sub_sat_i64(eff_now, ts.created) <= max_age_sec else { return false; }
        }
    }
    if ts.has_expires {
        guard goose_core::sub_sat_i64(eff_now, 60) <= ts.expires else { return false; }
    }
    return true;
}

fn validate_signature_timestamps(params: const http::SignatureParams&, now_sec: i64) -> bool {
    guard validate_sign_params_timestamps(params) else { return false; }
    let ts = SigWireTimestamps {
        created:     params.created,
        expires:     params.expires,
        has_created: params.created > 0,
        has_expires: params.expires > 0,
    };
    return validate_wire_signature_timestamps(ts, now_sec);
}

fn format_signature_header_value<B>(label: const u8[:], b64_sig: const u8[:], out: B&) -> bool {
    out.clear();
    guard out.try_append(label) && out.try_append("=:") && out.try_append(b64_sig) && out.try_push(':') else {
        out.clear();
        return false;
    }
    return true;
}

fn format_signature_input_header_value<B>(params: const http::SignatureParams&, out: B&) -> bool {
    out.clear();
    guard out.try_append(params.label[..]) && out.try_push('=') && format_signature_params(params, out) else {
        out.clear();
        return false;
    }
    return true;
}

fn merge_sig_dict_header(
    headers:    http::HeaderMap&,
    hdr_name:   const u8[:],
    new_member: const u8[:],
) -> bool {
    var existing: u8[..4096]              = [];
    var combined: u8[..4096]              = [];
    var entries:  http::SfDictEntry[..16] = [];
    if headers.get_header(hdr_name).len == 0 {
        guard http::parse_sf_dict(new_member, entries) else { return false; }
        return http::try_set_header(headers, hdr_name, new_member, false);
    }
    guard headers.get_combined(hdr_name, existing, 4096) && existing.len > 0 else {
        return false;
    }
    guard combined.try_append(existing[..]) &&
          combined.try_append(", ") &&
          combined.try_append(new_member) &&
          http::parse_sf_dict(combined[..], entries) else {
        return false;
    }
    return http::try_set_header(headers, hdr_name, combined[..], false);
}

fn attach_request_signature_headers(
    req:     http::Request&,
    params:  const http::SignatureParams&,
    b64_sig: const u8[:],
) -> bool {
    var input_hdr: u8[..4096] = [];
    var sig_hdr:   u8[..4096] = [];
    guard format_signature_input_header_value(params, input_hdr) &&
          format_signature_header_value(params.label[..], b64_sig, sig_hdr) else {
        return false;
    }
    let saved_headers = copy(req.headers);
    var committed = false;
    defer if !committed { req.headers = copy(saved_headers); };
    guard merge_sig_dict_header(req.headers, rfc::HEADER_SIGNATURE_INPUT, input_hdr[..]) &&
          merge_sig_dict_header(req.headers, rfc::HEADER_SIGNATURE, sig_hdr[..]) else {
        return false;
    }
    committed = true;
    return true;
}

fn attach_response_signature_headers(
    res:     http::Response&,
    params:  const http::SignatureParams&,
    b64_sig: const u8[:],
) -> bool {
    var input_hdr: u8[..4096] = [];
    var sig_hdr:   u8[..4096] = [];
    guard format_signature_input_header_value(params, input_hdr) &&
          format_signature_header_value(params.label[..], b64_sig, sig_hdr) else {
        return false;
    }
    let saved_headers = copy(res.headers);
    var committed = false;
    defer if !committed { res.headers = copy(saved_headers); };
    guard merge_sig_dict_header(res.headers, rfc::HEADER_SIGNATURE_INPUT, input_hdr[..]) &&
          merge_sig_dict_header(res.headers, rfc::HEADER_SIGNATURE, sig_hdr[..]) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn sf_f64_to_milliths(d: f64) -> i64 {
    let scaled = d * 1000.0;
    let adjusted = if scaled >= 0.0 { scaled + 0.5 } else { scaled - 0.5 };
    return adjusted as i64;
}

// Defense(sig-item-param-escape): Re-escapes unescaped SfItemParam string values when emitting
// @signature-params without double-escaping raw SfItem.str_val callers (RFC 9421 / RFC 9651).
fn append_wire_escaped_sf_string<B>(s: const u8[:], out: B&) -> bool {
    guard out.try_push('"' as u8) else { return false; }
    for b in s {
        if b == '"' || b == '\\' {
            guard out.try_push('\\' as u8) && out.try_push(b) else { return false; }
        } else {
            guard out.try_push(b) else { return false; }
        }
    }
    return out.try_push('"' as u8);
}

fn append_wire_item_params<B>(params: const http::SfItemParam[:], out: B&) -> bool {
    for &p in params {
        guard out.try_push(';' as u8) && out.try_append(p.key[..]) else { return false; }
        if p.kind == http::SfType.Boolean && p.bool_val {
            continue;
        }
        guard out.try_push('=' as u8) else { return false; }
        if p.kind == http::SfType.String {
            guard append_wire_escaped_sf_string(p.str_val[..], out) else { return false; }
            continue;
        }
        guard http::append_wire_sf_bare(p.kind, p.int_val, p.dec_val, p.str_val[..], p.bool_val, out) else {
            return false;
        }
    }
    return true;
}

fn append_wire_dict_params<B>(params: const http::SfParameter[:], out: B&) -> bool {
    for &p in params {
        guard out.try_push(';' as u8) && out.try_append(p.key) else { return false; }
        if p.item.kind == http::SfType.Boolean && p.item.bool_val {
            continue;
        }
        guard out.try_push('=' as u8) &&
              http::append_wire_sf_bare(
                  p.item.kind, p.item.int_val, p.item.dec_val, p.item.str_val, p.item.bool_val, out,
              ) else {
                  return false;
              }
    }
    return true;
}

fn serialize_wire_sig_params<B>(entry: const http::SfDictEntry&, out: B&) -> bool {
    out.clear();
    var committed = false;
    defer if !committed { out.clear(); };
    guard out.try_push('(' as u8) else { return false; }
    for &it, idx in entry.inner_items {
        if idx > 0 && !out.try_push(' ' as u8) { return false; }
        guard http::append_wire_sf_bare(it.kind, it.int_val, it.dec_val, it.str_val, it.bool_val, out) &&
              append_wire_item_params(it.params[..], out) else {
            return false;
        }
    }
    guard out.try_push(')' as u8) && append_wire_dict_params(entry.params[..], out) else {
        return false;
    }
    committed = true;
    return true;
}

inline fn sf_str_param_matches(item: const http::SfBareValue&, expected: const u8[:]) -> bool {
    var unq: u8[..128] = [];
    return item.kind == http::SfType.String && http::sf_unescape_string(item.str_val, unq) && unq[..] == expected;
}

fn check_sig_entry_param(
    p:         const http::SfParameter&,
    params:    const http::SignatureParams&,
    seen_mask: u32&,
    wire_ts:   SigWireTimestamps&,
) -> bool {
    if p.key == "alg" {
        return sf_str_param_matches(p.item, params.alg[..]);
    }
    if p.key == "keyid" {
        guard sf_str_param_matches(p.item, params.key_id[..]) else { return false; }
        seen_mask = seen_mask | 1;
        return true;
    }
    if p.key == "created" {
        guard p.item.kind == http::SfType.Integer && p.item.int_val >= 0 &&
              (params.created == 0 || p.item.int_val == params.created) else {
            return false;
        }
        wire_ts.created = p.item.int_val;
        wire_ts.has_created = true;
        seen_mask = seen_mask | 2;
        return true;
    }
    if p.key == "expires" {
        guard p.item.kind == http::SfType.Integer && p.item.int_val >= 0 &&
              (params.expires == 0 || p.item.int_val == params.expires) else {
            return false;
        }
        wire_ts.expires = p.item.int_val;
        wire_ts.has_expires = true;
        seen_mask = seen_mask | 4;
        return true;
    }
    if p.key == "nonce" {
        guard sf_str_param_matches(p.item, params.nonce[..]) else { return false; }
        seen_mask = seen_mask | 8;
        return true;
    }
    return true;
}

fn verify_sig_entry_match(
    entry:   const http::SfDictEntry&,
    params:  const http::SignatureParams&,
    wire_ts: SigWireTimestamps&,
) -> bool {
    guard entry.inner_items.len == params.components.len else { return false; }
    for &comp_buf, i in params.components {
        guard i >= 0 && i < entry.inner_items.len else { return false; }
        guard http::matches_signature_component(entry.inner_items[i], comp_buf[..]) else {
            return false;
        }
    }
    var seen_mask: u32 = 0;
    for &p in entry.params {
        guard check_sig_entry_param(p, params, seen_mask, wire_ts) else {
            return false;
        }
    }
    if params.key_id.len > 0 && (seen_mask & 1) == 0 { return false; }
    if params.created > 0 && (seen_mask & 2) == 0 { return false; }
    if params.expires > 0 && (seen_mask & 4) == 0 { return false; }
    if params.nonce.len > 0 && (seen_mask & 8) == 0 { return false; }
    return true;
}

// RFC 9421 Section 3.2: Verifying a Signature - Match label, components, and wire parameters.
fn find_verified_sig_params_line<B>(
    sig_input_val:  const u8[:],
    label:          const u8[:],
    params:         const http::SignatureParams&,
    out_sig_params: B&,
    out_ts:         SigWireTimestamps&,
) -> bool {
    out_sig_params.clear();
    out_ts = SigWireTimestamps { .. };
    guard params.created >= 0 && params.expires >= 0 && has_valid_unique_components(params.components) else {
        return false;
    }
    var entries: http::SfDictEntry[..16] = [];
    guard http::parse_sf_dict(sig_input_val, entries) else { return false; }
    for &entry in entries {
        guard entry.key == label && entry.is_inner_list else { continue; }
        var wt = SigWireTimestamps { .. };
        guard verify_sig_entry_match(entry, params, wt) &&
              serialize_wire_sig_params(entry, out_sig_params) else {
            out_sig_params.clear();
            return false;
        }
        out_ts = wt;
        return true;
    }
    return false;
}

fn validate_and_decode_signature_headers(
    headers:        const http::HeaderMap&,
    label:          const u8[:],
    params:         const http::SignatureParams&,
    now_sec:        i64,
    out_sig_params: u8[..2048]&,
    out_sig:        u8[..512]&,
) -> bool {
    out_sig_params.clear();
    out_sig.clear();
    var comb_in: u8[..4096] = [];
    guard headers.get_header(rfc::HEADER_SIGNATURE_INPUT).len > 0 &&
          headers.get_combined(rfc::HEADER_SIGNATURE_INPUT, comb_in, 4096) else {
        return false;
    }
    var wire_ts = SigWireTimestamps { .. };
    guard find_verified_sig_params_line(
        comb_in[..],
        label,
        params,
        out_sig_params,
        wire_ts,
    ) else {
        return false;
    }
    guard validate_wire_signature_timestamps(
        wire_ts,
        now_sec,
        params.max_age_sec,
        params.require_timestamps,
    ) else {
        out_sig_params.clear();
        return false;
    }

    var comb_sig: u8[..4096] = [];
    guard headers.get_header(rfc::HEADER_SIGNATURE).len > 0 &&
          headers.get_combined(rfc::HEADER_SIGNATURE, comb_sig, 4096) else {
        out_sig_params.clear();
        return false;
    }

    let received_b64, ok = http::extract_signature_value(comb_sig[..], label);
    guard ok && core::base64_decode(received_b64, out_sig) else {
        out_sig_params.clear();
        out_sig.clear();
        return false;
    }
    return true;
}
